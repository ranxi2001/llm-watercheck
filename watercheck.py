#!/usr/bin/env python3
# Copyright (c) 2026 ranxi2001
# SPDX-License-Identifier: MIT
"""llm-watercheck — detect watered-down LLM API relays.

Accuracy alone cannot catch a downgraded relay: a channel that silently
caps your reasoning effort still answers most questions correctly. What it
cannot fake is the *density* of its reasoning — the distribution of
`reasoning_tokens` across problems of varying difficulty.

Battery (same questions, same parameters for every channel):
- Candy problem x8 at reasoning_effort=low  (known answer: 21)
- 5 hard problems x2 at reasoning_effort=high (combinatorics / probability /
  recurrence / derangement, exact numeric answers)

Verdict signals:
- Healthy line: hard-set reasoning_tokens median ~60+, varying widely per
  problem (e.g. 59..266) — real reasoning scales with difficulty.
- Downgrade signature: median ~14 with most problems pinned to a narrow
  9..27 floor band despite effort=high, plus uniformly fast responses.
- Injection check: prompt_tokens should match the bare question (~192 for
  the candy problem, ~60 for the hard ones); thousands of extra tokens mean
  the relay is stuffing a template into your request.

Usage:
    python3 watercheck.py --base-url https://example.com/v1 \
        --key-file key1.txt [--key-file key2.txt] [--model gpt-6.3-astra]

Keys are read from files and never printed.
"""
import argparse
import json
import re
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
import urllib.request

CANDY = ("在一个黑色的袋子里放有三种口味的糖果，每种糖果有两种不同的形状（圆形和五角星形，"
         "不同的形状靠手感可以分辨）。现已知不同口味的糖和不同形状的数量统计如下表。参赛者需要"
         "在活动前决定摸出的糖果数目，那么，最少取出多少个糖果才能保证手中同时拥有不同形状的"
         "苹果味和桃子味的糖？（同时手中有圆形苹果味匹配五角星桃子味糖果，或者有圆形桃子味"
         "匹配五角星苹果味糖果都满足要求）\n苹果味 桃子味 西瓜味\n圆形 7 9 8\n五角星形 7 6 4\n"
         "只输出最终整数，不要解释。")
CANDY_ANSWER = "21"

QUESTIONS = [
    {"id": "round-table", "expect": "960",
     "prompt": "8 个人围一张圆桌就座，旋转视为同一种坐法、镜像视为不同。要求 C 与 D 相邻、A 与 B 不相邻。共有多少种坐法？只输出最终整数，不要解释。"},
    {"id": "lattice-path", "expect": "110",
     "prompt": "在格点上从 (0,0) 走到 (6,4)，每步只能向右或向上，且不能经过点 (3,2)。共有多少条不同路径？只输出最终整数，不要解释。"},
    {"id": "conditional-prob", "expect": ["1/3", "0.333", "0.3333", "33.3%", "33.33%"],
     "prompt": "袋中有 5 个红球和 4 个黑球，不放回地随机抽 2 个。已知抽到的球中至少有一个红球，求两个都是红球的概率。只输出最终答案（分数或小数），不要解释。"},
    {"id": "recurrence", "expect": "24470",
     "prompt": "数列满足 a_0=2，a_1=5，且对 n>=2 有 a_n=3*a_{n-1}-2*a_{n-2}+n。求 a_12。只输出最终整数，不要解释。"},
    {"id": "derangement", "expect": "265",
     "prompt": "6 封不同的信装入 6 个写好地址的信封，每封信恰装一个信封。要求每封信都装错信封（不在自己地址的信封里），共有多少种装法？只输出最终整数，不要解释。"},
]


def norm(s):
    s = str(s).strip().lower()
    s = re.sub(r"\\d?frac\{([^{}]*)\}\{([^{}]*)\}", r"\1/\2", s)
    s = s.replace("\\(", "").replace("\\)", "").replace("\\[", "").replace("\\]", "")
    for ch in " \t\r\n,，。.;；:：$¥%":
        s = s.replace(ch, "")
    return s


def grade(answer, expect):
    expects = expect if isinstance(expect, list) else [expect]
    text = str(answer).strip()
    last_line = text.splitlines()[-1] if text else ""
    for e in expects:
        if norm(text) == norm(e) or norm(last_line) == norm(e):
            return True
        es = str(e).strip()
        if re.fullmatch(r"-?\d+(\.\d+)?", es):
            nums = re.findall(r"-?\d+(?:\.\d+)?", text.replace(",", ""))
            if nums and abs(float(nums[-1]) - float(es)) < 1e-9:
                return True
        elif len(es) == 1 and es.isalpha():
            toks = re.findall(r"[A-Za-z]", text)
            if toks and toks[-1].lower() == es.lower():
                return True
    return False


def med(xs):
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else None


def make_call(base_url, model):
    def call(key, prompt, effort):
        body = json.dumps({"model": model,
                           "messages": [{"role": "user", "content": prompt}],
                           "reasoning_effort": effort}).encode()
        req = urllib.request.Request(
            base_url.rstrip("/") + "/chat/completions", data=body,
            headers={"Authorization": "Bearer " + key,
                     "Content-Type": "application/json",
                     # Some relay WAFs block script user-agents; that is a
                     # block, not a downgrade — don't let it skew the test.
                     "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
        t0 = time.time()
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                d = json.loads(r.read())
            dt = time.time() - t0
            u = d.get("usage") or {}
            det = u.get("completion_tokens_details") or {}
            content = (d["choices"][0]["message"].get("content") or "")
            return {"ok": True, "dt": dt, "in": u.get("prompt_tokens"),
                    "out": u.get("completion_tokens"),
                    "reason": det.get("reasoning_tokens"), "answer": content,
                    "model": d.get("model")}
        except Exception as e:
            return {"ok": False, "dt": time.time() - t0, "error": str(e)[:160]}
    return call


def run_key(label, key, call, candy_n, hard_repeat):
    print(f"\n===== {label} =====")
    with ThreadPoolExecutor(max_workers=8) as ex:
        candy = list(ex.map(lambda _: call(key, CANDY, "low"), range(candy_n)))
    ok = [c for c in candy if c["ok"]]
    for c in candy:
        if not c["ok"]:
            print("  candy failed:", c["error"])
    correct = [c for c in ok if grade(c["answer"], CANDY_ANSWER)]
    if ok:
        print(f"[candy x{candy_n} low] ok {len(ok)}/{candy_n} | correct {len(correct)}/{candy_n} | "
              f"reason median {med([c['reason'] for c in correct])} | "
              f"in median {med([c['in'] for c in ok])} | "
              f"time {min(c['dt'] for c in ok):.1f}-{max(c['dt'] for c in ok):.1f}s")
    jobs = [(q, i) for q in QUESTIONS for i in range(hard_repeat)]
    with ThreadPoolExecutor(max_workers=5) as ex:
        res = list(ex.map(lambda ji: (ji[0], call(key, ji[0]["prompt"], "high")), jobs))
    ok = [(q, r) for q, r in res if r["ok"]]
    correct = [(q, r) for q, r in ok if grade(r["answer"], q["expect"])]
    print(f"[hard x{len(jobs)} high] ok {len(ok)}/{len(jobs)} | correct {len(correct)}/{len(jobs)} | "
          f"reason median(correct) {med([r['reason'] for _, r in correct])} | "
          f"reason median(all) {med([r['reason'] for _, r in ok])} | "
          f"in median {med([r['in'] for _, r in ok])}")
    per = {}
    for q, r in res:
        per.setdefault(q["id"], []).append(r)
    for q in QUESTIONS:
        rs = per.get(q["id"], [])
        line = " | ".join(
            (f"{'OK' if r['ok'] and grade(r['answer'], q['expect']) else 'X'}"
             f" r={r.get('reason')} {r['dt']:.0f}s") if r["ok"] else f"ERR {r['error']}"
            for r in rs)
        print(f"  {q['id']}: {line}")


def main():
    ap = argparse.ArgumentParser(description="Detect watered-down LLM API relays.")
    ap.add_argument("--base-url", required=True, help="e.g. https://example.com/v1")
    ap.add_argument("--key-file", action="append", required=True,
                    help="file containing one API key (repeatable, for A/B comparison)")
    ap.add_argument("--model", default="gpt-6.3-astra")
    ap.add_argument("--candy", type=int, default=8, help="candy repetitions (default 8)")
    ap.add_argument("--hard-repeat", type=int, default=2, help="shots per hard problem (default 2)")
    args = ap.parse_args()
    call = make_call(args.base_url, args.model)
    for i, kf in enumerate(args.key_file, 1):
        with open(kf) as f:
            run_key(f"key{i} ({kf.split('/')[-1]})", f.read().strip(), call,
                    args.candy, args.hard_repeat)


if __name__ == "__main__":
    main()
