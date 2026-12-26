#!/usr/bin/env python3
# Copyright (c) 2026 ranxi2001
# SPDX-License-Identifier: MIT
"""tokencheck — detect inflated `prompt_tokens` reporting by LLM relays.

You are billed for the input tokens the relay *reports*, not the ones you
sent. A relay can pad that number in three ways, all invisible if you only
watch your own text:

- Fixed injection: a constant +N on every request (a stuffed template).
  Reported counts still track your text 1:1, just shifted up.
- Proportional scaling: reported ≈ your_tokens x R (R > 1). The longer
  your prompt, the more air you buy. Slopes are language-dependent.
- Unstable reporting: the identical request reports a different number
  every time — the counter itself cannot be trusted.

Method: send probe texts whose true token counts are known (short /
medium / long x English / Chinese, max_tokens=1), repeat each one, read
back `usage.prompt_tokens`, then fit

    reported ≈ a x true + b        (least squares over all probes)

- a ~ 1, b ~ 0 ............ clean (b absorbs the small fixed chat-template
                            overhead every endpoint adds)
- a ~ 1, b >> 0 ........... fixed injection of about +b per request
- a >> 1 .................. proportional scaling of about x a
                            (b is reported too: the two can coexist)
- same probe, varying counts  unstable reporting — a red flag on its own

Supporting checks: a difference slope (median of delta-reported /
delta-true between neighbouring probes) that is immune to any fixed
offset, and — with two key files — a per-probe A/B comparison (constant
difference = relative fixed injection, constant ratio = relative
scaling).

Reference counts are cl100k_base token counts of the exact probe strings,
bundled below. If `tiktoken` is installed, counts are recomputed live and
--encoding can switch to o200k_base for newer models (Chinese counts
differ noticeably between encodings; English barely moves). Without a
trusted baseline key the fit still works: it only needs the probes' true
counts, not a second channel.

The fitting approach was first worked out by a user who regressed
reported tokens against text length on their own production traffic and
got reported ≈ 2.843 x true + 67 — slope and intercept cleanly separated.
This tool turns that idea into a controlled probe battery.

Usage:
    python3 tokencheck.py --base-url https://example.com/v1 \
        --key-file key1.txt [--key-file key2.txt] [--model gpt-6.3-astra]

    python3 tokencheck.py --self-test   # no network: synthetic scenarios

Keys are read from files and never printed.
"""
import argparse
import json
import statistics
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

EN_UNIT = ("The city council announced on Tuesday that the new library will open "
           "next spring, two months ahead of schedule. Officials said the reading "
           "rooms can hold three hundred visitors at a time, and the building "
           "includes a small cafe, a children's corner, and a hall for evening "
           "lectures. Local teachers welcomed the news, saying students finally "
           "have a quiet place to study after school.")
ZH_UNIT = ("社区图书馆下个月就要重新开放了。这次改造增加了两层阅读区，"
           "还专门辟出一间自习室，工作日晚上开放到十点。管理员介绍说，"
           "新馆藏增加了三万多册书，其中不少是附近居民捐赠的。开馆当天"
           "会举办一场旧书交换活动，感兴趣的居民可以带一本闲置的书来，"
           "换一本别人分享的书带回家。")

# (id, lang, unit, repeats) — text is unit joined by "\n", repeats times.
PROBE_SPECS = [
    ("en-s", "en", EN_UNIT, 1),
    ("en-m", "en", EN_UNIT, 9),
    ("en-l", "en", EN_UNIT, 36),
    ("zh-s", "zh", ZH_UNIT, 1),
    ("zh-m", "zh", ZH_UNIT, 9),
    ("zh-l", "zh", ZH_UNIT, 24),
]
# True cl100k_base counts of the exact probe strings above.
REF_CL100K = {"en-s": 73, "en-m": 657, "en-l": 2628,
              "zh-s": 146, "zh-m": 1314, "zh-l": 3504}

SLOPE_LO, SLOPE_HI = 0.93, 1.07   # |a - 1| inside this band counts as ~1
INTERCEPT_OK = 32                 # chat-template framing overhead allowance


def probe_text(unit, n):
    return "\n".join([unit] * n)


def reference_counts(encoding):
    """True token count per probe. Live via tiktoken when available."""
    try:
        import tiktoken
        enc = tiktoken.get_encoding(encoding)
        return {pid: len(enc.encode(probe_text(unit, n)))
                for pid, _, unit, n in PROBE_SPECS}, f"tiktoken/{encoding}"
    except Exception:
        if encoding != "cl100k_base":
            print(f"warning: tiktoken unavailable, cannot honour "
                  f"--encoding {encoding}; using bundled cl100k_base counts",
                  file=sys.stderr)
        return dict(REF_CL100K), "bundled cl100k_base (tiktoken not installed)"


def linfit(xs, ys):
    """Least squares y ≈ a*x + b. Returns (a, b) or (None, None)."""
    if len(xs) < 2:
        return None, None
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx == 0:
        return None, None
    a = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    return a, my - a * mx


def make_call(base_url, model):
    def call(key, text):
        body = json.dumps({"model": model,
                           "messages": [{"role": "user", "content": text}],
                           "max_tokens": 1}).encode()
        req = urllib.request.Request(
            base_url.rstrip("/") + "/chat/completions", data=body,
            headers={"Authorization": "Bearer " + key,
                     "Content-Type": "application/json",
                     # Some relay WAFs block script user-agents; that is a
                     # block, not inflation — don't let it skew the test.
                     "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
        t0 = time.time()
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                d = json.loads(r.read())
            u = d.get("usage") or {}
            return {"ok": True, "dt": time.time() - t0,
                    "in": u.get("prompt_tokens")}
        except Exception as e:
            return {"ok": False, "dt": time.time() - t0,
                    "error": str(e)[:160]}
    return call


def analyse(rows):
    """rows: [{id, lang, ref, reports: [int, ...]}] -> analysis dict."""
    pts = []          # (ref, mean) for probes with at least one report
    unstable = []
    for r in rows:
        reps = [x for x in r["reports"] if x is not None]
        if not reps:
            continue
        mean = sum(reps) / len(reps)
        spread = max(reps) - min(reps)
        r["mean"], r["spread"] = mean, spread
        pts.append((r["ref"], mean))
        if spread > max(4, 0.02 * mean):
            unstable.append(r["id"])
    a, b = linfit([p[0] for p in pts], [p[1] for p in pts])
    per_lang = {}
    for lang in ("en", "zh"):
        lp = [(r["ref"], r["mean"]) for r in rows
              if r["lang"] == lang and "mean" in r]
        per_lang[lang] = linfit([p[0] for p in lp], [p[1] for p in lp])
    # Difference slope: median of delta-reported / delta-true between
    # neighbouring probes (sorted by true count). Immune to fixed offsets.
    ordered = sorted(pts)
    deltas = [(ordered[i + 1][1] - ordered[i][1]) /
              (ordered[i + 1][0] - ordered[i][0])
              for i in range(len(ordered) - 1)
              if ordered[i + 1][0] > ordered[i][0]]
    return {"a": a, "b": b, "per_lang": per_lang, "unstable": unstable,
            "diff_slope": statistics.median(deltas) if deltas else None,
            "n_points": len(pts)}


def verdicts(an):
    """Turn an analysis into verdict lines [(label, detail), ...]."""
    out = []
    a, b = an["a"], an["b"]
    if an["unstable"]:
        out.append(("报数不稳定 UNSTABLE",
                    "同一探针重复请求报数不一致：" + ", ".join(an["unstable"])
                    + "。计数本身不可信，以下拟合仅供参考。"))
        if len(an["unstable"]) * 2 >= an["n_points"]:
            out.append(("拟合略去 FIT SKIPPED",
                        "过半探针报数不稳定，拟合结果没有意义。"))
            return out
    if a is None:
        out.append(("数据不足 INSUFFICIENT", "成功返回的探针太少，无法拟合。"))
        return out
    if a > SLOPE_HI:
        detail = f"上报 ≈ 真实 × {a:.2f}"
        if b > INTERCEPT_OK:
            detail += f"，另有固定部分 +{b:.0f}"
        elif b < -INTERCEPT_OK:
            detail += f"，截距 {b:.0f}"
        out.append(("比例放大 PROPORTIONAL", detail + "。正文越长，多付越多。"))
    elif a < SLOPE_LO:
        out.append(("报数偏低 UNDER-REPORTED",
                    f"上报 ≈ 真实 × {a:.2f}。少报同样是计数异常，"
                    "多见于分词器口径不一致，先对齐 --encoding 再判。"))
    elif b > INTERCEPT_OK:
        out.append(("固定注入 FIXED INJECTION",
                    f"斜率 ≈ 1，但每请求固定多报约 +{b:.0f} token，"
                    "与正文长度无关——典型的模板注入。"))
    else:
        out.append(("干净 CLEAN",
                    f"上报 ≈ 真实 × {a:.2f} + {b:.0f}，在模板开销与分词器误差范围内。"))
    return out


def print_run(label, rows, an):
    print(f"\n===== {label} =====")
    print(f"{'probe':<7}{'true':>7}  {'reported':<26}{'mean':>9}{'spread':>8}")
    for r in rows:
        reps = " ".join(str(x) if x is not None else "ERR"
                        for x in r["reports"])
        mean = f"{r['mean']:.0f}" if "mean" in r else "-"
        spread = f"{r['spread']:.0f}" if "spread" in r else "-"
        print(f"{r['id']:<7}{r['ref']:>7}  {reps:<26}{mean:>9}{spread:>8}")
    if an["a"] is not None:
        parts = [f"拟合 fit: reported ≈ {an['a']:.3f} × true + {an['b']:.0f}"]
        for lang in ("en", "zh"):
            la, lb = an["per_lang"][lang]
            if la is not None:
                parts.append(f"{lang} ≈ {la:.3f}× + {lb:.0f}")
        print("  " + " | ".join(parts))
    if an["diff_slope"] is not None:
        print(f"  差分斜率 difference slope: {an['diff_slope']:.3f}"
              "（相邻探针差值之比，不受固定注入影响）")
    for label_v, detail in verdicts(an):
        print(f"  判定 VERDICT: {label_v} — {detail}")


def run_key(label, key, call, refs, repeats):
    jobs = [(pid, lang, probe_text(unit, n))
            for pid, lang, unit, n in PROBE_SPECS]
    with ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(
            lambda j: (j, [call(key, j[2]) for _ in range(repeats)]), jobs))
    rows = []
    for (pid, lang, _), attempts in results:
        for att in attempts:
            if not att["ok"]:
                print(f"  {pid} failed: {att['error']}")
            elif att["in"] is None:
                print(f"  {pid}: response carried no usage.prompt_tokens")
        rows.append({"id": pid, "lang": lang, "ref": refs[pid],
                     "reports": [att["in"] if att["ok"] else None
                                 for att in attempts]})
    an = analyse(rows)
    print_run(label, rows, an)
    return rows, an


def compare(rows_a, rows_b):
    """A/B comparison of two keys' per-probe means."""
    print("\n===== A/B 对比 comparison (key2 - key1) =====")
    diffs, ratios = [], []
    bmap = {r["id"]: r for r in rows_b}
    for ra in rows_a:
        rb = bmap.get(ra["id"])
        if not rb or "mean" not in ra or "mean" not in rb:
            continue
        d = rb["mean"] - ra["mean"]
        ratio = rb["mean"] / ra["mean"] if ra["mean"] else None
        diffs.append(d)
        if ratio:
            ratios.append(ratio)
        print(f"  {ra['id']:<7} key1 {ra['mean']:>8.0f}  key2 {rb['mean']:>8.0f}"
              f"  diff {d:>+8.0f}  ratio {ratio:.3f}" if ratio else
              f"  {ra['id']:<7} key1 {ra['mean']:>8.0f}  key2 {rb['mean']:>8.0f}")
    pairs = [(ra["mean"], bmap[ra["id"]]["mean"]) for ra in rows_a
             if ra["id"] in bmap and "mean" in ra and "mean" in bmap[ra["id"]]]
    if len(pairs) >= 3:
        a, b = linfit([p[0] for p in pairs], [p[1] for p in pairs])
        if a is not None:
            print(f"  相对拟合 relative fit: key2 ≈ {a:.3f} × key1 + {b:.0f}")
            if a > SLOPE_HI:
                print(f"  判定: key2 相对 key1 比例放大 ≈ ×{a:.2f}。")
            elif a < SLOPE_LO:
                print(f"  判定: key2 相对 key1 报数偏低 ≈ ×{a:.2f}，口径异常。")
            elif b > INTERCEPT_OK:
                print(f"  判定: key2 相对 key1 固定多报 ≈ +{b:.0f}/请求。")
            elif b < -INTERCEPT_OK:
                print(f"  判定: key2 相对 key1 固定少报 ≈ {b:.0f}/请求，口径异常。")
            else:
                print("  判定: 两条线计数基本一致。")


def self_test(refs):
    """Synthetic scenarios through the real analysis pipeline. No network."""
    def rows(fn, jitter=None):
        out = []
        for pid, lang, unit, n in PROBE_SPECS:
            ref = refs[pid]
            reps = []
            for i in range(3):
                v = fn(ref)
                if jitter:
                    v += jitter[i]
                reps.append(int(round(v)))
            out.append({"id": pid, "lang": lang, "ref": ref, "reports": reps})
        return out
    scenarios = [
        ("scenario: clean （干净线）", rows(lambda r: r + 4)),
        ("scenario: fixed injection （固定注入）", rows(lambda r: r + 390)),
        ("scenario: proportional （比例放大）", rows(lambda r: r * 2.42 + 30)),
        ("scenario: slope+intercept （斜率与截距并存）",
         rows(lambda r: r * 2.843 + 67)),
        ("scenario: unstable （报数飘忽）",
         rows(lambda r: r + 100, jitter=[0, 333, 876])),
    ]
    for label, rs in scenarios:
        print_run(label, rs, analyse(rs))


def main():
    ap = argparse.ArgumentParser(
        description="Detect inflated prompt_tokens reporting by LLM relays.")
    ap.add_argument("--base-url", help="e.g. https://example.com/v1")
    ap.add_argument("--key-file", action="append",
                    help="file containing one API key (repeatable, for A/B comparison)")
    ap.add_argument("--model", default="gpt-6.3-astra")
    ap.add_argument("--repeats", type=int, default=3,
                    help="shots per probe (default 3)")
    ap.add_argument("--encoding", default="cl100k_base",
                    help="tokenizer for true counts when tiktoken is installed "
                         "(default cl100k_base; use o200k_base for newer models)")
    ap.add_argument("--self-test", action="store_true",
                    help="run synthetic scenarios through the analysis pipeline (no network)")
    args = ap.parse_args()
    refs, src = reference_counts(args.encoding)
    print(f"true counts: {src}")
    if args.self_test:
        self_test(refs)
        return
    if not args.base_url or not args.key_file:
        ap.error("--base-url and --key-file are required (or use --self-test)")
    call = make_call(args.base_url, args.model)
    runs = []
    for i, kf in enumerate(args.key_file, 1):
        with open(kf) as f:
            key = f.read().strip()
        runs.append(run_key(f"key{i} ({kf.split('/')[-1]})", key, call,
                            refs, args.repeats))
    if len(runs) == 2:
        compare(runs[0][0], runs[1][0])


if __name__ == "__main__":
    main()
