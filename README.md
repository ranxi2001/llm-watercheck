<div align="center">

# llm-watercheck

**Is your LLM API relay watered down?**

Detect silent reasoning downgrades in OpenAI-compatible API relays by measuring
*reasoning-token density* — the one signal a cheating relay cannot fake.

[English](README.md) · [简体中文](README.zh-CN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#contributing)

</div>

---

## The problem

A growing market of third-party API relays resells access to frontier reasoning
models — often marketed as "official keys" or "full-power" tiers. Some of them
quietly cheat:

- your `reasoning_effort` is capped server-side, whatever you send;
- your requests are routed to a cheaper, reasoning-limited pool;
- a template is stuffed into your prompt (thousands of extra input tokens).

**Accuracy benchmarks cannot catch any of this.** The questions in public
benchmarks are shallow enough that a capped model still answers most of them
correctly. A relay can score *higher* than an honest baseline and still be
downgraded — we have measured exactly that (see below).

## The insight

What a relay cannot fake is the **distribution of `reasoning_tokens`**
(`usage.completion_tokens_details.reasoning_tokens`):

- **Genuine reasoning** scales with problem difficulty — tens of tokens on an
  easy problem, hundreds on a hard one, with wide variance between problems.
- **Capped reasoning** is pinned to a narrow floor band. Ask five different
  hard problems at `reasoning_effort=high` and you get the same ~14 tokens
  back, every time, suspiciously fast.

We call this pattern the **downgrade signature**.

## Evidence

Same questions, same parameters, three channels measured on 2026-12-24
(channel names anonymized):

| Channel | Candy ×8 | Hard ×10 | Hard reasoning median | Per-problem reasoning | Latency |
|---|---|---|---|---|---|
| Healthy official-key baseline | 8/8 | 8/10 | **61** | 59 / 60 / 68 / 75 / 266 — varies with difficulty | 15–25 s |
| Relay A (downgraded) | 8/8 | **10/10** | **14** | 14 / 14 / 14 / 15 / 79 — pinned to the floor | 3–5 s |
| Relay B (downgraded) | 6/8, 7/8 (2 runs) | 9/10, 10/10 | **14** | 9 / 10 / 14 / 25 / 145 — pinned to the floor | 3–5 s |

Relay A outscored the baseline on accuracy while running with its reasoning
capped. If you only look at scores, you will never see it.

## Quickstart

```bash
git clone https://github.com/ranxi2001/llm-watercheck.git
cd llm-watercheck

echo "sk-..." > key1.txt   # keys are read from files, never printed
python3 watercheck.py \
    --base-url https://your-relay.example/v1 \
    --key-file key1.txt \
    --model gpt-6.3-astra
```

Compare two keys (e.g. a relay's "standard" vs "premium" tier) in one run:

```bash
python3 watercheck.py --base-url https://your-relay.example/v1 \
    --key-file standard.txt --key-file premium.txt
```

### Sample output

```
===== key1 (premium.txt) =====
[candy x8 low] ok 8/8 | correct 8/8 | reason median 74 | in median 192 | time 6.1-24.7s
[hard x10 high] ok 10/10 | correct 8/10 | reason median(correct) 61 | reason median(all) 63 | in median 60
  round-table: OK r=266 21s | OK r=79 15s
  lattice-path: OK r=60 16s | OK r=119 19s
  ...
```

## How it works

Every request is a plain `POST {base_url}/chat/completions` with exactly three
fields — no `temperature`, no `max_tokens`, no streaming — so results are
comparable across channels:

```json
{
  "model": "gpt-6.3-astra",
  "messages": [{"role": "user", "content": "<problem>"}],
  "reasoning_effort": "low | high"
}
```

| Battery | Setting | What it measures |
|---|---|---|
| Candy problem ×8 | `reasoning_effort=low` | Answer accuracy (known answer: 21), plus an **injection check** — `prompt_tokens` should be ≈192; thousands of extra tokens mean the relay is stuffing a template into your request |
| 5 hard problems ×2 | `reasoning_effort=high` | Reasoning density: round-table permutations (960), lattice paths (110), conditional probability (1/3), a recurrence (24470), derangements (265) |

## Reading the results

| Signal | Healthy | Downgrade signature |
|---|---|---|
| Hard-set reasoning median | ~60+, scales with difficulty | ~14, most problems pinned to a 9–27 floor band |
| Per-problem variance | Wide (e.g. 59 → 266) | Flat — every problem "thought" the same amount |
| Latency on hard problems | 15–25 s | Uniformly 3–5 s |
| Candy `prompt_tokens` | ≈192 | ≈192 (downgrade) or +3,000s (injection — a different cheat) |

Rules of thumb:

1. **Distribution over score.** The reasoning histogram is the verdict; the
   accuracy count is supporting evidence at most.
2. **Run it twice.** Relay pools rotate members between requests; a single run
   can flip. Two runs with the same signature is a conclusion.
3. **Speed corroborates.** Fast + floor-pinned reasoning together is close to
   conclusive. Fast alone is not.
4. **A blocked script is not a downgrade.** Some relay WAFs reject script
   user-agents; the tool sends a browser UA for this reason.

## Scope & limitations

- Requires an OpenAI-compatible endpoint that reports `reasoning_tokens`.
  Channels that don't echo it can't be density-tested — fall back to accuracy
  and latency, and treat the result as weak evidence.
- The question set is fixed and public, so a relay *could* overfit to it.
  Treat this tool as a **screen**: failing it is damning; passing it means
  "re-test with your own private problems" before you trust the channel.
- Pool-based relays are mixtures. One run samples a few members; medians over
  two runs are the minimum for a fair verdict.

## Roadmap

- Private / rotating problem sets (bring-your-own question bank)
- JSON report output for CI-style gating
- Density profiles for additional model families

## Contributing

Issues and PRs are welcome — especially new hard problems with exact,
machine-gradable answers, and measured profiles of other model families.
Please do not submit reports naming real commercial channels; anonymized
measurements only.

## License

[MIT](LICENSE) © 2026 ranxi2001
