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

## Claude lines: `sigparse.py` — signature forensics

OpenAI-style density tests don't apply to Anthropic lines. Claude has a
different, stronger artefact: every extended-thinking block carries a
`thinking.signature` — a base64, nested-Protobuf **AEAD envelope** minted
by Anthropic's servers. The thinking content inside is encrypted and
unreadable, but the AEAD *additional authenticated data* (AAD) header is
authenticated, **not encrypted**, and can be parsed with zero dependencies:

```bash
# a saved Anthropic response JSON, or one raw signature string
python3 sigparse.py --file response.json

# sample a live Anthropic-compatible endpoint
python3 sigparse.py --fetch --base-url https://relay.example \
    --key-file key.txt --model claude-opus-5 --samples 6
```

What the AAD leaks depends on the envelope's key generation:

| Generation | AAD contents | What you learn |
|---|---|---|
| Legacy slot | model name + upstream **organisation UUID** in plaintext | the *real* model behind the relay's label, and a stable pool fingerprint |
| Current slot | 16-byte header: internal model enum id + `"thinking"` only | no name/UUID — map enum ids with `--enum-map`, built from known-genuine samples |

**Static parsing is a screen, not a proof.** Format-perfect forged
signatures have been observed in the wild — synthesised envelopes that
follow the requested model name and pass every static check. Two active
checks close that hole:

1. **Stability (`--samples N`)** — a single-account line is minted by
   one upstream organisation, so the org UUID is identical on every
   call, and a forger minting a fresh `uuid4()` per response exposes
   itself. Pooled genuine lines rotate across several organisations
   by design, so differing UUIDs are a prompt to run check 2, not a
   verdict.
2. **Round-trip tampering (`--tamper-test`)** — the decisive test. The
   tool mints a real thinking block, then replays it with a one-character
   flip, non-base64 garbage, and a truncated signature. A genuine
   upstream rejects every mutation (4xx). A gateway that silently strips
   history thinking blocks, or a fake backend that never verifies,
   accepts them all with 200 — proving the signature carries no
   cryptographic guarantee *through that relay*.

```bash
python3 sigparse.py --tamper-test --base-url https://relay.example \
    --key-file key.txt --model claude-opus-5
```

Field calibration (2026-12-25, two anonymized commercial CC-Max lines,
sampled through a relay gateway): both passed the tamper test (control
200, all mutations 400). Their AAD formats differed completely — one
135-byte with enum id 16 and a different org per call (pool rotation),
one 347-byte with enum id 36, a single stable org, extra nested fields
and a **plaintext Unix timestamp ticking with wall-clock time**. Lesson:
AAD layouts vary by generation and line; enum ids are *not* portable
across formats, and "no timestamp ever leaks" does not hold for every
format. Parse generically, calibrate per line.

Privacy: org UUIDs identify real upstream accounts. Output redacts them
by default and prints only a short SHA-256 fingerprint — enough to tell
same-pool from different-pool. `--show-uuid` is for local use only;
never publish a raw UUID.

## Input billing: `tokencheck.py` — prompt-token inflation

Density and signatures police the *output* side. The input side has its
own fraud: you are billed for the `prompt_tokens` the relay **reports**,
not the ones you sent — and that number can be padded. Field reports
that led to this tool: the identical request, zero cache, answering a
bare "OK", reporting 300 input tokens once, 633 usually, 1564 at its
worst. Chasing that ticket separated the padding into three shapes:

- **Fixed injection** — a constant offset on every request: one line
  reported 578 where a clean line reported ~188 for the same text
  (+~390, a stuffed template); another added ~+3.5k.
- **Proportional scaling** — one speed-marketed line, identical across
  all four of its access paths: a passage whose true count is 1,967 was reported as
  4,763 (~x2.42); Chinese text scaled ~x1.95; halving the text halved
  the report. Every other line in the same batch reported exactly 1,967.
- **Unstable reporting** — the same request, a different number each
  time. The counter itself is the fraud.

`tokencheck.py` sends probe texts whose true counts are known (short /
medium / long x English / Chinese, `max_tokens=1`), repeats each one,
and least-squares fits

```
reported ≈ a x true + b
```

| Fit | Verdict |
|---|---|
| a ~ 1, b ~ 0 | clean (b absorbs ordinary chat-template overhead) |
| a ~ 1, b >> 0 | fixed injection of about +b per request |
| a >> 1 | proportional scaling of about x a (b printed too — they coexist) |
| same probe, varying counts | unstable reporting — verdict on its own |

```bash
python3 tokencheck.py --base-url https://relay.example/v1 \
    --key-file key1.txt [--key-file key2.txt] [--model gpt-6.3-astra]

python3 tokencheck.py --self-test   # synthetic scenarios, no network
```

Supporting checks: a difference slope (delta-reported / delta-true
between neighbouring probes) that ignores any fixed offset, and — with
two key files — a relative fit of one line against the other. True
counts are bundled cl100k_base values; with `tiktoken` installed they
are recomputed live and `--encoding o200k_base` covers newer models
(Chinese counts move a lot between encodings, English barely).

The fitting idea came from the field, not from us: a user regressed
reported tokens against text length on their own production traffic and
got `reported ≈ 2.843 x true + 67` — intercept 67 the fixed part, slope
2.843 the proportional part. That does not contradict the controlled
x2.42 above: the slope depends on what the text is made of. This tool
turns their method into a controlled battery anyone can run.

## Online checker: watercheck.dev/check

The three tools above also run as a web checker at
**<https://watercheck.dev/check/>** — paste a relay's base URL and key,
pick modules, get a verdict per module plus a shareable report link
(the report is encoded in the URL; the server stores nothing).
Three wire protocols are supported — OpenAI compatible, Anthropic
native, and Gemini native — because the protocols genuinely differ
(endpoints, auth headers, usage fields); the probes and the verdict
discipline are the same on all three.

- **Inflation** — the tokencheck fit, live: slope/intercept over
  known-count probes.
- **Density** — a mini battery (candy x4 + hard x2). Reference signal
  only: it reports "healthy" / "suspected", never a hard verdict.
- **Signature** — sigparse envelope parsing *plus* the tamper
  round-trip. Static parsing alone is never treated as proof; only the
  tamper test is decisive.

The key is used in the memory of a single request — never stored,
logged, or echoed. And you don't have to take our word for it: the
exact code the site runs lives in [`checker/`](checker/) in this repo
(the site's Pages Functions are verbatim copies), and you can run the
identical checker yourself:

```bash
node checker/run.mjs --module inflation \
    --base-url https://relay.example/v1 --key-file key.txt \
    --model gpt-6.3-astra
# modules: inflation | density | signature
```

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
- A shared, sample-verified enum-id → model dictionary for current-slot Claude signatures

## Contributing

Issues and PRs are welcome — especially new hard problems with exact,
machine-gradable answers, and measured profiles of other model families.
Please do not submit reports naming real commercial channels; anonymized
measurements only.

## License

[MIT](LICENSE) © 2026 ranxi2001
