# checker/ — the watercheck.dev online checker, in the open

This directory is the complete detection logic behind the online
checker at <https://watercheck.dev/check/>. The site runs it as
Cloudflare Pages Functions; the files under `watercheck-site/functions/_lib/`
are verbatim copies of `probes.js` and `core.js` from here. Nothing
about what the web checker sends or how it judges is private:

- `probes.js` — every probe request the checker can send (the same
  probes as `tokencheck.py` / `watercheck.py` / `sigparse.py`). There
  is no passthrough mode; the server never forwards user-supplied
  requests.
- `core.js` — validation, the three module runners, and the Pages
  Functions request handler. The API key exists only in the memory of
  one request: it is never stored, logged, or included in a response.
- `run.mjs` — run the identical code locally / self-hosted:

```bash
node checker/run.mjs --module inflation \
    --base-url https://relay.example/v1 --key-file key.txt \
    --model gpt-6.3-astra
# modules: inflation | density | signature
# --platform openai (default) | anthropic | gemini
```

## Platforms

The same probes run over three wire protocols, selected with the
`platform` field / `--platform` flag:

| Platform | Endpoint | Auth | Input count | Reasoning count |
|---|---|---|---|---|
| `openai` | `POST /chat/completions` | `Authorization: Bearer` | `usage.prompt_tokens` | `usage.completion_tokens_details.reasoning_tokens` |
| `anthropic` | `POST /v1/messages` | `x-api-key` + `anthropic-version` | `usage.input_tokens` | `usage.output_tokens_details.thinking_tokens` |
| `gemini` | `POST /v1beta/models/{model}:generateContent` | `x-goog-api-key` | `usageMetadata.promptTokenCount` | `usageMetadata.thoughtsTokenCount` |

Inflation ground truth differs by platform on purpose: the OpenAI
path fits against cl100k_base counts; the Anthropic / Gemini paths
first ask the platform's own count endpoint (`/v1/messages/count_tokens`
/ `:countTokens`) and fit against those. When a relay does not
implement the count endpoint, the checker falls back to shape-based
judging — per-language ratio growth with text length and per-language
fit intercepts, both tokenizer-independent — and a constant ratio
offset is reported as *suspected* only, never a hard verdict, because
a foreign tokenizer legitimately produces one. The signature module
is Anthropic-only (OpenAI-compatible endpoints are tried through
their `/v1/messages` passthrough); Gemini has no signature envelope
and the module reports not-applicable there. Gemini model names are
validated against a strict charset because they are interpolated
into the request path.

## Verdict discipline

The checker is deliberately conservative about what it will state as
fact:

| Module | Weak-signal outcome | Hard verdict requires |
|---|---|---|
| Reasoning density | 疑似降档 / 密度健康 (reference signal only) | — (never hard) |
| Prompt-token inflation | 报数偏低 → 疑似口径异常 | least-squares fit over known-count probes: slope ≫ 1 → 比例放大， intercept ≫ 0 → 固定注入 |
| Claude signature | 篡改结果不一致 → 疑似 | tamper round-trip: mutated signatures accepted → 假签实锤； all rejected → 真签 |

A format-perfect static signature parse is **not** treated as proof of
anything: forgeries that pass static parsing have been observed in the
wild. Only the tamper round-trip is decisive.

## Safety rails in the web deployment

- `base_url` must be a public `https://` address; localhost, private /
  reserved IP ranges, internal hostnames, and hostnames that resolve
  to private addresses are rejected (SSRF guard).
- Per-run upstream budget: ≤ 40 requests, fixed probes only, no
  redirect following, per-request timeouts.
- Best-effort per-IP rate limiting in the handler (per-isolate memory;
  a global quota would need KV / Durable Objects).
- Shareable reports are encoded in the URL by the browser — the server
  stores nothing.
