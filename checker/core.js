// Copyright (c) 2026 ranxi2001
// SPDX-License-Identifier: MIT
/**
 * Core logic for the watercheck.dev online checker.
 *
 * This file is the single source of truth for what the web checker does:
 * the Pages Functions under watercheck-site/functions/_lib/ are verbatim
 * copies of checker/probes.js + checker/core.js from this repository.
 * Audit them, diff them, or run the same code yourself with
 * checker/run.mjs — the verdicts are reproducible.
 *
 * Design rules (non-negotiable, they are why this checker exists):
 * - Weak signals (reasoning-token density) may only ever report
 *   "suspected" / "healthy" — never a hard verdict.
 * - Hard verdicts require decisive evidence: a least-squares fit over
 *   known-count probes (inflation), or the round-trip tamper test
 *   (signature). A format-perfect static signature parse is NOT proof;
 *   forgeries that pass static parsing have been observed in the wild.
 * - The API key exists only in the memory of a single request. It is
 *   never stored, logged, or included in any response or report.
 * - The checker only ever sends the fixed probe requests defined in
 *   probes.js. There is no passthrough of user-supplied requests.
 * - Three wire protocols ("platforms") carry the same probes: OpenAI
 *   compatible, Anthropic native, Gemini native. The probes and the
 *   verdict discipline are identical; only endpoints, auth headers and
 *   usage-field locations differ.
 */

import {
  INFLATION_PROBES, INFLATION_REF_CL100K, INFLATION_SHOTS_PER_PROBE,
  SLOPE_LO, SLOPE_HI, INTERCEPT_OK, inflationProbeText,
  CANDY, CANDY_ANSWER, CANDY_SHOTS, HARD_PROBES,
  SIGNATURE_PROMPT, SIGNATURE_SAMPLES,
} from "./probes.js";

export const MAX_UPSTREAM_REQUESTS = 40; // hard budget per module run
const USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";

// ---------------------------------------------------------------------
// Input validation + SSRF guard
// ---------------------------------------------------------------------

function ipv4Class(ip) {
  const parts = String(ip).split(".");
  if (parts.length !== 4) return "invalid";
  const n = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : NaN));
  if (n.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return "invalid";
  const [a, b, c] = n;
  if (a === 0) return "reserved";                       // 0.0.0.0/8
  if (a === 10) return "private";                       // 10/8
  if (a === 100 && b >= 64 && b <= 127) return "private"; // CGNAT 100.64/10
  if (a === 127) return "loopback";                     // 127/8
  if (a === 169 && b === 254) return "linklocal";       // 169.254/16
  if (a === 172 && b >= 16 && b <= 31) return "private"; // 172.16/12
  if (a === 192 && b === 168) return "private";         // 192.168/16
  if (a === 192 && b === 0) return "reserved";          // 192.0.0/24 + TEST-NET-1
  if (a === 192 && b === 2) return "reserved";
  if (a === 198 && (b === 18 || b === 19)) return "reserved"; // benchmarking
  if (a === 198 && b === 51 && c === 100) return "reserved";  // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return "reserved";   // TEST-NET-3
  if (a >= 224) return "reserved";                      // multicast + 240/4
  return "public";
}

function ipv6IsPrivate(ip) {
  const s = String(ip).toLowerCase();
  if (s === "::1" || s === "::") return true;
  if (/^fe[89ab]/.test(s)) return true;                 // fe80::/10 link-local
  if (/^f[cd]/.test(s)) return true;                    // fc00::/7 unique-local
  if (s.startsWith("ff")) return true;                  // multicast
  if (s.startsWith("2001:db8")) return true;            // documentation
  const mapped = s.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return ipv4Class(mapped[1]) !== "public";
  return false;
}

export function isPrivateIp(ip) {
  if (String(ip).includes(":")) return ipv6IsPrivate(ip);
  return ipv4Class(ip) !== "public";
}

/**
 * Validate the user-supplied base URL. Only public https endpoints are
 * accepted; this is an SSRF guard so the checker can never be aimed at
 * localhost / cloud metadata / internal networks.
 * Returns { ok, url } or { ok: false, error }.
 */
export function validateBaseUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) return { ok: false, error: "base_url 为空" };
  const trimmed = raw.trim();
  if (trimmed.length > 300) return { ok: false, error: "base_url 过长" };
  let url;
  try { url = new URL(trimmed); } catch { return { ok: false, error: "base_url 不是合法 URL" }; }
  if (url.protocol !== "https:") return { ok: false, error: "只接受 https:// 地址" };
  if (url.username || url.password) return { ok: false, error: "base_url 不许带账号密码" };
  let host = url.hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (!host) return { ok: false, error: "base_url 缺少主机名" };
  if (host === "localhost" || /\.(local|internal|intranet|lan|corp|home|localdomain)$/.test(host)) {
    return { ok: false, error: "不接受内网 / 本地主机名" };
  }
  if (/0x/i.test(host)) return { ok: false, error: "主机名格式不接受" };
  if (/^\d+$/.test(host)) return { ok: false, error: "主机名格式不接受" };
  if (/^[\d.]+$/.test(host)) {
    if (ipv4Class(host) !== "public") return { ok: false, error: "不接受内网 / 保留 IP 地址" };
  } else if (host.includes(":")) {
    if (ipv6IsPrivate(host)) return { ok: false, error: "不接受内网 / 保留 IP 地址" };
  } else if (!host.includes(".")) {
    return { ok: false, error: "主机名不完整" };
  }
  url.hash = "";
  return { ok: true, url: url.toString().replace(/\/$/, ""), host };
}

/** DNS check: reject hostnames that resolve to private/reserved IPs. */
async function resolvesToPrivate(host) {
  if (/^[\d.]+$/.test(host) || host.includes(":")) return false; // literal, already checked
  try {
    const query = async (type) => {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 5000);
      try {
        const r = await fetch(
          `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`,
          { headers: { accept: "application/dns-json" }, signal: ctrl.signal });
        if (!r.ok) return [];
        const j = await r.json();
        return (j.Answer || []).filter((a) => a.type === 1 || a.type === 28).map((a) => a.data);
      } finally { clearTimeout(t); }
    };
    const ips = [...(await query("A")), ...(await query("AAAA"))];
    return ips.some((ip) => isPrivateIp(ip));
  } catch {
    return false; // lookup failed; literal checks above still apply
  }
}

export function validateKeyAndModel(apiKey, model) {
  if (typeof apiKey !== "string" || apiKey.length < 4 || apiKey.length > 1024 || /\s/.test(apiKey)) {
    return { ok: false, error: "api_key 格式不对" };
  }
  if (typeof model !== "string" || !model.trim() || model.length > 128 || /[\s"'<>]/.test(model)) {
    return { ok: false, error: "model 格式不对" };
  }
  return { ok: true };
}

export const PLATFORMS = ["openai", "anthropic", "gemini"];

/** Platform selection; absent means the original OpenAI-compatible path. */
export function validatePlatform(platform) {
  if (platform === undefined || platform === null || platform === "") return { ok: true, platform: "openai" };
  if (PLATFORMS.includes(platform)) return { ok: true, platform };
  return { ok: false, error: "未知 platform（只支持 openai / anthropic / gemini）" };
}

/**
 * Gemini model names are interpolated into the request path
 * (/v1beta/models/{model}:generateContent), so they get a strict
 * charset: letters, digits, dot, dash, underscore — no slashes, no
 * "..", no URL metacharacters (path-injection guard).
 */
export function validateGeminiModel(model) {
  const m = typeof model === "string" ? model.trim() : "";
  if (!m || m.length > 128) return false;
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(m)) return false;
  if (m.includes("..")) return false;
  return true;
}

// ---------------------------------------------------------------------
// HTTP helper: fixed probes only, budgeted, timed, no redirects
// ---------------------------------------------------------------------

function makeHttp(budget) {
  async function request(url, { method = "POST", headers = {}, body = null, timeoutMs = 30000 } = {}) {
    if (++budget.count > MAX_UPSTREAM_REQUESTS) {
      throw new Error(`上游请求数超过单次上限 ${MAX_UPSTREAM_REQUESTS}`);
    }
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const r = await fetch(url, {
        method, redirect: "manual", signal: ctrl.signal,
        headers: { "Content-Type": "application/json", "User-Agent": USER_AGENT, ...headers },
        body: body === null ? undefined : JSON.stringify(body),
      });
      const text = await r.text();
      let json = null;
      try { json = JSON.parse(text); } catch { /* keep null */ }
      return { status: r.status, json, text: text.slice(0, 2000) };
    } finally { clearTimeout(t); }
  }
  return { request };
}

async function pool(items, size, fn) {
  const out = new Array(items.length);
  let i = 0;
  async function worker() {
    while (i < items.length) {
      const idx = i++;
      out[idx] = await fn(items[idx], idx);
    }
  }
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, worker));
  return out;
}

function chatUrl(base) { return base.replace(/\/$/, "") + "/chat/completions"; }

async function chatCall(http, base, apiKey, model, body) {
  try {
    const r = await http.request(chatUrl(base), {
      headers: { Authorization: "Bearer " + apiKey },
      body: { model, ...body },
    });
    if (r.status >= 300 && r.status < 400) return { ok: false, error: `上游重定向 HTTP ${r.status}，已拒绝跟随` };
    if (r.status < 200 || r.status >= 300) {
      const msg = r.json?.error?.message || r.text.slice(0, 160) || `HTTP ${r.status}`;
      return { ok: false, error: `HTTP ${r.status}: ${String(msg).slice(0, 160)}` };
    }
    return { ok: true, doc: r.json };
  } catch (e) {
    return { ok: false, error: String(e?.message || e).slice(0, 160) };
  }
}

// ---------------------------------------------------------------------
// Platform adapters: same probes, three wire protocols
//   openai    POST {base}/chat/completions, Authorization: Bearer,
//             usage.prompt_tokens / completion_tokens_details.reasoning_tokens
//   anthropic POST {base}/v1/messages, x-api-key + anthropic-version,
//             usage.input_tokens / output_tokens_details.thinking_tokens,
//             official counts via POST {base}/v1/messages/count_tokens
//   gemini    POST {base}/v1beta/models/{model}:generateContent,
//             x-goog-api-key, usageMetadata.promptTokenCount /
//             thoughtsTokenCount, official counts via :countTokens
// ---------------------------------------------------------------------

async function postJson(http, url, { headers = {}, body, timeoutMs = 30000 } = {}) {
  try {
    const r = await http.request(url, { headers, body, timeoutMs });
    if (r.status >= 300 && r.status < 400) return { ok: false, error: `上游重定向 HTTP ${r.status}，已拒绝跟随` };
    if (r.status < 200 || r.status >= 300) {
      const msg = r.json?.error?.message || r.text.slice(0, 160) || `HTTP ${r.status}`;
      return { ok: false, error: `HTTP ${r.status}: ${String(msg).slice(0, 160)}` };
    }
    return { ok: true, doc: r.json };
  } catch (e) {
    return { ok: false, error: String(e?.message || e).slice(0, 160) };
  }
}

function anthHeaders(apiKey, native) {
  const h = { "x-api-key": apiKey, "anthropic-version": "2023-06-01" };
  if (!native) h.Authorization = "Bearer " + apiKey; // OpenAI-compat relays that pass /v1/messages through
  return h;
}

function geminiUrl(base, model, action) {
  const b = base.replace(/\/$/, "");
  const root = b.endsWith("/v1beta") ? b : b + "/v1beta";
  return `${root}/models/${encodeURIComponent(model)}:${action}`;
}

async function geminiCall(http, base, apiKey, model, action, body, timeoutMs = 30000) {
  return postJson(http, geminiUrl(base, model, action), {
    headers: { "x-goog-api-key": apiKey }, body, timeoutMs,
  });
}

/** One minimal generation call; returns the reported input-token count. */
async function probeInputTokens(http, platform, base, apiKey, model, text) {
  if (platform === "anthropic") {
    const r = await postJson(http, messagesUrl(base), {
      headers: anthHeaders(apiKey, true),
      body: { model, max_tokens: 1, messages: [{ role: "user", content: text }] },
    });
    if (!r.ok) return { error: r.error };
    const v = r.doc?.usage?.input_tokens;
    return { value: typeof v === "number" ? v : null };
  }
  if (platform === "gemini") {
    const r = await geminiCall(http, base, apiKey, model, "generateContent", {
      contents: [{ role: "user", parts: [{ text }] }],
      generationConfig: { maxOutputTokens: 1 },
    });
    if (!r.ok) return { error: r.error };
    const v = r.doc?.usageMetadata?.promptTokenCount;
    return { value: typeof v === "number" ? v : null };
  }
  const r = await chatCall(http, base, apiKey, model, {
    messages: [{ role: "user", content: text }],
    max_tokens: 1,
  });
  if (!r.ok) return { error: r.error };
  const v = r.doc?.usage?.prompt_tokens;
  return { value: typeof v === "number" ? v : null };
}

/**
 * The platform's own token-count endpoint (Anthropic count_tokens /
 * Gemini countTokens): ground truth issued by the platform itself.
 * Returns null when the endpoint does not offer it (most relays don't
 * implement it) — callers then fall back to shape-based judging, which
 * never hard-judges an absolute ratio against a foreign tokenizer.
 */
async function officialCount(http, platform, base, apiKey, model, text) {
  try {
    if (platform === "anthropic") {
      const r = await postJson(http, messagesUrl(base) + "/count_tokens", {
        headers: anthHeaders(apiKey, true),
        body: { model, messages: [{ role: "user", content: text }] },
      });
      if (!r.ok) return null;
      const v = r.doc?.input_tokens;
      return typeof v === "number" ? v : null;
    }
    if (platform === "gemini") {
      const r = await geminiCall(http, base, apiKey, model, "countTokens", {
        contents: [{ role: "user", parts: [{ text }] }],
      });
      if (!r.ok) return null;
      const v = r.doc?.totalTokens;
      return typeof v === "number" ? v : null;
    }
  } catch { return null; }
  return null;
}

// ---------------------------------------------------------------------
// Small math helpers (ports of tokencheck.py)
// ---------------------------------------------------------------------

export function linfit(xs, ys) {
  if (xs.length < 2) return [null, null];
  const mx = xs.reduce((s, x) => s + x, 0) / xs.length;
  const my = ys.reduce((s, y) => s + y, 0) / ys.length;
  const sxx = xs.reduce((s, x) => s + (x - mx) ** 2, 0);
  if (sxx === 0) return [null, null];
  const a = xs.reduce((s, x, i) => s + (x - mx) * (ys[i] - my), 0) / sxx;
  return [a, my - a * mx];
}

export function median(xs) {
  const v = xs.filter((x) => x !== null && x !== undefined).slice().sort((a, b) => a - b);
  if (!v.length) return null;
  const m = Math.floor(v.length / 2);
  return v.length % 2 ? v[m] : (v[m - 1] + v[m]) / 2;
}

// ---------------------------------------------------------------------
// Module 1: prompt-token inflation (port of tokencheck.py)
// ---------------------------------------------------------------------

export async function runInflation({ baseUrl, apiKey, model, platform = "openai" }) {
  const budget = { count: 0 };
  const http = makeHttp(budget);
  const jobs = [];
  for (const p of INFLATION_PROBES) {
    for (let s = 0; s < INFLATION_SHOTS_PER_PROBE; s++) jobs.push(p);
  }
  const results = await pool(jobs, 3, async (p) => {
    const r = await probeInputTokens(http, platform, baseUrl, apiKey, model, inflationProbeText(p));
    return r.error ? { id: p.id, error: r.error } : { id: p.id, value: r.value };
  });

  // Ground truth. OpenAI path: cl100k_base counts baked into probes.js.
  // Anthropic / Gemini: ask the platform's own count endpoint first;
  // only when it is unavailable do we fall back to shape-based judging
  // (a foreign tokenizer makes absolute ratios meaningless, but the
  // *shape* — ratio growth with length, and the fit intercept in
  // reported tokens — is tokenizer-independent).
  let refMode = "cl100k";
  const official = {};
  if (platform !== "openai") {
    const counts = await pool(INFLATION_PROBES, 3, async (p) =>
      officialCount(http, platform, baseUrl, apiKey, model, inflationProbeText(p)));
    INFLATION_PROBES.forEach((p, i) => { if (typeof counts[i] === "number") official[p.id] = counts[i]; });
    refMode = Object.keys(official).length >= 4 ? "official" : "shape";
  }

  const rows = INFLATION_PROBES.map((p) => {
    const shots = results.filter((r) => r.id === p.id);
    const reports = shots.map((r) => (r.error ? null : r.value));
    const errors = shots.filter((r) => r.error).map((r) => r.error);
    const good = reports.filter((v) => v !== null);
    return {
      id: p.id, lang: p.lang,
      ref: refMode === "official" ? official[p.id] : INFLATION_REF_CL100K[p.id],
      ref_cl100k: INFLATION_REF_CL100K[p.id],
      ...(official[p.id] !== undefined ? { ref_official: official[p.id] } : {}),
      reports,
      mean: good.length ? good.reduce((s, x) => s + x, 0) / good.length : null,
      spread: good.length ? Math.max(...good) - Math.min(...good) : null,
      ...(errors.length ? { error: errors[0] } : {}),
    };
  });

  const pts = rows.filter((r) => r.mean !== null).map((r) => [r.ref, r.mean]);
  const unstable = rows.filter((r) => r.spread !== null && r.mean && r.spread > Math.max(4, 0.02 * r.mean)).map((r) => r.id);
  const [a, b] = linfit(pts.map((p) => p[0]), pts.map((p) => p[1]));
  const perLang = {};
  for (const lang of ["en", "zh"]) {
    const lp = rows.filter((r) => r.lang === lang && r.mean !== null);
    perLang[lang] = linfit(lp.map((r) => r.ref), lp.map((r) => r.mean));
  }
  const ordered = pts.slice().sort((x, y) => x[0] - y[0]);
  const deltas = [];
  for (let i = 0; i + 1 < ordered.length; i++) {
    if (ordered[i + 1][0] > ordered[i][0]) deltas.push((ordered[i + 1][1] - ordered[i][1]) / (ordered[i + 1][0] - ordered[i][0]));
  }
  const fit = {
    a, b, diff_slope: median(deltas),
    per_lang: { en: perLang.en, zh: perLang.zh },
    points: pts.length,
  };

  // Shape diagnostics vs the cl100k reference (tokenizer-independent).
  // Everything here is computed PER LANGUAGE, never pooled: a foreign
  // tokenizer has a different (but per-language roughly constant) ratio
  // to cl100k per language, and pooling two languages into one fit
  // manufactures a phantom intercept out of that difference. Within one
  // language, an honest line shows a constant ratio that can only
  // shrink as fixed overhead amortizes — so per-language ratio growth
  // with length, and per-language fit intercepts (in reported tokens),
  // are the tokenizer-independent signals. Hard verdicts require the
  // signal in BOTH languages (the conservative min).
  const ratioRows = rows.filter((r) => r.mean !== null)
    .map((r) => ({ lang: r.lang, ref: r.ref_cl100k, mean: r.mean, ratio: r.mean / r.ref_cl100k }))
    .sort((x, y) => x.ref - y.ref);
  const langGrowth = {};
  for (const lang of ["en", "zh"]) {
    const lr = ratioRows.filter((r) => r.lang === lang);
    if (lr.length >= 2 && lr[0].ratio) langGrowth[lang] = lr[lr.length - 1].ratio / lr[0].ratio;
  }
  const growthVals = Object.values(langGrowth);
  const growth = growthVals.length ? Math.min(...growthVals) : null;
  const langIntercepts = [perLang.en[1], perLang.zh[1]].filter((v) => v !== null && v !== undefined);
  const shapeB = langIntercepts.length ? Math.min(...langIntercepts) : null;

  const metrics = {
    slope: a !== null ? +a.toFixed(3) : null,
    intercept: b !== null ? +b.toFixed(0) : null,
    diff_slope: fit.diff_slope !== null ? +fit.diff_slope.toFixed(3) : null,
    slope_en: perLang.en[0] !== null ? +perLang.en[0].toFixed(3) : null,
    slope_zh: perLang.zh[0] !== null ? +perLang.zh[0].toFixed(3) : null,
    unstable_probes: unstable,
    ref_mode: refMode,
    ...(refMode === "shape" ? {
      // Pooled slope/intercept are meaningless across two tokenizers'
      // per-language ratios; report the per-language conservative ones.
      slope: null,
      diff_slope: null,
      slope_en: null,
      slope_zh: null,
      intercept: shapeB !== null ? +shapeB.toFixed(0) : null,
      ratio_en: perLang.en[0] !== null ? +perLang.en[0].toFixed(3) : null,
      ratio_zh: perLang.zh[0] !== null ? +perLang.zh[0].toFixed(3) : null,
      rep_growth: growth !== null ? +growth.toFixed(3) : null,
      growth_en: langGrowth.en !== undefined ? +langGrowth.en.toFixed(3) : null,
      growth_zh: langGrowth.zh !== undefined ? +langGrowth.zh.toFixed(3) : null,
    } : {}),
  };

  let level, verdict, summary, evidence, note;
  if (refMode === "shape") {
    evidence = "决定性证据：比值随正文长度的形态（与分词器无关）+ 拟合截距；绝对值只作参考";
    note = "本端点不提供官方计数接口，无法拿到平台自己的真实计数：判定只用与分词器无关的形态——比值是否随正文变长而长大、截距是否为上报 token 的绝对多报。恒定比值偏离 cl100k 只报疑似，不下实锤。";
    if (pts.length < 4) {
      level = "na"; verdict = "数据不足";
      summary = "成功返回的探针太少（端点报错、模型不存在或未回传 usage），无法判读。先确认 base_url / model / key 可用。";
    } else if (unstable.length * 2 >= pts.length) {
      level = "proven_bad"; verdict = "报数不稳定（实测）";
      summary = `同一正文重复请求报数不一致（${unstable.join(", ")}），计数本身不可信，形态判读已无意义。`;
    } else if (growth !== null && growth > 1.15) {
      level = "proven_bad"; verdict = "比例放大（形态实锤）";
      summary = `上报/参考比值随正文变长而长大（英文增长 ×${langGrowth.en !== undefined ? langGrowth.en.toFixed(2) : "—"}、中文 ×${langGrowth.zh !== undefined ? langGrowth.zh.toFixed(2) : "—"}，两种语言都在涨）。分词器差异只会带来恒定比值，解释不了随长度增长——这是按比例放大。` +
        (shapeB !== null && shapeB > 64 ? `另有固定多报约 +${shapeB.toFixed(0)} token。` : "") +
        (unstable.length ? `另有探针报数不稳定：${unstable.join(", ")}。` : "");
    } else if (shapeB !== null && shapeB > 64) {
      level = "proven_bad"; verdict = "固定注入（形态实锤）";
      summary = `比值不随长度增长，但两种语言的拟合截距都在 +${shapeB.toFixed(0)} 以上——每请求固定多报这么多上报 token。分语言拟合的截距是上报侧的绝对数，不受分词器口径影响，是模板注入的形态。` +
        (unstable.length ? `另有探针报数不稳定：${unstable.join(", ")}。` : "");
    } else if ([perLang.en[0], perLang.zh[0]].every((s) => s === null || (s >= 0.7 && s <= 1.45))) {
      level = "ok"; verdict = "口径内（形态正常）";
      summary = `上报与 cl100k 参考的分语言比值（英文 ×${perLang.en[0] !== null ? perLang.en[0].toFixed(2) : "—"}、中文 ×${perLang.zh[0] !== null ? perLang.zh[0].toFixed(2) : "—"}）不随正文变长而漂移，在本平台分词器口径差异可解释的范围内，未见放大或注入形态。`;
    } else {
      level = "suspect"; verdict = "比值恒定偏移（疑似）";
      summary = `上报与 cl100k 参考的分语言比值恒定（英文 ×${perLang.en[0] !== null ? perLang.en[0].toFixed(2) : "—"}、中文 ×${perLang.zh[0] !== null ? perLang.zh[0].toFixed(2) : "—"}），不随长度变化。恒定偏移既可能是本平台分词器口径、也可能是等比缩放——官方计数接口在本端点不可用，形态上分不开，网页版不下实锤。建议用平台官方计数或已知基线复核。`;
    }
    return { level, verdict, summary, evidence, metrics, rows, requests: budget.count, note };
  }

  evidence = "决定性证据：已知计数探针的最小二乘拟合（斜率/截距分离）";
  if (pts.length < 4) {
    level = "na"; verdict = "数据不足";
    summary = "成功返回的探针太少（端点报错、模型不存在或未回传 usage），无法拟合。先确认 base_url / model / key 可用。";
  } else if (unstable.length * 2 >= pts.length) {
    level = "proven_bad"; verdict = "报数不稳定（实测）";
    summary = `同一正文重复请求报数不一致（${unstable.join(", ")}），计数本身不可信，拟合已无意义。`;
  } else if (a !== null && a > SLOPE_HI) {
    level = "proven_bad"; verdict = "比例放大（拟合实锤）";
    summary = `上报 ≈ 真实 × ${a.toFixed(2)}${b > INTERCEPT_OK ? `，另有固定部分 +${b.toFixed(0)}` : ""}。正文越长，多付越多。` +
      (unstable.length ? `另有探针报数不稳定：${unstable.join(", ")}。` : "");
  } else if (a !== null && a < SLOPE_LO) {
    level = "suspect"; verdict = "报数偏低（疑似口径异常）";
    summary = `上报 ≈ 真实 × ${a.toFixed(2)}。少报同样是计数异常，多见于分词器口径不一致，建议换编码或换官方计数复核后再下结论。`;
  } else if (b !== null && b > INTERCEPT_OK) {
    level = "proven_bad"; verdict = "固定注入（拟合实锤）";
    summary = `斜率 ≈ 1，但每请求固定多报约 +${b.toFixed(0)} token，与正文长度无关——典型的模板注入。` +
      (unstable.length ? `另有探针报数不稳定：${unstable.join(", ")}。` : "");
  } else {
    level = "ok"; verdict = "干净";
    summary = `上报 ≈ 真实 × ${a?.toFixed(2)} + ${b?.toFixed(0)}，在模板开销与分词器误差范围内` +
      (unstable.length ? `；但个别探针报数有波动：${unstable.join(", ")}` : "") + "。";
  }

  return {
    level, verdict, summary, evidence, metrics, rows,
    requests: budget.count,
    note: refMode === "official"
      ? "真实计数来自平台官方计数接口（count_tokens / countTokens），与生成回包的上报数同源核对；拟合口径与 cl100k 路径一致。"
      : "真实计数为探针正文的 cl100k_base 计数；个别新模型分词器不同可能带来小幅系统偏差，拟合看的是斜率与截距的形态，不是个位数差。",
  };
}

// ---------------------------------------------------------------------
// Module 2: reasoning-token density (port of watercheck.py, mini)
// ---------------------------------------------------------------------

function normText(s) {
  let t = String(s ?? "").trim().toLowerCase();
  t = t.replace(/\\d?frac\{([^{}]*)\}\{([^{}]*)\}/g, "$1/$2");
  t = t.replace(/\\\(|\\\)|\\\[|\\\]/g, "");
  for (const ch of " \t\r\n,，。.;；:：$¥%") t = t.split(ch).join("");
  return t;
}

export function gradeAnswer(answer, expect) {
  const expects = Array.isArray(expect) ? expect : [expect];
  const text = String(answer ?? "").trim();
  const lastLine = text ? text.split("\n").pop() : "";
  for (const e of expects) {
    if (normText(text) === normText(e) || normText(lastLine) === normText(e)) return true;
    const es = String(e).trim();
    if (/^-?\d+(\.\d+)?$/.test(es)) {
      const nums = text.replace(/,/g, "").match(/-?\d+(?:\.\d+)?/g);
      if (nums && Math.abs(parseFloat(nums[nums.length - 1]) - parseFloat(es)) < 1e-9) return true;
    }
  }
  return false;
}

async function anthReasonCall(http, base, apiKey, model, prompt, effort) {
  const budgetTokens = effort === "low" ? 1024 : 8192;
  const url = messagesUrl(base);
  let r = await postJson(http, url, {
    headers: anthHeaders(apiKey, true), timeoutMs: 60000,
    body: {
      model, max_tokens: budgetTokens + 2048,
      thinking: { type: "enabled", budget_tokens: budgetTokens },
      messages: [{ role: "user", content: prompt }],
    },
  });
  if (!r.ok && /adaptive/i.test(r.error)) {
    // Newer models reject thinking.type=enabled and demand adaptive.
    r = await postJson(http, url, {
      headers: anthHeaders(apiKey, true), timeoutMs: 60000,
      body: {
        model, max_tokens: 16384,
        thinking: { type: "adaptive" }, output_config: { effort },
        messages: [{ role: "user", content: prompt }],
      },
    });
  }
  if (!r.ok) return { ok: false, error: r.error };
  const u = r.doc?.usage || {};
  const answer = (r.doc?.content || [])
    .filter((blk) => blk && blk.type === "text")
    .map((blk) => blk.text || "").join("");
  return {
    ok: true,
    in: u.input_tokens ?? null,
    reason: u.output_tokens_details?.thinking_tokens ?? null,
    answer,
  };
}

async function geminiReasonCall(http, base, apiKey, model, prompt, effort) {
  // thinkingLevel is the Gemini 3 knob; thinkingBudget is the 2.5 one.
  // Try the platform knobs in order, then a bare call (2.5 models think
  // dynamically by default and still report thoughtsTokenCount).
  const attempts = [
    { thinkingConfig: { thinkingLevel: effort } },
    { thinkingConfig: { thinkingBudget: effort === "low" ? 512 : 8192 } },
    {},
  ];
  let lastErr = null;
  for (const extra of attempts) {
    const r = await geminiCall(http, base, apiKey, model, "generateContent", {
      contents: [{ role: "user", parts: [{ text: prompt }] }],
      generationConfig: { maxOutputTokens: 8192, ...extra },
    }, 60000);
    if (!r.ok) { lastErr = r.error; continue; }
    const u = r.doc?.usageMetadata || {};
    const parts = r.doc?.candidates?.[0]?.content?.parts || [];
    const answer = parts.filter((p) => p && !p.thought).map((p) => p.text || "").join("");
    return {
      ok: true,
      in: u.promptTokenCount ?? null,
      reason: u.thoughtsTokenCount ?? null,
      answer,
    };
  }
  return { ok: false, error: lastErr };
}

const REASON_FIELD_LABEL = {
  openai: "usage.completion_tokens_details.reasoning_tokens",
  anthropic: "usage.output_tokens_details.thinking_tokens",
  gemini: "usageMetadata.thoughtsTokenCount",
};

export async function runDensity({ baseUrl, apiKey, model, platform = "openai" }) {
  const budget = { count: 0 };
  const http = makeHttp(budget);
  const call = async (prompt, effort) => {
    if (platform === "anthropic") return anthReasonCall(http, baseUrl, apiKey, model, prompt, effort);
    if (platform === "gemini") return geminiReasonCall(http, baseUrl, apiKey, model, prompt, effort);
    const r = await chatCall(http, baseUrl, apiKey, model, {
      messages: [{ role: "user", content: prompt }],
      reasoning_effort: effort,
    });
    if (!r.ok) return { ok: false, error: r.error };
    const u = r.doc?.usage || {};
    return {
      ok: true,
      in: u.prompt_tokens ?? null,
      reason: u.completion_tokens_details?.reasoning_tokens ?? null,
      answer: r.doc?.choices?.[0]?.message?.content ?? "",
    };
  };

  const candy = await pool(Array.from({ length: CANDY_SHOTS }, (_, i) => i), 4,
    async () => ({ ...(await call(CANDY, "low")), expect: CANDY_ANSWER }));
  const hard = await pool(HARD_PROBES, 2,
    async (q) => ({ ...(await call(q.prompt, "high")), expect: q.expect, qid: q.id }));

  const fmt = (arr) => arr.map((r) => r.ok
    ? { ok: true, correct: gradeAnswer(r.answer, r.expect), reason: r.reason, in: r.in }
    : { ok: false, error: r.error });
  const candyRows = fmt(candy);
  const hardRows = fmt(hard);
  const all = [...candyRows, ...hardRows];
  const okRows = all.filter((r) => r.ok);
  const correctRows = okRows.filter((r) => r.correct);
  const reasonPool = (correctRows.length ? correctRows : okRows).map((r) => r.reason);
  const reasonMedian = median(reasonPool);
  const candyInMedian = median(candyRows.filter((r) => r.ok).map((r) => r.in));

  let level, verdict, summary;
  if (!okRows.length) {
    level = "na"; verdict = "检测失败";
    summary = "所有探针请求都失败了（端点报错或模型不存在），先确认 base_url / model / key 可用。";
  } else if (reasonMedian === null) {
    level = "na"; verdict = "不适用";
    summary = `端点未回传推理 token 计数（${REASON_FIELD_LABEL[platform]} 缺失），密度检测无从判起——这本身也值得留意：正规推理线都会回传这个字段。`;
  } else if (reasonMedian >= 40) {
    level = "ok"; verdict = "密度健康（参考信号）";
    summary = `推理 token 中位数 ${reasonMedian}，随题波动，形态接近健康线（难题可达数百）。提醒：密度是参考信号，只能报健康/疑似，不能单独实锤任何一条线。`;
  } else if (reasonMedian <= 20) {
    level = "suspect"; verdict = "疑似降档（仅疑似）";
    summary = `推理 token 中位数只有 ${reasonMedian}，贴在地板带（降档实测签名约 14，健康线约 60+）。这是疑似信号，不是实锤：${platform === "openai" ? "请用 CLI 版 watercheck.py 跑全量电池（糖果 ×8 + 难题 ×10）复核。" : "建议换官方端点或已知健康基线交叉复核后再下结论。"}`;
  } else {
    level = "suspect"; verdict = "密度偏低（证据不足）";
    summary = `推理 token 中位数 ${reasonMedian}，介于地板带与健康线之间，小样本不足以定性。${platform === "openai" ? "建议用 CLI 版 watercheck.py 全量电池复测。" : "建议加大样本或换基线交叉复测。"}`;
  }
  if (candyInMedian !== null && candyInMedian > 1000) {
    summary += `另注意：糖果题裸题约 192 token，本端点上报输入中位数 ${candyInMedian}，有提示词注入嫌疑，可用膨胀模块复核。`;
  }

  return {
    level, verdict, summary,
    evidence: "参考信号：推理 token 密度只能报疑似/健康，永不单独实锤",
    metrics: {
      reason_median: reasonMedian,
      reason_values: reasonPool,
      correct: correctRows.length,
      answered: okRows.length,
      shots: all.length,
      candy_in_median: candyInMedian,
    },
    rows: [
      ...candyRows.map((r, i) => ({ id: `candy-${i + 1}`, ...r })),
      ...hardRows.map((r, i) => ({ id: `hard-${HARD_PROBES[i].id}`, ...r })),
    ],
    requests: budget.count,
    note: "网页版是缩小电池（糖果 ×4 + 难题 ×2）；全量电池在 CLI 版 watercheck.py。",
  };
}

// ---------------------------------------------------------------------
// Module 3: Claude thinking-signature verification (port of sigparse.py)
//
// Static parsing is a screen, not a proof: format-perfect forgeries are
// in the wild. The decisive test is the round-trip tamper test — replay
// the thinking block with mutated signatures and require the upstream
// to reject them.
// ---------------------------------------------------------------------

function readVarint(data, pos) {
  let result = 0n, shift = 0n;
  while (true) {
    if (pos >= data.length) throw new Error("truncated varint");
    const b = data[pos++];
    result |= BigInt(b & 0x7f) << shift;
    if (!(b & 0x80)) return [result, pos];
    shift += 7n;
    if (shift > 70n) throw new Error("varint too long");
  }
}

export function parseFields(data) {
  const fields = [];
  let pos = 0;
  while (pos < data.length) {
    let tag; [tag, pos] = readVarint(data, pos);
    const fieldNo = Number(tag >> 3n), wire = Number(tag & 7n);
    if (fieldNo === 0) throw new Error("field number 0");
    let value;
    if (wire === 0) {
      [value, pos] = readVarint(data, pos);
    } else if (wire === 2) {
      let len; [len, pos] = readVarint(data, pos);
      const n = Number(len);
      if (pos + n > data.length) throw new Error("length overruns buffer");
      value = data.subarray(pos, pos + n); pos += n;
    } else if (wire === 1) {
      if (pos + 8 > data.length) throw new Error("truncated 64-bit");
      value = data.subarray(pos, pos + 8); pos += 8;
    } else if (wire === 5) {
      if (pos + 4 > data.length) throw new Error("truncated 32-bit");
      value = data.subarray(pos, pos + 4); pos += 4;
    } else {
      throw new Error(`unsupported wire type ${wire}`);
    }
    fields.push([fieldNo, wire, value]);
  }
  return fields;
}

function tryFields(data) { try { return parseFields(data); } catch { return null; } }

function fieldMap(fields) {
  const out = new Map();
  for (const [no, wire, value] of fields) {
    if (!out.has(no)) out.set(no, []);
    out.get(no).push([wire, value]);
  }
  return out;
}

function firstField(byNo, no, wire = null) {
  for (const [w, v] of byNo.get(no) || []) if (wire === null || w === wire) return v;
  return null;
}

function asText(raw) {
  try {
    const t = new TextDecoder("utf-8", { fatal: true }).decode(raw);
    return [...t].every((ch) => !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(ch)) ? t : null;
  } catch { return null; }
}

const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const FORMAT_VERSIONS = { 1: "thinking", 11: "compaction" };

function b64decode(s) {
  const cleaned = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = cleaned + "=".repeat((4 - (cleaned.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex12(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, "0")).join("").slice(0, 12);
}

/** Parse one signature. The org UUID stays in `orgUuidInternal` and must
 *  be fingerprinted (and the raw value dropped) before anything leaves
 *  the process — see runSignature. */
export function parseSignature(sig, expectModel = null) {
  let raw;
  try { raw = b64decode(sig); } catch (e) { return { parse_ok: false, error: `base64 decode failed: ${e.message}` }; }
  const result = { parse_ok: false, total_len: raw.length };
  const top = tryFields(raw);
  if (!top) { result.error = "outer layer is not a clean Protobuf buffer"; return result; }
  result.parse_ok = true;
  const byNo = fieldMap(top);
  const slot = firstField(byNo, 1, 0);
  if (slot !== null && slot !== undefined) result.key_slot = Number(slot);
  const version = firstField(byNo, 3, 0);
  if (version !== null && version !== undefined) {
    result.format_version = Number(version);
    result.block_kind = FORMAT_VERSIONS[Number(version)] || "unknown";
  }
  const envelope = firstField(byNo, 2, 2);
  if (!envelope) { result.note = "no field-2 envelope"; return result; }
  const env = tryFields(envelope);
  if (!env) { result.note = "field-2 envelope is not a clean Protobuf buffer"; return result; }
  const envBy = fieldMap(env);
  const aad = firstField(envBy, 1, 2);
  if (aad) {
    const info = { aad_len: aad.length };
    const aadFields = tryFields(aad);
    if (aadFields) {
      for (const [no, wire, value] of aadFields) {
        if (wire === 0) {
          if (no === 1 && info.model_enum_id === undefined) info.model_enum_id = Number(value);
          if (value >= 1577836800n && value <= 2051222400n) {
            (info.possible_timestamps ||= []).push(Number(value));
          }
        } else if (wire === 2) {
          const text = asText(value);
          if (text === null) continue;
          if (UUID_RE.test(text)) info.orgUuidInternal = text;
          else if (text === "thinking") info.block_type = text;
          else if (/^[a-z0-9][a-z0-9.\-_]*$/.test(text) && text.includes("-")) info.model_name_in_aad = text;
        }
      }
    }
    result.aad = info;
  }
  const cipher = firstField(envBy, 5, 2);
  if (cipher) result.ciphertext_len = cipher.length;
  if (expectModel && result.aad?.model_name_in_aad && result.aad.model_name_in_aad !== expectModel) {
    result.model_mismatch = result.aad.model_name_in_aad;
  }
  return result;
}

function messagesUrl(base) {
  const b = base.replace(/\/$/, "");
  return b + (b.endsWith("/v1") ? "/messages" : "/v1/messages");
}

function thinkingPayload(model, prompt, maxTokens, mode) {
  const payload = { model, max_tokens: maxTokens, messages: [{ role: "user", content: prompt }] };
  if (mode === "adaptive") {
    payload.thinking = { type: "adaptive" };
    payload.output_config = { effort: "medium" };
  } else {
    payload.thinking = { type: "enabled", budget_tokens: 1024 };
  }
  return payload;
}

async function postMessages(http, base, apiKey, payload, native = false) {
  try {
    const r = await http.request(messagesUrl(base), {
      headers: anthHeaders(apiKey, native),
      body: payload, timeoutMs: 60000,
    });
    return { status: r.status, doc: r.json };
  } catch (e) {
    return { status: null, doc: String(e?.message || e).slice(0, 200) };
  }
}

async function sampleThinking(http, base, apiKey, model, native = false) {
  let mode = "enabled";
  let { status, doc } = await postMessages(http, base, apiKey, thinkingPayload(model, SIGNATURE_PROMPT, 2048, mode), native);
  if (status === 400 && doc && JSON.stringify(doc).includes("adaptive")) {
    mode = "adaptive";
    ({ status, doc } = await postMessages(http, base, apiKey, thinkingPayload(model, SIGNATURE_PROMPT, 2048, mode), native));
  }
  return { status, doc, mode };
}

function extractThinking(doc) {
  const blocks = doc?.content || [];
  return blocks.filter((b) => b && b.type === "thinking" && b.signature);
}

export function mutateFlip(sig) {
  if (sig.length < 8) return sig + "A";
  const i = Math.floor(sig.length / 2);
  return sig.slice(0, i) + (sig[i] !== "A" ? "A" : "B") + sig.slice(i + 1);
}

export const GARBAGE_SIGNATURE = "%%NOT_BASE64_GARBAGE%%";

export function tamperCases(sig) {
  return {
    control_original: sig,
    single_char_flip: mutateFlip(sig),
    non_base64_garbage: GARBAGE_SIGNATURE,
    truncated_half: sig.slice(0, Math.floor(sig.length / 2)),
  };
}

export function judgeTamper(statusByCase) {
  const control = statusByCase.control_original;
  const others = Object.entries(statusByCase)
    .filter(([k, v]) => k !== "control_original" && v !== null && v !== undefined)
    .map(([, v]) => v);
  if (control === null || control === undefined || !others.length) return "inconclusive";
  if (control >= 200 && control < 300 && others.every((v) => v >= 400)) return "pass";
  if (control >= 200 && control < 300 && others.every((v) => v >= 200 && v < 300)) return "fail";
  return "mixed";
}

export async function runSignature({ baseUrl, apiKey, model, platform = "openai" }) {
  const budget = { count: 0 };
  const http = makeHttp(budget);
  const na = (summary) => ({
    level: "na", verdict: "不适用", summary,
    evidence: "决定性证据：篡改回传四件套（本模块未跑到该步）",
    metrics: {}, rows: [], requests: budget.count,
    note: "静态解析只是筛查：格式完美的假签在野外真实存在，满分不等于真签。决定性证据只有篡改回传。",
  });
  if (platform === "gemini") {
    return na("Gemini 原生协议没有 thinking 签名机制：generateContent 不回传可验签的签名信封，签名验真不适用。Gemini 线请看膨胀与密度两项。");
  }
  const native = platform === "anthropic";

  const samples = [];
  let firstDoc = null, mode = "enabled";
  for (let s = 0; s < SIGNATURE_SAMPLES; s++) {
    const r = await sampleThinking(http, baseUrl, apiKey, model, native);
    if (s === 0) {
      if (r.status === null) return na(`采样请求失败：${r.doc}`);
      if (!(r.status >= 200 && r.status < 300)) {
        return na(`端点未接受 thinking 采样请求（HTTP ${r.status}）。签名检测只适用于支持 Anthropic messages + thinking 的 Claude 线；OpenAI 格式端点不适用。`);
      }
      firstDoc = r.doc; mode = r.mode;
    }
    if (r.status >= 200 && r.status < 300) samples.push(r.doc);
  }
  const thinking0 = firstDoc ? extractThinking(firstDoc) : [];
  if (!thinking0.length) {
    return na("采样成功但响应里没有带签名的 thinking 块（thinking 被关、被中转剥掉，或不是 Claude 线），签名检测不适用。");
  }

  // Parse + fingerprint; raw org UUIDs never leave this function.
  const parsedRows = [];
  const fingerprints = new Set();
  let mismatch = null;
  for (const doc of samples) {
    for (const b of extractThinking(doc).slice(0, 1)) {
      const p = parseSignature(b.signature, model);
      const row = {
        parse_ok: p.parse_ok, total_len: p.total_len,
        key_slot: p.key_slot ?? null, block_kind: p.block_kind ?? null,
        aad_len: p.aad?.aad_len ?? null,
        model_name_in_aad: p.aad?.model_name_in_aad ?? null,
        model_enum_id: p.aad?.model_enum_id ?? null,
        org_fingerprint: null,
      };
      if (p.aad?.orgUuidInternal) {
        row.org_fingerprint = await sha256Hex12(p.aad.orgUuidInternal.toLowerCase());
        fingerprints.add(row.org_fingerprint);
      }
      if (p.model_mismatch) mismatch = p.model_mismatch;
      parsedRows.push(row);
    }
  }

  // Tamper round-trip on the first sampled block.
  const original = thinking0[0].signature;
  const blocks = firstDoc.content;
  const statusByCase = {};
  for (const [caseName, mutated] of Object.entries(tamperCases(original))) {
    const replayBlocks = blocks.map((b) =>
      b && b.type === "thinking" ? { ...b, signature: mutated } : b);
    const payload = thinkingPayload(model, SIGNATURE_PROMPT, 2048, mode);
    payload.messages = [
      { role: "user", content: SIGNATURE_PROMPT },
      { role: "assistant", content: replayBlocks },
      { role: "user", content: "Reply with the single word: done" },
    ];
    const r = await postMessages(http, baseUrl, apiKey, payload, native);
    statusByCase[caseName] = r.status;
  }
  const tamper = judgeTamper(statusByCase);

  let level, verdict, summary;
  if (mismatch) {
    level = "proven_bad"; verdict = "模型对不上（实锤）";
    summary = `签名 AAD 明文写着的真实模型是 ${mismatch}，与你请求的 ${model} 不一致——签名是上游服务器签的，伪造不出给别的模型签的 AAD。`;
  } else if (tamper === "pass") {
    level = "ok"; verdict = "真签（篡改回传通过）";
    summary = "原样回传被接受，改一字符 / 乱码 / 截断三种篡改全部被上游 4xx 拒绝——上游在真实验签，这是假签过不了的一关。";
  } else if (tamper === "fail") {
    level = "proven_bad"; verdict = "假签实锤（篡改照样通过）";
    summary = "连非 Base64 的乱码签名都被上游 200 接受，说明这条路径根本不验签（历史 thinking 被剥掉或后端是假的）——签名再好看也证明不了任何事。";
  } else if (tamper === "mixed") {
    level = "suspect"; verdict = "疑似（篡改结果不一致）";
    summary = "篡改用例有的被拒、有的被接受，可能存在部分剥离/过滤，证据不闭合。建议用 CLI 版 sigparse.py --tamper-test 复核。";
  } else {
    level = "na"; verdict = "篡改回传无结论";
    summary = "对照请求本身失败，篡改回传没跑成；静态解析结果只作筛查参考，不下结论。";
  }
  if (fingerprints.size > 1) {
    summary += `另注意：${samples.length} 次采样的组织指纹不止一个（${fingerprints.size} 个），可能是多组织号池轮换（正常），也可能是每发随机伪造——以篡改回传的结论为准。`;
  }

  return {
    level, verdict, summary,
    evidence: "决定性证据：篡改回传四件套；静态解析仅作筛查",
    metrics: {
      tamper: statusByCase,
      tamper_verdict: tamper,
      samples: parsedRows.length,
      distinct_org_fingerprints: fingerprints.size,
      model_mismatch: mismatch,
    },
    rows: parsedRows,
    requests: budget.count,
    note: "静态解析只是筛查：格式完美的假签在野外真实存在，满分不等于真签。决定性证据只有篡改回传。组织 UUID 只以 SHA-256 指纹形式出现，原文不保存、不展示。",
  };
}

// ---------------------------------------------------------------------
// Dispatcher + rate limiting (Pages Functions entry)
// ---------------------------------------------------------------------

const MODULES = { inflation: runInflation, density: runDensity, signature: runSignature };

// Best-effort per-IP limiter. State lives in the isolate's memory, so it
// throttles bursts per edge isolate; it is NOT a global quota (that
// would need KV / Durable Objects — documented MVP limitation).
const ipHits = new Map();
export function rateLimited(ip, now = Date.now()) {
  const windowMs = 60000, maxPerWindow = 6, minGapMs = 3000;
  const arr = (ipHits.get(ip) || []).filter((t) => now - t < windowMs);
  if (arr.length && now - arr[arr.length - 1] < minGapMs) return true;
  if (arr.length >= maxPerWindow) return true;
  arr.push(now);
  ipHits.set(ip, arr);
  if (ipHits.size > 5000) ipHits.clear();
  return false;
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

/**
 * Shared handler for POST /api/check/<module>.
 * `request` is the Fetch API request; returns a Fetch API Response.
 * The API key is used in-memory for this request only — never stored,
 * never logged, never echoed.
 */
export async function handleCheck(request, module) {
  const run = MODULES[module];
  if (!run) return jsonResponse({ ok: false, error: "未知检测模块" }, 404);
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  if (rateLimited(ip)) return jsonResponse({ ok: false, error: "请求过于频繁，请稍等几十秒再试" }, 429);

  let body;
  try {
    const text = await request.text();
    if (text.length > 8192) return jsonResponse({ ok: false, error: "请求体过大" }, 413);
    body = JSON.parse(text);
  } catch {
    return jsonResponse({ ok: false, error: "请求不是合法 JSON" }, 400);
  }
  const v = validateBaseUrl(body?.base_url);
  if (!v.ok) return jsonResponse({ ok: false, error: v.error }, 400);
  const km = validateKeyAndModel(body?.api_key, body?.model);
  if (!km.ok) return jsonResponse({ ok: false, error: km.error }, 400);
  const pv = validatePlatform(body?.platform);
  if (!pv.ok) return jsonResponse({ ok: false, error: pv.error }, 400);
  if (pv.platform === "gemini" && !validateGeminiModel(body?.model)) {
    return jsonResponse({ ok: false, error: "Gemini 模型名只许字母、数字与 . _ -（会拼进请求路径）" }, 400);
  }
  if (await resolvesToPrivate(v.host)) {
    return jsonResponse({ ok: false, error: "该域名解析到内网 / 保留地址，已拒绝" }, 400);
  }

  const t0 = Date.now();
  try {
    const result = await run({ baseUrl: v.url, apiKey: body.api_key, model: body.model.trim(), platform: pv.platform });
    return jsonResponse({
      ok: true, module, platform: pv.platform,
      target: v.host, model: body.model.trim(),
      checked_at: new Date().toISOString(),
      ms: Date.now() - t0,
      ...result,
    });
  } catch (e) {
    return jsonResponse({ ok: false, module, error: `检测执行失败：${String(e?.message || e).slice(0, 200)}` }, 502);
  }
}
