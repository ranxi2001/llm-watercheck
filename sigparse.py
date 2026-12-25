#!/usr/bin/env python3
# Copyright (c) 2026 ranxi2001
# SPDX-License-Identifier: MIT
"""sigparse — parse Anthropic Claude `thinking.signature` envelopes.

A Claude extended-thinking block carries a `signature`: a base64-encoded,
nested-Protobuf AEAD envelope produced by Anthropic's servers. The thinking
content itself is encrypted and cannot be read without Anthropic's HSM keys.
What *can* be read — because it sits in the AEAD additional-authenticated-data
(AAD) header, which is authenticated but not encrypted — is metadata:

- the outer key-slot / key-generation marker (field 1),
- the format version (field 3: 1 = thinking block, 11 = compaction block),
- in legacy-slot envelopes, the AAD plaintext names the real model and the
  upstream organisation UUID,
- in current-slot envelopes, the AAD is shrunk to ~16 bytes and only carries
  an internal model enum id (plus the literal block type, "thinking").

That makes the signature a hard-to-fake fingerprint:

- A relay that silently swaps in a cheaper model cannot forge a signature
  naming the model you paid for — it has no HSM key.
- Legacy envelopes let you cluster upstream pools: signatures minted by the
  same organisation share the same org UUID, whatever key or reseller name
  fronts them.

IMPORTANT — static parsing is a screen, not a proof. Forged signatures
that are format-perfect down to the field order have been observed in the
wild: a fake backend can synthesise the envelope, follow the requested
model name, and pass every check in this parser. What it cannot pass is
verification it never performs: sample several signatures and check the
org UUID is stable (--samples), and run the round-trip tamper test
(--tamper-test), which replays a thinking block with a mutated signature
and requires the upstream to reject it.

Privacy: an org UUID identifies a real upstream account. This tool redacts
it by default and prints only a short SHA-256 fingerprint, which is enough
to tell "same pool / different pool" without publishing the UUID itself.
Pass --show-uuid only for local, private inspection. Never publish a raw
UUID (yours or a supplier's) in a report.

No real signature is needed to read the raw field dump: the Protobuf parser
below is fully generic, so even if Anthropic changes the interpretation of
individual fields, the structural dump stays valid.

Usage:
    # one signature string
    python3 sigparse.py 'EosBCkYI...'

    # every signature inside a saved Anthropic response JSON
    python3 sigparse.py --file response.json

    # sample a live Anthropic-compatible endpoint and parse what comes back
    python3 sigparse.py --fetch --base-url https://example.com \
        --key-file key.txt --model claude-opus-5

    # machine-readable output
    python3 sigparse.py --file response.json --json
"""
import argparse
import base64
import hashlib
import json
import math
import re
import sys
import urllib.request

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

FORMAT_VERSIONS = {1: "thinking", 11: "compaction"}

# What is publicly reported so far about the outer field-1 marker.
# Treat these as observed samples, not an official Anthropic table.
KEY_SLOTS = {
    2: "legacy (AAD carries model name + org UUID in plaintext)",
    4: "current (minimal 16-byte AAD, model enum id only)",
}


# --------------------------------------------------------------------------
# Minimal generic Protobuf wire parser (no dependencies)
# --------------------------------------------------------------------------

def _read_varint(data, pos):
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("truncated varint")
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("varint too long")


def parse_fields(data):
    """Parse a Protobuf buffer into [(field_no, wire_type, value), ...].

    value is int for varint, bytes for length-delimited / 32-bit / 64-bit.
    Raises ValueError on malformed input.
    """
    fields = []
    pos = 0
    while pos < len(data):
        tag, pos = _read_varint(data, pos)
        field_no, wire = tag >> 3, tag & 0x07
        if field_no == 0:
            raise ValueError("field number 0")
        if wire == 0:
            value, pos = _read_varint(data, pos)
        elif wire == 2:
            length, pos = _read_varint(data, pos)
            if pos + length > len(data):
                raise ValueError("length-delimited field overruns buffer")
            value = data[pos:pos + length]
            pos += length
        elif wire == 1:
            if pos + 8 > len(data):
                raise ValueError("truncated 64-bit field")
            value = data[pos:pos + 8]
            pos += 8
        elif wire == 5:
            if pos + 4 > len(data):
                raise ValueError("truncated 32-bit field")
            value = data[pos:pos + 4]
            pos += 4
        else:
            raise ValueError(f"unsupported wire type {wire}")
        fields.append((field_no, wire, value))
    return fields


def try_fields(data):
    try:
        return parse_fields(data)
    except ValueError:
        return None


def entropy(data):
    if not data:
        return 0.0
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def as_text(raw):
    """Return raw as a string if it is clean printable UTF-8, else None."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text and all(ch.isprintable() for ch in text):
        return text
    return None


def field_map(fields):
    out = {}
    for no, wire, value in fields:
        out.setdefault(no, []).append((wire, value))
    return out


def first(fields_by_no, no, wire=None):
    for w, v in fields_by_no.get(no, []):
        if wire is None or w == wire:
            return v
    return None


# --------------------------------------------------------------------------
# Signature interpretation
# --------------------------------------------------------------------------

def redact_uuid(uuid):
    digest = hashlib.sha256(uuid.lower().encode()).hexdigest()
    return {"uuid_redacted": uuid[:8] + "-…",
            "uuid_fingerprint_sha256_12": digest[:12]}


def parse_aad(aad_bytes, show_uuid=False, enum_map=None):
    """Interpret the AAD header bytes (themselves a nested Protobuf)."""
    info = {"aad_len": len(aad_bytes), "aad_fields": []}
    fields = try_fields(aad_bytes)
    if fields is None:
        info["aad_parse"] = "not a clean Protobuf buffer; raw hex prefix shown"
        info["aad_hex_prefix"] = aad_bytes[:32].hex()
        return info
    by_no = field_map(fields)
    for no, wire, value in fields:
        entry = {"field": no, "wire": wire}
        if wire == 0:
            entry["varint"] = value
        elif wire == 2:
            entry["len"] = len(value)
            text = as_text(value)
            if text is not None:
                entry["text"] = text
            else:
                entry["hex_prefix"] = value[:16].hex()
        else:
            entry["hex"] = value.hex()
        info["aad_fields"].append(entry)

    enum_id = first(by_no, 1, wire=0)
    if enum_id is not None:
        info["model_enum_id"] = enum_id
        if enum_map and str(enum_id) in enum_map:
            info["model_enum_mapped"] = enum_map[str(enum_id)]

    # Some AAD generations carry a plaintext Unix timestamp (observed in
    # the wild in a 347-byte AAD format: a varint field ticking in step
    # with wall-clock sampling time). Flag any varint that looks like one
    # instead of assuming no time ever leaks.
    for no, wire, value in fields:
        if wire == 0 and 1577836800 <= value <= 2051222400:
            import datetime
            info.setdefault("possible_timestamps", []).append({
                "field": no, "unix": value,
                "utc": datetime.datetime.fromtimestamp(
                    value, datetime.timezone.utc).isoformat()})

    for no, wire, value in fields:
        if wire != 2:
            continue
        text = as_text(value)
        if text is None:
            if len(value) == 64:
                info.setdefault("digest_64b_hex_prefix", value[:8].hex())
            continue
        if UUID_RE.match(text):
            if show_uuid:
                info["org_uuid"] = text
            info.update(redact_uuid(text))
        elif text == "thinking":
            info["block_type"] = text
        elif re.fullmatch(r"[a-z0-9][a-z0-9.\-_]*", text) and "-" in text:
            info["model_name_in_aad"] = text
        else:
            info.setdefault("other_strings", []).append(text)
    return info


def parse_signature(sig, show_uuid=False, enum_map=None, expect_model=None):
    """Parse one base64 signature string into a structured dict."""
    cleaned = re.sub(r"\s+", "", sig.strip())
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        raw = base64.b64decode(padded.translate(str.maketrans("-_", "+/")),
                               validate=False)
    except Exception as e:
        return {"parse_ok": False, "error": f"base64 decode failed: {e}"}

    result = {"parse_ok": False, "total_len": len(raw)}
    top = try_fields(raw)
    if top is None:
        result["error"] = "outer layer is not a clean Protobuf buffer"
        result["hex_prefix"] = raw[:32].hex()
        return result
    result["parse_ok"] = True
    by_no = field_map(top)

    slot = first(by_no, 1, wire=0)
    if slot is not None:
        result["key_slot"] = slot
        if slot in KEY_SLOTS:
            result["key_slot_note"] = KEY_SLOTS[slot]
    version = first(by_no, 3, wire=0)
    if version is not None:
        result["format_version"] = version
        result["block_kind"] = FORMAT_VERSIONS.get(version, "unknown")

    envelope = first(by_no, 2, wire=2)
    if envelope is None:
        result["note"] = "no field-2 envelope; top-level fields only"
        result["top_fields"] = [
            {"field": n, "wire": w,
             "value": v if w == 0 else f"<{len(v)} bytes>"}
            for n, w, v in top]
        return result

    env = try_fields(envelope)
    if env is None:
        result["note"] = "field-2 envelope is not a clean Protobuf buffer"
        return result
    env_by = field_map(env)

    aad = first(env_by, 1, wire=2)
    if aad is not None:
        result["aad"] = parse_aad(aad, show_uuid=show_uuid,
                                  enum_map=enum_map)
    for no, label in ((2, "nonce_a"), (3, "nonce_b"), (4, "wrapped_key_or_tag")):
        blob = first(env_by, no, wire=2)
        if blob is not None:
            result[label] = {"len": len(blob)}
    cipher = first(env_by, 5, wire=2)
    if cipher is not None:
        result["ciphertext"] = {"len": len(cipher),
                                "entropy_bits_per_byte": round(entropy(cipher), 2),
                                "readable": False,
                                "note": "AEAD ciphertext; not decryptable "
                                        "without Anthropic's HSM keys"}

    # Verdict hints ------------------------------------------------------
    hints = []
    aad_info = result.get("aad") or {}
    named = aad_info.get("model_name_in_aad")
    if named:
        hints.append(f"AAD names the real model: {named}")
        if expect_model and named != expect_model:
            hints.append(f"MISMATCH: you asked for {expect_model!r} but the "
                         f"signature was minted for {named!r} — strong "
                         f"evidence of a model swap")
        elif expect_model:
            hints.append(f"AAD model matches the requested model "
                         f"({expect_model})")
    if aad_info.get("uuid_fingerprint_sha256_12"):
        hints.append("org fingerprint present — signatures with the same "
                     "fingerprint come from the same upstream organisation, "
                     "whatever key or reseller fronts them")
    if "model_enum_id" in aad_info and not named:
        hints.append("current-slot AAD: no model name in plaintext; use "
                     "--enum-map with a locally built {enum_id: model} "
                     "dictionary sampled from known-genuine lines")
    if result.get("ciphertext"):
        hints.append("thinking content itself is NOT recoverable from the "
                     "signature (AEAD ciphertext, no timestamp in plaintext)")
    result["hints"] = hints
    return result


# --------------------------------------------------------------------------
# Group analysis + tamper (round-trip) verification
#
# Static parsing alone is NOT proof of authenticity. Field reports show
# relays that synthesise format-perfect fake signatures — Protobuf fields in
# the right order, a plausible "thinking" AAD string, even a model name that
# follows the requested model — precisely so static parsers pass them. Two
# checks such a forger cannot easily pass:
#
# 1. Stability: a single-account line is minted by ONE upstream
#    organisation, so its org UUID is identical across calls, while a
#    forger calling uuid4() per response produces a fresh one every time.
#    Pooled genuine lines (CC-Max-style pools) legitimately rotate across
#    several organisations, so differing UUIDs alone convict nobody —
#    they are a prompt to run check 2, which is decisive either way.
# 2. Round-trip tampering: return the thinking block in the next turn with
#    its signature mutated (one flipped character, or outright non-base64
#    garbage). A genuine Anthropic upstream rejects it (4xx). A gateway
#    that silently strips history thinking blocks — or a fake backend that
#    never verifies — accepts everything with 200, which proves the
#    signature carries no cryptographic guarantee *through that relay*.
# --------------------------------------------------------------------------

def _uuid_key(parsed, show_uuid=False):
    aad = parsed.get("aad") or {}
    if show_uuid and aad.get("org_uuid"):
        return aad["org_uuid"]
    return aad.get("uuid_fingerprint_sha256_12")


def analyze_group(parsed_list, show_uuid=False):
    """Cross-signature stability analysis over >=2 parsed signatures."""
    ok = [p for p in parsed_list if p.get("parse_ok")]
    report = {"samples": len(parsed_list), "parsed_ok": len(ok), "flags": []}
    if len(ok) < 2:
        report["note"] = "need at least 2 parsed signatures for stability analysis"
        return report
    uuids = {_uuid_key(p, show_uuid) for p in ok}
    uuids.discard(None)
    report["distinct_org_fingerprints"] = len(uuids)
    if len(uuids) > 1:
        report["flags"].append(
            "ORG UUIDS DIFFER across samples: either a pooled genuine "
            "line rotating across several upstream organisations (normal "
            "for CC-Max-style pools) or a forger minting a random UUID "
            "per call — the tamper test, not this flag, decides which")
    elif len(uuids) == 1:
        report["flags"].append(
            "org fingerprint stable across samples (consistent with one "
            "upstream organisation)")
    slots = {p.get("key_slot") for p in ok}
    report["key_slots"] = sorted(s for s in slots if s is not None)
    aad_lens = {(p.get("aad") or {}).get("aad_len") for p in ok}
    report["aad_lens"] = sorted(n for n in aad_lens if n is not None)
    enums = {(p.get("aad") or {}).get("model_enum_id") for p in ok}
    enums.discard(None)
    report["model_enum_ids"] = sorted(enums)
    named = {(p.get("aad") or {}).get("model_name_in_aad") for p in ok}
    named.discard(None)
    if named:
        report["model_names_in_aad"] = sorted(named)
    return report


def mutate_flip(sig):
    """Flip exactly one character in the middle of a signature."""
    if len(sig) < 8:
        return sig + "A"
    i = len(sig) // 2
    replacement = "A" if sig[i] != "A" else "B"
    return sig[:i] + replacement + sig[i + 1:]


GARBAGE_SIGNATURE = "%%NOT_BASE64_GARBAGE%%"


def tamper_cases(sig):
    return {
        "control_original": sig,
        "single_char_flip": mutate_flip(sig),
        "non_base64_garbage": GARBAGE_SIGNATURE,
        "truncated_half": sig[:len(sig) // 2],
    }


def judge_tamper(status_by_case):
    """status_by_case: {case: http_status}. Return a verdict string."""
    control = status_by_case.get("control_original")
    others = [v for k, v in status_by_case.items()
              if k != "control_original" and v is not None]
    if control is None or not others:
        return "inconclusive: missing control or tamper responses"
    if 200 <= control < 300 and all(v >= 400 for v in others):
        return ("PASS: original accepted, every mutated signature rejected "
                "— the upstream actually verifies the AEAD signature")
    if 200 <= control < 300 and all(200 <= v < 300 for v in others):
        return ("FAIL: mutated and even non-base64 garbage signatures were "
                "accepted — nothing on this path verifies the signature "
                "(history thinking blocks are stripped or ignored), so the "
                "signature proves nothing through this relay")
    return ("MIXED: control "
            f"{control}, tamper statuses {others} — inspect per-case "
            "results; partial stripping/filtering is possible")


# --------------------------------------------------------------------------
# Inputs: raw string, response JSON, live fetch
# --------------------------------------------------------------------------

def extract_signatures(obj, path="$"):
    """Recursively collect every `signature` string in a parsed JSON doc."""
    found = []
    if isinstance(obj, dict):
        sig = obj.get("signature")
        if isinstance(sig, str) and len(sig) >= 40:
            found.append((path, obj.get("type"), sig))
        for k, v in obj.items():
            found.extend(extract_signatures(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            found.extend(extract_signatures(v, f"{path}[{i}]"))
    return found


def thinking_payload(model, prompt, max_tokens, mode):
    """Request body for one thinking sample. Two API generations exist:
    `enabled` + budget_tokens (older models) and `adaptive` +
    output_config.effort (newer models reject `enabled` with a 400 that
    names the adaptive form — callers use that as the switch signal)."""
    payload = {"model": model, "max_tokens": max_tokens,
               "messages": [{"role": "user", "content": prompt}]}
    if mode == "adaptive":
        payload["thinking"] = {"type": "adaptive"}
        payload["output_config"] = {"effort": "medium"}
    else:
        # Anthropic requires budget_tokens >= 1024 and < max_tokens.
        payload["thinking"] = {"type": "enabled", "budget_tokens": 1024}
    return payload


def fetch_signature(base_url, key, model, prompt, max_tokens):
    status, doc = post_messages(
        base_url, key, thinking_payload(model, prompt, max_tokens, "enabled"))
    if status == 400 and isinstance(doc, dict) \
            and "adaptive" in json.dumps(doc):
        status, doc = post_messages(
            base_url, key,
            thinking_payload(model, prompt, max_tokens, "adaptive"))
    if status is None or not (200 <= status < 300):
        raise RuntimeError(f"sampling failed: HTTP {status}: "
                           f"{json.dumps(doc)[:300]}")
    return doc


def messages_url(base_url):
    base = base_url.rstrip("/")
    return base + ("/messages" if base.endswith("/v1") else "/v1/messages")


def post_messages(base_url, key, payload):
    """POST /messages, returning (status, parsed_json_or_text). Never raises
    on HTTP error — a 4xx is the *expected* outcome of a tamper case."""
    import urllib.error
    req = urllib.request.Request(
        messages_url(base_url), data=json.dumps(payload).encode(),
        headers={"x-api-key": key, "Authorization": "Bearer " + key,
                 "anthropic-version": "2023-06-01",
                 "Content-Type": "application/json",
                 "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except Exception:
            return e.code, None
    except Exception as e:
        return None, str(e)[:200]


def run_tamper_test(base_url, key, model, prompt, max_tokens):
    """Two-turn round-trip: mint a thinking block, then hand it back with
    mutated signatures and record which mutations the upstream rejects."""
    mode = "enabled"
    status, doc = post_messages(
        base_url, key, thinking_payload(model, prompt, max_tokens, mode))
    if status == 400 and isinstance(doc, dict) \
            and "adaptive" in json.dumps(doc):
        mode = "adaptive"
        status, doc = post_messages(
            base_url, key, thinking_payload(model, prompt, max_tokens, mode))
    if status is None or not (200 <= status < 300) or not isinstance(doc, dict):
        return {"error": f"sampling call failed (status {status})", "detail": doc}
    blocks = doc.get("content") or []
    thinking = [b for b in blocks
                if isinstance(b, dict) and b.get("type") == "thinking"
                and b.get("signature")]
    if not thinking:
        return {"error": "sampling call returned no signed thinking block — "
                         "tamper test not applicable to this line"}
    original = thinking[0]["signature"]
    results = {}
    for case, mutated in tamper_cases(original).items():
        replay_blocks = []
        for b in blocks:
            if isinstance(b, dict) and b.get("type") == "thinking":
                b = dict(b)
                b["signature"] = mutated
            replay_blocks.append(b)
        # max_tokens must exceed the thinking budget, or a genuine
        # upstream 400s on parameter validation and every tamper case
        # looks "rejected" for the wrong reason (false PASS).
        payload = thinking_payload(model, prompt, 2048, mode)
        payload["messages"] = [
            {"role": "user", "content": prompt},
            {"role": "assistant", "content": replay_blocks},
            {"role": "user", "content": "Reply with the single word: done"},
        ]
        st, _ = post_messages(base_url, key, payload)
        results[case] = st
    return {"status_by_case": results, "verdict": judge_tamper(results)}


def print_human(idx, parsed):
    print(f"\n===== signature #{idx} =====")
    if not parsed.get("parse_ok"):
        print("  parse failed:", parsed.get("error"))
        return
    print(f"  total length   : {parsed['total_len']} bytes")
    if "key_slot" in parsed:
        print(f"  key slot (f1)  : {parsed['key_slot']}"
              + (f" — {parsed['key_slot_note']}" if "key_slot_note" in parsed else ""))
    if "format_version" in parsed:
        print(f"  format ver (f3): {parsed['format_version']} "
              f"({parsed.get('block_kind', 'unknown')})")
    aad = parsed.get("aad") or {}
    if aad:
        print(f"  AAD header     : {aad.get('aad_len')} bytes (plaintext, authenticated)")
        if "model_name_in_aad" in aad:
            print(f"    real model   : {aad['model_name_in_aad']}")
        if "model_enum_id" in aad:
            print(f"    model enum id: {aad['model_enum_id']}"
                  + (f" -> {aad['model_enum_mapped']}" if "model_enum_mapped" in aad else ""))
        if "org_uuid" in aad:
            print(f"    org UUID     : {aad['org_uuid']}  (--show-uuid given)")
        elif "uuid_redacted" in aad:
            print(f"    org UUID     : {aad['uuid_redacted']} "
                  f"(fingerprint {aad['uuid_fingerprint_sha256_12']})")
        if "block_type" in aad:
            print(f"    block type   : {aad['block_type']}")
    for label in ("nonce_a", "nonce_b", "wrapped_key_or_tag"):
        if label in parsed:
            print(f"  {label:<15}: {parsed[label]['len']} bytes")
    if "ciphertext" in parsed:
        c = parsed["ciphertext"]
        print(f"  ciphertext     : {c['len']} bytes, entropy "
              f"{c['entropy_bits_per_byte']} bits/byte, not readable")
    for h in parsed.get("hints", []):
        print(f"  -> {h}")


def main():
    ap = argparse.ArgumentParser(
        description="Parse Anthropic Claude thinking.signature envelopes.")
    ap.add_argument("signature", nargs="?", help="a raw signature string")
    ap.add_argument("--file", help="file holding a signature string or a "
                                   "saved Anthropic response JSON")
    ap.add_argument("--stdin", action="store_true",
                    help="read a signature / response JSON from stdin")
    ap.add_argument("--fetch", action="store_true",
                    help="sample a live Anthropic-compatible endpoint")
    ap.add_argument("--samples", type=int, default=1,
                    help="with --fetch: sample this many signatures and run "
                         "cross-sample stability analysis (org UUID must "
                         "be stable on a genuine line)")
    ap.add_argument("--tamper-test", action="store_true",
                    help="with --base-url/--key-file/--model: two-turn "
                         "round-trip test — replay a minted thinking "
                         "block with mutated signatures (single-char "
                         "flip, non-base64 garbage, truncated) and check "
                         "the upstream rejects them. This is the decisive "
                         "test a format-forger cannot pass")
    ap.add_argument("--base-url", help="endpoint base, e.g. https://example.com "
                                       "(with --fetch)")
    ap.add_argument("--key-file", help="file containing one API key (with --fetch)")
    ap.add_argument("--model", help="model to request (with --fetch); also "
                                    "the expected model to check the AAD against")
    ap.add_argument("--prompt", default="Think step by step: what is 17 * 24? "
                                        "Answer with the number only.",
                    help="prompt for --fetch sampling")
    ap.add_argument("--max-tokens", type=int, default=2048)
    ap.add_argument("--enum-map", help="JSON file mapping AAD model enum ids "
                                       "to model names, e.g. {\"36\": \"claude-...\"}")
    ap.add_argument("--show-uuid", action="store_true",
                    help="print the full org UUID (default: redacted). "
                         "Local use only — never publish a raw UUID")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--raw", action="store_true",
                    help="also dump every raw Protobuf field")
    args = ap.parse_args()

    enum_map = None
    if args.enum_map:
        with open(args.enum_map) as f:
            enum_map = json.load(f)

    sigs = []  # (label, signature)
    tamper_report = None
    if args.fetch or args.tamper_test:
        if not (args.base_url and args.key_file and args.model):
            ap.error("--fetch/--tamper-test need --base-url, --key-file "
                     "and --model")
        with open(args.key_file) as f:
            key = f.read().strip()
        if args.tamper_test:
            tamper_report = run_tamper_test(args.base_url, key, args.model,
                                            args.prompt, args.max_tokens)
            if not args.fetch:
                if args.json:
                    print(json.dumps(tamper_report, indent=2,
                                     ensure_ascii=False))
                elif "error" in tamper_report:
                    print("tamper test:", tamper_report["error"])
                else:
                    print("\n===== tamper (round-trip) test =====")
                    for case, st in tamper_report["status_by_case"].items():
                        print(f"  {case:<22}: HTTP {st}")
                    print(f"  verdict: {tamper_report['verdict']}")
                return 0 if "error" not in tamper_report else 1
        for _ in range(max(1, args.samples)):
            doc = fetch_signature(args.base_url, key, args.model,
                                  args.prompt, args.max_tokens)
            sigs.extend((f"{path} ({typ})", s)
                        for path, typ, s in extract_signatures(doc))
        if not sigs:
            print("no signature found in the response — the endpoint did "
                  "not return a thinking block (thinking disabled, stripped "
                  "by the relay, or not an Anthropic line)", file=sys.stderr)
            return 1
    elif args.file or args.stdin:
        text = (open(args.file).read() if args.file
                else sys.stdin.read()).strip()
        try:
            doc = json.loads(text)
            sigs = [(f"{path} ({typ})", s)
                    for path, typ, s in extract_signatures(doc)]
        except json.JSONDecodeError:
            sigs = [("input", text)]
        if not sigs:
            print("no signature found in the input", file=sys.stderr)
            return 1
    elif args.signature:
        sigs = [("argument", args.signature)]
    else:
        ap.error("give a signature, --file, --stdin, or --fetch")

    results = []
    for i, (label, sig) in enumerate(sigs, 1):
        parsed = parse_signature(sig, show_uuid=args.show_uuid,
                                 enum_map=enum_map,
                                 expect_model=args.model if not args.fetch else None)
        parsed["source"] = label
        if args.raw:
            try:
                raw = base64.b64decode(sig + "=" * (-len(sig) % 4))
                parsed["raw_top_fields"] = [
                    {"field": n, "wire": w,
                     "value": v if w == 0 else f"<{len(v)} bytes>"}
                    for n, w, v in parse_fields(raw)]
            except Exception as e:
                parsed["raw_error"] = str(e)
        results.append(parsed)

    group = (analyze_group(results, show_uuid=args.show_uuid)
             if len(results) >= 2 else None)

    if args.json:
        out = {"signatures": results}
        if group:
            out["group_analysis"] = group
        if tamper_report:
            out["tamper_test"] = tamper_report
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        for i, parsed in enumerate(results, 1):
            print_human(i, parsed)
        if group:
            print("\n===== group stability (across samples) =====")
            print(f"  distinct org fingerprints: "
                  f"{group.get('distinct_org_fingerprints')}")
            print(f"  key slots: {group.get('key_slots')} | "
                  f"AAD lengths: {group.get('aad_lens')} | "
                  f"model enum ids: {group.get('model_enum_ids')}")
            for flag in group.get("flags", []):
                print(f"  -> {flag}")
        if tamper_report:
            print("\n===== tamper (round-trip) test =====")
            if "error" in tamper_report:
                print(" ", tamper_report["error"])
            else:
                for case, st in tamper_report["status_by_case"].items():
                    print(f"  {case:<22}: HTTP {st}")
                print(f"  verdict: {tamper_report['verdict']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
