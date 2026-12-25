#!/usr/bin/env python3
# Copyright (c) 2026 ranxi2001
# SPDX-License-Identifier: MIT
"""Tests for sigparse.py, using synthetic signatures built to the reported
envelope structure (legacy slot-2 AAD with plaintext model + org UUID, and
current slot-4 AAD with only a model enum id). No real signature is used."""
import base64
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sigparse  # noqa: E402


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def f_varint(no, v):
    return varint((no << 3) | 0) + varint(v)


def f_bytes(no, data):
    if isinstance(data, str):
        data = data.encode()
    return varint((no << 3) | 2) + varint(len(data)) + data


def build(slot, aad, cipher_len=600, seed=7):
    rng = random.Random(seed)
    envelope = b"".join([
        f_bytes(1, aad),
        f_bytes(2, bytes(rng.randrange(256) for _ in range(12))),
        f_bytes(3, bytes(rng.randrange(256) for _ in range(12))),
        f_bytes(4, bytes(rng.randrange(256) for _ in range(48))),
        f_bytes(5, bytes(rng.randrange(256) for _ in range(cipher_len))),
    ])
    outer = f_varint(1, slot) + f_bytes(2, envelope) + f_varint(3, 1)
    return base64.b64encode(outer).decode()


UUID = "12345678-1234-4234-8234-123456789abc"


class LegacySlotTest(unittest.TestCase):
    def setUp(self):
        aad = b"".join([
            f_varint(1, 16),
            f_bytes(5, bytes(range(64))),
            f_bytes(6, "claude-opus-5"),
            f_varint(7, 1),
            f_bytes(8, "thinking"),
            f_bytes(11, UUID),
        ])
        self.parsed = sigparse.parse_signature(
            build(2, aad), expect_model="claude-opus-5")

    def test_structure(self):
        p = self.parsed
        self.assertTrue(p["parse_ok"])
        self.assertEqual(p["key_slot"], 2)
        self.assertEqual(p["format_version"], 1)
        self.assertEqual(p["block_kind"], "thinking")
        self.assertEqual(p["ciphertext"]["len"], 600)
        self.assertGreater(p["ciphertext"]["entropy_bits_per_byte"], 7.0)

    def test_aad_plaintext(self):
        aad = self.parsed["aad"]
        self.assertEqual(aad["model_name_in_aad"], "claude-opus-5")
        self.assertEqual(aad["model_enum_id"], 16)
        self.assertEqual(aad["block_type"], "thinking")

    def test_uuid_redacted_by_default(self):
        aad = self.parsed["aad"]
        self.assertNotIn("org_uuid", aad)
        self.assertTrue(aad["uuid_redacted"].startswith("12345678-"))
        self.assertEqual(len(aad["uuid_fingerprint_sha256_12"]), 12)
        joined = " ".join(self.parsed["hints"])
        self.assertNotIn(UUID, joined)

    def test_uuid_shown_on_request(self):
        aad_bytes = b"".join([
            f_varint(1, 16), f_bytes(6, "claude-opus-5"),
            f_varint(7, 1), f_bytes(8, "thinking"), f_bytes(11, UUID)])
        parsed = sigparse.parse_signature(build(2, aad_bytes), show_uuid=True)
        self.assertEqual(parsed["aad"]["org_uuid"], UUID)

    def test_model_mismatch_flagged(self):
        aad_bytes = b"".join([
            f_varint(1, 16), f_bytes(6, "claude-opus-5"),
            f_varint(7, 1), f_bytes(8, "thinking"), f_bytes(11, UUID)])
        parsed = sigparse.parse_signature(
            build(2, aad_bytes), expect_model="claude-sonnet-5")
        self.assertTrue(any("MISMATCH" in h for h in parsed["hints"]))


class CurrentSlotTest(unittest.TestCase):
    def test_minimal_aad(self):
        aad = b"".join([
            f_varint(1, 36), f_varint(3, 2),
            f_varint(7, 1), f_bytes(8, "thinking")])
        self.assertEqual(len(aad), 16)  # reported current-slot AAD size
        parsed = sigparse.parse_signature(build(4, aad))
        self.assertEqual(parsed["key_slot"], 4)
        aad_info = parsed["aad"]
        self.assertEqual(aad_info["model_enum_id"], 36)
        self.assertNotIn("model_name_in_aad", aad_info)
        self.assertNotIn("uuid_redacted", aad_info)

    def test_enum_map(self):
        aad = b"".join([
            f_varint(1, 36), f_varint(3, 2),
            f_varint(7, 1), f_bytes(8, "thinking")])
        parsed = sigparse.parse_signature(
            build(4, aad), enum_map={"36": "claude-example-9"})
        self.assertEqual(parsed["aad"]["model_enum_mapped"],
                         "claude-example-9")


def legacy_sig(uuid, seed=7):
    aad = b"".join([
        f_varint(1, 16), f_bytes(5, bytes(range(64))),
        f_bytes(6, "claude-opus-5"), f_varint(7, 1),
        f_bytes(8, "thinking"), f_bytes(11, uuid)])
    return build(2, aad, seed=seed)


class GroupAndTamperTest(unittest.TestCase):
    def test_stable_org_is_consistent(self):
        parsed = [sigparse.parse_signature(legacy_sig(UUID, seed=s))
                  for s in (1, 2, 3)]
        report = sigparse.analyze_group(parsed)
        self.assertEqual(report["distinct_org_fingerprints"], 1)
        self.assertFalse(any("UNSTABLE" in f for f in report["flags"]))

    def test_random_org_per_call_is_flagged(self):
        # The known forgery pattern: uuid4() minted fresh per response.
        uuids = ["11111111-2222-4333-8444-555555555555",
                 "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                 "01234567-89ab-4cde-8f01-23456789abcd"]
        parsed = [sigparse.parse_signature(legacy_sig(u, seed=s))
                  for s, u in enumerate(uuids)]
        report = sigparse.analyze_group(parsed)
        self.assertEqual(report["distinct_org_fingerprints"], 3)
        self.assertTrue(any("UNSTABLE" in f for f in report["flags"]))

    def test_mutate_flip_changes_one_char(self):
        sig = legacy_sig(UUID)
        flipped = sigparse.mutate_flip(sig)
        self.assertEqual(len(flipped), len(sig))
        self.assertEqual(sum(a != b for a, b in zip(sig, flipped)), 1)

    def test_judge_tamper_pass(self):
        verdict = sigparse.judge_tamper({
            "control_original": 200, "single_char_flip": 400,
            "non_base64_garbage": 400, "truncated_half": 400})
        self.assertTrue(verdict.startswith("PASS"))

    def test_judge_tamper_fail_when_garbage_accepted(self):
        verdict = sigparse.judge_tamper({
            "control_original": 200, "single_char_flip": 200,
            "non_base64_garbage": 200, "truncated_half": 200})
        self.assertTrue(verdict.startswith("FAIL"))


class RobustnessTest(unittest.TestCase):
    def test_garbage(self):
        self.assertFalse(sigparse.parse_signature("!!!not-base64!!!")
                         ["parse_ok"])

    def test_extract_from_response_json(self):
        aad = b"".join([
            f_varint(1, 16), f_bytes(6, "claude-opus-5"),
            f_varint(7, 1), f_bytes(8, "thinking"), f_bytes(11, UUID)])
        doc = {"content": [{"type": "thinking", "thinking": "...",
                            "signature": build(2, aad)}]}
        found = sigparse.extract_signatures(doc)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0][1], "thinking")


if __name__ == "__main__":
    unittest.main()
