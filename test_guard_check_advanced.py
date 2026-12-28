"""Независимые офлайн/mock-тесты расширенной диагностики Guard Check (Stage 4.4B)."""
import asyncio
import base64
import contextlib
import hashlib
import io
import json
import math
import os
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

import compare
import engine
import guard_check_advanced as adv
import guard_check_offline as offline
import probes
import report
import scheduler
import stinger as s
import wire
from test_wire import chat, responses, anthropic, events

FP = "a" * 64


def write_json(path, doc):
    Path(path).write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")


def lines(obj):
    return [json.dumps(obj, ensure_ascii=False).encode("utf-8")]


def crypto_record(**overrides):
    record = {
        "protocol": "anthropic_messages",
        "family": "claude",
        "artifact_type": "thinking_signature",
        "artifact": "opaque-signature-1",
        "challenge": "challenge-1",
        "bound_challenge": "challenge-1",
        "replay": {"valid_status": 200, "tamper_status": 400, "forged_status": 400},
        "verifier": {"kind": "provider_replay", "key_fingerprint": FP},
        "system_prompt_sha256": "b" * 64,
        "verifier_system_prompt_sha256": "b" * 64,
    }
    record.update(overrides)
    return record


def vision_expected(code="VRF-1234", color="red", shape="circle"):
    return {"code": code, "color": color, "shape": shape}


def logprob_entry(token=" Paris", value=-0.1, top=None, probability=True):
    entry = {"token": token, "logprob": value}
    if probability:
        entry["probability"] = math.exp(value)
    if top is not None:
        entry["top_logprobs"] = top
    return entry


VALID_LOGPROBS = {
    "content": [
        logprob_entry(" Paris", -0.1, [{"token": " Paris", "logprob": -0.1},
                                      {"token": " London", "logprob": -3.0}]),
        logprob_entry(" is", -0.2, [{"token": " is", "logprob": -0.2}]),
    ]
}


def cache_row(phase, read, total, write=None):
    return {
        "probe": f"guard_cache_{phase}", "kind": "guard_cache", "round": 1, "status": "ok",
        "evidence": True, "correct": None, "digit": None, "model_tag": "m",
        "input": total, "output": 4, "latency_s": 0.01, "ttft_s": None, "tokens_s": None,
        "advanced": {"probe_family": "cache", "phase": phase, "cache_usage": {
            "read": read, "write": write, "input_total": total,
            "cache_fields_present": read is not None or write is not None}},
    }


def standard_fields(**extra):
    base = {
        "evidence": True, "correct": None, "digit": None, "model_tag": "m",
        "input": 10, "output": 4, "latency_s": 0.01, "ttft_s": None, "tokens_s": None,
    }
    base.update(extra)
    return base


def document(rows=None, guard_probes=None, **extra):
    doc = {
        "provider": "fixture", "model": "m", "version": 1,
        "results": {"chat": {"rows": list(rows or [])}},
    }
    if guard_probes is not None:
        doc["guard_probes"] = guard_probes
    doc.update(extra)
    return doc


def small_config():
    return {
        "provider": "fixture", "base": "https://replace.invalid/v1", "model": "m",
        "apis": ["chat"], "input_usd_m": "0.1", "output_usd_m": "1", "budget_usd": "1",
        "timeout": 5, "rpm": 600, "repeats": 1, "context_words": [],
    }


class CryptoAnalysisTests(unittest.TestCase):
    def test_imported_trusted_fingerprint_and_replay_are_diagnostic_unverified(self):
        result = adv.analyze_crypto_records([crypto_record()], [FP])
        self.assertEqual(result["status"], "unverified")
        self.assertFalse(result["all_valid"])
        self.assertFalse(result["any_invalid"])
        record = result["records"][0]
        self.assertEqual(record["status"], "unverified")
        self.assertIn("offline_evidence_not_authenticated", record["reasons"])
        self.assertEqual(record["local_integrity"], "not_checked")
        self.assertEqual(record["prefix_binding_status"], "consistent")
        self.assertTrue(record["verifier"]["trusted"])
        self.assertEqual(record["verifier"]["key_fingerprint"], FP)
        self.assertEqual(record["replay_checks"], {
            "valid_status": 200, "tamper_status": 400, "forged_status": 400})
        self.assertEqual(record["replay_detected"], False)
        self.assertIn("не подтверждают", record["proof_scope"].lower())
        self.assertIn("не является", result["note"])
        self.assertIn("не вероятность", " ".join(adv.ADVANCED_LIMITATIONS))
        self.assertTrue(result["diagnostic_only"])

    def test_trusted_fingerprint_matching_is_case_insensitive_and_strict(self):
        record = crypto_record(verifier={"kind": "provider_replay",
                                         "key_fingerprint": FP.upper()})
        matched = adv.analyze_crypto_records([record], [FP.upper()])
        self.assertEqual(matched["status"], "unverified")
        self.assertTrue(matched["records"][0]["verifier"]["trusted"])
        unmatched = adv.analyze_crypto_records([record], [])
        self.assertEqual(unmatched["status"], "unverified")
        self.assertFalse(unmatched["records"][0]["verifier"]["trusted"])
        self.assertIn("trusted_verifier_key_not_matched",
                      unmatched["records"][0]["reasons"])
        for bad in ("abc", "g" * 64, 123, True):
            with self.assertRaises(ValueError):
                adv.normalize_trusted_fingerprints([bad])
        with self.assertRaises(ValueError):
            adv.normalize_trusted_fingerprints(FP)
        self.assertEqual(adv.normalize_trusted_fingerprints(None), set())

    def test_unsupported_protocol_or_artifact(self):
        result = adv.analyze_crypto_records([crypto_record(
            protocol="openai_responses", family="openai",
            artifact_type="thought_signature", artifact="x")], [FP])
        self.assertEqual(result["status"], "unsupported")
        record = result["records"][0]
        self.assertFalse(record["supported_protocol"])
        self.assertEqual(record["reasons"], ["protocol_or_artifact_not_documented"])

    def test_documented_openai_xai_responses_encrypted_content_is_unverified(self):
        record = crypto_record(
            protocol="openai_chat", family="xai", artifact_type="responses_encrypted_content",
            artifact="encrypted-data",
            replay={"valid_status": 200, "tamper_status": 400})
        result = adv.analyze_crypto_records([record], [FP])
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(result["records"][0]["prefix_binding_status"], "not_supported")

    def test_tamper_and_forged_signature_accepted_are_invalid(self):
        tamper = adv.analyze_crypto_records([crypto_record(
            replay={"valid_status": 200, "tamper_status": 200, "forged_status": 400})], [FP])
        self.assertEqual(tamper["status"], "invalid")
        self.assertTrue(tamper["any_invalid"])
        self.assertTrue(tamper["records"][0]["tamper_accepted"])
        self.assertIn("tamper_accepted", tamper["records"][0]["reasons"])
        forged = adv.analyze_crypto_records([crypto_record(
            replay={"valid_status": 200, "tamper_status": 400, "forged_status": 200})], [FP])
        self.assertEqual(forged["status"], "invalid")
        self.assertTrue(forged["records"][0]["forged_accepted"])

    def test_cross_verifier_reject_invalid_but_prefix_mismatch_unverified(self):
        rejected = adv.analyze_crypto_records([crypto_record(
            cross_verifier={"status": 400, "prefix_mismatch": False})], [FP])
        self.assertEqual(rejected["status"], "invalid")
        self.assertTrue(rejected["records"][0]["verifier_rejected"])
        prefix = adv.analyze_crypto_records([crypto_record(
            cross_verifier={"status": 400, "prefix_mismatch": True})], [FP])
        self.assertEqual(prefix["status"], "unverified")
        self.assertFalse(prefix["any_invalid"])
        self.assertIn("signed_prefix_context_mismatch", prefix["records"][0]["reasons"])
        self.assertFalse(prefix["records"][0]["verifier_rejected"])
        accepted = adv.analyze_crypto_records([crypto_record(
            cross_verifier={"status": 200, "prefix_mismatch": False})], [FP])
        self.assertEqual(accepted["status"], "unverified")
        self.assertIn("offline_evidence_not_authenticated",
                      accepted["records"][0]["reasons"])
        self.assertTrue(accepted["records"][0]["cross_verifier"]["accepted"])
        inconclusive = adv.analyze_crypto_records([crypto_record(
            cross_verifier={"status": 500, "prefix_mismatch": False})], [FP])
        self.assertEqual(inconclusive["status"], "unverified")
        self.assertIn("cross_verifier_inconclusive", inconclusive["records"][0]["reasons"])

    def test_unverified_without_trusted_verifier(self):
        base = crypto_record()
        for verifier in (None, {"kind": "provider_replay", "key_fingerprint": "c" * 64},
                         {"kind": "local_signature", "key_fingerprint": FP}):
            record = dict(base, verifier=verifier)
            result = adv.analyze_crypto_records([record], [FP])
            self.assertEqual(result["status"], "unverified")
            self.assertFalse(result["all_valid"])
            self.assertIsNotNone(result["records"][0]["reasons"])
        no_trust = adv.analyze_crypto_records([base], [])
        self.assertEqual(no_trust["status"], "unverified")

    def test_replay_inconclusive_and_insufficient_missing_data(self):
        valid_400 = adv.analyze_crypto_records([crypto_record(
            replay={"valid_status": 400, "tamper_status": 400, "forged_status": 400})], [FP])
        self.assertEqual(valid_400["status"], "unverified")
        self.assertIn("valid_replay_rejected_inconclusive",
                      valid_400["records"][0]["reasons"])
        for changes, expected_forged in (
                ({"artifact": ""}, 400),
                ({"challenge": "", "bound_challenge": ""}, 400),
                ({"replay": None}, None),
                ({"replay": {"tamper_status": 400, "forged_status": 400}}, 400)):
            result = adv.analyze_crypto_records([crypto_record(**changes)], [FP])
            self.assertEqual(result["status"], "insufficient")
            self.assertEqual(result["records"][0]["replay_checks"]["forged_status"],
                             expected_forged)
        empty = adv.analyze_crypto_records([], [FP])
        self.assertEqual(empty["status"], "insufficient")
        self.assertFalse(empty["all_valid"])

    def test_replay_detected_by_artifact_reuse_across_challenges(self):
        first = crypto_record()
        second = crypto_record(challenge="challenge-2", bound_challenge="challenge-2")
        result = adv.analyze_crypto_records([first, second], [FP])
        self.assertEqual(result["status"], "mixed")
        self.assertEqual(result["records"][0]["status"], "unverified")
        self.assertTrue(result["records"][1]["replay_detected"])
        self.assertIn("signed_artifact_reused_across_challenges",
                      result["records"][1]["reasons"])
        self.assertEqual(result["records"][1]["status"], "invalid")
        mismatched = adv.analyze_crypto_records([crypto_record(
            bound_challenge="other")], [FP])
        self.assertEqual(mismatched["status"], "invalid")
        self.assertTrue(mismatched["records"][0]["replay_detected"])
        self.assertIn("signed_artifact_bound_to_different_challenge",
                      mismatched["records"][0]["reasons"])
        self.assertFalse(mismatched["records"][0]["challenge_binding"]["matches"])

    def test_local_signed_payload_is_integrity_only_not_signature(self):
        payload = {"answer": 42, "items": ["a", "b"]}
        digest = offline._canonical_sha(payload)
        verified = adv.analyze_crypto_records([crypto_record(
            signed_payload=payload, signed_payload_sha256=digest)], [FP])
        self.assertEqual(verified["records"][0]["local_integrity"],
                         "verified_local_integrity_only")
        self.assertEqual(verified["status"], "unverified")
        computed = adv.analyze_crypto_records([crypto_record(signed_payload=payload)], [FP])
        self.assertEqual(computed["records"][0]["local_integrity"],
                         "computed_without_declared_hash")
        mismatch = adv.analyze_crypto_records([crypto_record(
            signed_payload=payload, signed_payload_sha256="0" * 64)], [FP])
        self.assertEqual(mismatch["status"], "invalid")
        self.assertIn("local_signed_payload_hash_mismatch",
                      mismatch["records"][0]["reasons"])
        only_hash = adv.analyze_crypto_records([crypto_record(
            signed_payload_sha256=digest)], [FP])
        self.assertEqual(only_hash["records"][0]["local_integrity"], "not_verifiable")
        self.assertEqual(only_hash["status"], "unverified")
        # Локальная целостность сама по себе не делает наблюдение valid.
        no_replay = adv.analyze_crypto_records([crypto_record(
            replay=None, signed_payload=payload, signed_payload_sha256=digest)], [FP])
        self.assertEqual(no_replay["status"], "insufficient")

    def test_prefix_hash_mismatch_is_unverified(self):
        record = crypto_record(system_prompt_sha256="c" * 64)
        result = adv.analyze_crypto_records([record], [FP])
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(result["records"][0]["prefix_binding_status"],
                         "different_system_prefix")
        self.assertIn("signed_prefix_hashes_differ", result["records"][0]["reasons"])
        missing = adv.analyze_crypto_records([crypto_record(
            system_prompt_sha256=None, verifier_system_prompt_sha256=None)], [FP])
        self.assertEqual(missing["status"], "unverified")
        self.assertEqual(missing["records"][0]["prefix_binding_status"], "not_checked")

    def test_crypto_record_validation(self):
        bad_records = [
            crypto_record(extra=1),
            crypto_record(protocol=1),
            crypto_record(artifact=1),
            crypto_record(system_prompt_sha256="xyz"),
            crypto_record(replay={"valid_status": 99}),
            crypto_record(replay={"valid_status": True}),
            crypto_record(replay="bad"),
            crypto_record(verifier={"kind": 1}),
            crypto_record(verifier={"key_fingerprint": "bad"}),
            crypto_record(verifier=[]),
            crypto_record(cross_verifier={"status": 700}),
            crypto_record(cross_verifier={"prefix_mismatch": "yes"}),
            crypto_record(cross_verifier="bad"),
            crypto_record(signed_payload={"a": float("nan")}, signed_payload_sha256="0" * 64),
        ]
        for index, record in enumerate(bad_records):
            with self.subTest(index=index):
                with self.assertRaises(ValueError):
                    adv.analyze_crypto_records([record], [FP])
        with self.assertRaises(ValueError):
            adv.analyze_crypto_records("not-list", [FP])


class ToolAndSchemaTests(unittest.TestCase):
    def test_tool_calls_valid_and_invalid(self):
        good = [{"id": "call_1", "type": "function",
                 "function": {"name": "echo", "arguments": '{"value":"lime"}'}}]
        result = adv.analyze_tool_calls(good, "echo", {"value": "lime"})
        self.assertEqual(result["status"], "valid")
        self.assertEqual(result["valid_call_count"], 1)
        self.assertTrue(result["diagnostic_only"])
        cases = [
            ([{"type": "function", "function": {"name": "echo",
              "arguments": '{"value":"lime"}'}}], "missing_call_id"),
            ([good[0], dict(good[0])], "duplicate_call_id"),
            ([{"id": "c", "function": {"name": "other", "arguments": '{"value":"lime"}'}}],
             "tool_name_mismatch"),
            ([{"id": "c", "function": {"name": "echo", "arguments": "not json"}}],
             "invalid_argument_json"),
            ([{"id": "c", "function": {"name": "echo",
              "arguments": '{"value":"lime","value":"x"}'}}], "duplicate_argument_field"),
            ([{"id": "c", "function": {"name": "echo", "arguments": '{"value":"other"}'}}],
             "arguments_mismatch"),
            ([{"id": "c", "function": {"name": "echo", "arguments": "[1,2]"}}],
             "invalid_argument_json"),
            ([{"id": "c", "function": {"name": 5, "arguments": "{}"}}], "missing_tool_name"),
        ]
        for calls, code in cases:
            with self.subTest(code=code):
                result = adv.analyze_tool_calls(calls, "echo", {"value": "lime"})
                self.assertEqual(result["status"], "invalid")
                self.assertIn(code, [item["code"] for item in result["errors"]])
        unmatched = adv.analyze_tool_calls(good, "lookup", {"x": 1})
        self.assertIn("expected_call_not_matched", [e["code"] for e in unmatched["errors"]])
        for calls in (None, [], "x"):
            result = adv.analyze_tool_calls(calls, "echo")
            self.assertEqual(result["status"], "insufficient")
        self.assertEqual(adv.analyze_tool_calls([1], "echo")["status"], "invalid")
        dict_args = [{"id": "c", "name": "echo", "arguments": {"value": "lime"}}]
        self.assertEqual(adv.analyze_tool_calls(dict_args, "echo", {"value": "lime"})["status"],
                         "valid")

    def test_tool_transcript_sequence_and_orphan_duplicate_detection(self):
        valid = [
            {"role": "user", "content": "call echo"},
            {"role": "assistant", "content": None,
             "tool_calls": [{"id": "call_1", "type": "function",
                             "function": {"name": "echo", "arguments": '{"value":"lime"}'}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "lime"},
            {"role": "assistant", "content": "ok"},
        ]
        result = adv.validate_tool_transcript(
            valid, {"name": "echo", "arguments": {"value": "lime"}})
        self.assertEqual(result["status"], "valid")
        self.assertTrue(result["sequence_valid"])
        self.assertEqual((result["calls_count"], result["results_count"]), (1, 1))
        orphan = [{"role": "tool", "tool_call_id": "missing", "content": "x"}]
        self.assertIn("orphan_tool_result",
                      [e["code"] for e in adv.validate_tool_transcript(orphan)["errors"]])
        duplicate = valid[:3] + [{"role": "tool", "tool_call_id": "call_1", "content": "again"}]
        dup_result = adv.validate_tool_transcript(duplicate)
        self.assertIn("duplicate_tool_result", [e["code"] for e in dup_result["errors"]])
        self.assertEqual(dup_result["status"], "invalid")
        missing_end = valid[:2]
        self.assertIn("missing_tool_result_at_end",
                      [e["code"] for e in adv.validate_tool_transcript(missing_end)["errors"]])
        before_turn = valid[:2] + [{"role": "user", "content": "next"}]
        codes = [e["code"] for e in adv.validate_tool_transcript(before_turn)["errors"]]
        self.assertIn("missing_tool_result", codes)
        duplicate_call = valid[:2] + [valid[1], valid[2]]
        codes = [e["code"] for e in adv.validate_tool_transcript(duplicate_call)["errors"]]
        self.assertIn("duplicate_call_id", codes)
        self.assertIn("missing_tool_result_before_next_turn", codes)
        no_id = [{"role": "assistant", "content": None,
                  "tool_calls": [{"function": {"name": "echo", "arguments": "{}"}}]}]
        self.assertIn("missing_call_id",
                      [e["code"] for e in adv.validate_tool_transcript(no_id)["errors"]])
        empty_calls = [{"role": "assistant", "content": None, "tool_calls": []}]
        self.assertIn("invalid_tool_calls_collection",
                      [e["code"] for e in adv.validate_tool_transcript(empty_calls)["errors"]])
        tool_missing_id = [{"role": "tool", "content": "x"}]
        self.assertIn("missing_tool_call_id",
                      [e["code"] for e in adv.validate_tool_transcript(tool_missing_id)["errors"]])
        unexpected = [{"role": "developer", "content": "x"}]
        self.assertIn("unexpected_role",
                      [e["code"] for e in adv.validate_tool_transcript(unexpected)["errors"]])
        not_object = [1]
        self.assertIn("message_not_object",
                      [e["code"] for e in adv.validate_tool_transcript(not_object)["errors"]])
        unmatched = adv.validate_tool_transcript(valid, {"name": "lookup"})
        self.assertIn("expected_call_not_matched", [e["code"] for e in unmatched["errors"]])
        for messages in (None, [], "x"):
            self.assertEqual(adv.validate_tool_transcript(messages)["status"], "insufficient")
        anthropic_result = [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "call_1", "content": "lime"}]}]
        self.assertIn("orphan_tool_result",
                      [e["code"] for e in adv.validate_tool_transcript(
                          anthropic_result)["errors"]])

    def test_tool_and_structured_sections_validate_shape(self):
        with self.assertRaises(ValueError):
            adv.analyze_tool_section({"messages": "bad"})
        with self.assertRaises(ValueError):
            adv.analyze_tool_section({"messages": [], "extra": 1})
        self.assertEqual(adv.analyze_tool_section(
            {"messages": [{"role": "user", "content": "x"}]})["status"], "valid")
        schema = {"type": "object", "properties": {"value": {"type": "string"}},
                  "required": ["value"], "additionalProperties": False}
        self.assertEqual(adv.analyze_structured_section(
            {"schema": schema, "text": '{"value":"x"}'})["status"], "valid")
        self.assertEqual(adv.analyze_structured_section(
            {"schema": schema, "value": {"value": "x"}})["status"], "valid")
        for section in ({"schema": schema},
                        {"schema": schema, "text": "{}", "value": {}},
                        {"schema": "x", "text": "{}"},
                        {"schema": schema, "text": "{}", "note": 5, "extra": 1}):
            with self.assertRaises(ValueError):
                adv.analyze_structured_section(section)

    def test_json_schema_valid_and_invalid(self):
        schema = {
            "type": "object",
            "properties": {
                "value": {"type": "string", "enum": ["lime"], "minLength": 1, "maxLength": 8},
                "count": {"type": "integer", "minimum": 1, "maximum": 10},
                "tags": {"type": "array", "items": {"type": "string", "pattern": "^[a-z]+$"},
                         "minItems": 1, "maxItems": 2, "uniqueItems": True},
                "maybe": {"type": ["string", "null"]},
            },
            "required": ["value", "count"],
            "additionalProperties": False,
        }
        good = {"value": "lime", "count": 3, "tags": ["a", "bb"], "maybe": None}
        result = adv.validate_schema_value(good, schema)
        self.assertEqual(result["status"], "valid")
        self.assertTrue(result["diagnostic_only"])
        invalid_cases = [
            ({**good, "value": "pear"}, "enum_mismatch"),
            ({k: v for k, v in good.items() if k != "value"}, "required_missing"),
            ({**good, "extra": 1}, "additional_property"),
            ({**good, "count": True}, "type_mismatch"),
            ({**good, "count": 1.0}, "type_mismatch"),
            ({**good, "count": 11}, "above_maximum"),
            ({**good, "count": 0}, "below_minimum"),
            ({**good, "value": "limessssss"}, "too_long"),
            ({**good, "tags": []}, "too_few_items"),
            ({**good, "tags": ["a", "b", "c"]}, "too_many_items"),
            ({**good, "tags": ["a", "a"]}, "duplicate_item"),
            ({**good, "tags": ["A"]}, "pattern_mismatch"),
            ({**good, "maybe": 5}, "type_mismatch"),
        ]
        for value, code in invalid_cases:
            with self.subTest(code=code):
                result = adv.validate_schema_value(value, schema)
                self.assertEqual(result["status"], "invalid")
                self.assertIn(code, [item["code"] for item in result["errors"]])

    def test_json_schema_unsupported_keywords_are_not_false_valid(self):
        cases = [
            ({"a": 1}, {"oneOf": [{"type": "object"}]}),
            (["a", "b"], {"type": "array", "items": [{"type": "string"}]}),
            ("x", {"type": "string", "pattern": "("}),
            (1, {"type": "number", "minimum": "x"}),
            (1, {"type": "integer", "minimum": float("inf")}),
            ("x", {"type": "string", "minLength": -1}),
            ({"a": 1}, {"type": "object", "required": "a"}),
            ({"a": 1}, {"type": "object", "properties": []}),
            ({"a": 1}, {"type": "object", "additionalProperties": "no"}),
            ([], {"type": "array", "uniqueItems": "yes"}),
            ("x", {"type": "unknown"}),
            ("x", "not-object"),
        ]
        for value, schema in cases:
            with self.subTest(schema=schema):
                self.assertEqual(adv.validate_schema_value(value, schema)["status"],
                                 "unsupported")
        const_ok = adv.validate_schema_value("a", {"const": "a"})
        self.assertEqual(const_ok["status"], "valid")
        self.assertEqual(adv.validate_schema_value("b", {"const": "a"})["status"], "invalid")

    def test_structured_text_rejects_corrupt_json_and_duplicate_fields(self):
        schema = {"type": "object", "properties": {"value": {"type": "string"}},
                  "required": ["value"]}
        for text, code in (("not json", "invalid_json"),
                           ('{"value":"a","value":"b"}', "duplicate_field"),
                           ('{"value": NaN}', "invalid_json"),
                           ('{"value": Infinity}', "invalid_json"),
                           ('{"value": 1' + "0" * 30 + '}', "invalid_json")):
            with self.subTest(code=code):
                result = adv.analyze_structured_text(text, schema)
                self.assertEqual(result["status"], "invalid")
                self.assertIn(code, [item["code"] for item in result["errors"]])
        self.assertEqual(adv.analyze_structured_text('{"value":"a"}', schema)["status"],
                         "valid")


class CacheTests(unittest.TestCase):
    def test_extract_cache_usage_variants(self):
        self.assertEqual(adv.extract_cache_usage("anthropic", {
            "input_tokens": 3000, "cache_creation_input_tokens": 500,
            "cache_read_input_tokens": 2000}),
            {"read": 2000, "write": 500, "input_total": 5500,
             "cache_fields_present": True})
        self.assertEqual(adv.extract_cache_usage("chat", {
            "prompt_tokens": 100, "prompt_tokens_details": {"cached_tokens": 40}}),
            {"read": 40, "write": None, "input_total": 100,
             "cache_fields_present": True})
        self.assertEqual(adv.extract_cache_usage("responses", {
            "input_tokens": 120, "input_tokens_details": {"cached_tokens": 60}}),
            {"read": 60, "write": None, "input_total": 120,
             "cache_fields_present": True})
        missing = adv.extract_cache_usage("chat", {"prompt_tokens": 7})
        self.assertEqual((missing["read"], missing["write"], missing["input_total"]),
                         (None, None, 7))
        self.assertFalse(missing["cache_fields_present"])
        self.assertEqual(adv.extract_cache_usage("chat", None)["read"], None)
        self.assertIsNone(adv.extract_cache_usage("chat", {
            "prompt_tokens": -1, "prompt_tokens_details": {"cached_tokens": True}})["read"])

    def test_prompt_cache_observed_not_observed_and_inconsistent(self):
        cold = {"status": 200, "usage": {"prompt_tokens": 27000,
                                         "prompt_tokens_details": {"cached_tokens": 0}}}
        warm = {"status": 200, "usage": {"prompt_tokens": 27000,
                                         "prompt_tokens_details": {"cached_tokens": 25000}}}
        result = adv.analyze_prompt_cache({"protocol": "chat", "cold": cold, "warm": warm})
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["delta_read"], 25000)
        self.assertTrue(result["cache_read_observed"])
        self.assertTrue(result["usage_consistent"])
        self.assertTrue(result["diagnostic_only"])
        self.assertNotIn("verdict", result)
        self.assertNotIn("score", result)
        zero = adv.analyze_prompt_cache({"protocol": "chat", "cold": cold,
                                         "warm": cold})
        self.assertEqual(zero["status"], "not_observed")
        self.assertFalse(zero["cache_read_observed"])
        inconsistent = adv.analyze_prompt_cache({"protocol": "chat", "cold": cold, "warm": {
            "status": 200, "usage": {"prompt_tokens": 1000,
                                     "prompt_tokens_details": {"cached_tokens": 2000}}}})
        self.assertEqual(inconsistent["status"], "inconsistent_usage")
        self.assertFalse(inconsistent["usage_consistent"])
        anthropic_ok = adv.analyze_prompt_cache({
            "protocol": "anthropic",
            "cold": {"status": 200, "usage": {
                "input_tokens": 3000, "cache_creation_input_tokens": 24000,
                "cache_read_input_tokens": 0}},
            "warm": {"status": 200, "usage": {
                "input_tokens": 3000, "cache_creation_input_tokens": 0,
                "cache_read_input_tokens": 24000}}})
        self.assertEqual(anthropic_ok["status"], "observed")
        self.assertEqual((anthropic_ok["cold_write"], anthropic_ok["warm_read"]),
                         (24000, 24000))
        anthropic_bad = adv.analyze_prompt_cache({
            "protocol": "anthropic",
            "cold": {"status": 200, "usage": {
                "input_tokens": 100, "cache_creation_input_tokens": 500,
                "cache_read_input_tokens": 1000}},
            "warm": {"status": 200, "usage": {
                "input_tokens": 1000, "cache_creation_input_tokens": 0,
                "cache_read_input_tokens": 25000}}})
        # Для Anthropic input_total включает cache-токены, поэтому такая запись
        # согласована; несогласованность выше проверена на chat-протоколе.
        self.assertEqual(anthropic_bad["status"], "observed")
        self.assertTrue(anthropic_bad["usage_consistent"])

    def test_prompt_cache_unsupported_and_insufficient(self):
        usage = {"prompt_tokens": 100, "prompt_tokens_details": {"cached_tokens": 0}}
        cases = [
            ({"status": 200, "supported": False, "usage": usage},
             {"status": 200, "usage": usage}, "unsupported"),
            ({"status": 404, "usage": {}}, {"status": 200, "usage": usage}, "unsupported"),
            ({"status": 400, "error_category": "unsupported", "usage": {}},
             {"status": 200, "usage": usage}, "unsupported"),
            ({"status": 200, "usage": usage},
             {"status": 422, "usage": usage}, "unsupported"),
            ({"status": 429, "usage": {}}, {"status": 200, "usage": usage}, "insufficient"),
            ({"status": 200, "usage": usage},
             {"status": 500, "error_category": "other"}, "insufficient"),
            ({"status": None, "error_category": "unsupported"},
             {"status": 200, "usage": usage}, "unsupported"),
            ({"status": None, "error_category": "rate_limit"},
             {"status": 200, "usage": usage}, "insufficient"),
            ({"status": 200, "usage": {"prompt_tokens": 100}}, {"status": 200, "usage": usage},
             "insufficient"),
            ({"status": 200}, {"status": 200}, "insufficient"),
        ]
        for cold, warm, status in cases:
            with self.subTest(expected=status, cold=cold, warm=warm):
                result = adv.analyze_prompt_cache(
                    {"protocol": "chat", "cold": cold, "warm": warm})
                self.assertEqual(result["status"], status)
                self.assertTrue(result["diagnostic_only"])
        self.assertIsNone(adv.analyze_prompt_cache({
            "protocol": "chat", "cold": {"status": 200, "usage": {"prompt_tokens": 100}},
            "warm": {"status": 200, "usage": usage}})["cold_read"])
        self.assertIsNone(adv.analyze_prompt_cache({
            "protocol": "chat", "cold": {"status": 200, "usage": usage},
            "warm": {"status": 200, "usage": {"prompt_tokens": 100}}})["warm_read"])

    def test_prompt_cache_section_validation(self):
        good = {"protocol": "chat", "cold": {"status": 200, "usage": {}},
                "warm": {"status": 200, "usage": {}}}
        for bad in (
            {**good, "extra": 1}, {**good, "protocol": "Bad Proto"},
            {**good, "protocol": 1}, {**good, "cold": "x"}, {**good, "warm": {}},
            {**good, "cold": {"status": "200"}}, {**good, "cold": {"status": 99}},
            {**good, "cold": {"status": True}}, {**good, "cold": {"supported": 1}},
            {**good, "cold": {"usage": []}}, {**good, "cold": {"error_category": 5}},
        ):
            with self.subTest(section=bad):
                with self.assertRaises(ValueError):
                    adv.analyze_prompt_cache(bad)


class VisionTests(unittest.TestCase):
    def parse_png(self, data):
        self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
        chunks, position = {}, 8
        while position < len(data):
            length = struct.unpack(">I", data[position:position + 4])[0]
            kind = data[position + 4:position + 8]
            payload = data[position + 8:position + 8 + length]
            crc = struct.unpack(">I", data[position + 8 + length:position + 12 + length])[0]
            self.assertEqual(crc, zlib.crc32(kind + payload) & 0xFFFFFFFF)
            chunks[kind] = payload
            position += 12 + length
        return chunks

    def test_png_is_valid_deterministic_and_contains_shape_and_badge(self):
        png = adv.generate_vision_png("VRF-1234", "red", "circle")
        self.assertEqual(png, adv.generate_vision_png("VRF-1234", "red", "circle"))
        chunks = self.parse_png(png)
        width, height, depth, color_type = struct.unpack(">IIBB", chunks[b"IHDR"][:10])
        self.assertEqual((width, height, depth, color_type), (480, 180, 8, 2))
        raw = zlib.decompress(chunks[b"IDAT"])
        stride = 1 + width * 3
        self.assertEqual(len(raw), stride * height)
        self.assertTrue(all(raw[y * stride] == 0 for y in range(height)))

        def pixel(x, y):
            offset = y * stride + 1 + x * 3
            return tuple(raw[offset:offset + 3])

        self.assertEqual(pixel(0, 0), (248, 250, 252))
        self.assertEqual(pixel(80, 76), (210, 48, 48))  # круг красный
        self.assertEqual(pixel(156, 32), (20, 24, 28))  # тёмный бейдж
        self.assertTrue(any(pixel(x, y) == (246, 249, 252)
                            for y in range(40, 120) for x in range(160, 450)))
        square = adv.generate_vision_png("VRF-9999", "blue", "square", 460, 150)
        self.assertEqual(self.parse_png(square)[b"IHDR"][:8],
                         struct.pack(">II", 460, 150))
        triangle = adv.generate_vision_png("VRF-9999", "green", "triangle")
        self.assertNotEqual(triangle, png)

    def test_vision_input_validation_and_challenge(self):
        for args in (("BAD", "red", "circle"), ("VRF-12", "red", "circle"),
                     ("VRF-1234", "purple", "circle"), ("VRF-1234", "red", "star"),
                     ("VRF-1234", "red", "circle", 300, 100),
                     ("VRF-1234", "red", "circle", 480, 300),
                     ("VRF-1234", "red", "circle", "480", 180)):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    adv.generate_vision_png(*args)
        challenge = adv.make_vision_challenge("VRF-4321", "blue", "square")
        self.assertEqual(challenge["code"], "VRF-4321")
        self.assertEqual((challenge["color"], challenge["shape"]), ("blue", "square"))
        self.assertEqual(base64.b64decode(challenge["png_base64"]), challenge["png"])
        self.assertEqual(challenge["png"], adv.generate_vision_png("VRF-4321", "blue", "square"))
        random = adv.make_vision_challenge()
        self.assertRegex(random["code"], r"^VRF-[0-9]{4}$")
        self.assertIn(random["color"], {"red", "blue", "green"})
        self.assertIn(random["shape"], {"circle", "square", "triangle"})

    def test_vision_result_classification_and_errors(self):
        expected = vision_expected()
        full = adv.analyze_vision_result({
            "expected": expected, "status": 200,
            "text": "Code VRF-1234, colored shape red circle"})
        self.assertEqual(full["status"], "task_completed")
        self.assertTrue(full["code_hit"] and full["shape_hit"])
        partial = adv.analyze_vision_result({
            "expected": expected, "status": 200, "text": "The code is 1234"})
        self.assertEqual(partial["status"], "partial")
        self.assertTrue(partial["code_hit"])
        self.assertFalse(partial["shape_hit"])
        none = adv.analyze_vision_result({
            "expected": expected, "status": 200, "text": "I cannot see an image"})
        self.assertEqual(none["status"], "not_recognized")
        empty = adv.analyze_vision_result({
            "expected": expected, "status": 200, "text": "  "})
        self.assertEqual(empty["status"], "insufficient")
        self.assertEqual(empty["reason"], "empty_response")
        missing = adv.analyze_vision_result({"expected": expected})
        self.assertEqual(missing["status"], "insufficient")
        self.assertEqual(missing["reason"], "response_missing")
        unsupported = adv.analyze_vision_result({
            "expected": expected, "status": 400, "error_category": "unsupported"})
        self.assertEqual(unsupported["status"], "unsupported")
        self.assertEqual(adv.analyze_vision_result({
            "expected": expected, "status": 422})["status"], "unsupported")
        low = adv.analyze_vision_result({
            "expected": expected, "status": 404})
        self.assertEqual(low["status"], "unsupported")
        rate = adv.analyze_vision_result({
            "expected": expected, "status": 429})
        self.assertEqual(rate["status"], "insufficient")
        self.assertEqual(rate["reason"], "rate_limited")
        failed = adv.analyze_vision_result({
            "expected": expected, "status": 500})
        self.assertEqual(failed["status"], "insufficient")
        self.assertEqual(failed["reason"], "request_failed")
        for section in (
            {"expected": "x", "status": 200, "text": "x"},
            {"expected": {"code": "BAD", "color": "red", "shape": "circle"},
             "status": 200, "text": "x"},
            {"expected": expected, "status": 99, "text": "x"},
            {"expected": expected, "status": 200, "text": 5},
            {"expected": expected, "status": 200, "text": "x", "extra": 1},
        ):
            with self.subTest(section=section):
                with self.assertRaises(ValueError):
                    adv.analyze_vision_result(section)


class LongContextTests(unittest.TestCase):
    def test_prompt_positions_and_validation(self):
        result = adv.make_long_context_prompt(["ALPHA-1", "BETA-2", "GAMMA-3"], 10000)
        prompt = result["prompt"]
        positions = [prompt.index(needle) for needle in result["needles"]]
        self.assertEqual(positions, sorted(positions))
        length = len(offline.make_neutral_base(10000))
        self.assertAlmostEqual(positions[0] / length, 0.10, delta=0.03)
        self.assertAlmostEqual(positions[1] / length, 0.50, delta=0.03)
        self.assertAlmostEqual(positions[2] / length, 0.90, delta=0.03)
        for label in ("RECORD-10", "RECORD-50", "RECORD-90"):
            self.assertIn(label, prompt)
        self.assertIn("Extract the exact values", prompt)
        for args in ((None, 10), (["A", "B"], 10000), (["A", "B", "C D"], 10000),
                     (["A", "B", "C"], 500), (["A", "B", "C"], 600000)):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    adv.make_long_context_prompt(*args)
        random = adv.make_long_context_prompt()
        self.assertEqual(len(random["needles"]), 3)
        self.assertTrue(all(needle in random["prompt"] for needle in random["needles"]))

    def test_long_context_analysis_statuses(self):
        needles = ["ALPHA-1", "BETA-2", "GAMMA-3"]
        full = adv.analyze_long_context({
            "needles": needles, "status": 200,
            "response": "ALPHA-1, BETA-2, GAMMA-3"})
        self.assertEqual(full["status"], "all_found")
        self.assertEqual(full["hits"], 3)
        self.assertEqual(len(full["found_positions"]), 3)
        partial = adv.analyze_long_context({
            "needles": needles, "status": 200, "response": "ALPHA-1 and GAMMA-3"})
        self.assertEqual(partial["status"], "partial")
        self.assertEqual(partial["hits"], 2)
        self.assertEqual(partial["missing_positions"], ["RECORD-50"])
        none = adv.analyze_long_context({
            "needles": needles, "status": 200, "response": "no codes"})
        self.assertEqual(none["status"], "none_found")
        self.assertIsNone(none["hits"] if "hits" in none and none["hits"] is None else None)
        unsupported = adv.analyze_long_context({
            "needles": needles, "status": 400, "error_category": "unsupported"})
        self.assertEqual(unsupported["status"], "unsupported")
        self.assertEqual(adv.analyze_long_context({
            "needles": needles, "status": 422})["status"], "unsupported")
        rate = adv.analyze_long_context({"needles": needles, "status": 429})
        self.assertEqual(rate["status"], "insufficient")
        self.assertEqual(rate["reason"], "rate_limited")
        missing = adv.analyze_long_context({"needles": needles})
        self.assertEqual(missing["status"], "insufficient")
        self.assertEqual(missing["reason"], "response_missing")
        empty = adv.analyze_long_context({"needles": needles, "status": 200, "response": " "})
        self.assertEqual(empty["status"], "insufficient")
        for section in ({"needles": "x", "response": "x"},
                        {"needles": ["a", "b"], "response": "x"},
                        {"needles": [1, 2, 3], "response": "x"},
                        {"needles": needles, "status": 99, "response": "x"},
                        {"needles": needles, "status": 200, "response": 5},
                        {"needles": needles, "status": 200, "response": "x", "extra": 1}):
            with self.subTest(section=section):
                with self.assertRaises(ValueError):
                    adv.analyze_long_context(section)


class LogprobsTests(unittest.TestCase):
    def test_valid_logprobs_and_summary(self):
        result = adv.validate_logprobs(VALID_LOGPROBS)
        self.assertEqual(result["status"], "valid")
        self.assertTrue(result["has_logprobs"])
        self.assertEqual(result["errors"], [])
        summary = result["diagnostic_summary"]
        self.assertEqual(summary["entries_count"], 2)
        self.assertEqual(summary["top_logprobs_counts"], [2, 1])
        expected_mass = (math.exp(-0.1) + math.exp(-3.0) + math.exp(-0.2)) / 2
        self.assertAlmostEqual(summary["mean_top_probability_mass"], expected_mass,
                               places=5)
        self.assertEqual(summary["chosen_ranks_in_top"], [1, 1])
        self.assertEqual(result["errors"], [])
        plain_list = adv.validate_logprobs(VALID_LOGPROBS["content"])
        self.assertEqual(plain_list["status"], "valid")
        no_top = adv.validate_logprobs({"content": [logprob_entry()]})
        self.assertEqual(no_top["status"], "valid")
        self.assertEqual(no_top["diagnostic_summary"]["top_logprobs_counts"], [0])

    def test_invalid_logprobs_structure_and_numbers(self):
        cases = [
            ({"content": [logprob_entry(value=0.5, probability=False)]}, "positive_logprob"),
            ({"content": [{"token": "a", "logprob": "bad"}]}, "invalid_logprob"),
            ({"content": [{"token": "a", "logprob": True}]}, "invalid_logprob"),
            ({"content": [{"token": "a", "logprob": float("nan")}]}, "invalid_logprob"),
            ({"content": [{"token": "", "logprob": -0.1}]}, "invalid_token"),
            ({"content": [{"token": "a" * 600, "logprob": -0.1}]}, "invalid_token"),
            ({"content": [{"token": "a", "logprob": -0.1, "probability": 0.9}]},
             "probability_logprob_mismatch"),
            ({"content": [{"token": "a", "logprob": -0.1, "probability": -0.1}]},
             "invalid_probability"),
            ({"content": [{"token": "a", "logprob": -0.1, "top_logprobs": [
                {"token": "a", "logprob": -2.0}, {"token": "b", "logprob": -0.1}]}]},
             "top_logprobs_not_sorted"),
            ({"content": [{"token": "a", "logprob": -0.2,
                           "top_logprobs": [{"token": "a", "logprob": -0.2},
                                            {"token": "b", "logprob": -0.2}]}]},
             "top_probability_mass_exceeds_one"),
            ({"content": [{"token": "a", "logprob": -0.1, "top_logprobs": [
                {"token": "a", "logprob": -0.5}]}]}, "chosen_top_logprob_mismatch"),
            ({"content": [{"token": "a", "logprob": -0.1, "top_logprobs": "x"}]},
             "invalid_top_logprobs"),
            ({"content": [{"token": "a", "logprob": -0.1,
                           "top_logprobs": [{"token": "b", "logprob": 0.5}]}]},
             "invalid_top_logprob"),
            ({"content": [1]}, "entry_not_object"),
            ({"content": "not-list"}, "content_not_list"),
            ({"content": [logprob_entry() for _ in range(adv.MAX_ITEMS + 1)]},
             "too_many_logprob_entries"),
        ]
        for logprobs, code in cases:
            with self.subTest(code=code):
                result = adv.validate_logprobs(logprobs)
                self.assertEqual(result["status"], "invalid")
                self.assertIn(code, [item["code"] for item in result["errors"]])

    def test_missing_and_empty_logprobs_are_insufficient(self):
        missing = adv.validate_logprobs(None)
        self.assertEqual(missing["status"], "insufficient")
        self.assertFalse(missing["has_logprobs"])
        self.assertEqual(missing["reason"], "logprobs_missing")
        empty = adv.validate_logprobs({"content": []})
        self.assertEqual(empty["status"], "insufficient")
        self.assertTrue(empty["has_logprobs"])
        self.assertEqual(empty["reason"], "logprobs_empty")
        self.assertIn("не является", adv._logprobs_note() + missing["note"])

    def test_logprobs_section_http_errors(self):
        self.assertEqual(adv.analyze_logprobs_section({
            "status": 400, "error_category": "unsupported"})["status"], "unsupported")
        self.assertEqual(adv.analyze_logprobs_section({"status": 422})["status"],
                         "unsupported")
        self.assertEqual(adv.analyze_logprobs_section({"status": 429})["status"],
                         "insufficient")
        self.assertEqual(adv.analyze_logprobs_section({"status": 500})["reason"],
                         "request_failed")
        self.assertEqual(adv.analyze_logprobs_section({
            "status": 200, "logprobs": VALID_LOGPROBS})["status"], "valid")
        self.assertEqual(adv.analyze_logprobs_section({"status": 200})["status"],
                         "insufficient")
        for section in ({"status": 99}, {"status": True}, {"status": 200, "extra": 1},
                        {"status": 200, "error_category": 5}):
            with self.subTest(section=section):
                with self.assertRaises(ValueError):
                    adv.analyze_logprobs_section(section)


class EvidenceDocumentTests(unittest.TestCase):
    def test_evidence_document_analysis_and_validation(self):
        doc = {
            "version": 1, "kind": adv.EVIDENCE_KIND, "note": "fixture",
            "crypto": [crypto_record()],
            "prompt_cache": {
                "protocol": "chat",
                "cold": {"status": 200, "usage": {"prompt_tokens": 27000,
                                                   "prompt_tokens_details": {"cached_tokens": 0}}},
                "warm": {"status": 200, "usage": {"prompt_tokens": 27000,
                                                   "prompt_tokens_details": {"cached_tokens": 25000}}}},
            "structured_output": {"schema": {"type": "object", "required": ["a"],
                                             "properties": {"a": {"type": "string"}}},
                                  "value": {"a": "x"}},
            "vision": {"expected": vision_expected(), "status": 200,
                       "text": "VRF-1234 red circle"},
            "long_context": {"needles": ["ALPHA-1", "BETA-2", "GAMMA-3"], "status": 200,
                              "response": "ALPHA-1,BETA-2,GAMMA-3"},
            "logprobs": {"status": 200, "logprobs": VALID_LOGPROBS},
        }
        analysis = adv.analyze_evidence(doc, [FP])
        self.assertEqual(analysis["kind"], adv.ANALYSIS_KIND)
        self.assertEqual(analysis["version"], 1)
        self.assertEqual(analysis["attribution"]["commit"], offline.UPSTREAM_COMMIT)
        self.assertTrue(any("не доказательство" in item for item in analysis["limitations"]))
        sections = analysis["sections"]
        self.assertEqual(sections["crypto"]["status"], "unverified")
        self.assertEqual(sections["prompt_cache"]["status"], "observed")
        self.assertEqual(sections["structured_output"]["status"], "valid")
        self.assertEqual(sections["vision"]["status"], "task_completed")
        self.assertEqual(sections["long_context"]["status"], "all_found")
        self.assertEqual(sections["logprobs"]["status"], "valid")

        bad_docs = [
            {**doc, "extra": 1},
            {**doc, "version": 2},
            {**doc, "version": True},
            {**doc, "version": 1.0},
            {**doc, "kind": "wrong"},
            {**doc, "note": "x" * 1001},
            {"version": 1, "kind": adv.EVIDENCE_KIND},
            {"version": 1, "kind": adv.EVIDENCE_KIND, "crypto": "bad"},
            {"version": 1, "kind": adv.EVIDENCE_KIND, "prompt_cache": {"protocol": "chat"}},
            {"version": 1, "kind": adv.EVIDENCE_KIND, "crypto": [crypto_record(), "bad"]},
        ]
        for index, item in enumerate(bad_docs):
            with self.subTest(index=index):
                with self.assertRaises(ValueError):
                    adv.analyze_evidence(item, [FP])
        with self.assertRaises(ValueError):
            adv.analyze_evidence([], [FP])

    def test_load_evidence_and_cli(self):
        with tempfile.TemporaryDirectory() as temp:
            good = Path(temp) / "evidence.json"
            write_json(good, {"version": 1, "kind": adv.EVIDENCE_KIND, "crypto": [crypto_record()]})
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(adv.main(["analyze", str(good),
                                           "--trusted-fingerprint", FP]), 0)
            analysis = json.loads(out.getvalue())
            self.assertEqual(analysis["sections"]["crypto"]["status"], "unverified")
            output = Path(temp) / "analysis.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(adv.main(["analyze", str(good),
                                           "--trusted-fingerprint", FP,
                                           "--output", str(output)]), 0)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["kind"],
                             adv.ANALYSIS_KIND)
            output.write_text("keep", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(adv.main(["analyze", str(good), "--output", str(output)]), 2)
            self.assertEqual(output.read_text(encoding="utf-8"), "keep")
            duplicate = Path(temp) / "dup.json"
            duplicate.write_text('{"version":1,"kind":"x","version":1}', encoding="utf-8")
            with self.assertRaises(ValueError):
                adv.load_evidence(duplicate)
            missing = Path(temp) / "missing.json"
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(adv.main(["analyze", str(missing)]), 2)
            self.assertIn("Ошибка", err.getvalue())
            bad_fp = adv.main(["analyze", str(good), "--trusted-fingerprint", "bad"])
            self.assertEqual(bad_fp, 2)

    def test_document_analysis_sections_and_missing_requested(self):
        rows = [
            cache_row("cold", 0, 27000),
            cache_row("warm", 25000, 27000),
            {"probe": "guard_vision", "kind": "guard_vision", "status": "ok",
             "advanced": {"probe_family": "vision",
                          "vision": adv.analyze_vision_result({
                              "expected": vision_expected(), "status": 200,
                              "text": "VRF-1234 red circle"})}},
            {"probe": "guard_long_context", "kind": "guard_context", "status": "ok",
             "advanced": {"probe_family": "long_context",
                          "long_context": adv.analyze_long_context({
                              "needles": ["A-1", "B-2", "C-3"], "status": 200,
                              "response": "A-1 B-2 C-3"})}},
            {"probe": "guard_logprobs", "kind": "guard_logprobs", "status": "ok",
             "advanced": {"probe_family": "logprobs", "logprobs": VALID_LOGPROBS}},
            {"probe": "tool", "kind": "tool", "status": "ok",
             "guard_details": adv.analyze_tool_calls(
                 [{"id": "c1", "function": {"name": "echo",
                                            "arguments": '{"value":"lime"}'}}],
                 "echo", {"value": "lime"})},
            {"probe": "structured", "kind": "structured", "status": "ok",
             "guard_details": adv.analyze_structured_text(
                 '{"value":"lime"}', {"type": "object", "required": ["value"],
                                      "properties": {"value": {"type": "string",
                                                               "enum": ["lime"]}},
                                      "additionalProperties": False})},
        ]
        doc = document(rows, ["cache", "vision", "long_context", "logprobs"])
        doc["results"]["anthropic"] = {"rows": []}
        analysis = adv.analyze_document(doc)
        chat_sections = analysis["results"]["chat"]
        self.assertEqual(chat_sections["prompt_cache"]["status"], "observed")
        self.assertEqual(chat_sections["vision"]["status"], "task_completed")
        self.assertEqual(chat_sections["long_context"]["status"], "all_found")
        self.assertEqual(chat_sections["logprobs"]["status"], "valid")
        self.assertEqual(chat_sections["tool_calls"]["status"], "valid")
        self.assertEqual(chat_sections["structured_output"]["status"], "valid")
        anthropic_sections = analysis["results"]["anthropic"]
        self.assertEqual(anthropic_sections["logprobs"]["status"], "unsupported")
        self.assertEqual(anthropic_sections["prompt_cache"]["status"], "insufficient")
        self.assertEqual(anthropic_sections["vision"]["status"], "insufficient")
        self.assertEqual(anthropic_sections["long_context"]["status"], "insufficient")
        # Старый отчёт без advanced-данных и без запроса не получает раздел.
        self.assertIsNone(adv.analyze_document(document()))
        # Неполная пара cache cold без warm — insufficient, а не ложный вердикт.
        partial = adv.analyze_document(document([cache_row("cold", 0, 27000)],
                                                ["cache"]))
        self.assertEqual(partial["results"]["chat"]["prompt_cache"]["status"],
                         "insufficient")
        self.assertEqual(partial["results"]["chat"]["prompt_cache"]["reason"],
                         "missing_warm_measurement")
        with self.assertRaises(ValueError):
            adv.analyze_document({"results": "bad"})
        with self.assertRaises(ValueError):
            adv.analyze_document(document(guard_probes=["unknown"]))
        with self.assertRaises(ValueError):
            adv.analyze_document(document(guard_probes="cache"))

    def test_engine_integration_stale_removal_and_evidence(self):
        rows = [
            cache_row("cold", 0, 27000),
            cache_row("warm", 25000, 27000),
            {"probe": "vision", "kind": "guard_vision", "status": "ok",
             **standard_fields(),
             "advanced": {"probe_family": "vision",
                          "vision": adv.analyze_vision_result({
                              "expected": vision_expected(), "status": 200,
                              "text": "VRF-1234 red circle"})}},
        ]
        doc = document(rows, ["cache", "vision"])
        engine.analyze(doc)
        section = doc["guard_check_advanced"]
        self.assertEqual(section["results"]["chat"]["prompt_cache"]["status"], "observed")
        self.assertEqual(section["results"]["chat"]["vision"]["status"], "task_completed")
        self.assertNotIn("long_context", section["results"]["chat"])

        # Повторный анализ без advanced-данных удаляет устаревший раздел.
        clean = document([{"probe": "choice0", "digit": "1", "status": "ok",
                           "input": 2, "latency_s": 1, "ttft_s": None,
                           "tokens_s": None, "model_tag": "m"}])
        engine.analyze(clean)
        self.assertNotIn("guard_check_advanced", clean)
        stale = document()
        stale["guard_check_advanced"] = {"stale": True}
        engine.analyze(stale)
        self.assertNotIn("guard_check_advanced", stale)

        evidence = {"version": 1, "kind": adv.EVIDENCE_KIND, "crypto": [crypto_record()]}
        with_evidence = document()
        engine.analyze(with_evidence, guard_evidence=evidence, trusted_fingerprints={FP})
        crypto = with_evidence["guard_check_advanced"]["evidence"]["sections"]["crypto"]
        self.assertEqual(crypto["status"], "unverified")
        self.assertTrue(crypto["records"][0]["verifier"]["trusted"])
        self.assertIn("offline_evidence_not_authenticated", crypto["records"][0]["reasons"])
        untrusted = document()
        engine.analyze(untrusted, guard_evidence=evidence, trusted_fingerprints=set())
        untrusted_crypto = (untrusted["guard_check_advanced"]["evidence"]["sections"]
                            ["crypto"])
        self.assertEqual(untrusted_crypto["status"], "unverified")
        self.assertIn("trusted_verifier_key_not_matched",
                      untrusted_crypto["records"][0]["reasons"])
        page = report.render(with_evidence)
        self.assertIn("<!doctype html>", page.lower())
        self.assertNotIn("<script", page.lower())
        facts = compare.extract(with_evidence, "fixture.json")
        self.assertEqual(facts["model"], "m")


class AdvancedJobsAndParsingTests(unittest.TestCase):
    def test_build_jobs_opt_in_shapes_and_limits(self):
        c = dict(small_config(), apis=list(wire.APIS))
        self.assertEqual(adv.build_jobs(c), {})
        self.assertEqual(adv.build_jobs(dict(c, guard_probes=[])), {})
        jobs = adv.build_jobs(dict(c, guard_probes=list(adv.ADVANCED_PROBES)))
        self.assertEqual(set(jobs), set(wire.APIS))
        expected_names = {
            "chat": ["guard_cache_cold", "guard_cache_warm", "guard_vision",
                     "guard_logprobs", "guard_long_context"],
            "responses": ["guard_cache_cold", "guard_cache_warm", "guard_vision",
                          "guard_long_context"],
            "anthropic": ["guard_cache_cold", "guard_cache_warm", "guard_vision",
                          "guard_long_context"],
        }
        for api, group in jobs.items():
            self.assertEqual([job[1] for job in group], expected_names[api])
            for job in group:
                self.assertEqual(job[0], api)
                self.assertEqual(len(job), 8)
                self.assertEqual(job[3], {"chat": "/chat/completions",
                                          "responses": "/responses",
                                          "anthropic": "/messages"}[api])
                self.assertIsInstance(job[4], bytes)
                self.assertEqual(job[6], len(job[4]) + 256)
                self.assertGreater(job[6], 0)
                self.assertGreater(job[7], 0)
                self.assertEqual(job[2], {
                    "guard_cache_cold": "guard_cache", "guard_cache_warm": "guard_cache",
                    "guard_vision": "guard_vision", "guard_logprobs": "guard_logprobs",
                    "guard_long_context": "guard_context"}[job[1]])
        chat_jobs = {job[1]: job for job in jobs["chat"]}
        cold_body = json.loads(chat_jobs["guard_cache_cold"][4])
        warm_body = json.loads(chat_jobs["guard_cache_warm"][4])
        self.assertEqual(cold_body["messages"][0]["content"],
                         warm_body["messages"][0]["content"])
        self.assertNotEqual(cold_body["messages"][1]["content"],
                            warm_body["messages"][1]["content"])
        self.assertEqual(chat_jobs["guard_cache_cold"][5]["nonce"],
                         chat_jobs["guard_cache_warm"][5]["nonce"])
        self.assertEqual((chat_jobs["guard_cache_cold"][7],
                          chat_jobs["guard_vision"][7],
                          chat_jobs["guard_logprobs"][7],
                          chat_jobs["guard_long_context"][7]), (32, 128, 8, 256))
        anthropic_cache = json.loads(
            next(job[4] for job in jobs["anthropic"] if job[1] == "guard_cache_cold"))
        self.assertEqual(anthropic_cache["messages"][0]["content"][0]["cache_control"],
                         {"type": "ephemeral"})
        responses_cache = json.loads(
            next(job[4] for job in jobs["responses"] if job[1] == "guard_cache_warm"))
        self.assertEqual(responses_cache["input"][0]["role"], "system")
        vision_body = json.loads(chat_jobs["guard_vision"][4])
        data_url = vision_body["messages"][0]["content"][0]["image_url"]["url"]
        self.assertTrue(data_url.startswith("data:image/png;base64,"))
        png = base64.b64decode(data_url.split(",", 1)[1])
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        expected_vision = chat_jobs["guard_vision"][5]
        self.assertRegex(expected_vision["code"], r"^VRF-[0-9]{4}$")
        context_body = json.loads(chat_jobs["guard_long_context"][4])
        needles = chat_jobs["guard_long_context"][5]["needles"]
        for needle in needles:
            self.assertIn(needle, context_body["messages"][0]["content"])
        logprobs_body = json.loads(chat_jobs["guard_logprobs"][4])
        self.assertTrue(logprobs_body["logprobs"])
        self.assertEqual(logprobs_body["top_logprobs"], 5)
        limited = adv.build_jobs(dict(c, apis=["chat"], guard_probes=["vision"],
                                      context_words=[]))
        self.assertEqual(list(limited), ["chat"])

    def test_parse_advanced_cache_vision_context_logprobs(self):
        cache_chat = chat("Almanac")
        cache_chat["usage"] = {"prompt_tokens": 27000, "completion_tokens": 4,
                               "prompt_tokens_details": {"cached_tokens": 0}}
        parsed = adv.parse_advanced("chat", "guard_cache", lines(cache_chat))
        self.assertEqual(parsed["guard_advanced"]["cache_usage"]["read"], 0)
        self.assertEqual(parsed["guard_advanced"]["cache_usage"]["input_total"], 27000)
        self.assertEqual(parsed["input"], 27000)
        cache_responses = responses("Almanac")
        cache_responses["usage"] = {"input_tokens": 27000, "output_tokens": 4,
                                    "input_tokens_details": {"cached_tokens": 100}}
        parsed = adv.parse_advanced("responses", "guard_cache", lines(cache_responses))
        self.assertEqual(parsed["guard_advanced"]["cache_usage"]["read"], 100)
        cache_anthropic = anthropic("Almanac")
        cache_anthropic["usage"] = {"input_tokens": 3000, "output_tokens": 4,
                                    "cache_creation_input_tokens": 500,
                                    "cache_read_input_tokens": 2000}
        parsed = adv.parse_advanced("anthropic", "guard_cache", lines(cache_anthropic))
        self.assertEqual(parsed["guard_advanced"]["cache_usage"],
                         {"read": 2000, "write": 500, "input_total": 5500,
                          "cache_fields_present": True})

        vision = adv.parse_advanced("chat", "guard_vision",
                                    lines(chat("VRF-1234 red circle")))
        self.assertEqual(vision["guard_advanced"], {"probe_family": "vision"})
        self.assertTrue(vision["evidence"])
        self.assertFalse(adv.parse_advanced("chat", "guard_vision",
                                            lines(chat("")))["evidence"])

        context = adv.parse_advanced("anthropic", "guard_context",
                                     lines(anthropic("ALPHA-1, BETA-2, GAMMA-3")))
        self.assertEqual(context["guard_advanced"], {"probe_family": "long_context"})
        self.assertTrue(context["evidence"])

        lp = chat(" Paris")
        lp["choices"][0]["logprobs"] = VALID_LOGPROBS
        parsed = adv.parse_advanced("chat", "guard_logprobs", lines(lp))
        self.assertEqual(parsed["guard_advanced"]["logprobs"]["status"], "valid")
        self.assertTrue(parsed["evidence"])
        missing = adv.parse_advanced("chat", "guard_logprobs", lines(chat(" Paris")))
        self.assertEqual(missing["guard_advanced"]["logprobs"]["status"], "insufficient")
        self.assertFalse(missing["evidence"])
        bad = chat(" Paris")
        bad["choices"][0]["logprobs"] = {"content": [{"token": "a", "logprob": 5}]}
        parsed = adv.parse_advanced("chat", "guard_logprobs", lines(bad))
        self.assertEqual(parsed["guard_advanced"]["logprobs"]["status"], "invalid")
        self.assertFalse(parsed["evidence"])

        with self.assertRaises(ValueError):
            adv.parse_advanced("responses", "guard_logprobs", lines(responses("x")))
        with self.assertRaises(ValueError):
            adv.parse_advanced("chat", "unknown", lines(chat()))
        with self.assertRaises(ValueError):
            adv.parse_advanced("chat", "guard_cache", [b"not json"])
        with self.assertRaises(ValueError):
            adv.parse_advanced("chat", "guard_vision", lines({"error": "secret"}))

    def test_observation_and_error_observation(self):
        base = {"text": "ok", "first": None, "output": 3, "input": 7, "model": "m",
                "evidence": True}
        cache_result = dict(base, text="Almanac", guard_advanced={
            "probe_family": "cache",
            "cache_usage": {"read": 0, "write": None, "input_total": 27000,
                            "cache_fields_present": True}})
        row = adv.observation("guard_cache_cold", cache_result,
                              {"phase": "cold"}, 10.0, 10.5)
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["advanced"]["phase"], "cold")
        self.assertEqual(row["advanced"]["cache_usage"]["input_total"], 27000)
        self.assertEqual(row["latency_s"], 0.5)
        self.assertIsNone(row["ttft_s"])
        self.assertIsNone(row["digit"])
        self.assertEqual(row["model_tag"], hashlib.sha256(b"m").hexdigest()[:16])
        vision_result = dict(base, guard_advanced={"probe_family": "vision"})
        full = adv.observation("guard_vision", dict(vision_result, text="VRF-1234 red circle"),
                               vision_expected(), 10.0, 10.5)
        self.assertEqual(full["advanced"]["vision"]["status"], "task_completed")
        self.assertTrue(full["evidence"])
        partial = adv.observation("guard_vision", dict(vision_result, text="1234"),
                                  vision_expected(), 10.0, 10.5)
        self.assertEqual(partial["advanced"]["vision"]["status"], "partial")
        self.assertTrue(partial["evidence"])
        bare = adv.observation("guard_vision", dict(vision_result, text="unknown"),
                               vision_expected(), 10.0, 10.5)
        self.assertEqual(bare["advanced"]["vision"]["status"], "not_recognized")
        self.assertFalse(bare["evidence"])
        with self.assertRaises(ValueError):
            adv.observation("guard_vision", vision_result, None, 10.0, 10.5)
        ctx_result = dict(base, text="A-1 B-2", guard_advanced={"probe_family": "long_context"})
        ctx = adv.observation("guard_long_context", ctx_result,
                              {"needles": ["A-1", "B-2", "C-3"]}, 10.0, 10.5)
        self.assertEqual(ctx["advanced"]["long_context"]["status"], "partial")
        self.assertEqual(ctx["advanced"]["long_context"]["hits"], 2)
        self.assertFalse(ctx["evidence"])
        lp_result = dict(base, guard_advanced={
            "probe_family": "logprobs",
            "logprobs": adv.validate_logprobs(VALID_LOGPROBS)})
        lp = adv.observation("guard_logprobs", lp_result, None, 10.0, 10.5)
        self.assertTrue(lp["evidence"])
        self.assertEqual(lp["advanced"]["logprobs"]["status"], "valid")
        with self.assertRaises(ValueError):
            adv.observation("guard_long_context", ctx_result, None, 10.0, 10.5)

        unsupported = adv.error_observation("guard_vision", vision_expected(),
                                            "HTTP 400", "unsupported")
        self.assertEqual(unsupported["status"], "HTTP 400")
        self.assertEqual(unsupported["error_category"], "unsupported")
        self.assertEqual(unsupported["advanced"]["vision"]["status"], "unsupported")
        cache_error = adv.error_observation("guard_cache", {"phase": "warm"},
                                            "HTTP 429", "rate_limit")
        self.assertEqual(cache_error["advanced"]["phase"], "warm")
        self.assertIsNone(cache_error["advanced"]["cache_usage"])
        ctx_error = adv.error_observation("guard_context",
                                          {"needles": ["A-1", "B-2", "C-3"]},
                                          "timeout", "timeout")
        self.assertEqual(ctx_error["advanced"]["long_context"]["status"], "insufficient")
        lp_error = adv.error_observation("guard_logprobs", None, "HTTP 422", "unsupported")
        self.assertEqual(lp_error["advanced"]["logprobs"]["status"], "unsupported")
        malformed = adv.error_observation("guard_vision", {"bad": 1}, "HTTP 400", "other")
        self.assertNotIn("vision", malformed["advanced"])

    def test_error_category_from_body(self):
        cases = [
            (b'{"error": "Too Many Requests"}', "rate_limit"),
            (b'HTTP 429', "rate_limit"),
            (b'{"error": {"message": "image input is not supported"}}', "unsupported"),
            (b'{"error": {"message": "\xd0\xb8\xd0\xb7\xd0\xbe\xd0\xb1\xd1\x80\xd0\xb0\xd0\xb6\xd0\xb5\xd0\xbd\xd0\xb8\xd1\x8f \xd0\xbd\xd0\xb5 \xd0\xbf\xd0\xbe\xd0\xb4\xd0\xb4\xd0\xb5\xd1\x80\xd0\xb6\xd0\xb8\xd0\xb2\xd0\xb0\xd1\x8e\xd1\x82\xd1\x81\xd1\x8f"}}', "unsupported"),
            (b'{"error": "usage policy violation"}', "safety"),
            (b'{"error": "internal"}', "other"),
        ]
        for body, category in cases:
            with self.subTest(category=category):
                self.assertEqual(adv.error_category_from_body(body, "guard_vision"), category)
        self.assertEqual(adv.error_category_from_body("text", "guard_vision"), "other")
        self.assertEqual(adv.error_category_from_body(b"x" * 70000, "guard_vision"), "other")


class StingerIntegrationTests(unittest.TestCase):
    def test_plan_includes_guard_probes_and_signature_binds_challenges(self):
        c = dict(small_config(), guard_probes=["cache", "vision"])
        jobs = s.plan(c, "quick")
        names = [job[1] for job in jobs]
        self.assertEqual(names[:4], ["choice0", "choice1", "choice2", "math"])
        self.assertEqual(names[4:], ["guard_cache_cold", "guard_cache_warm", "guard_vision"])
        self.assertEqual(len(jobs), 7)
        default = s.plan(small_config(), "quick")
        self.assertEqual(len(default), 4)
        for url in ("https://a@b", "http://host"):
            with self.assertRaises(ValueError):
                s.validate(dict(small_config(), base=url))
        for bad in ("cache", ["cache", "cache"], ["bogus"], [1], "x"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    s.validate(dict(small_config(), guard_probes=bad))
        all_c = dict(small_config(), apis=["chat"], guard_probes=list(adv.ADVANCED_PROBES))
        first = adv.build_jobs(all_c)["chat"]
        second = adv.build_jobs(all_c)["chat"]
        self.assertNotEqual(first[0][4], second[0][4])  # nonce меняется
        self.assertNotEqual(first[0][5]["nonce"], second[0][5]["nonce"])
        # Случайные challenge не должны совпадать по подписи resume.
        self.assertNotEqual(scheduler._signature(all_c, first),
                            scheduler._signature(all_c, second))
        self.assertEqual(scheduler._signature(all_c, first),
                         scheduler._signature(all_c, list(first)))
        changed = [tuple(list(job[:7]) + [job[7] + 1]) for job in first]
        self.assertNotEqual(scheduler._signature(all_c, first),
                            scheduler._signature(all_c, changed))
        plan = scheduler.plan(dict(small_config(), tpm=1000000), first)
        self.assertEqual(plan["requests"], len(first))
        with self.assertRaises(ValueError):
            scheduler.plan(dict(small_config(), tpm=10), first)
        parsed = s.parse_guard_probes("vision, cache")
        self.assertEqual(parsed, ["cache", "vision"])
        for bad in ("", "bogus", "cache,cache", "cache,"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    s.parse_guard_probes(bad)

    def test_guard_resume_rejects_new_challenge_and_keeps_order_without_rebilling(self):
        c = dict(small_config(), guard_probes=["cache", "vision"])
        first = adv.build_jobs(c)["chat"]
        second = adv.build_jobs(c)["chat"]
        self.assertEqual([job[1] for job in first[:2]],
                         ["guard_cache_cold", "guard_cache_warm"])
        self.assertNotEqual(scheduler._signature(c, first),
                            scheduler._signature(c, second))
        dispatched = []

        def request(cfg, job, key):
            dispatched.append(job[1])
            if len(dispatched) == 2:
                raise KeyboardInterrupt
            return {"status": "ok", "input": 100, "output": 10}

        estimate = sum(s.charge(c, job[6], job[7]) for job in first)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "checkpoint.json"
            with self.assertRaises(KeyboardInterrupt):
                asyncio.run(scheduler.execute(c, first, "unused", estimate, request,
                                              s.charge, checkpoint=path))
            saved = path.read_text(encoding="utf-8")
            with self.assertRaises(ValueError):
                asyncio.run(scheduler.execute(c, second, "unused", estimate, request,
                                              s.charge, checkpoint=path, resume=True))
            self.assertEqual(dispatched, ["guard_cache_cold", "guard_cache_warm"])
            self.assertEqual(path.read_text(encoding="utf-8"), saved)
            rows, _, _, _ = asyncio.run(scheduler.execute(
                c, first, "unused", estimate, request, s.charge,
                checkpoint=path, resume=True))
            self.assertEqual(dispatched, ["guard_cache_cold", "guard_cache_warm",
                                          "guard_vision"])
            self.assertEqual([row["probe"] for row in rows["chat"]],
                             ["guard_cache_cold", "guard_cache_warm", "guard_vision"])
            self.assertEqual(len(rows["chat"]), 3)

    @patch("http.client.HTTPSConnection")
    def test_request_advanced_success_error_and_malformed(self, client):
        c = small_config()
        jobs = adv.build_jobs(dict(c, guard_probes=["vision"]))["chat"]
        job = jobs[0]

        def set_response(status, data):
            response = io.BytesIO(data)
            response.status = status
            client.return_value.getresponse.return_value = response

        set_response(400, b'{"error":{"message":"image input is not supported"}}')
        row = s.request(c, job, "key")
        self.assertEqual(row["status"], "HTTP 400")
        self.assertEqual(row["error_category"], "unsupported")
        self.assertEqual(row["advanced"]["vision"]["status"], "unsupported")
        self.assertEqual(client.return_value.request.call_count, 1)

        set_response(200, b"not json SECRET-ADV")
        row = s.request(c, job, "key")
        self.assertEqual(row["status"], "invalid_response")
        self.assertEqual(row["error_category"], "invalid_response")
        self.assertEqual(row["error_code"], "parse_error")
        self.assertEqual(row["error_detail"], {"stage": "json"})
        self.assertNotIn("SECRET", json.dumps(row, ensure_ascii=False))

        set_response(200, json.dumps({"error": {"type": "server_error",
                                                 "message": "SECRET-ADV"}}).encode())
        row = s.request(c, job, "key")
        self.assertEqual(row["status"], "invalid_response")
        self.assertEqual(row["error_code"], "api_error")
        self.assertEqual(row["error_detail"], {"error_type": "server_error"})
        self.assertNotIn("SECRET", json.dumps(row, ensure_ascii=False))

        set_response(200, json.dumps(chat("SECRET", "length")).encode())
        row = s.request(c, job, "key")
        self.assertEqual(row["error_code"], "length_limit")
        self.assertEqual(row["error_detail"], {"finish_reason": "length"})
        self.assertNotIn("SECRET", json.dumps(row, ensure_ascii=False))

        answer = job[5]
        reply = chat(f"{answer['code']} {answer['color']} {answer['shape']}")
        set_response(200, json.dumps(reply).encode())
        row = s.request(c, job, "key")
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["advanced"]["vision"]["status"], "task_completed")
        self.assertTrue(row["evidence"])
        self.assertFalse(row["alias"])
        self.assertIn("ttft_s", row)

    def test_advanced_response_codes_and_error_fields_are_safe(self):
        with self.assertRaises(wire.ResponseError) as caught:
            adv.parse_advanced("chat", "guard_vision",
                               lines({"error": {"type": "rate_limit_error",
                                                "message": "SECRET-ADV"}}))
        self.assertEqual(caught.exception.code, "api_error")
        self.assertEqual(caught.exception.detail, {"error_type": "rate_limit_error"})
        self.assertEqual(str(caught.exception), wire.GENERIC_ERROR)
        self.assertNotIn("SECRET", repr(caught.exception.detail))

        with self.assertRaises(wire.ResponseError) as caught:
            adv.parse_advanced("chat", "guard_vision", [b"not json SECRET-ADV"])
        self.assertEqual(caught.exception.code, "parse_error")
        self.assertEqual(caught.exception.detail, {"stage": "json"})

        with self.assertRaises(wire.ResponseError) as caught:
            adv.parse_advanced("chat", "guard_vision", lines(chat("SECRET", "length")))
        self.assertEqual(caught.exception.code, "length_limit")

        reply = chat("", "stop")
        reply["choices"][0]["message"]["reasoning_content"] = "SECRET-REASONING"
        result = adv.parse_advanced("chat", "guard_vision", lines(reply))
        self.assertEqual(result["response_code"], "reasoning_only")
        self.assertNotIn("SECRET-REASONING", json.dumps(result, ensure_ascii=False))
        row = adv.observation("guard_vision", result, vision_expected(), 1.0, 2.0)
        self.assertEqual(row["response_code"], "reasoning_only")
        self.assertIsNone(row["tokens_s"])
        self.assertNotIn("SECRET-REASONING", json.dumps(row, ensure_ascii=False))

        result = adv.parse_advanced("chat", "guard_vision", lines(chat("", "stop")))
        self.assertEqual(result["response_code"], "empty_content")

        row = adv.error_observation("guard_vision", vision_expected(), "transport_error",
                                    "transport_error", error_code="transport_error",
                                    error_reason="connection_refused")
        self.assertEqual(row["status"], "transport_error")
        self.assertEqual(row["error_code"], "transport_error")
        self.assertEqual(row["error_reason"], "connection_refused")
        row = adv.error_observation("guard_cache", {"phase": "cold"}, "invalid_response",
                                    "invalid_response", error_code="length_limit",
                                    error_detail={"finish_reason": "length"})
        self.assertEqual(row["error_code"], "length_limit")
        self.assertEqual(row["error_detail"], {"finish_reason": "length"})
        leaky = adv.error_observation(
            "guard_cache", {"phase": "cold"}, "invalid_response", "invalid_response",
            error_code="bad code!", error_reason="https://secret.example/key",
            error_detail={"finish_reason": "length", "secret_key": "sk-123",
                          "field": "SECRET VALUE"})
        self.assertNotIn("error_code", leaky)
        self.assertNotIn("error_reason", leaky)
        self.assertEqual(leaky["error_detail"], {"finish_reason": "length"})
        self.assertNotIn("SECRET", json.dumps(leaky, ensure_ascii=False))
        self.assertNotIn("sk-123", json.dumps(leaky, ensure_ascii=False))

    def test_guard_probes_share_validated_transport_and_never_send_key_over_http(self):
        local = dict(small_config(), base="http://192.168.1.10:1234/v1",
                     guard_probes=["vision"], input_usd_m="0", output_usd_m="0")
        job = adv.build_jobs(local)["chat"][0]
        with patch("http.client.HTTPConnection") as http_client, \
                patch("http.client.HTTPSConnection") as https_client:
            response = io.BytesIO(b"{}")
            response.status = 400
            http_client.return_value.getresponse.return_value.__enter__.return_value = response
            row = s.request(local, job, "cloud-secret")
            self.assertEqual(row["status"], "HTTP 400")
            http_client.assert_called_once()
            https_client.assert_not_called()
            headers = http_client.return_value.request.call_args.args[3]
            self.assertNotIn("Authorization", headers)
            self.assertNotIn("x-api-key", headers)
            self.assertNotIn("cloud-secret", json.dumps(headers))
        forbidden = dict(local, base="http://example.com/v1")
        with patch("http.client.HTTPConnection") as http_client, \
                patch("http.client.HTTPSConnection") as https_client:
            with self.assertRaises(ValueError):
                s.request(forbidden, job, "cloud-secret")
            http_client.assert_not_called()
            https_client.assert_not_called()

    @patch("http.client.HTTPSConnection")
    def test_request_existing_tool_and_structured_get_guard_details(self, client):
        c = small_config()
        jobs = s.plan(dict(c, apis=["chat"]), "deep")
        tool_job = next(job for job in jobs if job[1] == "tool")
        structured_job = next(job for job in jobs if job[1] == "structured")

        def set_response(data):
            response = io.BytesIO(data)
            response.status = 200
            client.return_value.getresponse.return_value = response

        tool_reply = chat(None, "tool_calls")
        tool_reply["choices"][0]["message"]["content"] = None
        tool_reply["choices"][0]["message"]["tool_calls"] = [
            {"id": "call_1", "type": "function",
             "function": {"name": "echo", "arguments": '{"value":"lime"}'}}]
        set_response(json.dumps(tool_reply).encode())
        row = s.request(c, tool_job, "key")
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["guard_details"]["kind"], "tool_calls")
        self.assertEqual(row["guard_details"]["status"], "valid")
        self.assertTrue(row["evidence"])

        bad_tool = chat(None, "tool_calls")
        bad_tool["choices"][0]["message"]["content"] = None
        bad_tool["choices"][0]["message"]["tool_calls"] = [
            {"id": "call_1", "type": "function",
             "function": {"name": "echo", "arguments": '{"value":"lime","value":"x"}'}}]
        set_response(json.dumps(bad_tool).encode())
        row = s.request(c, tool_job, "key")
        self.assertEqual(row["guard_details"]["status"], "invalid")
        self.assertIn("duplicate_argument_field",
                      [item["code"] for item in row["guard_details"]["errors"]])

        set_response(json.dumps(chat('{"value":"lime"}')).encode())
        row = s.request(c, structured_job, "key")
        self.assertEqual(row["guard_details"]["status"], "valid")
        self.assertTrue(row["evidence"])
        set_response(json.dumps(chat('{"value":"x"}')).encode())
        row = s.request(c, structured_job, "key")
        self.assertEqual(row["guard_details"]["status"], "invalid")
        self.assertFalse(row["evidence"])
        self.assertEqual(client.return_value.request.call_count, 4)

    @patch("http.client.HTTPSConnection")
    def test_mock_run_with_all_guard_probes_adds_section(self, client):
        c = dict(small_config(), guard_probes=list(adv.ADVANCED_PROBES), budget_usd="1",
                 input_usd_m="0.1", output_usd_m="1")
        all_jobs = s.plan(c, "quick")
        jobs = [job for job in all_jobs if job[1].startswith("guard_")]
        self.assertEqual(len(jobs), 5)
        by_raw = {job[4]: job for job in jobs}

        def answer(method, path, raw, headers):
            self.assertEqual(headers["Authorization"], "Bearer key")
            job = by_raw[raw]
            name, expected = job[1], job[5]
            if name.startswith("guard_cache"):
                obj = chat("Almanac")
                obj["usage"] = {"prompt_tokens": 27000, "completion_tokens": 4,
                                "prompt_tokens_details": {
                                    "cached_tokens": 0 if expected["phase"] == "cold" else 25000}}
            elif name == "guard_vision":
                obj = chat(f"{expected['code']} {expected['color']} {expected['shape']}")
            elif name == "guard_long_context":
                obj = chat(", ".join(expected["needles"]))
            else:
                obj = chat(" Paris")
                obj["choices"][0]["logprobs"] = VALID_LOGPROBS
            data = json.dumps(obj).encode()
            response = io.BytesIO(data)
            response.status = 200
            client.return_value.getresponse.return_value = response

        client.return_value.request.side_effect = answer
        estimate = sum(s.charge(c, job[6], job[7]) for job in jobs)
        with contextlib.redirect_stdout(io.StringIO()):
            doc = asyncio.run(s.run(c, jobs, "key", estimate, [], "quick"))
        self.assertIsNone(doc["stop"])
        self.assertEqual(doc["planned"], 5)
        self.assertEqual(doc["guard_probes"], list(adv.ADVANCED_PROBES))
        section = doc["guard_check_advanced"]
        chat_sections = section["results"]["chat"]
        self.assertEqual(chat_sections["prompt_cache"]["status"], "observed")
        self.assertEqual(chat_sections["vision"]["status"], "task_completed")
        self.assertEqual(chat_sections["long_context"]["status"], "all_found")
        self.assertEqual(chat_sections["logprobs"]["status"], "valid")
        self.assertTrue(chat_sections["prompt_cache"]["diagnostic_only"])
        self.assertEqual(doc["results"]["chat"]["features"]["guard_vision"]["supported"], 1)
        page = report.render(doc)
        self.assertNotIn("<script", page.lower())

    def test_cli_guard_probes_budget_and_incompatible_options(self):
        c = dict(small_config(), input_usd_m="1000", output_usd_m="10", budget_usd="0.001",
                 base="https://replace.invalid/v1")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.json"
            write_json(path, c)
            with patch("stinger.request") as request, \
                    patch("sys.argv", ["stinger", str(path),
                                       "--guard-probes", "vision,cache"]), \
                    contextlib.redirect_stdout(io.StringIO()) as log:
                with self.assertRaises(SystemExit) as stopped:
                    s.main()
            request.assert_not_called()
            text = log.getvalue()
            self.assertIn("requests 7", text)  # 4 базовых + cache cold/warm + vision
            self.assertIn("Бюджет превышен", str(stopped.exception))
            plan_line = text.splitlines()[0]
            plan = json.loads(plan_line)
            self.assertEqual(plan["requests"], 7)
            # Оценка включает opt-in пробы: cache-префикс ~26.5k символов на вызов.
            self.assertGreater(plan["input_tokens"], 2 * 26000)

            with patch("sys.argv", ["stinger", str(path), "--guard-probes", "bogus"]), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    s.main()
            evidence = Path(temp) / "evidence.json"
            write_json(evidence, {"version": 1, "kind": adv.EVIDENCE_KIND,
                                  "crypto": [crypto_record()]})
            cases = [
                ["--mode", "offline", "--guard-probes", "vision"],
                ["--mode", "offline", "--guard-probes", "vision", "--execute"],
                ["--mode", "offline", "--bill", "0.01", "--guard-probes", "vision"],
                ["--mode", "offline", "--bill", "0.01", "--guard-evidence", str(evidence)],
                ["--mode", "offline", "--bill", "0.01", "--trusted-fingerprint", FP],
                ["--mode", "offline", "--trusted-fingerprint", FP],
            ]
            for extra in cases:
                with self.subTest(args=extra):
                    with patch("sys.argv", ["stinger", str(path), *extra]), \
                            contextlib.redirect_stdout(io.StringIO()), \
                            contextlib.redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            s.main()

    def test_cli_offline_guard_evidence_and_trusted_fingerprint(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.chdir(temp):
            write_json("report.json", document())
            evidence = Path("evidence.json")
            write_json(evidence, {"version": 1, "kind": adv.EVIDENCE_KIND,
                                  "crypto": [crypto_record()]})
            with patch("stinger.request") as request, \
                    patch("sys.argv", ["stinger", "report.json", "--mode", "offline",
                                       "--guard-evidence", str(evidence),
                                       "--trusted-fingerprint", FP]), \
                    contextlib.redirect_stdout(io.StringIO()):
                s.main()
            request.assert_not_called()
            output = next(Path("reports").glob("*/report.json"))
            doc = json.loads(output.read_text(encoding="utf-8"))
            crypto = doc["guard_check_advanced"]["evidence"]["sections"]["crypto"]
            self.assertEqual(crypto["status"], "unverified")
            html = output.with_suffix(".html").read_text(encoding="utf-8")
            self.assertIn("Stinger", html)
            self.assertNotIn("<script", html)
            # Без доказательств старый отчёт не получает новый раздел.
            with patch("stinger.request"), \
                    patch("sys.argv", ["stinger", "report.json", "--mode", "offline"]), \
                    contextlib.redirect_stdout(io.StringIO()):
                s.main()
            outputs = list(Path("reports").glob("*/report.json"))
            second = next(item for item in outputs if item != output)
            self.assertNotIn("guard_check_advanced",
                             json.loads(second.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
