"""Независимые офлайн-тесты интеграции механизмов Guard Check (Stage 4.4A)."""
import contextlib
import hashlib
import io
import json
import math
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import compare
import engine
import guard_check_offline as g
import probes
import report
import stinger
from test_wire import chat, events

PROBES = list(g.TOKENIZER_PROBES)
VEC_A = {probe: float(10 + index) for index, probe in enumerate(PROBES)}
VEC_B = {probe: float(20 + index * 2) for index, probe in enumerate(PROBES)}


def raw_baselines(tokenizers=None, models=None):
    doc = {
        "schema_version": 1,
        "calibrated_at_utc": "2026-12-12T22:27:28Z",
        "tokenizers": tokenizers if tokenizers is not None else {"tok_a": VEC_A, "tok_b": VEC_B},
    }
    if models is not None:
        doc["models"] = models
    return doc


def write_json(path, doc):
    Path(path).write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")


def fixture(model="a", digit="1"):
    rows = [dict(probe=f"choice{i}", digit=digit, input=i + 2, status="ok", latency_s=1,
                 ttft_s=None, tokens_s=None, model_tag="m")
            for i in range(3) for _ in range(5)]
    return dict(provider="fixture", model=model, timestamp="2026-01-01T00:00:00+00:00",
                version=1, results={"chat": dict(rows=rows,
                                                 fingerprint=probes.fingerprint(rows))})


def stream_record(**overrides):
    record = {
        "version": 1,
        "chunks_ms": [0.0, 5.0, 15.0, 30.0, 50.0],
        "text_chars": 100,
        "ttft_ms": 100.0,
        "latency_ms": 200.0,
        "output_tokens": 25,
        "truncated": False,
    }
    record.update(overrides)
    return record


def measurements():
    return {
        "version": 1,
        "kind": g.MEASUREMENTS_KIND,
        "protocol": "chat",
        "tokenizer": {"deltas": VEC_A},
        "usage_parity": {"non_stream_input": 155, "stream_input": 163, "label": "test"},
        "stream": stream_record(),
    }


class ProfileImportTests(unittest.TestCase):
    def test_import_upstream_shape_and_ignore_dubias(self):
        models = {
            "model-a": {"family": "fam", "tokenizer_family": "tok_a",
                        "dubias": {"mean": 1, "top_15": [[1, 2]]}},
            "model-b": {"family": "fam", "tokenizer_family": "tok_b"},
        }
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "baselines.json"
            write_json(source, raw_baselines(models=models))
            profile = g.load_profile(source)
            self.assertEqual(profile["kind"], g.PROFILE_KIND)
            self.assertEqual(profile["version"], 1)
            self.assertEqual(profile["tokenizers"], {"tok_a": VEC_A, "tok_b": VEC_B})
            self.assertEqual(profile["model_tokenizers"], {"model-a": "tok_a", "model-b": "tok_b"})
            origin = profile["origin"]
            self.assertIsNone(origin["declared"]["upstream_commit"])
            self.assertIsNone(origin["declared"]["source_repository"])
            self.assertIsNone(origin["declared"]["license"])
            self.assertEqual(origin["declared"]["calibrated_at_utc"],
                             "2026-12-12T22:27:28Z")
            self.assertEqual(origin["verified"]["source_sha256"],
                             hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertEqual(origin["verified"]["checksum_scope"],
                             "imported_file_content_only")
            self.assertFalse(origin["verified"]["upstream_commit_verified"])
            self.assertFalse(origin["verified"]["origin_verified"])
            self.assertFalse(origin["verified"]["license_verified"])
            self.assertEqual(origin["verified"]["note"], g.VERIFICATION_NOTE)
            self.assertNotIn("top_15", json.dumps(profile))
            self.assertEqual(set(profile["tokenizers"]), {"tok_a", "tok_b"})
            digest = profile["digest"]
            self.assertEqual(len(digest), 64)
            out = Path(temp) / "profile.json"
            written = g.import_profile(source, out)
            self.assertEqual(written["digest"], digest)
            loaded = g.load_profile(out)
            self.assertEqual(loaded, profile)

    def test_raw_profile_origin_claimed_vs_verified_and_legacy_compatibility(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "baselines.json"
            write_json(source, raw_baselines(models={"model-a": {"tokenizer_family": "tok_a"}}))
            profile = g.load_profile(source)
            origin = profile["origin"]
            self.assertEqual(set(origin), {"declared", "verified"})
            self.assertIsNone(origin["declared"]["upstream_commit"])
            self.assertIsNone(origin["declared"]["source_repository"])
            self.assertIsNone(origin["declared"]["license"])
            self.assertIn("не проверены", origin["declared"]["note"])
            verified = origin["verified"]
            self.assertEqual(verified["checksum_scope"], "imported_file_content_only")
            self.assertTrue(all(verified[key] is False for key in (
                "upstream_commit_verified", "origin_verified", "license_verified")))
            self.assertIn("только содержимое", verified["note"])
            self.assertEqual(verified["source_sha256"],
                             hashlib.sha256(source.read_bytes()).hexdigest())
            # Старый профиль Stage 4.4A/4.4A.1 с плоским origin должен загружаться,
            # но его поля переносятся как заявленные, а не как проверенные.
            legacy = {
                "kind": g.PROFILE_KIND,
                "version": 1,
                "origin": {
                    "source_repository": g.UPSTREAM_REPO,
                    "source_path": "guard_check/models/baselines.json",
                    "upstream_commit": g.UPSTREAM_COMMIT,
                    "upstream_schema_version": 1,
                    "calibrated_at_utc": "2026-12-12T22:27:28Z",
                    "license": "MIT (код Guard Check; происхождение данных требует отдельной проверки)",
                    "source_sha256": "0" * 64,
                    "note": "legacy",
                },
                "tokenizers": profile["tokenizers"],
                "model_tokenizers": profile["model_tokenizers"],
                "limitations": profile["limitations"],
                "digest": profile["digest"],
            }
            legacy_path = Path(temp) / "legacy.json"
            write_json(legacy_path, legacy)
            loaded = g.load_profile(legacy_path)
            self.assertEqual(loaded["origin"]["declared"]["source_repository"], g.UPSTREAM_REPO)
            self.assertEqual(loaded["origin"]["declared"]["upstream_commit"], g.UPSTREAM_COMMIT)
            self.assertFalse(loaded["origin"]["verified"]["upstream_commit_verified"])
            self.assertFalse(loaded["origin"]["verified"]["origin_verified"])
            self.assertFalse(loaded["origin"]["verified"]["license_verified"])
            self.assertEqual(loaded["origin"]["verified"]["checksum_scope"],
                             "imported_file_content_only")
            self.assertEqual(loaded["origin"]["verified"]["source_sha256"], "0" * 64)
            # Нельзя отметить неподтверждённое происхождение или лицензию как проверенные.
            for flag in ("upstream_commit_verified", "origin_verified", "license_verified"):
                forged = {**profile, "origin": {
                    "declared": dict(origin["declared"]),
                    "verified": {**origin["verified"], flag: True},
                }}
                forged_path = Path(temp) / f"forged_{flag}.json"
                write_json(forged_path, forged)
                with self.assertRaises(ValueError):
                    g.load_profile(forged_path)
            bad_scope = {**profile, "origin": {
                "declared": dict(origin["declared"]),
                "verified": {**origin["verified"], "checksum_scope": "upstream_commit"},
            }}
            bad_scope_path = Path(temp) / "bad_scope.json"
            write_json(bad_scope_path, bad_scope)
            with self.assertRaises(ValueError):
                g.load_profile(bad_scope_path)

    def test_import_refuses_overwrite_and_missing(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "baselines.json"
            write_json(source, raw_baselines())
            out = Path(temp) / "out.json"
            out.write_text("keep", encoding="utf-8")
            with self.assertRaises(ValueError):
                g.import_profile(source, out)
            self.assertEqual(out.read_text(encoding="utf-8"), "keep")
            with self.assertRaises(ValueError):
                g.load_profile(Path(temp) / "missing.json")

    def test_profile_corruption_and_schema_rejection(self):
        with tempfile.TemporaryDirectory() as temp:
            good = Path(temp) / "good.json"
            write_json(good, raw_baselines())
            normalized = g.import_profile(good, Path(temp) / "norm.json")
            for bad_version in (True, 2, 1.0):
                broken_version = {**normalized, "version": bad_version}
                version_path = Path(temp) / "bad_version.json"
                write_json(version_path, broken_version)
                with self.assertRaises(ValueError):
                    g.load_profile(version_path)
            broken = dict(normalized)
            broken["tokenizers"] = {"tok_a": dict(VEC_A, en_prose=VEC_A["en_prose"] + 1),
                                    "tok_b": VEC_B}
            bad = Path(temp) / "broken.json"
            write_json(bad, broken)
            with self.assertRaises(ValueError):
                g.load_profile(bad)
            duplicate = Path(temp) / "dup.json"
            duplicate.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
            with self.assertRaises(ValueError):
                g.load_profile(duplicate)
            nan = Path(temp) / "nan.json"
            nan.write_text('{"schema_version":1,"calibrated_at_utc":"2026-12-12T22:27:28Z",'
                           '"tokenizers":{"tok_a":{"en_prose":NaN}}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                g.load_profile(nan)
            invalid_utf8 = Path(temp) / "bad.json"
            invalid_utf8.write_bytes(b"\xff\xfe")
            with self.assertRaises(ValueError):
                g.load_profile(invalid_utf8)

    def test_profile_validation_cases(self):
        bad_docs = [
            [],
            {**raw_baselines(), "extra": 1},
            {**raw_baselines(), "schema_version": 2},
            {**raw_baselines(), "schema_version": True},
            {**raw_baselines(), "schema_version": 1.0},
            {**raw_baselines(), "calibrated_at_utc": "2026-01-01"},
            raw_baselines(tokenizers={}),
            raw_baselines(tokenizers={"BadName": VEC_A}),
            raw_baselines(tokenizers={"tok_a": {probe: VEC_A[probe] for probe in PROBES[:3]}}),
            raw_baselines(tokenizers={"tok_a": {**VEC_A, "unknown_probe": 1.0}}),
            raw_baselines(tokenizers={"tok_a": {**VEC_A, "en_prose": True}}),
            raw_baselines(tokenizers={"tok_a": {**VEC_A, "en_prose": 0.0}}),
            raw_baselines(tokenizers={"tok_a": {**VEC_A, "en_prose": -1.0}}),
            raw_baselines(tokenizers={"tok_a": {**VEC_A, "en_prose": 1e12}}),
            raw_baselines(models={"model-a": {"tokenizer_family": "missing"}}),
            raw_baselines(models={"../bad": {"tokenizer_family": "tok_a"}}),
            raw_baselines(models={"model-a": "tok_a"}),
            raw_baselines(tokenizers={f"tok{i}": VEC_A for i in range(g.MAX_TOKENIZERS + 1)}),
        ]
        for index, doc in enumerate(bad_docs):
            with self.subTest(index=index):
                with tempfile.TemporaryDirectory() as temp:
                    path = Path(temp) / "p.json"
                    write_json(path, doc)
                    with self.assertRaises(ValueError):
                        g.load_profile(path)

    def test_safe_json_read_nesting_overflow_and_collisions(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "good.json"
            write_json(source, raw_baselines(models={"model-a": {"tokenizer_family": "tok_a"}}))
            sizes = []
            real_open = Path.open

            class Proxy:
                def __init__(self, stream):
                    self.stream = stream

                def read(self, size=-1):
                    sizes.append(size)
                    return self.stream.read(size)

                def __enter__(self):
                    self.stream.__enter__()
                    return self

                def __exit__(self, *args):
                    return self.stream.__exit__(*args)

            def tracking_open(self, *args, **kwargs):
                return Proxy(real_open(self, *args, **kwargs))

            with patch.object(Path, "open", tracking_open), \
                    patch.object(Path, "read_bytes", side_effect=AssertionError("полное чтение")):
                loaded = g.load_profile(source)
            self.assertEqual(loaded["kind"], g.PROFILE_KIND)
            self.assertEqual(sizes, [g.MAX_PROFILE_BYTES + 1])

            small = Path(temp) / "small.json"
            small.write_text('{"a": 1}', encoding="utf-8")
            with self.assertRaises(ValueError):
                g._read_json(small, 4, "Тест")

            deep = Path(temp) / "deep.json"
            deep.write_text("[" * 3000 + "]" * 3000, encoding="utf-8")
            with self.assertRaises(ValueError):
                g.load_profile(deep)

            huge_float = Path(temp) / "huge_float.json"
            huge_float.write_text(
                '{"schema_version":1,"calibrated_at_utc":"2026-12-12T22:27:28Z",'
                '"tokenizers":{"tok_a":{"en_prose":1e1000000}}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                g.load_profile(huge_float)

            huge_int = Path(temp) / "huge_int.json"
            huge_int.write_text(
                '{"schema_version":1,"calibrated_at_utc":"2026-12-12T22:27:28Z",'
                '"tokenizers":{"tok_a":{"en_prose":' + "9" * 5000 + '}}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                g.load_profile(huge_int)

            collisions = [
                raw_baselines(models={
                    "Model-A": {"tokenizer_family": "tok_a"},
                    "model-a": {"tokenizer_family": "tok_b"},
                }),
                raw_baselines(models={
                    "Model-A": {"family": "fam"},
                    "model-a": {"tokenizer_family": "tok_a"},
                }),
            ]
            for index, doc in enumerate(collisions):
                with self.subTest(collision=index):
                    path = Path(temp) / f"collision{index}.json"
                    write_json(path, doc)
                    with self.assertRaisesRegex(ValueError, "casefold"):
                        g.load_profile(path)
            normalized = g.load_profile(source)
            broken = {**normalized, "model_tokenizers": {
                "Model-A": "tok_a", "model-a": "tok_b"}}
            normalized_collision = Path(temp) / "normalized_collision.json"
            write_json(normalized_collision, broken)
            with self.assertRaisesRegex(ValueError, "casefold"):
                g.load_profile(normalized_collision)


class TokenizerTests(unittest.TestCase):
    def normalized_profile(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "p.json"
            write_json(source, raw_baselines())
            return g.load_profile(source)

    def test_extract_input_tokens_and_deltas(self):
        self.assertEqual(g.extract_input_tokens({
            "input_tokens": 7, "cache_creation_input_tokens": 11,
            "cache_read_input_tokens": 13}), 31)
        self.assertEqual(g.extract_input_tokens({"prompt_tokens": 9}), 9)
        for usage in (None, [], {}, {"input_tokens": True}, {"input_tokens": -1},
                      {"input_tokens": 7, "cache_read_input_tokens": "x"}):
            self.assertIsNone(g.extract_input_tokens(usage))
        base = 3000
        probes_doc = {probe: base + round(VEC_A[probe] * 10) for probe in PROBES}
        vector = g.build_tokenizer_vector(base, probes_doc, k=10)
        self.assertEqual(vector, VEC_A)
        for args in ((0, probes_doc, 10), (base, probes_doc, 0), (True, probes_doc, 10),
                     (base, {"en_prose": base}, 10), (base, {"unknown": 1}, 10),
                     (base, {**probes_doc, "en_prose": base - 10}, 10)):
            with self.assertRaises(ValueError):
                g.build_tokenizer_vector(*args)

    def test_match_exact_and_ranking(self):
        ranked = g.match_tokenizer_vector(VEC_A, {"tok_a": VEC_A, "tok_b": VEC_B})
        self.assertEqual(ranked[0]["tokenizer"], "tok_a")
        self.assertEqual(ranked[0]["mean_rel_err"], 0)
        self.assertEqual(ranked[0]["mean_l1"], 0)
        self.assertEqual(ranked[0]["similarity"], 1.0)
        self.assertEqual(ranked[0]["probes_compared"], len(PROBES))
        self.assertEqual(ranked[0]["probes_used"], sorted(PROBES))
        self.assertEqual(ranked[0]["excluded_probes"], [])
        self.assertEqual(ranked[0]["coverage_measured"], 1.0)
        self.assertEqual(ranked[0]["coverage_upstream"], 1.0)
        self.assertEqual(ranked[0]["similarity_kind"],
                         "heuristic_distance_score_not_probability")
        self.assertGreater(ranked[1]["mean_rel_err"], 0)
        analysis = g.analyze_tokenizer(VEC_A, self.normalized_profile(), "tok_a")
        self.assertEqual(analysis["status"], "ok")
        self.assertEqual(analysis["evidence_status"], "uncalibrated")
        self.assertFalse(analysis["evidence_sufficient"])
        self.assertFalse(analysis["calibrated"])
        self.assertEqual(analysis["calibration"]["calibrated"], False)
        self.assertTrue(analysis["ranking_possible"])
        self.assertFalse(analysis["ambiguous"])
        self.assertEqual(analysis["expected_tokenizer_status"], "present_in_comparable_group")
        self.assertEqual(analysis["expected_rank"], 1)
        self.assertEqual(analysis["expected_metrics"], ranked[0])
        self.assertEqual(analysis["expected"], ranked[0])
        self.assertEqual(analysis["best"]["tokenizer"], "tok_a")
        self.assertTrue(analysis["diagnostic_only"])
        self.assertFalse(analysis["absolute_fit"]["calibrated"])
        self.assertIsNone(analysis["absolute_fit"]["verdict"])
        self.assertEqual(analysis["absolute_fit"]["best_similarity"], 1.0)
        self.assertTrue(analysis["evidence_gaps"])
        self.assertTrue(any("не калиброваны" in gap for gap in analysis["evidence_gaps"]))
        self.assertIn("не доказывает", " ".join(analysis["notes"]))
        self.assertIn("не вероятность", " ".join(analysis["notes"]))
        self.assertNotIn("overall_score", json.dumps(analysis))
        self.assertNotIn("suspected", json.dumps(analysis))
        self.assertNotIn("probability", analysis["best"])
        self.assertNotIn("probability", analysis["ranking"][0])
        self.assertNotIn('"matched"', json.dumps(analysis))

    def test_comparable_groups_prevent_incomplete_reference_advantage(self):
        measured = dict(VEC_A)
        full = dict(VEC_A)
        full[PROBES[0]] = VEC_A[PROBES[0]] + 1.0
        partial = {probe: VEC_A[probe] for probe in PROBES[:4]}
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "p.json"
            write_json(source, raw_baselines(tokenizers={"tok_full": full,
                                                         "tok_partial": partial}))
            profile = g.load_profile(source)
        analysis = g.analyze_tokenizer(measured, profile, "tok_full")
        self.assertEqual(analysis["status"], "ok")
        self.assertEqual(analysis["evidence_status"], "uncalibrated")
        self.assertFalse(analysis["evidence_sufficient"])
        self.assertEqual(analysis["best"]["tokenizer"], "tok_full")
        self.assertEqual(analysis["candidates_total"], 2)
        self.assertEqual(analysis["comparable_candidates"], 1)
        self.assertTrue(analysis["single_comparable_candidate"])
        self.assertIsNone(analysis["ambiguous"])
        self.assertEqual(analysis["ambiguity_status"], "not_assessable_single_candidate")
        self.assertEqual(analysis["expected_tokenizer_status"], "present_in_comparable_group")
        self.assertEqual(analysis["expected_rank"], 1)
        self.assertEqual(analysis["expected_metrics"]["tokenizer"], "tok_full")
        self.assertTrue(any("только один кандидат" in gap
                            for gap in analysis["evidence_gaps"]))
        self.assertEqual([row["tokenizer"] for row in analysis["ranking"]], ["tok_full"])
        partial_groups = [group for group in analysis["comparability_groups"]
                          if group["probes_compared"] == 4]
        self.assertEqual(len(partial_groups), 1)
        group = partial_groups[0]
        self.assertEqual(group["candidates_total"], 1)
        self.assertEqual(group["best"]["tokenizer"], "tok_partial")
        self.assertEqual(group["coverage_measured"], 0.25)
        self.assertEqual(group["coverage_upstream"], 0.25)
        self.assertFalse(group["full_coverage_measured"])
        self.assertEqual(len(group["excluded_measured_probes"]), 12)
        self.assertEqual(analysis["coverage"]["compared_probes"], len(PROBES))
        self.assertEqual(analysis["coverage"]["unmeasured_probes"], [])

    def test_single_reference_full_coverage_not_sufficient(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "p.json"
            write_json(source, raw_baselines(tokenizers={"tok_a": VEC_A}))
            profile = g.load_profile(source)
        analysis = g.analyze_tokenizer(VEC_A, profile, "tok_a")
        self.assertEqual(analysis["status"], "ok")
        self.assertEqual(analysis["candidates_total"], 1)
        self.assertEqual(analysis["comparable_candidates"], 1)
        self.assertTrue(analysis["single_comparable_candidate"])
        self.assertTrue(analysis["ranking_possible"])
        self.assertEqual(analysis["coverage"]["coverage_upstream"], 1.0)
        self.assertIsNone(analysis["ambiguous"])
        self.assertEqual(analysis["ambiguity_status"], "not_assessable_single_candidate")
        self.assertEqual(analysis["evidence_status"], "uncalibrated")
        self.assertFalse(analysis["evidence_sufficient"])
        self.assertFalse(analysis["calibrated"])
        self.assertEqual(analysis["expected_tokenizer_status"], "present_in_comparable_group")
        self.assertEqual(analysis["expected_rank"], 1)
        self.assertEqual(analysis["expected_metrics"]["tokenizer"], "tok_a")
        self.assertTrue(any("только один кандидат" in gap
                            for gap in analysis["evidence_gaps"]))
        self.assertIn("не доказывает", " ".join(analysis["notes"]))

    def test_two_strongly_mismatching_references_not_identity_proof(self):
        measured = {probe: 15.0 + 1.5 * index for index, probe in enumerate(PROBES)}
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "p.json"
            write_json(source, raw_baselines(tokenizers={"tok_a": VEC_A, "tok_b": VEC_B}))
            profile = g.load_profile(source)
        analysis = g.analyze_tokenizer(measured, profile)
        self.assertEqual(analysis["status"], "ok")
        self.assertTrue(analysis["ranking_possible"])
        self.assertEqual(analysis["coverage"]["coverage_upstream"], 1.0)
        self.assertEqual(analysis["comparable_candidates"], 2)
        self.assertFalse(analysis["ambiguous"])
        self.assertGreater(analysis["top_two_gap_rel_err"], 0.01)
        self.assertEqual(analysis["evidence_status"], "uncalibrated")
        self.assertFalse(analysis["evidence_sufficient"])
        self.assertFalse(analysis["absolute_fit"]["calibrated"])
        self.assertIsNone(analysis["absolute_fit"]["verdict"])
        self.assertEqual(analysis["absolute_fit"]["best_mean_rel_err"],
                         analysis["best"]["mean_rel_err"])
        self.assertGreater(analysis["best"]["mean_rel_err"], 0.2)
        self.assertLess(analysis["best"]["similarity"], 0.6)
        self.assertTrue(any("не калиброваны" in gap or "не доказывают" in gap
                            for gap in analysis["evidence_gaps"]))

    def test_expected_tokenizer_present_but_loses(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "p.json"
            write_json(source, raw_baselines(tokenizers={"tok_a": VEC_A, "tok_b": VEC_B}))
            profile = g.load_profile(source)
        analysis = g.analyze_tokenizer(VEC_B, profile, "tok_a")
        self.assertEqual(analysis["status"], "ok")
        self.assertEqual(analysis["best"]["tokenizer"], "tok_b")
        self.assertEqual(analysis["expected_tokenizer_status"], "present_in_comparable_group")
        self.assertEqual(analysis["expected_rank"], 2)
        self.assertEqual(analysis["expected_metrics"]["tokenizer"], "tok_a")
        self.assertEqual(analysis["expected_metrics"],
                         analysis["ranking"][1])
        self.assertEqual(analysis["expected_tokenizer"], "tok_a")
        self.assertFalse(analysis["evidence_sufficient"])

    def test_incomparable_groups_same_size_no_arbitrary_winner(self):
        left = {probe: VEC_A[probe] for probe in PROBES[:8]}
        right = {probe: VEC_A[probe] for probe in PROBES[8:]}
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "p.json"
            write_json(source, raw_baselines(tokenizers={"tok_left": left,
                                                         "tok_right": right}))
            profile = g.load_profile(source)
        self.assertEqual(g.match_tokenizer_vector(VEC_A, {"tok_left": left,
                                                          "tok_right": right}), [])
        analysis = g.analyze_tokenizer(VEC_A, profile, "tok_left")
        self.assertEqual(analysis["status"], "insufficient")
        self.assertEqual(analysis["evidence_status"], "insufficient")
        self.assertFalse(analysis["evidence_sufficient"])
        self.assertFalse(analysis["ranking_possible"])
        self.assertFalse(analysis["primary_group_selected"])
        self.assertNotIn("best", analysis)
        self.assertNotIn("ranking", analysis)
        self.assertIsNone(analysis["ambiguous"])
        self.assertEqual(analysis["ambiguity_status"], "not_comparable_groups")
        self.assertEqual(len(analysis["comparability_groups"]), 2)
        self.assertEqual(analysis["coverage"]["top_group_probes"], 8)
        self.assertEqual(analysis["coverage"]["tied_top_groups"], 2)
        self.assertEqual(analysis["expected_tokenizer_status"],
                         "present_in_profile_not_ranked")
        self.assertIsNone(analysis["expected_rank"])
        self.assertIsNone(analysis["expected_metrics"])

    def test_max_token_delta_enforced_consistently(self):
        base = 1000
        too_large = base + int(g.MAX_TOKEN_DELTA) + 1
        with self.assertRaises(ValueError):
            g.build_tokenizer_vector(base, {"en_prose": too_large}, k=1)
        with self.assertRaises(ValueError):
            g.validate_measured_vector({"en_prose": g.MAX_TOKEN_DELTA + 1})
        exact = base + int(g.MAX_TOKEN_DELTA)
        self.assertEqual(
            g.build_tokenizer_vector(base, {"en_prose": exact}, k=1),
            {"en_prose": g.MAX_TOKEN_DELTA})
        self.assertEqual(
            g.validate_measured_vector({"en_prose": g.MAX_TOKEN_DELTA}),
            {"en_prose": g.MAX_TOKEN_DELTA})

    def test_coverage_limits_and_insufficient_comparability(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "p.json"
            write_json(source, raw_baselines(tokenizers={
                "tok_p4": {probe: VEC_A[probe] for probe in PROBES[:4]},
                "tok_p6": {probe: VEC_A[probe] for probe in PROBES[:6]},
            }))
            partial_profile = g.load_profile(source)
        partial_analysis = g.analyze_tokenizer(VEC_A, partial_profile)
        self.assertEqual(partial_analysis["status"], "insufficient")
        self.assertEqual(partial_analysis["evidence_status"], "insufficient")
        self.assertNotIn("best", partial_analysis)
        self.assertEqual(partial_analysis["coverage"]["compared_probes"], 6)
        self.assertEqual(partial_analysis["coverage"]["coverage_measured"], 0.375)
        self.assertEqual(len(partial_analysis["coverage"]["excluded_measured_probes"]), 10)
        self.assertEqual(len(partial_analysis["comparability_groups"]), 2)
        self.assertTrue(all(not item["full_coverage_measured"]
                            for item in partial_analysis["comparability_groups"]))

        limited = g.analyze_tokenizer(
            {probe: VEC_A[probe] for probe in PROBES[:4]}, self.normalized_profile())
        self.assertEqual(limited["status"], "ok")
        self.assertEqual(limited["evidence_status"], "limited")
        self.assertFalse(limited["evidence_sufficient"])
        self.assertEqual(limited["coverage"]["coverage_measured"], 1.0)
        self.assertEqual(limited["coverage"]["coverage_upstream"], 0.25)
        self.assertEqual(len(limited["coverage"]["unmeasured_probes"]), 12)
        self.assertTrue(any("Покрытие" in note for note in limited["notes"]))

    def test_ambiguous_match(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "p.json"
            write_json(source, raw_baselines(tokenizers={"tok_a": VEC_A,
                                                         "tok_copy": VEC_A}))
            profile = g.load_profile(source)
        analysis = g.analyze_tokenizer(VEC_A, profile, "tok_a")
        self.assertEqual(analysis["status"], "ok")
        self.assertTrue(analysis["ambiguous"])
        self.assertEqual(analysis["evidence_status"], "ambiguous")
        self.assertFalse(analysis["evidence_sufficient"])
        self.assertEqual(analysis["top_two_gap_rel_err"], 0.0)
        self.assertIsNotNone(analysis["ambiguity_reason"])
        self.assertEqual(len(analysis["ranking"]), 2)
        self.assertTrue(any("неоднозначно" in note for note in analysis["notes"]))

    def test_drop_single_spike_only_with_12_probes(self):
        measured = dict(VEC_A)
        probe = PROBES[-1]
        measured[probe] = VEC_A[probe] * 3
        self.assertGreater(abs(measured[probe] - VEC_A[probe]), 25.0)
        ranked = g.match_tokenizer_vector(measured, {"tok_a": VEC_A})
        self.assertEqual(ranked[0]["probes_compared"], len(PROBES) - 1)
        self.assertEqual(ranked[0]["mean_rel_err"], 0)
        self.assertEqual(ranked[0]["spike_dropped"], [probe])
        self.assertEqual(ranked[0]["excluded_probes"], [probe])
        subset = {name: VEC_A[name] for name in PROBES[:8]}
        measured_small = dict(subset)
        spike = PROBES[7]
        measured_small[spike] = subset[spike] + 100.0
        ranked_small = g.match_tokenizer_vector(measured_small, {"tok_a": subset})
        self.assertEqual(ranked_small[0]["probes_compared"], 8)
        self.assertEqual(ranked_small[0]["spike_dropped"], None)
        self.assertGreater(ranked_small[0]["mean_rel_err"], 0)

    def test_insufficient_and_invalid(self):
        profile = self.normalized_profile()
        self.assertEqual(g.analyze_tokenizer(VEC_A, None)["status"], "insufficient")
        few = {probe: VEC_A[probe] for probe in PROBES[:3]}
        failed = g.analyze_tokenizer(few, profile)
        self.assertEqual(failed["status"], "insufficient")
        self.assertEqual(failed["evidence_status"], "insufficient")
        self.assertTrue(failed["insufficient_reasons"])
        for bad in ({}, {"unknown": 1.0}, {**VEC_A, "en_prose": 0.0},
                    {**VEC_A, "en_prose": float("inf")}, {**VEC_A, "en_prose": True}):
            with self.assertRaises(ValueError):
                g.match_tokenizer_vector(bad, {"tok_a": VEC_A})


class ParityTests(unittest.TestCase):
    def test_consistent_and_discrepant(self):
        same = g.usage_parity(155, 155)
        self.assertEqual(same["status"], "consistent")
        self.assertEqual((same["abs_diff"], same["diff_ratio"]), (0, 0.0))
        jitter = g.usage_parity(155, 163)
        self.assertEqual(jitter["status"], "consistent")
        self.assertTrue(jitter["within_upstream_tolerance"])
        inflated = g.usage_parity(155, 210)
        self.assertEqual(inflated["status"], "discrepant")
        self.assertFalse(inflated["within_upstream_tolerance"])
        self.assertEqual(inflated["abs_diff"], 55)
        self.assertEqual(inflated["diff_ratio"], round(55 / 210, 4))
        self.assertTrue(inflated["diagnostic_only"])
        self.assertNotIn("score", inflated)

    def test_boundaries_and_invalid(self):
        self.assertEqual(g.usage_parity(100, 115)["status"], "consistent")  # ratio == 0.15
        self.assertEqual(g.usage_parity(50, 40)["status"], "consistent")   # abs <= 12
        self.assertEqual(g.usage_parity(50, 38)["status"], "consistent")   # abs == 12
        self.assertEqual(g.usage_parity(50, 37)["status"], "discrepant")   # abs == 13, ratio > 0.15
        for pair in ((None, 10), (10, None), (0, 10), (10, 0)):
            result = g.usage_parity(*pair)
            self.assertEqual(result["status"], "insufficient")
            self.assertIsNone(result["abs_diff"])
        for pair in ((True, 10), (10.0, 10), ("10", 10), (-1, 10)):
            with self.assertRaises(ValueError):
                g.usage_parity(*pair)


class StreamTests(unittest.TestCase):
    def test_standard_median_even_gaps_and_p95(self):
        result = g.analyze_stream(stream_record())
        self.assertEqual(result["status"], "ok")
        # Интервалы 5, 10, 15, 20 мс: медиана (10 + 15) / 2 = 12.5.
        self.assertEqual(result["median_gap_ms"], 12.5)
        self.assertEqual(result["p95_gap_ms"], 20.0)
        self.assertEqual(result["p95_method"], g.P95_METHOD)
        self.assertEqual(result["median_method"], g.MEDIAN_METHOD)
        self.assertEqual(result["burstiness"], 1.6)
        self.assertEqual(result["stream_span_ms"], 50.0)
        self.assertEqual(result["stream_span_source"], "text_chunks_span")
        self.assertTrue(result["stream_span_reliable"])
        self.assertEqual(result["tokens_per_sec"], 500.0)
        self.assertEqual(result["end_to_end_visible_tokens_per_sec"], 125.0)
        self.assertTrue(result["tokens_per_sec_approximate"])
        self.assertEqual(result["tokens_per_sec_source"],
                         "estimated_visible_text_chars_div_4")
        self.assertEqual(result["estimated_visible_tokens"], 25)
        self.assertEqual(result["output_tokens_reported"], 25)
        self.assertIsNone(result["reported_reasoning_tokens"])
        self.assertIsNone(result["reasoning_chunks_count"])
        self.assertIsNone(result["total_chunks_count"])
        self.assertTrue(result["throughput"]["visible_text"]["approximate"])
        self.assertTrue(result["throughput"]["visible_text"]["is_generation_rate"])
        self.assertFalse(result["throughput"]["visible_text_end_to_end"]["is_generation_rate"])
        self.assertTrue(result["throughput"]["reported_api"]["includes_possible_reasoning"])
        self.assertFalse(result["buffered_suspected"])
        self.assertEqual(result["reported_output_vs_visible_estimate_ratio"], 1.0)
        self.assertFalse(result["reported_output_exceeds_visible_estimate"])
        self.assertIn("не доказывает", result["reported_output_exceeds_visible_estimate_note"])
        self.assertEqual(result["chunk_series_ms"], [0.0, 5.0, 15.0, 30.0, 50.0])
        self.assertTrue(result["diagnostic_only"])
        self.assertNotIn("overall_score", result)
        self.assertNotIn("output_tokens_used", result)
        visible_interval = result["throughput"]["visible_text"]["interval"]
        self.assertEqual(visible_interval["duration_ms"], 50.0)
        self.assertTrue(visible_interval["reliable"])

    def test_identical_timestamps_zero_median_no_burstiness_or_rate(self):
        record = stream_record(chunks_ms=[0.0, 0.0, 0.0, 0.0, 0.0], text_chars=300,
                               output_tokens=75, ttft_ms=100.0, latency_ms=200.0)
        result = g.analyze_stream(record)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["median_gap_ms"], 0.0)
        self.assertEqual(result["p95_gap_ms"], 0.0)
        self.assertIsNone(result["burstiness"])
        self.assertEqual(result["stream_span_ms"], 0.0)
        self.assertFalse(result["stream_span_reliable"])
        self.assertIsNone(result["tokens_per_sec"])
        self.assertIsNone(result["throughput"]["visible_text"]["tokens_per_sec"])
        self.assertFalse(result["throughput"]["visible_text"]["interval"]["reliable"])
        self.assertEqual(result["end_to_end_visible_tokens_per_sec"], 375.0)
        self.assertEqual(result["reported_api_tokens_per_sec"], 375.0)
        self.assertFalse(result["buffered_suspected"])

    def test_tokens_per_sec_uses_real_duration_without_floor(self):
        normal = g.analyze_stream(stream_record(chunks_ms=[0, 40], text_chars=200,
                                                ttft_ms=100, latency_ms=150, output_tokens=50))
        # 50 оценочных видимых токенов / 0.040 с = 1250.0 (без искусственного минимума 50 мс).
        self.assertEqual(normal["stream_span_ms"], 40.0)
        self.assertEqual(normal["tokens_per_sec"], 1250.0)
        self.assertEqual(normal["tokens_per_sec_source"],
                         "estimated_visible_text_chars_div_4")
        self.assertEqual(normal["throughput"]["visible_text"]["interval"]["source"],
                         "text_chunks_span")
        self.assertEqual(normal["throughput"]["visible_text"]["interval"]["duration_ms"], 40.0)
        self.assertTrue(normal["throughput"]["visible_text"]["interval"]["reliable"])
        self.assertEqual(normal["reported_api_tokens_per_sec"], 333.3)
        self.assertEqual(normal["reported_api_tokens_per_sec_source"],
                         "api_output_tokens_over_total_latency")
        self.assertEqual(normal["end_to_end_visible_tokens_per_sec"], 333.3)
        self.assertEqual(normal["throughput"]["reported_api"]["interval"]["source"],
                         "total_request_latency")
        self.assertFalse(normal["reported_output_exceeds_visible_estimate"])

        hidden = g.analyze_stream(stream_record(chunks_ms=[0, 1000], text_chars=40,
                                                output_tokens=100, latency_ms=2000))
        self.assertEqual(hidden["estimated_visible_tokens"], 10)
        self.assertEqual(hidden["tokens_per_sec"], 10.0)
        self.assertEqual(hidden["reported_api_tokens_per_sec"], 50.0)
        self.assertEqual(hidden["output_tokens_reported"], 100)
        self.assertEqual(hidden["reported_output_vs_visible_estimate_ratio"], 10.0)
        self.assertTrue(hidden["reported_output_exceeds_visible_estimate"])
        self.assertIn("не доказывает", hidden["reported_output_exceeds_visible_estimate_note"])

        reasoning = g.analyze_stream(stream_record(chunks_ms=[0, 1000], text_chars=40,
                                                   output_tokens=100, thoughts_tokens=20,
                                                   reasoning_chunks=2, latency_ms=2000))
        self.assertEqual(reasoning["tokens_per_sec"], 10.0)
        self.assertEqual(reasoning["reported_api_tokens_per_sec"], 50.0)
        self.assertEqual(reasoning["estimated_visible_tokens"], 10)
        self.assertEqual(reasoning["output_tokens_reported"], 100)
        self.assertEqual(reasoning["reported_reasoning_tokens"], 20)
        self.assertEqual(reasoning["reasoning_chunks_count"], 2)
        self.assertEqual(reasoning["total_chunks_count"], 4)
        self.assertEqual(reasoning["throughput"]["reported_api"]["tokens"], 100)
        self.assertEqual(reasoning["throughput"]["reasoning"]["tokens"], 20)
        self.assertIsNone(reasoning["throughput"]["reasoning"]["tokens_per_sec"])
        self.assertEqual(reasoning["throughput"]["reasoning"]["interval"], None)

    def test_missing_output_tokens_and_single_chunk_semantics(self):
        missing_output = g.analyze_stream(stream_record(chunks_ms=[0, 1000], text_chars=100,
                                                        output_tokens=None, latency_ms=2000))
        self.assertEqual(missing_output["estimated_visible_tokens"], 25)
        self.assertEqual(missing_output["tokens_per_sec"], 25.0)
        self.assertIsNone(missing_output["output_tokens_reported"])
        self.assertIsNone(missing_output["reported_api_tokens_per_sec"])
        self.assertIsNone(missing_output["reported_output_exceeds_visible_estimate"])
        self.assertIsNone(missing_output["reported_output_vs_visible_estimate_ratio"])
        self.assertIn("невозможно", missing_output["reported_output_exceeds_visible_estimate_note"])

        single = g.analyze_stream(stream_record(chunks_ms=[0], text_chars=40,
                                                ttft_ms=100, latency_ms=500, output_tokens=5))
        # Для одного чанка скорость генерации видимого текста не определяется по общей задержке.
        self.assertIsNone(single["stream_span_ms"])
        self.assertIsNone(single["stream_span_source"])
        self.assertIsNone(single["stream_span_reliable"])
        self.assertIsNone(single["tokens_per_sec"])
        self.assertIsNone(single["throughput"]["visible_text"]["tokens_per_sec"])
        self.assertIsNone(single["throughput"]["visible_text"]["interval"])
        # Отдельная end-to-end метрика по общей задержке помечена как не-generation.
        self.assertEqual(single["end_to_end_visible_tokens_per_sec"], 20.0)
        self.assertEqual(single["end_to_end_visible_tokens_per_sec_source"],
                         "estimated_visible_text_over_total_latency_end_to_end")
        self.assertFalse(single["throughput"]["visible_text_end_to_end"]["is_generation_rate"])
        self.assertEqual(single["throughput"]["reported_api"]["tokens_per_sec"], 10.0)
        self.assertEqual(single["reported_api_tokens_per_sec"], 10.0)
        self.assertIsNone(single["median_gap_ms"])
        self.assertIsNone(single["p95_gap_ms"])
        self.assertIsNone(single["burstiness"])
        single_missing = g.analyze_stream(stream_record(chunks_ms=[0], text_chars=40,
                                                        ttft_ms=100, latency_ms=None,
                                                        output_tokens=5))
        self.assertIsNone(single_missing["tokens_per_sec"])
        self.assertIsNone(single_missing["end_to_end_visible_tokens_per_sec"])
        self.assertIsNone(single_missing["reported_api_tokens_per_sec"])
        self.assertIsNone(single_missing["stream_span_ms"])
        self.assertIsNone(single_missing["stream_span_source"])
        self.assertIsNone(single_missing["median_gap_ms"])
        self.assertIsNone(single_missing["throughput"]["visible_text"]["interval"])

    def test_missing_vs_zero_reasoning_and_total_chunks(self):
        missing = g.analyze_stream(stream_record(chunks_ms=[0, 100], text_chars=40,
                                                 output_tokens=10))
        self.assertIsNone(missing["reported_reasoning_tokens"])
        self.assertIsNone(missing["reasoning_chunks_count"])
        self.assertIsNone(missing["total_chunks_count"])
        self.assertIsNone(missing["throughput"]["reasoning"]["tokens"])
        self.assertIsNone(missing["throughput"]["reasoning"]["chunks"])
        self.assertIn("неизвестны", missing["throughput"]["reasoning"]["reason"])
        zero = g.analyze_stream(stream_record(chunks_ms=[0, 100], text_chars=40,
                                              output_tokens=10, thoughts_tokens=0,
                                              reasoning_chunks=0))
        self.assertEqual(zero["reported_reasoning_tokens"], 0)
        self.assertEqual(zero["reasoning_chunks_count"], 0)
        self.assertEqual(zero["total_chunks_count"], 2)
        known = g.analyze_stream(stream_record(chunks_ms=[0, 100], text_chars=40,
                                               output_tokens=10, thoughts_tokens=7,
                                               reasoning_chunks=3))
        self.assertEqual(known["reported_reasoning_tokens"], 7)
        self.assertEqual(known["reasoning_chunks_count"], 3)
        self.assertEqual(known["total_chunks_count"], 5)
        empty = g.analyze_stream(stream_record(chunks_ms=[], text_chars=0))
        self.assertEqual(empty["status"], "insufficient")
        self.assertIsNone(empty["reasoning_chunks_count"])
        self.assertIsNone(empty["total_chunks_count"])
        self.assertNotIn("None", empty["reason"])

    def test_buffered_heuristic_conditions(self):
        few = g.analyze_stream(stream_record(chunks_ms=[0, 10], text_chars=240))
        self.assertTrue(few["buffered_suspected"])
        self.assertIn("2 чанков", few["buffered_reason"])
        three = g.analyze_stream(stream_record(chunks_ms=[0, 10, 20], text_chars=240))
        self.assertTrue(three["buffered_suspected"])
        four = g.analyze_stream(stream_record(chunks_ms=[0, 10, 20, 30], text_chars=240))
        self.assertFalse(four["buffered_suspected"])
        short = g.analyze_stream(stream_record(chunks_ms=[0, 10], text_chars=239))
        self.assertFalse(short["buffered_suspected"])
        dump = g.analyze_stream(stream_record(chunks_ms=[0, 1, 2, 3, 4], text_chars=300,
                                             ttft_ms=1300, latency_ms=1500))
        self.assertTrue(dump["buffered_suspected"])
        self.assertIn("TTFT", dump["buffered_reason"])
        boundary = g.analyze_stream(stream_record(chunks_ms=[0, 1, 2, 3, 4], text_chars=300,
                                                  ttft_ms=1200, latency_ms=1500))
        self.assertFalse(boundary["buffered_suspected"])
        latency_only = g.analyze_stream(stream_record(chunks_ms=[0, 1, 2, 3, 4], text_chars=300,
                                                      ttft_ms=100, latency_ms=1500))
        self.assertFalse(latency_only["buffered_suspected"])
        no_ttft = g.analyze_stream(stream_record(chunks_ms=[0, 1, 2, 3, 4], text_chars=300,
                                                 ttft_ms=None, latency_ms=1500))
        self.assertIsNone(no_ttft["buffered_suspected"])
        self.assertIn("Недостаточно данных", no_ttft["buffered_reason"])
        no_ttft_short = g.analyze_stream(stream_record(chunks_ms=[0, 1, 2, 3, 4],
                                                        text_chars=100, ttft_ms=None))
        self.assertFalse(no_ttft_short["buffered_suspected"])
        self.assertIn("короче порога", no_ttft_short["buffered_reason"])

    def test_incomplete_and_invalid_records(self):
        empty = g.analyze_stream(stream_record(chunks_ms=[], text_chars=0, reasoning_chunks=2))
        self.assertEqual(empty["status"], "insufficient")
        self.assertIn("2 чанков размышлений", empty["reason"])
        self.assertIsNone(empty["tokens_per_sec"])
        self.assertIsNone(empty["buffered_suspected"])
        self.assertEqual(empty["total_chunks_count"], 2)
        self.assertEqual(empty["text_chunks_count"], 0)
        truncated = g.analyze_stream(stream_record(truncated=True))
        self.assertEqual(truncated["status"], "insufficient")
        self.assertTrue(truncated["truncated"])
        self.assertIsNone(truncated["tokens_per_sec"])
        self.assertIsNone(truncated["median_gap_ms"])
        self.assertIsNone(truncated["buffered_suspected"])
        self.assertIsNone(truncated["chunk_count"])
        self.assertIsNone(truncated["text_chunks_count"])
        self.assertIsNone(truncated["total_chunks_count"])
        self.assertEqual(truncated["chunks_saved_count"], len(stream_record()["chunks_ms"]))
        self.assertIsNone(truncated["reported_output_exceeds_visible_estimate"])
        bad_records = [
            stream_record(chunks_ms=[0, 5, 4]),
            stream_record(chunks_ms=[-1, 0]),
            stream_record(chunks_ms=[0, float("inf")]),
            stream_record(chunks_ms=[0, True]),
            stream_record(chunks_ms=[0, 10 ** 400]),
            stream_record(latency_ms=10 ** 400),
            stream_record(output_tokens=10 ** 400),
            stream_record(version=True),
            stream_record(chunks_ms=list(range(g.MAX_STREAM_CHUNKS + 1))),
            stream_record(chunks_ms=[1, 5]),
            stream_record(chunks_ms=[0, 5], text_chars=0),
            stream_record(chunks_ms=[0, 5], text_chars=1),
            stream_record(chunks_ms=[], text_chars=10),
            stream_record(chunks_ms=[0, 5], ttft_ms=200, latency_ms=100),
            stream_record(chunks_ms=[0, 50], ttft_ms=100, latency_ms=140),
            stream_record(chunks_ms=[0, 200], ttft_ms=100, latency_ms=250),
            stream_record(chunks_ms=[0, 60], ttft_ms=100, latency_ms=100),
            stream_record(text_chars=True),
            stream_record(text_chars=g.MAX_TEXT_CHARS + 1),
            stream_record(ttft_ms=-1),
            stream_record(output_tokens=-1),
            stream_record(thoughts_tokens=-1),
            stream_record(reasoning_chunks=-1),
            stream_record(reasoning_chunks=True),
            stream_record(truncated=1),
            {**stream_record(), "extra": 1},
            {**stream_record(), "version": 2},
        ]
        for index, record in enumerate(bad_records):
            with self.subTest(index=index):
                with self.assertRaises(ValueError):
                    g.analyze_stream(record)


class CollectionIntegrationTests(unittest.TestCase):
    def test_wire_stream_timing_is_optional_and_safe(self):
        a = {"model": "m", "choices": [{"delta": {"content": "li"}, "finish_reason": None}]}
        b = {"choices": [{"delta": {"content": "me"}, "finish_reason": "stop"}]}
        c = {"choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 3}}
        parsed = stinger.wire.parse("chat", "stream", events(a, b, c, None))
        timing = parsed["stream_timing"]
        self.assertEqual(timing["version"], 1)
        self.assertEqual(len(timing["chunks_ms"]), 2)
        self.assertEqual(timing["chunks_ms"][0], 0.0)
        self.assertGreaterEqual(timing["chunks_ms"][1], 0.0)
        self.assertEqual(timing["text_chars"], 4)
        self.assertFalse(timing["truncated"])
        plain = stinger.wire.parse("chat", "plain", [json.dumps(chat()).encode()])
        self.assertNotIn("stream_timing", plain)
        self.assertEqual(set(plain), {"text", "input", "output", "first", "model", "evidence"})

    def test_observation_records_stream_telemetry_only_when_present(self):
        result = {"text": "lime", "input": 7, "output": 3, "first": 10.1, "model": "m",
                  "evidence": True,
                  "stream_timing": {"version": 1, "chunks_ms": [0.0, 12.5],
                                    "text_chars": 4, "truncated": False}}
        row = probes.observation(result, None, 10.0, 10.5)
        telemetry = row["stream_telemetry"]
        self.assertEqual(telemetry["version"], 1)
        self.assertEqual(telemetry["chunks_ms"], [0.0, 12.5])
        self.assertEqual(telemetry["text_chars"], 4)
        self.assertEqual(telemetry["ttft_ms"], 100.0)
        self.assertEqual(telemetry["latency_ms"], 500.0)
        self.assertEqual(telemetry["output_tokens"], 3)
        self.assertFalse(telemetry["truncated"])
        plain = probes.observation(dict(result, stream_timing=None), None, 10.0, 10.5)
        self.assertNotIn("stream_telemetry", plain)

    def test_engine_adds_optional_section_and_tolerates_corruption(self):
        old = fixture()
        engine.analyze(old)
        self.assertNotIn("guard_check_offline", old)
        doc = fixture()
        rows = doc["results"]["chat"]["rows"]
        rows.append(dict(probe="math", kind="stream", round=1, status="ok", digit=None,
                         input=7, output=3, latency_s=0.2, ttft_s=0.1, tokens_s=50.0,
                         model_tag="m", stream_telemetry=stream_record()))
        rows.append(dict(probe="math", kind="stream", round=2, status="ok", digit=None,
                         input=7, output=3, latency_s=0.2, ttft_s=0.1, tokens_s=50.0,
                         model_tag="m", stream_telemetry={**stream_record(), "extra": 1}))
        engine.analyze(doc)
        section = doc["guard_check_offline"]
        self.assertEqual(section["version"], 1)
        self.assertEqual(section["kind"], g.ANALYSIS_KIND)
        samples = section["results"]["chat"]["stream_rows"]["samples"]
        self.assertEqual(len(samples), 2)
        statuses = sorted(sample["status"] for sample in samples)
        self.assertEqual(statuses, ["invalid", "ok"])
        self.assertEqual(section["results"]["chat"]["stream_rows"]["status"], "partial")

    def test_archived_report_large_numbers_are_invalid_not_crash(self):
        doc = fixture()
        rows = doc["results"]["chat"]["rows"]
        huge = dict(probe="math", kind="stream", round=1, status="ok", digit=None,
                    input=7, output=3, latency_s=0.2, ttft_s=0.1, tokens_s=50.0,
                    model_tag="m", stream_telemetry=stream_record(latency_ms=10 ** 400))
        mixed = dict(huge, round=2, stream_telemetry=stream_record(
            chunks_ms=[0, 10 ** 400]))
        valid = dict(huge, round=3, stream_telemetry=stream_record())
        rows.extend([huge, mixed, valid])
        engine.analyze(doc)
        samples = doc["guard_check_offline"]["results"]["chat"]["stream_rows"]["samples"]
        self.assertEqual([sample["status"] for sample in samples],
                         ["invalid", "invalid", "ok"])
        self.assertEqual(doc["guard_check_offline"]["results"]["chat"]
                         ["stream_rows"]["status"], "partial")

    def test_engine_recomputes_and_removes_stale_section(self):
        doc = fixture()
        row = dict(probe="math", kind="stream", round=1, status="ok", digit=None,
                   input=7, output=25, latency_s=0.2, ttft_s=0.1, tokens_s=50.0,
                   model_tag="m", stream_telemetry=stream_record())
        doc["results"]["chat"]["rows"].append(row)
        engine.analyze(doc)
        first = doc["guard_check_offline"]
        self.assertEqual(first["results"]["chat"]["stream_rows"]["status"], "ok")

        row["stream_telemetry"] = {**stream_record(), "extra": 1}
        engine.analyze(doc)
        second = doc["guard_check_offline"]
        self.assertIsNot(second, first)
        self.assertEqual(second["results"]["chat"]["stream_rows"]["status"], "insufficient")

        row["stream_telemetry"] = stream_record(chunks_ms=[0, 100], text_chars=40,
                                                output_tokens=10, thoughts_tokens=4,
                                                reasoning_chunks=2)
        engine.analyze(doc, guard_measurements=measurements())
        third = doc["guard_check_offline"]
        self.assertIn("measurements", third["results"]["chat"])
        changed = measurements()
        changed["usage_parity"]["stream_input"] = 100
        engine.analyze(doc, guard_measurements=changed)
        fourth = doc["guard_check_offline"]
        self.assertEqual(fourth["results"]["chat"]["measurements"]
                         ["sections"]["usage_parity"]["status"], "discrepant")
        self.assertNotEqual(fourth, third)

        row.pop("stream_telemetry")
        engine.analyze(doc)
        self.assertNotIn("guard_check_offline", doc)
        fresh = fixture()
        engine.analyze(fresh)
        self.assertNotIn("guard_check_offline", fresh)

    def test_engine_measurements_with_profile_and_protocol_rules(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "p.json"
            write_json(source, raw_baselines(models={"a": {"tokenizer_family": "tok_a"}}))
            profile = g.load_profile(source)
            doc = fixture()
            engine.analyze(doc, guard_profile=profile, guard_measurements=measurements())
            section = doc["guard_check_offline"]
            self.assertEqual(section["profile"]["tokenizers"], ["tok_a", "tok_b"])
            applied = section["results"]["chat"]["measurements"]["sections"]
            self.assertEqual(applied["tokenizer"]["best"]["tokenizer"], "tok_a")
            self.assertEqual(applied["tokenizer"]["expected_tokenizer"], "tok_a")
            self.assertEqual(applied["usage_parity"]["status"], "consistent")
            self.assertEqual(applied["stream"]["status"], "ok")
            multi = fixture()
            multi["results"]["anthropic"] = multi["results"]["chat"]
            team = measurements()
            del team["protocol"]
            engine.analyze(multi, guard_measurements=team)
            multi_section = multi["guard_check_offline"]
            self.assertIn("protocol", multi_section["measurement_error"])
            self.assertNotIn("measurements", multi_section["results"]["chat"])
            wrong = measurements()
            wrong["protocol"] = "responses"
            engine.analyze(multi, guard_measurements=wrong)
            self.assertIn("measurement_error", multi["guard_check_offline"])
            no_profile = fixture()
            engine.analyze(no_profile, guard_measurements=measurements())
            self.assertEqual(
                no_profile["guard_check_offline"]["results"]["chat"]["measurements"]
                ["sections"]["tokenizer"]["status"], "insufficient")

    def test_measurements_validation(self):
        cases = [
            measurements() | {"extra": 1},
            measurements() | {"version": 2},
            measurements() | {"version": True},
            measurements() | {"version": 1.0},
            measurements() | {"kind": "wrong"},
            measurements() | {"protocol": "Bad Proto"},
            measurements() | {"note": "x" * 1001},
            {"version": 1, "kind": g.MEASUREMENTS_KIND},
            measurements() | {"tokenizer": {"base_input_tokens": 100, "k": 10,
                                            "probes": {"en_prose": 50}}},
            measurements() | {"tokenizer": {"base_input_tokens": True, "k": 10,
                                            "probes": {"en_prose": 2000}}},
            measurements() | {"tokenizer": {"deltas": {"unknown": 1.0}}},
            measurements() | {"tokenizer": {"deltas": {**VEC_A, "en_prose": 0.0}}},
            measurements() | {"tokenizer": {"deltas": {**VEC_A,
                                                       "en_prose": g.MAX_TOKEN_DELTA + 1}}},
            measurements() | {"tokenizer": {"probes": {"en_prose": 1}}},
            measurements() | {"usage_parity": {"non_stream_input": True, "stream_input": 1}},
            measurements() | {"usage_parity": {"non_stream_input": -1, "stream_input": 1}},
            measurements() | {"usage_parity": {"non_stream_input": 1, "stream_input": 1,
                                               "label": "x" * 101}},
            measurements() | {"stream": stream_record(chunks_ms=[2, 1])},
        ]
        for index, doc in enumerate(cases):
            with self.subTest(index=index):
                with self.assertRaises(ValueError):
                    g.validate_measurements(doc)
        valid = g.validate_measurements({
            "version": 1, "kind": g.MEASUREMENTS_KIND,
            "tokenizer": {"base_input_tokens": 1000, "k": 10,
                          "probes": {"en_prose": 1100, "ru_cyrillic": 1200,
                                     "cjk_mixed": 1300, "arabic": 1400}},
        })
        self.assertEqual(valid["tokenizer"]["deltas"],
                         {"en_prose": 10.0, "ru_cyrillic": 20.0,
                          "cjk_mixed": 30.0, "arabic": 40.0})
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "m.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                g.load_measurements(path)
            big = Path(temp) / "big.json"
            big.write_bytes(b" " * (g.MAX_MEASUREMENTS_BYTES + 1))
            with self.assertRaises(ValueError):
                g.load_measurements(big)


class CliAndReportTests(unittest.TestCase):
    def test_module_cli_import_and_analyze(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "baselines.json"
            write_json(source, raw_baselines(models={"model-a": {"tokenizer_family": "tok_a"}}))
            out_profile = Path(temp) / "profile.json"
            with contextlib.redirect_stdout(io.StringIO()) as log:
                code = g.main(["import-profile", str(source), "--output", str(out_profile)])
            self.assertEqual(code, 0)
            self.assertEqual(log.getvalue().strip(), str(out_profile))
            self.assertEqual(g.load_profile(out_profile)["kind"], g.PROFILE_KIND)
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(g.main(["import-profile", str(source),
                                         "--output", str(out_profile)]), 2)
            meas = Path(temp) / "meas.json"
            write_json(meas, measurements())
            with contextlib.redirect_stdout(io.StringIO()) as log:
                code = g.main(["analyze", str(meas), "--profile", str(out_profile),
                               "--model", "model-a"])
            self.assertEqual(code, 0)
            analysis = json.loads(log.getvalue())
            self.assertEqual(analysis["sections"]["tokenizer"]["expected_tokenizer"], "tok_a")
            self.assertEqual(analysis["sections"]["tokenizer"]["best"]["tokenizer"], "tok_a")
            self.assertEqual(analysis["attribution"]["commit"], g.UPSTREAM_COMMIT)
            out_analysis = Path(temp) / "analysis.json"
            with contextlib.redirect_stdout(io.StringIO()):
                code = g.main(["analyze", str(meas), "--output", str(out_analysis)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out_analysis.read_text(encoding="utf-8"))["kind"],
                             g.ANALYSIS_KIND)
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(g.main(["analyze", str(Path(temp) / "missing.json")]), 2)
            self.assertIn("Ошибка", err.getvalue())

    def test_stinger_offline_cli_with_guard_inputs(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.chdir(temp):
            source = Path("baselines.json")
            write_json(source, raw_baselines(models={"a": {"tokenizer_family": "tok_a"}}))
            meas = Path("meas.json")
            write_json(meas, measurements())
            Path("report.json").write_text(json.dumps(fixture()), encoding="utf-8")
            with patch("stinger.request") as request, \
                    contextlib.redirect_stdout(io.StringIO()):
                with patch("sys.argv", ["stinger", "report.json", "--mode", "offline",
                                        "--guard-profile", str(source),
                                        "--guard-measurements", str(meas)]):
                    stinger.main()
            request.assert_not_called()
            output = next(Path("reports").glob("*/report.json"))
            doc = json.loads(output.read_text(encoding="utf-8"))
            section = doc["guard_check_offline"]
            self.assertEqual(section["results"]["chat"]["measurements"]
                             ["sections"]["tokenizer"]["best"]["tokenizer"], "tok_a")
            html = output.with_suffix(".html").read_text(encoding="utf-8")
            self.assertIn("Stinger", html)
            self.assertNotIn("<script", html)
            facts = compare.extract(doc, str(output))
            self.assertEqual(facts["provider"], "fixture")
            with patch("sys.argv", ["stinger", "report.json", "--mode", "offline",
                                    "--bill", "0.01", "--guard-profile", str(source)]), \
                    self.assertRaises(SystemExit):
                stinger.main()

    def test_report_and_compare_tolerate_extra_section(self):
        doc = fixture()
        engine.analyze(doc, guard_measurements=measurements())
        page = report.render(doc)
        self.assertIn("<!doctype html>", page.lower())
        self.assertNotIn("<script", page)
        self.assertIn("default-src 'none'", page)
        facts = compare.extract(doc, "fixture.json")
        self.assertEqual(facts["model"], "a")

    def test_offline_limitations_and_probe_texts(self):
        self.assertTrue(any("не доказывают" in item for item in g.OFFLINE_LIMITATIONS))
        self.assertTrue(any("буферизац" in item or "Буферизованная" in item
                            for item in g.OFFLINE_LIMITATIONS))
        self.assertTrue(any("не вероятность" in item for item in g.OFFLINE_LIMITATIONS))
        self.assertEqual(len(g.TOKENIZER_PROBES), 16)
        probes_digest = hashlib.sha256(json.dumps(
            g.TOKENIZER_PROBES, ensure_ascii=False, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        # Сверено с upstream guard_check/engine/layer2_tokenizer.py (SHA b149c56).
        self.assertEqual(probes_digest,
                         "32fe93920a0e8aa40b4dc0a6dfb404a9f043f0aaf391ed8221025940e68ab2ad")
        base = g.make_neutral_base(1000)
        self.assertGreaterEqual(len(base), 1000)
        base_digest = hashlib.sha256(g.make_neutral_base(14800).encode()).hexdigest()
        self.assertEqual(base_digest,
                         "7d989172b94e634464a90e6182dcdc82eb486b6188e56dca62d7f50c78cf48de")
        with self.assertRaises(ValueError):
            g.make_neutral_base(0)
        license_text = (Path(__file__).parent / "LICENSE.guard-check").read_text(
            encoding="utf-8")
        self.assertIn("MIT License", license_text)
        self.assertIn("Copyright (c) 2026 Guard Check Contributors", license_text)
        attribution = g.attribution()
        self.assertEqual(attribution["commit"], g.UPSTREAM_COMMIT)
        self.assertEqual(attribution["license"], "MIT")
        self.assertEqual(attribution["notice"], "LICENSE.guard-check")


if __name__ == "__main__":
    unittest.main()
