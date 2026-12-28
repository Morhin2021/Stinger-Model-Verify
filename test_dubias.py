import copy
import io
import json
import math
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import dubias
import dubias_native
import dubias_validate
from evaluation import summary


class DubiasTests(unittest.TestCase):
    def test_challenge_and_parser(self):
        self.assertIn("300", dubias.challenge(300))
        with self.assertRaises(ValueError):
            dubias.challenge(80)
        values = list(range(1, 101))
        self.assertEqual(dubias.parse_sequence("Here are 80 numbers: " + json.dumps(values), 100), values)
        self.assertIsNone(dubias.parse_sequence("1,2,3", 300))
        self.assertEqual(dubias.parse_sequence(" ".join(["356"] + ["1"] * 100), 90), [1] * 90)

    def test_rank_requires_evidence(self):
        one = [1] * 100
        two = [2] * 100
        bank = {"models": {"a": {"family": "a", "features": dubias.features([one]), "samples": 5},
                           "b": {"family": "b", "features": dubias.features([two]), "samples": 5}},
                "thresholds": {"a": .05, "b": .05}, "margin": .005}
        self.assertEqual(dubias.rank([one] * 3, bank)["decision"], "a")
        self.assertIsNone(dubias.rank([one] * 2, bank)["decision"])
        self.assertIsNone(dubias.rank([one] * 3, bank, exclude=["a"])["decision"])
        self.assertIsNone(dubias.rank([[355] * 100] * 3, bank)["decision"])
        self.assertIsNone(dubias.rank([], bank)["decision"])
        with self.assertRaises(ValueError):
            dubias.features([[999] * 80])

    def test_bank_integrity(self):
        bank = {"schema": dubias.SCHEMA, "probe_version": 1, "category": "third-party",
                "source": dubias.SOURCE, "commit": dubias.COMMIT, "license": "MIT",
                "input_hashes": dubias.HASHES, "thresholds": {"a": .2}, "margin": .01,
                "models": {name: {"family": name, "samples": 5,
                                  "features": dubias.features([[i] * 100])}
                           for i, name in enumerate(("a", "b"), 1)}}
        with tempfile.TemporaryDirectory() as folder, patch(
                "dubias.BANK_SHA256", dubias.digest(dubias.canonical(bank))):
            path = Path(folder) / "bank.json"
            dubias.save_bank(bank, path)
            self.assertEqual(dubias.load_bank(path), bank)
            with self.assertRaises(ValueError):
                dubias.load_bank(path, dubias.LEGACY_COMMIT[:7])
            with self.assertRaises(ValueError):
                dubias.save_bank(bank, path, "9db0f21")
            payload = json.loads(path.read_bytes())
            payload["bank"]["category"] = "official"
            path.write_bytes(dubias.canonical(payload))
            with self.assertRaises(ValueError):
                dubias.load_bank(path)
            changed = copy.deepcopy(bank)
            changed["models"]["a"]["features"] = changed["models"]["b"]["features"]
            payload = {"bank": changed, "sha256": dubias.digest(dubias.canonical(changed))}
            path.write_bytes(dubias.canonical(payload))
            with self.assertRaises(ValueError):
                dubias.load_bank(path)
            with self.assertRaises(ValueError):
                dubias.save_bank(changed, path)

    def test_pinned_input_digest(self):
        with patch("dubias.subprocess.check_output", return_value=b"changed"):
            with self.assertRaises(ValueError):
                dubias.read_blob("dummy", "LICENSE")

    def test_revision_registry(self):
        commit, hashes, sha = dubias.resolve_revision()
        self.assertEqual((commit, hashes, sha),
                         (dubias.COMMIT, dubias.HASHES, dubias.BANK_SHA256))
        legacy, legacy_hashes, legacy_sha = dubias.resolve_revision("9db0f21")
        self.assertEqual(legacy, dubias.LEGACY_COMMIT)
        self.assertEqual(legacy_hashes, dubias.REVISIONS[legacy]["hashes"])
        self.assertEqual(legacy_sha, dubias.REVISIONS[legacy]["bank_sha256"])
        self.assertNotEqual(legacy_hashes, hashes)
        self.assertNotEqual(legacy_sha, sha)
        for bad in ("", "unknown", "0", "deadbeef"):
            with self.assertRaises(ValueError):
                dubias.resolve_revision(bad)
        self.assertEqual(dubias.default_bank_path(), "reports/dubias/bank.json")
        legacy_path = dubias.default_bank_path("9db0f21")
        self.assertNotEqual(legacy_path, dubias.default_bank_path())
        self.assertIn("legacy", legacy_path)
        with patch("dubias.build_bank", return_value={"bad": 1}):
            with self.assertRaises(ValueError):
                dubias.build_verified_bank("dummy")


class NativeBackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = dubias_native.load("ref/dubias")
        cls.cases = {case["name"]: case for case in dubias_native.conformance_cases("ref/dubias")}

    def assert_conformance(self, name):
        case = self.cases[name]
        expected = case["expected"]
        try:
            result = self.detector.analyze(case["outputs"], strict=case["strict"])
        except dubias_native.NativeError:
            prepared = []
            for item in case["outputs"]:
                text, count = item["text"], item["expected_count"]
                numbers = dubias_native.parse_numbers(text)
                if not case["strict"] and len(numbers) > count:
                    text = ", ".join(map(str, numbers[:count]))
                if len(numbers) < dubias_native.minimum_numbers(count):
                    text = ""
                prepared.append({"text": text, "expected_count": count})
            self.detector.scorer.score(prepared, case["strict"])
            raise
        for key in ("decision", "prediction", "prediction_name", "family_prediction",
                    "family_prediction_name", "probability_status", "probability_scope",
                    "used_outputs", "method", "model_version", "evidence", "calibration"):
            self.assertEqual(result[key], expected[key], (name, key))
        self.assertEqual(result["diagnostics"], expected["diagnostics"], name)
        if expected["sequence"] is None:
            self.assertIsNone(result["sequence"], name)
        else:
            self.assertEqual(result["sequence"]["model_like"], expected["sequence"]["model_like"], name)
            self.assertAlmostEqual(result["sequence"]["autocorrelation"],
                                   expected["sequence"]["autocorrelation"], delta=1e-9)
            self.assertAlmostEqual(result["sequence"]["small_step_share"],
                                   expected["sequence"]["small_step_share"], delta=1e-12)
        if expected["ranking_score"] is None:
            self.assertIsNone(result["ranking_score"], name)
        else:
            self.assertAlmostEqual(result["ranking_score"], expected["ranking_score"], delta=1e-6, msg=name)
        if expected["probability"] is None:
            self.assertIsNone(result["probability"], name)
        else:
            self.assertAlmostEqual(result["probability"], expected["probability"], delta=1e-6, msg=name)
        self.assertEqual(len(result["results"]), len(expected["results"]), name)
        for got, want in zip(result["results"], expected["results"]):
            self.assertEqual((got["model"], got["display_name"], got["family"], got["family_name"]),
                             (want["model"], want["display_name"], want["family"], want["family_name"]), name)
            if want["score"] is not None:
                self.assertAlmostEqual(got["score"], want["score"], delta=1e-6, msg=(name, got["model"]))
            if want["probability"] is None:
                self.assertIsNone(got["probability"])
            else:
                self.assertAlmostEqual(got["probability"], want["probability"], delta=1e-6)
        return result

    def test_native_decoder_structure_and_compatibility(self):
        detector = self.detector
        self.assertEqual(detector.built_at, "2026-12-27T08:59:18.383Z")
        self.assertEqual(len(detector.model_ids), 90)
        self.assertEqual(detector.model_ids[0], "claude-haiku-4.5")
        self.assertEqual(detector.scorer.ranker.tau, 4.319277081571435)
        self.assertEqual(len(detector.scorer.ranker.references), 90)
        self.assertTrue(all(len(item) >= 36 for item in detector.scorer.ranker.references))
        self.assertTrue(all(len(row[0]) == 429 for item in detector.scorer.ranker.references
                            for row in item))
        self.assertEqual(len(detector.scorer.ranker.positional_weights[0]), 751)
        self.assertEqual(len(detector.scorer.ranker.references[0][0][0]), 429)
        self.assertFalse(dubias_native._supports(
            {"models": detector.bank["models"][:-1], "built_at": detector.built_at}, detector.detector))
        self.assertFalse(dubias_native._supports(
            {"models": detector.bank["models"], "built_at": "other"}, detector.detector))
        bank = json.loads(json.dumps({"models": detector.bank["models"],
                                      "built_at": detector.built_at}))
        bank["models"][0]["response_count"] += 1
        self.assertFalse(dubias_native._supports(bank, detector.detector))

    def test_legacy_revision_remains_available(self):
        detector = self.detector
        self.assertEqual(detector.commit, dubias.COMMIT)
        legacy = dubias_native.load("ref/dubias", "9db0f21")
        self.assertEqual(legacy.commit, dubias.LEGACY_COMMIT)
        self.assertEqual(legacy.built_at, "2026-12-18T17:45:14.810Z")
        self.assertEqual(len(legacy.model_ids), 84)
        self.assertEqual(legacy.scorer.ranker.tau, 4.30708109252007)
        self.assertEqual(len(legacy.scorer.ranker.references), 84)
        cases = dubias_native.conformance_cases("ref/dubias", "9db0f21")
        self.assertEqual(len(cases), 14)

    def test_native_parser_and_sequence_gate(self):
        parse = dubias_native.parse_numbers
        self.assertEqual(parse("1,2,3"), [1, 2, 3])
        self.assertEqual(parse("Here: " + " ".join(map(str, range(1, 101)))), list(range(1, 101)))
        self.assertEqual(parse("0001 0002 0 356 355"), [1, 2, 355])
        self.assertEqual(parse("alpha123beta 4 5"), [4, 5])
        self.assertEqual(dubias_native.raw_out_of_range_count("0 1 356 -5 9999 12"), 4)
        self.assertEqual(dubias_native._value("0001"), 1)
        self.assertEqual(dubias_native._value("1234"), -1)
        sorted_shape = dubias_native._sequence_shape([list(range(1, 301))] * 3, True)
        self.assertFalse(sorted_shape["model_like"])
        random_shape = dubias_native._sequence_shape([[1, 300, 2, 299, 3, 298] * 14], True)
        self.assertTrue(random_shape["model_like"])

    def test_native_conformance_cheap_cases(self):
        for name in ("unscorable-short", "not-model-sorted", "strict-two",
                     "partial-one", "partial-two", "partial-issue-40"):
            self.assert_conformance(name)

    def test_native_conformance_all_cases(self):
        self.assertEqual(len(self.cases), 14)
        for name in sorted(self.cases):
            with self.subTest(name=name):
                self.assert_conformance(name)

    def test_native_conformance_scored_case(self):
        self.assert_conformance("scored-claude-haiku-4.5")

    def test_native_rejects_invalid_inputs(self):
        with self.assertRaises(dubias_native.NativeError):
            self.detector.analyze([])
        with self.assertRaises(dubias_native.NativeError):
            self.detector.analyze([{"text": "1,2", "expected_count": 0}])
        with self.assertRaises(dubias_native.NativeError):
            self.detector.analyze([{"text": "1,2", "expected_count": True}])
        with self.assertRaises(dubias_native.NativeError):
            self.detector.analyze([{"text": 5, "expected_count": 100}])
        with patch("dubias.subprocess.check_output", return_value=b"tampered"):
            with self.assertRaises(ValueError):
                dubias_native.read_blob("dummy", "data/unified_bank.json")
        with self.assertRaises(ValueError):
            dubias_native.read_blob("dummy", "unlisted/path")


class NativeValidationTests(unittest.TestCase):
    class FakeDetector:
        model_ids = ["a", "b", "c"]

        class scorer:
            class ranker:
                tau = 2.0

        def __init__(self, result):
            self.result = result
            self.calls = 0

        def analyze(self, outputs):
            self.calls += 1
            self.outputs = outputs
            return self.result

    @staticmethod
    def result(decision, results, prediction="", probability=None):
        return {"decision": decision, "results": results, "used_outputs": 3,
                "prediction": prediction, "probability": probability}

    def test_native_decision_thresholds_and_excluded(self):
        results = [{"model": "a", "score": 1.0, "probability": 0.6},
                   {"model": "c", "score": 0.2, "probability": 0.25},
                   {"model": "b", "score": 0.0, "probability": 0.15}]
        detector = self.FakeDetector(self.result("scored", results, "a", 0.6))
        rows = [{"text": "1,2", "expected_count": 100, "status": "accepted",
                 "format": "plain", "request": {"temperature": 0.2}}]
        raw = dubias_validate.score_group_native(rows, [100], "a", detector, {})
        self.assertEqual(raw["ranking"], ["a", "c", "b"])
        self.assertEqual(raw["prediction"], "a")
        self.assertEqual(raw["excluded_best"], "c")
        self.assertAlmostEqual(raw["excluded_probability"],
                               math.exp(0.4) / (math.exp(0.4) + 1.0))
        case = dubias_validate._native_case(raw, 0.61)
        self.assertEqual((case["decision"], case["excluded"]), (None, None))
        case = dubias_validate._native_case(raw, 0.5)
        self.assertEqual((case["decision"], case["excluded"]), ("a", "c"))
        self.assertEqual(detector.outputs[0]["text"], "1,2")
        metrics = summary([case])
        self.assertEqual(metrics["n"], 1)
        self.assertEqual(metrics["accepted"], 1)
        self.assertEqual(metrics["excluded_false_accepts"], 1)

    def test_native_unknown_and_unscorable_decisions(self):
        detector = self.FakeDetector(self.result("not_model", [], "", None))
        rows = [None]
        raw = dubias_validate.score_group_native(rows, [300], "a", detector, {})
        self.assertEqual(detector.outputs[0]["text"], "")
        self.assertEqual(raw["ranking"], [])
        self.assertIsNone(dubias_validate._native_case(raw, 0.1)["decision"])
        self.assertIsNone(dubias_validate._native_case(raw, 0.1)["excluded"])
        partial = self.FakeDetector(self.result("partial", [], "", None))
        raw = dubias_validate.score_group_native(rows, [300], "a", partial, {})
        self.assertIsNone(dubias_validate._native_case(raw, 0.1)["decision"])

    def test_native_validation_cache_and_missing_rows(self):
        results = [{"model": "a", "score": 1.0, "probability": 0.9},
                   {"model": "b", "score": 0.0, "probability": 0.1}]
        detector = self.FakeDetector(self.result("scored", results, "a", 0.9))
        cache = {}
        rows = [None, {"text": "1,2", "expected_count": 100, "status": "failed",
                       "request": {}}]
        raw = dubias_validate.score_group_native(rows, [100, 200], "outside", detector, cache)
        self.assertEqual(detector.outputs, [{"text": "", "expected_count": 100},
                                            {"text": "", "expected_count": 200}])
        dubias_validate.score_group_native(rows, [100, 200], "outside", detector, cache)
        self.assertEqual(detector.calls, 1)
        self.assertIsNone(raw["excluded_best"])
        self.assertIsNone(raw["excluded_probability"])

    def test_hybrid_requires_native_and_hellinger_agreement(self):
        results = [{"model": "a", "score": 1.0, "probability": 0.8},
                   {"model": "b", "score": 0.0, "probability": 0.2}]
        base = {"truth": "a", "ranking": ["a", "b"], "params": "p", "samples": 3,
                "result_decision": "scored", "prediction": "a", "probability": 0.8,
                "excluded_best": "b", "excluded_probability": 0.7,
                "hellinger_decision": "a", "hellinger_excluded": "b"}
        case = dubias_validate._hybrid_case(base, 0.5)
        self.assertEqual((case["decision"], case["excluded"]), ("a", "b"))
        disagree = {**base, "hellinger_decision": "b"}
        self.assertIsNone(dubias_validate._hybrid_case(disagree, 0.5)["decision"])
        missing = {**base, "hellinger_decision": None}
        self.assertIsNone(dubias_validate._hybrid_case(missing, 0.5)["decision"])
        low = {**base, "probability": 0.4}
        self.assertIsNone(dubias_validate._hybrid_case(low, 0.5)["decision"])
        self.assertIsNone(dubias_validate._hybrid_case({**base, "hellinger_excluded": "a"},
                                                       0.5)["excluded"])
        self.assertEqual(dubias_validate._hybrid_case(base, 0.8)["decision"], "a")

    def test_progress_output_eta_and_throttling(self):
        stream = io.StringIO()
        now = [0.0]
        progress = dubias_validate.Progress(10, "job", stream=stream, interval=5.0,
                                            clock=lambda: now[0], start=2)
        progress.update(2)
        self.assertIn("ETA --", stream.getvalue())
        progress.update(3)
        now[0] = 2.0
        progress.update(4)
        self.assertEqual(stream.getvalue().count("job:"), 1)
        now[0] = 4.0
        progress.update(5)
        self.assertEqual(stream.getvalue().count("job:"), 1)
        now[0] = 6.0
        progress.update(6)
        lines = stream.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("6/10", lines[-1])
        self.assertIn("ETA", lines[-1])
        progress.update(10, force=True)
        self.assertIn("10/10", stream.getvalue().splitlines()[-1])

    def test_checkpoint_resume_header_and_partial_tail(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "cp.jsonl"
        header = dubias_validate._checkpoint_header("native")
        control = dubias_validate.Checkpoint(path, header)
        control.reset()
        control.append("k1", {"a": 1})
        with open(path, "a", encoding="utf-8") as handle:
            handle.write('{"key":"k2","raw":')  # оборванная запись
        loaded = dubias_validate.Checkpoint(path, header).load()
        self.assertEqual(loaded, {"k1": {"a": 1}})
        loaded = dubias_validate.Checkpoint(path, header).load()
        self.assertEqual(loaded, {"k1": {"a": 1}})
        with self.assertRaises(ValueError):
            dubias_validate.Checkpoint(path, dubias_validate._checkpoint_header("hybrid")).load()
        self.assertEqual(dubias_validate._resolve_jobs(99), dubias_validate.MAX_WORKERS)
        self.assertEqual(dubias_validate._resolve_jobs(2), 2)
        with self.assertRaises(ValueError):
            dubias_validate._resolve_jobs(0)

    def test_run_tasks_checkpoint_resume_and_progress(self):
        key = dubias_validate._task_key("h", "label", "group-1", "latest")
        tasks = [{"key": key, "backend": "native", "truth": "unknown", "params": "p",
                  "outputs": [{"text": "", "expected_count": 300}], "seqs": None}]
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        checkpoint = Path(directory.name) / "cp.jsonl"
        stream = io.StringIO()
        # Сначала проверяем возобновление на предзаполненной точке.
        header = dubias_validate._checkpoint_header("native", tasks)
        control = dubias_validate.Checkpoint(checkpoint, header)
        control.reset()
        saved = {"truth": "unknown", "ranking": [], "params": "p", "samples": 0,
                 "result_decision": "unscorable", "prediction": None, "probability": None,
                 "excluded_best": None, "excluded_probability": None}
        control.append(key, saved)
        results = dubias_validate.run_tasks(
            "ref/dubias", "native", tasks, checkpoint=checkpoint, resume=True,
            show_progress=True, stream=stream)
        self.assertEqual(results[key], saved)
        self.assertIn("1/1", stream.getvalue())
        self.assertIn("ETA", stream.getvalue())
        with self.assertRaises(FileExistsError):
            dubias_validate.run_tasks("ref/dubias", "native", tasks, checkpoint=checkpoint)
        control.remove()
        detector = dubias_native.load("ref/dubias")
        results = dubias_validate.run_tasks(
            "ref/dubias", "native", tasks, checkpoint=checkpoint, resume=False,
            show_progress=False, detector=detector)
        self.assertEqual(results[key]["result_decision"], "unscorable")
        stored = dubias_validate.Checkpoint(checkpoint, header).load()
        self.assertEqual(stored[key]["result_decision"], "unscorable")

    def test_run_tasks_multiprocessing_matches_sequential(self):
        tasks = [{"key": f"k{index}", "backend": "native", "truth": "unknown",
                  "params": "p", "outputs": [{"text": "", "expected_count": 300}], "seqs": None}
                 for index in range(2)]
        scored = next(case for case in dubias_native.conformance_cases("ref/dubias")
                      if case["name"] == "scored-claude-haiku-4.5")
        tasks[0].update(outputs=scored["outputs"], truth=scored["expected"]["prediction"])
        detector = dubias_native.load("ref/dubias")
        sequential = dubias_validate.run_tasks(
            "ref/dubias", "native", tasks, jobs=1, show_progress=False, detector=detector)
        parallel = dubias_validate.run_tasks(
            "ref/dubias", "native", tasks, jobs=2, show_progress=False)
        self.assertEqual(sequential, parallel)
        self.assertEqual(parallel["k0"]["result_decision"], "scored")
