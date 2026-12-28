"""Регрессионные тесты единого выбора backend и runtime-интеграции Stage 4.1."""
import asyncio
import contextlib
from decimal import Decimal
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import dubias_backends
import dubias_native
import engine
import probes
import report
import stinger


COUNTS = {"dubias_300": 300, "dubias_311": 311, "dubias_323": 323}
ORDER = ("dubias_300", "dubias_311", "dubias_323")
BANK = {"models": {"a": {"family": "fam-a"}, "b": {"family": "fam-b"}}}


def base_rows():
    return [dict(probe=f"choice{i}", digit="1", input=i + 2, status="ok",
                 latency_s=1, ttft_s=None, tokens_s=None, model_tag="m")
            for i in range(3) for _ in range(5)]


def document(numeric_rows=()):
    rows = base_rows() + list(numeric_rows)
    return dict(provider="fixture", model="a", timestamp="2026-01-01T00:00:00+00:00",
                version=1, results={"chat": dict(rows=rows, fingerprint=probes.fingerprint(rows))})


def series_rows(round_id=1, probes=None, sequences=None, status="ok"):
    names = list(probes or ORDER)
    sequences = sequences or {name: list(range(1, COUNTS[name] + 1)) for name in COUNTS}
    return [dict(probe=name, sequence=sequences.get(name), status=status, round=round_id,
                 latency_s=1, ttft_s=None, tokens_s=None) for name in names]


def native_result(decision="scored", prediction="a", probability=0.9,
                  results=None, status="reference_calibrated", scope="reference-closed-set"):
    if results is None:
        results = [
            {"model": "a", "display_name": "A", "family": "fam-a", "family_name": "Fam A",
             "score": 1.0, "probability": probability},
            {"model": "b", "display_name": "B", "family": "fam-b", "family_name": "Fam B",
             "score": 0.0, "probability": None if probability is None else 1 - probability},
        ]
    return {"decision": decision, "prediction": prediction, "results": results,
            "probability": probability, "probability_status": status,
            "probability_scope": scope,
            "calibration": {"method": "ranking-temperature", "tau": 4.3},
            "method": "shared-detector-v2", "used_outputs": 3,
            "evidence": {"insufficient": True}, "sequence": {"model_like": True}}


class FakeDetector:
    def __init__(self, result=None, error=None, model_ids=("a", "b")):
        self.result = result if result is not None else native_result()
        self.error = error
        self.model_ids = list(model_ids)
        self.bank = {"models": [{"id": model, "family": f"fam-{model}"}
                                for model in self.model_ids]}
        self.calls = []

    def analyze(self, outputs):
        self.calls.append(outputs)
        if self.error is not None:
            raise self.error
        return self.result


class BackendSelectionTests(unittest.TestCase):
    def test_backends_and_explicit_errors(self):
        self.assertEqual(dubias_backends.BACKENDS, ("hellinger", "native", "hybrid"))
        with self.assertRaises(dubias_backends.BackendError):
            dubias_backends.select("other")
        with self.assertRaises(dubias_backends.BackendError):
            dubias_backends.select("native", detector=FakeDetector(), threshold=0)
        with self.assertRaises(dubias_backends.BackendError):
            dubias_backends.select("native", detector=FakeDetector(), threshold=True)
        self.assertFalse(dubias_backends.select("hellinger").available)
        self.assertTrue(dubias_backends.select("hellinger", bank=BANK).available)
        with self.assertRaises(dubias_backends.BackendError):
            dubias_backends.select("hybrid", detector=FakeDetector())
        with self.assertRaises(dubias_backends.BackendError):
            dubias_backends.select("hybrid", bank={"models": {"a": {"family": "fam-a"}}},
                                   detector=FakeDetector())
        with self.assertRaises(dubias_backends.BackendError):
            dubias_backends.select("hybrid", bank={**BANK, "commit": "other"},
                                   detector=FakeDetector())

    def test_loader_error_has_no_fallback(self):
        with patch("dubias_backends.dubias_native.load", side_effect=RuntimeError("bad")) as load:
            with self.assertRaises(dubias_backends.BackendError):
                dubias_backends.select("native", repo="missing")
            load.assert_called_once()
        with patch("dubias_backends.dubias_native.load", side_effect=RuntimeError("bad")), \
                patch("dubias_backends.dubias.rank") as rank:
            with self.assertRaises(dubias_backends.BackendError):
                dubias_backends.select("native", repo="missing")
            rank.assert_not_called()


class NativeRuntimeBackendTests(unittest.TestCase):
    def test_valid_series_ranking_confidence_decision_are_separate(self):
        detector = FakeDetector(native_result(probability=0.9))
        backend = dubias_backends.select("native", detector=detector)
        record = backend.evaluate(series_rows())
        self.assertEqual(record["backend"], "native")
        self.assertEqual(record["candidate"], "a")
        self.assertEqual(record["ranking"][0]["model"], "a")
        self.assertEqual(record["decision"], "a")
        self.assertFalse(record["abstained"])
        self.assertIsNone(record["abstention_reason"])
        self.assertEqual(record["probability"], 0.9)
        self.assertEqual(record["probability_scope"], "reference-closed-set")
        self.assertEqual(record["probability_status"], "reference_calibrated")
        self.assertIn("не вероятность подлинности", record["confidence"]["note"])
        self.assertEqual(record["threshold"], 0.5)
        self.assertTrue(record["probe_check"]["complete"])
        self.assertTrue(record["probe_check"]["order_ok"])
        self.assertEqual(record["probe_check"]["lengths"],
                         {"dubias_300": 300, "dubias_311": 311, "dubias_323": 323})
        self.assertEqual(len(detector.calls), 1)
        outputs = detector.calls[0]
        self.assertEqual([item["expected_count"] for item in outputs], [300, 311, 323])
        self.assertEqual([len(item["text"].split(",")) for item in outputs], [300, 311, 323])

    def test_minimum_length_is_not_padded_or_rejected(self):
        sequences = {"dubias_300": [1] * 165, "dubias_311": [2] * 172,
                     "dubias_323": [3] * 178}
        detector = FakeDetector(native_result())
        record = dubias_backends.select("native", detector=detector).evaluate(
            series_rows(sequences=sequences))
        self.assertEqual(record["decision"], "a")
        self.assertEqual([len(item["text"].split(",")) for item in detector.calls[0]],
                         [165, 172, 178])

    def test_low_probability_uncalibrated_partial_and_unknown(self):
        cases = [
            (native_result(probability=0.49), "ниже порога"),
            (native_result(probability=0.9, status="unavailable", scope=None),
             "неприменима"),
            (native_result(decision="partial", prediction="a", probability=None,
                           status="unavailable", scope=None), "partial"),
            (native_result(decision="not_model", prediction="", probability=None,
                           status="unavailable", scope=None, results=[]), "not_model"),
        ]
        for result, expected in cases:
            with self.subTest(expected=expected):
                detector = FakeDetector(result)
                record = dubias_backends.select("native", detector=detector).evaluate(
                    series_rows())
                self.assertEqual(record["decision"], None)
                self.assertTrue(record["abstained"])
                self.assertIn(expected, record["abstention_reason"])
                self.assertNotIn("подмен", record["abstention_reason"].lower())
        low = dubias_backends.select(
            "native", detector=FakeDetector(native_result(probability=0.49))).evaluate(
                series_rows())
        self.assertEqual(low["candidate"], "a")
        self.assertEqual(low["ranking"][0]["model"], "a")
        self.assertEqual(low["probability"], 0.49)
        self.assertIsNone(low["decision"])

    def test_incomplete_and_incompatible_probe_series_abstain(self):
        short = {"dubias_300": [1] * 164, "dubias_311": [2] * 311,
                 "dubias_323": [3] * 323}
        long = {"dubias_300": [1] * 301, "dubias_311": [2] * 311,
                "dubias_323": [3] * 323}
        invalid = {"dubias_300": [0] + [1] * 299, "dubias_311": [2] * 311,
                   "dubias_323": [3] * 323}
        cases = [
            (series_rows(probes=("dubias_300", "dubias_311")), "неполный набор"),
            (series_rows(probes=("dubias_323", "dubias_311", "dubias_300")),
             "нарушен порядок"),
            (series_rows(probes=("dubias_300", "dubias_311", "dubias_322")),
             "неизвестные числовые пробы"),
            (series_rows(probes=("dubias_300", "dubias_311", "dubias_323", "dubias_300")),
             "повторные пробы"),
            (series_rows(sequences=short), "меньше минимума"),
            (series_rows(sequences=long), "больше запрошенной"),
            (series_rows(sequences=invalid), "недопустимые значения"),
            (series_rows(status="HTTP 429"), "статус ответа"),
            (series_rows(sequences={**{name: [1] * COUNTS[name] for name in COUNTS},
                                    "dubias_311": None}), "последовательность отсутствует"),
        ]
        for rows, expected in cases:
            with self.subTest(expected=expected):
                detector = FakeDetector()
                record = dubias_backends.select("native", detector=detector).evaluate(rows)
                self.assertIsNone(record["decision"])
                self.assertTrue(record["abstained"])
                self.assertIn(expected, record["abstention_reason"])
                self.assertEqual(detector.calls, [])
                self.assertFalse(record["probability_scope"])

    def test_backend_error_is_abstention_without_hellinger_fallback(self):
        detector = FakeDetector(error=dubias_native.NativeError("boom"))
        backend = dubias_backends.select("native", detector=detector)
        with patch("dubias_backends.dubias.rank") as rank:
            record = backend.evaluate(series_rows())
        self.assertEqual(record["backend"], "native")
        self.assertIsNone(record["decision"])
        self.assertTrue(record["abstained"])
        self.assertTrue(record["error"])
        self.assertIn("Ошибка backend native", record["abstention_reason"])
        rank.assert_not_called()


class HybridRuntimeBackendTests(unittest.TestCase):
    @staticmethod
    def verdict(decision):
        return {"ranking": [{"model": decision or "a", "family": "fam-a", "distance": 0.1,
                             "samples": 5, "trust": "third-party"}],
                "decision": decision, "reason": "ok" if decision else "unknown"}

    def test_accepts_only_when_native_and_hellinger_agree(self):
        detector = FakeDetector(native_result(probability=0.9))
        backend = dubias_backends.select("hybrid", bank=BANK, detector=detector)
        with patch("dubias_backends.dubias.rank", return_value=self.verdict("a")) as rank:
            record = backend.evaluate(series_rows())
        self.assertEqual(record["backend"], "hybrid")
        self.assertEqual(rank.call_count, 1)
        self.assertEqual(record["decision"], "a")
        self.assertEqual(record["native_decision"], "a")
        self.assertEqual(record["hellinger_decision"], "a")
        self.assertEqual(record["candidate"], "a")
        self.assertEqual(record["probability"], 0.9)
        self.assertTrue(record["probe_check"]["complete"])
        self.assertFalse(record["abstained"])
        self.assertFalse(record["error"])
        components = record["components"]
        self.assertEqual(components["native"]["decision"], "a")
        self.assertEqual(components["hellinger"]["decision"], "a")

    def test_disagreement_unknown_and_low_probability_abstain(self):
        scenarios = [
            (native_result(probability=0.9), "b", "Hellinger выбрал b"),
            (native_result(probability=0.9), None, "Hellinger не дал решения"),
            (native_result(probability=0.4), "a", "ниже порога"),
            (native_result(decision="not_model", prediction="", probability=None,
                           status="unavailable", scope=None, results=[]), "a", "not_model"),
        ]
        for result, hellinger_decision, expected in scenarios:
            with self.subTest(expected=expected):
                detector = FakeDetector(result)
                backend = dubias_backends.select("hybrid", bank=BANK, detector=detector)
                with patch("dubias_backends.dubias.rank",
                           return_value=self.verdict(hellinger_decision)):
                    record = backend.evaluate(series_rows())
                self.assertEqual(record["backend"], "hybrid")
                self.assertIsNone(record["decision"])
                self.assertTrue(record["abstained"])
                self.assertIn(expected, record["abstention_reason"])
                self.assertNotIn("подмен", record["abstention_reason"].lower())

    def test_incompatible_series_skips_rankers_and_abstains(self):
        detector = FakeDetector()
        backend = dubias_backends.select("hybrid", bank=BANK, detector=detector)
        with patch("dubias_backends.dubias.rank") as rank:
            record = backend.evaluate(series_rows(probes=("dubias_300", "dubias_311")))
        self.assertIsNone(record["decision"])
        self.assertTrue(record["abstained"])
        self.assertIn("неполный набор", record["abstention_reason"])
        self.assertIsNone(record["hellinger_decision"])
        self.assertEqual(detector.calls, [])
        rank.assert_not_called()

    def test_native_error_stays_hybrid_abstention(self):
        detector = FakeDetector(error=dubias_native.NativeError("boom"))
        backend = dubias_backends.select("hybrid", bank=BANK, detector=detector)
        with patch("dubias_backends.dubias.rank", return_value=self.verdict("a")) as rank:
            record = backend.evaluate(series_rows())
        self.assertEqual(record["backend"], "hybrid")
        self.assertIsNone(record["decision"])
        self.assertTrue(record["abstained"])
        self.assertEqual(record["hellinger_decision"], "a")
        self.assertTrue(record["error"])
        self.assertEqual(rank.call_count, 1)

    def test_hellinger_error_stays_hybrid_abstention(self):
        detector = FakeDetector(native_result(probability=0.9))
        backend = dubias_backends.select("hybrid", bank=BANK, detector=detector)
        with patch("dubias_backends.dubias.rank", side_effect=ValueError("boom")) as rank:
            record = backend.evaluate(series_rows())
        self.assertEqual(record["backend"], "hybrid")
        self.assertEqual(record["candidate"], "a")
        self.assertIsNone(record["decision"])
        self.assertTrue(record["abstained"])
        self.assertTrue(record["error"])
        self.assertIsNone(record["hellinger_decision"])
        self.assertIn("Ошибка backend hellinger", record["abstention_reason"])
        self.assertEqual(rank.call_count, 1)


class EngineBackendIntegrationTests(unittest.TestCase):
    def test_hellinger_default_behavior_is_preserved(self):
        bank = {"models": {"a": {"family": "t"}}}
        verdict = {"ranking": [{"model": "a", "family": "t", "distance": 0.1,
                                "samples": 5, "trust": "third-party"}],
                   "decision": "a", "reason": "ok"}
        doc = document(series_rows(1) + series_rows(2))
        with patch("engine.dubias.rank", return_value=verdict) as rank:
            result = engine.analyze(doc, bank=bank)["results"]["chat"]
        self.assertEqual([len(call.args[0]) for call in rank.call_args_list], [3, 3])
        self.assertEqual(result["candidate"], "a")
        self.assertEqual(result["candidate_family"], "t")
        self.assertEqual(result["confidence"], dubias_backends.HELLINGER_CONFIDENCE)
        self.assertEqual(result["stability"], "Числовые серии · a / a")
        self.assertEqual(result["number_rank"]["backend"], "hellinger")
        self.assertEqual(result["number_rank"]["decision"], "a")
        self.assertFalse(result["number_rank"]["abstained"])
        self.assertIsNone(result["number_rank"]["abstention_reason"])
        self.assertEqual(set(result["number_rank"]["series"][0]),
                         {"ranking", "decision", "reason"})

    def test_hellinger_without_bank_does_not_add_numeric_section(self):
        result = engine.analyze(document(series_rows()))["results"]["chat"]
        self.assertNotIn("number_rank", result)

    def test_native_engine_aggregates_rounds_and_metadata(self):
        detector = FakeDetector(native_result(probability=0.9))
        backend = dubias_backends.select("native", detector=detector)
        doc = document(series_rows(1) + series_rows(2))
        result = engine.analyze(doc, backend=backend)["results"]["chat"]
        number = result["number_rank"]
        self.assertEqual(number["backend"], "native")
        self.assertEqual(number["decision"], "a")
        self.assertFalse(number["abstained"])
        self.assertFalse(number["holdout_metrics_applied"])
        self.assertIn("не является вероятностью", " ".join(number["limitations"]))
        self.assertEqual(len(number["series"]), 2)
        self.assertEqual(result["candidate"], "a")
        self.assertEqual(result["candidate_family"], "fam-a")
        self.assertIn("не подтверждает подлинность", result["confidence"])
        self.assertEqual(result["stability"], "Числовые серии (native) · a / a")
        self.assertEqual(result["routing"], [])

    def test_native_single_accepted_round_or_unknown_abstains_not_substitution(self):
        detector = FakeDetector(native_result(probability=0.9))
        backend = dubias_backends.select("native", detector=detector)
        doc = document(series_rows(1))
        result = engine.analyze(doc, backend=backend)["results"]["chat"]
        self.assertEqual(result["number_rank"]["decision"], None)
        self.assertTrue(result["number_rank"]["abstained"])
        self.assertIn("Только одна серия", result["number_rank"]["abstention_reason"])
        self.assertEqual(result["candidate"], probes.UNKNOWN)
        self.assertFalse(any("подмен" in item.lower()
                             for item in result["routing"] + result["issues"]))

        unknown = FakeDetector(native_result(decision="not_model", prediction="",
                                             probability=None, status="unavailable",
                                             scope=None, results=[]))
        backend = dubias_backends.select("native", detector=unknown)
        doc = document(series_rows(1) + series_rows(2))
        result = engine.analyze(doc, backend=backend)["results"]["chat"]
        self.assertEqual(result["number_rank"]["decision"], None)
        self.assertTrue(result["number_rank"]["abstained"])
        self.assertEqual(result["number_rank"]["series"][0]["candidate"], None)
        self.assertEqual(result["candidate"], probes.UNKNOWN)
        self.assertFalse(any("подмен" in item.lower()
                             for item in result["routing"] + result["issues"]))

    def test_hybrid_engine_and_report_render(self):
        detector = FakeDetector(native_result(probability=0.9))
        backend = dubias_backends.select("hybrid", bank=BANK, detector=detector)
        doc = document(series_rows(1) + series_rows(2))
        verdict = {"ranking": [{"model": "a", "family": "fam-a", "distance": 0.1,
                                "samples": 5, "trust": "third-party"}],
                   "decision": "a", "reason": "ok"}
        with patch("dubias_backends.dubias.rank", return_value=verdict):
            doc = engine.analyze(doc, backend=backend)
        result = doc["results"]["chat"]
        self.assertEqual(result["number_rank"]["backend"], "hybrid")
        self.assertEqual(result["number_rank"]["decision"], "a")
        self.assertEqual(result["number_rank"]["series"][0]["hellinger_decision"], "a")
        page = report.render(doc)
        self.assertIn("backend hybrid", page)
        self.assertIn("Closed-set probability", page)
        self.assertIn("не подтверждает подлинность", page)


class StingerBackendCliTests(unittest.TestCase):
    def test_cli_explicit_native_backend_offline(self):
        detector = FakeDetector(native_result(probability=0.9))
        with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder):
            path = Path("saved.json")
            path.write_text(json.dumps(document(series_rows(1) + series_rows(2))),
                            encoding="utf8")
            captured = []
            with patch("sys.argv", ["stinger", str(path), "--mode", "offline",
                                    "--backend", "native"]), \
                    patch("stinger.export", side_effect=captured.append), \
                    patch("dubias_backends.dubias_native.load", return_value=detector) as load:
                stinger.main()
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["results"]["chat"]["number_rank"]["backend"], "native")
        self.assertEqual(captured[0]["results"]["chat"]["candidate"], "a")
        load.assert_called_once_with("ref/dubias")

    def test_cli_hybrid_requires_bank_without_fallback(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder):
            path = Path("saved.json")
            path.write_text(json.dumps(document()), encoding="utf8")
            with patch("sys.argv", ["stinger", str(path), "--mode", "offline",
                                    "--backend", "hybrid"]):
                with self.assertRaises(dubias_backends.BackendError):
                    stinger.main()

    def test_cli_dubias_revision_is_forwarded(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder):
            path = Path("saved.json")
            path.write_text(json.dumps(document()), encoding="utf8")
            captured = []
            with patch("sys.argv", ["stinger", str(path), "--mode", "offline",
                                    "--backend", "native", "--bank", "bank.json",
                                    "--dubias-revision", "9db0f21"]), \
                    patch("stinger.export", side_effect=captured.append), \
                    patch("stinger.dubias.load_bank", return_value=BANK) as load_bank, \
                    patch("stinger.dubias_backends.select", return_value=None) as select, \
                    patch("stinger.engine.analyze", return_value={}) as analyze:
                stinger.main()
        self.assertEqual(len(captured), 1)
        load_bank.assert_called_once_with("bank.json", "9db0f21")
        select.assert_called_once_with("native", bank=BANK, repo="ref/dubias", revision="9db0f21")
        self.assertEqual(analyze.call_args.kwargs["revision"], "9db0f21")
        self.assertEqual(analyze.call_args.kwargs["repository"], "ref/dubias")

    def test_engine_forwards_dubias_revision(self):
        with patch("engine.dubias_backends.select", return_value=None) as select:
            engine.analyze(document(), bank=BANK, backend="native",
                           repository="repo", revision="9db0f21")
        select.assert_called_once_with("native", bank=BANK, repo="repo", revision="9db0f21")

    def test_runtime_run_passes_backend_to_engine(self):
        detector = FakeDetector(native_result(probability=0.9))
        backend = dubias_backends.select("native", detector=detector)
        c = json.loads(stinger.read("example.json"))
        jobs = stinger.plan(c, "quick")
        rows = base_rows() + series_rows(1) + series_rows(2)

        async def fake_execute(*args, **kwargs):
            return {"chat": rows}, Decimal(0), True, None

        with patch("stinger.scheduler.execute", side_effect=fake_execute):
            doc = asyncio.run(stinger.run(c, jobs, "", Decimal(0), [], "quick",
                                          backend=backend))
        result = doc["results"]["chat"]
        self.assertEqual(result["number_rank"]["backend"], "native")
        self.assertEqual(result["number_rank"]["decision"], "a")
        self.assertEqual(result["candidate"], "a")


if __name__ == "__main__":
    unittest.main()
