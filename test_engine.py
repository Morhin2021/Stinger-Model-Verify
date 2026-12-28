import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import engine
import evaluation
import probes
import registry
import report
import stinger


def fixture(digit="1", tag="m", delay=1):
    rows = [dict(probe=f"choice{i}", digit=digit, input=i+2, status="ok", latency_s=delay,
                 ttft_s=None, tokens_s=None, model_tag=tag) for i in range(3) for _ in range(5)]
    return dict(provider="fixture", model="a", timestamp="2026-01-01T00:00:00+00:00", version=1,
                results={"chat": dict(rows=rows, fingerprint=probes.fingerprint(rows))})


class EngineTests(unittest.TestCase):
    def test_metrics(self):
        stats = evaluation.evaluate([
            dict(truth="a", ranking=["a", "b"], decision="a", excluded="b", params="T1"),
            dict(truth="b", ranking=["a", "b"], decision=None, excluded=None, params="T0")])
        self.assertEqual((stats["top1"], stats["top3"], stats["precision"], stats["recall"]),
                         (.5, 1, 1, .5))
        self.assertEqual((stats["fpr"], stats["fnr"], stats["excluded_accuracy"]), (.5, .5, .5))
        self.assertEqual(stats["confusion_matrix"]["b"]["<unknown>"], 1)
        self.assertIsNone(evaluation.evaluate([])["precision"])

    def test_registry(self):
        with tempfile.TemporaryDirectory() as folder:
            item = registry.record(fixture(), "official", "rev", "test", "test")
            path = registry.store(folder, item)
            refs = list(registry.load(folder))
            self.assertEqual(refs[0]["trust"], "user-attested")
            self.assertFalse(registry.compatible(dict(fixture(), timestamp="later"), refs))
            self.assertFalse(registry.compatible(dict(fixture("2"), generation={"temperature": 1}), refs))
            self.assertEqual(len(registry.compatible(fixture("2"), refs)), 1)
            path.write_text("{}")
            with self.assertRaises(ValueError):
                list(registry.load(folder))

    def test_history(self):
        a = dict(fixture(), load_label="normal")
        b = dict(fixture("8", "n"), load_label="busy")
        c = dict(fixture("9"), generation={"temperature": 1})
        r = engine.analyze(a, history=[b, c])["results"]["chat"]
        self.assertIn("busy", str(r["routing"]))
        self.assertEqual(r["parameter_comparison"][0]["distance"], 1)
        self.assertFalse(engine.analyze(fixture(), history=[fixture(delay=99)])["results"]["chat"]["routing"])

    def test_partial_resume_leakage(self):
        prefix, full = fixture(), fixture("8")
        for doc in (prefix, full):
            doc["results"]["chat"]["rows"][0].update(timestamp="same", digit="3")
        self.assertFalse(registry.compatible(full, [prefix]))

    def test_number_batches(self):
        doc = fixture()
        rows = doc["results"]["chat"]["rows"]
        rows.extend(dict(probe=f"dubias_{n}", sequence=[1]*n, status="ok", round=i,
                         latency_s=1, ttft_s=None, tokens_s=None)
                    for n in (300, 311, 323) for i in range(3))
        bank = {"models": {"a": {"family": "test"}}}
        with patch("engine.dubias.rank", return_value=dict(decision="a", reason="ok",
                   ranking=[dict(model="a", distance=.1)])) as rank:
            r = engine.analyze(doc, bank=bank)["results"]["chat"]
            self.assertEqual([len(c.args[0]) for c in rank.call_args_list], [3, 3, 3])
            self.assertEqual(r["candidate"], "a")
            self.assertIn("Dubias", report.render(doc))
            rank.return_value = dict(decision=None, reason="unknown", ranking=[])
            self.assertEqual(engine.analyze(doc, bank=bank)["results"]["chat"]["candidate"], probes.UNKNOWN)

    def test_forensic(self):
        config = json.loads(stinger.read("example.json"))
        jobs = stinger.plan(dict(config, temperature=.4), "forensic")
        self.assertEqual(sum(j[1].startswith("dubias_") for j in jobs), 9)
        self.assertEqual(json.loads(jobs[0][4])["temperature"], .4)
        self.assertNotIn("temperature", json.loads(next(j[4] for j in jobs if j[2] == "reasoning")))

    def test_cli_offline(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder), \
                patch("stinger.request") as request, contextlib.redirect_stdout(io.StringIO()):
            path = Path("test.json")
            path.write_text(json.dumps(fixture()))
            with patch("sys.argv", ["stinger", str(path), "--mode", "offline"]):
                stinger.main()
            self.assertTrue(list(Path("reports").glob("*/report.html")))
            invalid = fixture()
            del invalid["results"]["chat"]["rows"]
            Path("bad.json").write_text(json.dumps(invalid))
            with patch("sys.argv", ["stinger", str(path), "--history", "bad.json"]), self.assertRaises(ValueError):
                stinger.main()
            request.assert_not_called()
