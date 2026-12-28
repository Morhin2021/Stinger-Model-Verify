import asyncio
from decimal import Decimal
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import scheduler


def job(name="probe", expected=None, raw=b"{}"):
    return ("chat", name, "plain", "/chat/completions", raw, expected, 10, 5)


def charge(config, inputs, outputs):
    return Decimal(inputs + outputs) / 1000


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        self.c = dict(apis=["chat"], rpm=600, tpm=1000, model="m")
        self.estimate = Decimal("1")

    def execute(self, jobs, request, path=None, resume=False, estimate=None):
        return asyncio.run(scheduler.execute(
            self.c, jobs, "unused", self.estimate if estimate is None else estimate,
            request, charge, checkpoint=path, resume=resume))

    def test_planning_rpm_and_tpm(self):
        self.assertEqual(scheduler.plan(dict(self.c, rpm=1), [job()] * 3),
                         dict(requests=3, input_tokens=30, output_tokens=15, seconds=120))
        self.assertEqual(scheduler.plan(dict(self.c, tpm=30), [job()] * 3)["seconds"], 60)
        with self.assertRaises(ValueError):
            scheduler.plan(dict(self.c, tpm=14), [job()])

    def test_rolling_window_actual_usage(self):
        window = scheduler.RollingWindow(120, 40)
        window.record(0, 15)
        self.assertEqual(window.earliest(0, 15), 0.5)
        window.account_last(30)
        self.assertEqual(window.earliest(0, 15), 60)
        self.assertEqual(window.earliest(60, 15), 60)

    def test_resume_skips_completed_and_inflight(self):
        jobs = [job()] * 3
        dispatched = []

        def request(*args):
            dispatched.append(1)
            if len(dispatched) == 2:
                raise KeyboardInterrupt
            return dict(status="ok", input=1, output=2)

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "checkpoint.json"
            with self.assertRaises(KeyboardInterrupt):
                self.execute(jobs, request, path)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(saved["entries"]), 2)
            self.assertIsNone(saved["entries"][1]["row"])
            rows, cost, complete, stop = self.execute(jobs, request, path, True)
            self.assertEqual(len(dispatched), 3)
            self.assertEqual([r["status"] for r in rows["chat"]],
                             ["ok", "interrupted_unknown", "ok"])
            self.assertEqual([r["round"] for r in rows["chat"]], [1, 2, 3])
            self.assertTrue(all(r["timestamp"].endswith("+00:00") for r in rows["chat"]))
            self.assertEqual(cost, Decimal(".006"))
            self.assertFalse(complete)
            self.assertIsNone(stop)
            again = self.execute(jobs, request, path, True)
            self.assertEqual(again, (rows, cost, complete, None))
            self.assertEqual(len(dispatched), 3)
            with self.assertRaises(ValueError):
                self.execute(jobs, request, path)
            with self.assertRaises(ValueError):
                self.execute(jobs + [job()], request, path, True)

    def test_random_context_and_budget_resume(self):
        a = job("context_1024", "abcd", b'{"content":"code=abcd"}')
        b = job("context_1024", "efgh", b'{"content":"code=efgh"}')
        self.assertEqual(scheduler._signature(self.c, [a]), scheduler._signature(self.c, [b]))
        calls = []

        def request(*args):
            calls.append(1)
            return dict(status="ok", input=20, output=5)

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "checkpoint.json"
            rows, cost, complete, stop = self.execute([a, job()], request, path, estimate=Decimal(".035"))
            self.assertEqual(len(calls), 1)
            self.assertEqual(cost, Decimal(".025"))
            self.assertTrue(complete)
            self.assertTrue(stop)
            self.execute([b, job()], request, path, True, estimate=Decimal(".035"))
            self.assertEqual(len(calls), 1)

    def test_checkpoint_lock_rejects_concurrent_run(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "checkpoint.json"
            with scheduler._lock(path):
                with self.assertRaises(OSError):
                    self.execute([job()], lambda *_: self.fail("unexpected request"), path)

    def test_checkpoint_write_precedes_request(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "checkpoint.json"
            calls = []
            original = scheduler._save

            def failing_save(target, state):
                if state["entries"]:
                    raise OSError("disk full")
                original(target, state)

            with patch.object(scheduler, "_save", side_effect=failing_save):
                with self.assertRaises(OSError):
                    self.execute([job()], lambda *_: calls.append(1), path)
            self.assertEqual(calls, [])
