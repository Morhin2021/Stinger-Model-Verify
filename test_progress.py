"""Проверка CLI и событий планировщика без сети и реальных ожиданий."""
import asyncio
import contextlib
from decimal import Decimal
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import collection
from progress import Progress
import scheduler
import stinger
from test_collection import local_profile, manifest, source
from test_scheduler import charge, job


class Clock:
    now = 0.0

    def monotonic(self):
        return self.now

    def time(self):
        return 1_800_000_000 + self.now

    async def sleep(self, seconds):
        self.now += seconds


class Terminal(io.StringIO):
    def isatty(self):
        return True

    def fileno(self):
        return 2


class ProgressTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.log = io.StringIO()
        self.profile = dict(apis=["chat"], rpm=12, timeout=30)
        self.enterContext(patch.object(scheduler, "time", self.clock))
        self.enterContext(patch.object(asyncio, "sleep", self.clock.sleep))
        self.enterContext(patch("http.client.HTTPConnection", side_effect=AssertionError("сеть")))
        self.enterContext(patch("http.client.HTTPSConnection", side_effect=AssertionError("сеть")))

    def execute(self, jobs, request, path=None, resume=False, estimate=Decimal(1)):
        progress = Progress("quick", stream=self.log, clock=self.clock.monotonic)
        try:
            return asyncio.run(scheduler.execute(
                self.profile, jobs, "private-key", estimate, request, charge,
                path, resume, progress=progress))
        finally:
            if progress.timer is not None:
                self.assertTrue(progress.timer.cancelled())

    def test_rpm_eta_and_usage_follow_actual_latency(self):
        delays = iter([1, 11, 1])

        def request(*args):
            self.clock.now += next(delays)
            return dict(status="ok", input=3, output=1)

        self.log = Terminal()
        with patch("os.get_terminal_size", return_value=os.terminal_size((140, 24))):
            result = self.execute([job("choice0"), job("math"), job("tool")], request)
        self.assertEqual(result[1:], (Decimal("0.012"), True, None))
        text = self.log.getvalue()
        self.assertIn("1/3 33% rate-limit:math 4s elapsed=00:01 ETA=00:10", text)
        self.assertIn("2/3 66% tool timeout=30s elapsed=00:16 ETA=00:04", text)
        self.assertIn("3/3 100% done elapsed=00:17 ETA=00:00 ok=3 err=0 retry=0 tok=9/3 USD=0.012", text)
        self.assertEqual(text.count("\n"), 1)
        self.assertTrue(text.endswith("\n"))

    def test_tpm_wait_and_timeout_tick_at_80_columns(self):
        self.profile["tpm"] = 35
        self.log = Terminal()
        calls = []

        def schedule(delay, callback):
            calls.append((delay, callback))
            return Mock()

        async def dispatch(*args):
            delay, tick = calls.pop()
            self.clock.now += delay
            tick()
            return dict(status="ok", input=20, output=5)

        async def wait(seconds):
            self.assertEqual(seconds, 59)
            delay, tick = calls.pop()
            self.clock.now += delay
            tick()
            self.clock.now += seconds - delay

        with patch("os.get_terminal_size", return_value=os.terminal_size((80, 24))), \
                patch("asyncio.BaseEventLoop.call_later", side_effect=schedule), \
                patch.object(asyncio, "sleep", wait), patch.object(asyncio, "to_thread", dispatch):
            self.execute([job()] * 2, None)
        lines = self.log.getvalue().split("\r")
        self.assertTrue(all(len(line) < 80 for line in lines[:-1]))
        self.assertTrue(any("request t-29s" in line for line in lines))
        self.assertTrue(any("rate-limit 58s 00:02 ETA=00:59" in line for line in lines))
        self.assertIn("tok=40/10 USD=0.05", lines[-1])

    def test_stop_reasons_missing_usage_and_redaction(self):
        for status, reason in [("timeout", "timeout"), ("HTTP 429", "429"),
                               ("transport_error", "transport"), ("HTTP 403", "403")]:
            with self.subTest(status=status):
                self.log = io.StringIO()
                request = Mock(side_effect=[dict(status="private-status", input=7, output=True),
                                            dict(status=status, error_detail="private-response")])
                result = self.execute([job("guard_private-name", "private-answer", b"private-body")] * 3,
                                      request)
                self.assertEqual(result[1:], (Decimal(0), False, status))
                self.assertEqual(request.call_count, 2)
                text = self.log.getvalue()
                self.assertNotIn("private", text)
                self.assertNotIn("\r", text)
                self.assertNotIn("\x1b", text)
                self.assertIn(f"2/3 66% stop:{reason}", text)
                self.assertIn("ETA=- ok=0 err=2 retry=0 tok=7/0 USD=0 partial", text)

    def test_narrow_tty_never_displays_truncated_price(self):
        self.log = Terminal()
        with patch("os.get_terminal_size", return_value=os.terminal_size((61, 24))):
            self.execute([job()] * 2, lambda *_: dict(status="ok", input=100, output=23))
        frames = self.log.getvalue().split("\r")
        for frame in frames[:-1]:
            self.assertLess(len(frame), 61)
            if "$" in frame:
                self.assertIn(frame.split("$")[1].strip(), ["0", "0.123"])
        self.assertIn("USD=0.246", frames[-1])

    def test_budget_and_broken_pipe(self):
        request = Mock(return_value=dict(status="ok", input=1, output=1))
        self.execute([job()], request, estimate=Decimal(0))
        request.assert_not_called()
        self.assertIn("0/1 0% stop:budget", self.log.getvalue())
        self.log = Mock()
        self.log.isatty.return_value = False
        self.log.write.side_effect = BrokenPipeError
        self.assertIsNone(self.execute([job()] * 2, request)[3])
        self.assertEqual(request.call_count, 2)
        self.log.write.assert_called_once()

    def test_early_wakeup_does_not_duplicate_wait_in_log(self):
        sleeps = []

        async def early(seconds):
            sleeps.append(seconds)
            self.clock.now += seconds - (0.005 if len(sleeps) == 1 else 0)

        with patch.object(asyncio, "sleep", early):
            self.execute([job()] * 2, lambda *_: dict(status="ok", input=1, output=2))
        self.assertEqual(len(sleeps), 2)
        self.assertEqual(self.clock.now, 5)
        self.assertEqual(self.log.getvalue().count("rate-limit"), 1)

    def test_exception_closes_progress_without_logging_message(self):
        request = Mock(side_effect=RuntimeError("private-error"))
        with self.assertRaises(RuntimeError):
            self.execute([job()], request)
        self.assertIn("0/1 0% failed", self.log.getvalue())
        self.assertNotIn("private", self.log.getvalue())

    def test_cancel_inflight_resume_and_completed_resume(self):
        jobs = [job()] * 3
        ok = dict(status="ok", input=2, output=3)
        request = Mock(side_effect=[ok, KeyboardInterrupt(), ok.copy()])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "state.json")
            with self.assertRaises(KeyboardInterrupt):
                self.execute(jobs, request, path)
            self.assertIn("1/3 33% cancelled", self.log.getvalue())
            self.clock.now += 10000
            self.log = io.StringIO()
            result = self.execute(jobs, request, path, True)
            self.assertEqual(result[1:], (Decimal("0.010"), False, None))
            self.assertIn("2/3 66% resume elapsed=00:00 ETA=? ok=1 err=0 retry=0 unknown=1 "
                          "tok=2/3 USD=0.005 partial", self.log.getvalue())
            self.log = io.StringIO()
            self.assertEqual(self.execute(jobs, request, path, True), result)
            self.assertIn("3/3 100% resume elapsed=00:00 ETA=00:00", self.log.getvalue())
            self.assertIn("ok=2 err=0 retry=0 unknown=1 tok=4/6 USD=0.010 partial", self.log.getvalue())
            self.assertEqual(request.call_count, 3)

    def test_async_cancel_while_waiting_keeps_only_sent_request(self):
        request = Mock(return_value=dict(status="ok", input=1, output=1))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "state.json")
            with patch.object(asyncio, "sleep", side_effect=asyncio.CancelledError), \
                    self.assertRaises(asyncio.CancelledError):
                self.execute([job()] * 2, request, path)
            self.assertIn("1/2 50% cancelled", self.log.getvalue())
            self.assertEqual(len(json.loads(path.read_text(encoding="utf-8"))["entries"]), 1)
            self.execute([job()] * 2, request, path, True)
            self.assertEqual(request.call_count, 2)
            self.assertIn("2/2 100% done elapsed=00:05", self.log.getvalue())

    def test_cli_modes_redirect_and_quiet(self):
        for mode, flags in [("quick", []), ("deep", []), ("forensic", []),
                            ("quick", ["--no-progress"])]:
            with self.subTest(mode=mode, flags=flags), tempfile.TemporaryDirectory() as folder:
                profile = local_profile()
                total = len(stinger.plan(profile, mode))
                argv = ["stinger", "config", "--mode", mode, "--execute", "--checkpoint",
                        str(Path(folder, "state.json")), *flags]
                with patch("sys.argv", argv), patch("stinger.read", return_value=json.dumps(profile)), \
                        patch("builtins.input", side_effect=lambda s: s.split("введите ")[1].split(" >")[0]), \
                        patch("stinger.request", side_effect=lambda *_: dict(status="ok", input=1, output=2)), \
                        patch("stinger.export") as export, patch("engine.analyze", side_effect=lambda doc, *a, **k: doc), \
                        contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                    stinger.main()
                self.assertNotIn("ETA=", out.getvalue())
                self.assertNotIn("progress", export.call_args.args[0])
                if flags:
                    self.assertEqual(err.getvalue(), "")
                else:
                    self.assertIn(f"{mode} {total}/{total} 100% done", err.getvalue())
                    self.assertLessEqual(len(err.getvalue().splitlines()), 6)

    def test_collection_counts_only_previously_attempted_requests(self):
        data = manifest([source("local-1", "local_model", local_profile())])
        ok = dict(status="ok", input=2, output=1)
        attempts = [ok.copy(), dict(status="timeout"), dict(status="timeout")]
        attempts += [ok.copy() for _ in range(6)] + [dict(status="timeout")]
        with tempfile.TemporaryDirectory() as root, contextlib.redirect_stderr(self.log), \
                patch("stinger.request", side_effect=attempts) as request, \
                patch("engine.analyze", side_effect=lambda doc, *a, **k: doc):
            collection.execute_collection(data, root=root, show_progress=True)
            collection.execute_collection(data, root=root, resume=True, retry_incomplete=True,
                                          show_progress=True)
            result = collection.execute_collection(data, root=root, resume=True, retry_incomplete=True,
                                                   show_progress=True)
        self.assertEqual(result["retried"], 1)
        self.assertEqual(request.call_count, 10)
        self.assertIn("collection:retry 7/7 100% stop:timeout", self.log.getvalue())
        self.assertIn("ok=6 err=1 retry=2 tok=12/6", self.log.getvalue())
