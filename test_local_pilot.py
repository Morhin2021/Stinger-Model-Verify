"""SMV-5.3C: только локальные синтетические данные и имитация HTTP."""
from decimal import Decimal
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import collection as c
import dubias
import scheduler
import stinger
from test_collection import fake_doc, local_profile, manifest, official_profile, source


def diagnostic():
    item = source("local", "local_model", local_profile(temperature=0.6, top_p=0.8))
    item["provenance"].pop("weights_sha256")
    item["local_inference"] = c.LOCAL_INFERENCE
    return manifest([item], budget_usd="0")


class LocalCompatibilityTests(unittest.TestCase):
    def test_diagnostic_manifest_is_separate_and_offline(self):
        path = Path("validation/smv53_local_diagnostic_manifest.json")
        data = json.loads(path.read_text(encoding="utf8"))
        self.assertNotEqual(data["collection_id"], "smv53-local-pilot-02")
        self.assertEqual(data["sources"][0]["profile_file"], "../local-qwen.json")
        resolved = local_profile(), data["sources"][0]["provenance"]["config_sha256"]
        with tempfile.TemporaryDirectory() as root, patch.object(c, "_resolve_profile", return_value=resolved), \
                patch("stinger.run", side_effect=AssertionError("сеть")):
            view = c.inspect_collection(data, root, path.parent)
            self.assertEqual((view["batches_count"], view["requests_total"], view["estimated_usd_total"]), (1, 7, "0"))
            self.assertEqual(view["sources"][0]["local_inference"], c.LOCAL_INFERENCE)
            self.assertFalse(view["sources"][0]["eligible_for_validation"])
            self.assertNotIn("local-model", str(view))
            self.assertFalse(list(Path(root).iterdir()))

    def test_local_limits_payload_probes_and_plan_identity(self):
        data = diagnostic()
        original = data["sources"][0]["profile"]
        plan, sources = c._prepare(data)
        local = sources["local"]
        self.assertEqual((len(plan["batches"]), plan["requests_total"]), (1, 7))
        self.assertEqual(plan["estimated_usd_total"], "0")
        self.assertEqual(plan["output_tokens_total"], 4 * 256 + 3 * 4096)
        self.assertEqual(local["profile"]["timeout"], 600)
        self.assertEqual(original["timeout"], 10)
        default = c.batch_jobs(original)
        for i, (before, after) in enumerate(zip(default, local["jobs"], strict=True)):
            self.assertEqual(before[:4], after[:4])
            self.assertEqual(before[5], after[5])
            old, new = json.loads(before[4]), json.loads(after[4])
            self.assertEqual(old.pop("max_completion_tokens"), [32, 32, 32, 64, 2048, 2048, 2048][i])
            self.assertEqual(new.pop("max_tokens"), after[7])
            self.assertEqual(old, new)
            self.assertEqual(after[6], len(after[4]) + 256)
            self.assertEqual(plan["sources"][0]["requests_per_batch"][i]["payload_bytes"], len(after[4]))
            if i >= 4:
                self.assertEqual(new["messages"], [{"role": "user", "content": dubias.challenge(c.NUMERIC_COUNTS[i-4])}])
        data["sources"][0].pop("local_inference")
        self.assertNotEqual(c.plan_collection(data)["batches"][0]["source_digest"], local["source_digest"])
        self.assertNotEqual(scheduler._signature(original, default),
                            scheduler._signature(local["profile"], local["jobs"]))

    def test_local_only_and_tpm_guard(self):
        for changes in ({"type": "official_api", "profile": official_profile(),
                         "provenance": source("x", "official_api", official_profile())["provenance"]},
                        {"profile": local_profile(apis=["responses"])},
                        {"profile": local_profile(tpm=4000)}, {"local_inference": "other"}):
            data = diagnostic()
            data["sources"][0].update(changes)
            with self.assertRaises(c.CollectionError):
                c.plan_collection(data)

    def test_deadline_shutdown_vs_early_broken_pipe(self):
        profile = local_profile()
        job = c.batch_jobs(profile)[4]
        for fired in (True, False):
            with patch("http.client.HTTPConnection") as conn, patch("threading.Timer") as timer:
                def receive():
                    if fired:
                        _, expire, args = timer.call_args.args
                        expire(*args)
                    raise BrokenPipeError("private")
                conn.return_value.getresponse.side_effect = receive
                result = stinger.request(profile, job, None)
                self.assertEqual(result["deadline_fired"], fired)
                self.assertEqual(result["status"], "timeout" if fired else "transport_error")
                self.assertEqual(result["error_reason"], "timeout" if fired else "broken_pipe")
                self.assertNotIn("private", str(result))
                conn.return_value.close.assert_called_once()
                timer.return_value.cancel.assert_called_once()

    def test_one_batch_through_scheduler_http_and_registry(self):
        data = diagnostic()
        def reply():
            raw = http.return_value.request.call_args.args[2]
            body = json.loads(raw)
            if body["stream"]:
                event = {"choices": [{"delta": {"content": "391"}, "finish_reason": "stop"}]}
                payload = f"data: {json.dumps(event)}\n\ndata: [DONE]\n\n"
            else:
                text = "7" if body["max_tokens"] == 256 else ",".join(["5"] * int(body["messages"][0]["content"].split()[1]))
                payload = json.dumps({"choices": [{"finish_reason": "stop", "message": {
                    "content": text, "reasoning_content": "private"}}]})
            response = io.BytesIO(payload.encode())
            response.status = 200
            return response

        with tempfile.TemporaryDirectory() as root, patch("http.client.HTTPConnection") as http:
            http.return_value.getresponse.side_effect = reply
            result = c.execute_collection(data, root=root)
            self.assertEqual((result["completed"], http.call_count), (1, 7))
            for call in http.call_args_list:
                self.assertEqual(call.kwargs["timeout"], 600)
            for call in http.return_value.request.call_args_list:
                self.assertEqual(call.args[3], {"Content-Type": "application/json"})
            report = json.loads(next(Path(root).glob("**/reports/*.json")).read_text(encoding="utf8"))
            self.assertEqual(report["generation"]["local_inference"], c.LOCAL_INFERENCE)
            rows = report["results"]["chat"]["rows"]
            self.assertEqual([len(r["sequence"]) for r in rows[4:]], [300, 311, 323])
            self.assertNotIn("private", str(report))

    def test_length_and_reasoning_cannot_supply_numeric_evidence(self):
        profile = c._prepare(diagnostic())[1]["local"]["profile"]
        job = c.batch_jobs(profile, c.LOCAL_INFERENCE)[4]
        numbers = "7 " * 300
        for finish, content in (("length", numbers), ("stop", ""), ("stop", f"<think>{numbers}</think>5")):
            response = io.BytesIO(json.dumps({"choices": [{"finish_reason": finish,
                "message": {"content": content, "reasoning_content": numbers}}]}).encode())
            response.status = 200
            with patch("http.client.HTTPConnection") as client:
                client.return_value.getresponse.return_value = response
                row = stinger.request(profile, job, None)
                self.assertFalse(row.get("sequence"))
                if finish == "length":
                    self.assertEqual(row["error_code"], "length_limit")
        legacy = local_profile()
        response = io.BytesIO(json.dumps({"choices": [{"finish_reason": "stop",
            "message": {"content": "<think></think>" + numbers}}]}).encode())
        response.status = 200
        with patch("http.client.HTTPConnection") as client:
            client.return_value.getresponse.return_value = response
            self.assertEqual(stinger.request(legacy, c.batch_jobs(legacy)[4], None)["sequence"], [7] * 300)
        for idx, change in ((0, {"digit": None}), (4, {"sequence": [1] * 79}),
                            (5, {"evidence": False}), (6, {"probe": "dubias_300"})):
            doc = fake_doc()
            doc["results"]["chat"]["rows"][idx].update(change)
            self.assertFalse(c._all_rows_ok(doc, c.batch_jobs(profile)))


class PilotRecoveryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.data = diagnostic()
        self.env = {"STINGER_API_KEY": "synthetic"}

    def run_collection(self, runner, **kwargs):
        return c.execute_collection(self.data, self.root, runner=runner, environ=self.env, **kwargs)

    def initial_failure(self):
        result = self.run_collection(lambda *a, **kw: {"stop": "timeout"})
        self.index = Path(result["index"])
        plan, sources = c._prepare(self.data, self.root)
        self.batch = plan["batches"][0]
        self.source = sources[self.batch["source_id"]]
        self.retry = c._attempt_checkpoint(self.batch, 2)

    def current(self):
        return json.loads(self.index.read_text(encoding="utf8"))["items"][self.batch["batch_id"]]

    def orphan(self, rows):
        signature = scheduler._signature(self.source["profile"], self.source["jobs"])
        scheduler._save(self.retry, dict(version=1, plan=signature,
                                        entries=[dict(start=10+i, row=r) for i, r in enumerate(rows)]))

    def test_pilot_orphan_inspect_recover_retry_and_lock(self):
        self.initial_failure()
        self.orphan([{"status": "invalid_response", "error_code": "length_limit"}] + [{"status": "ok"}] * 3 + [None])
        before = self.retry.read_bytes()
        view = c.inspect_collection(self.data, self.root)
        self.assertTrue(view["recovery_needed"])
        self.assertEqual(self.current()["attempt"], 1)
        with scheduler._lock(self.index):
            with self.assertRaises(OSError):
                c.inspect_collection(self.data, self.root, recover=True)
        self.assertTrue(c.inspect_collection(self.data, self.root, recover=True)["index_changed"])
        self.assertFalse(c.inspect_collection(self.data, self.root, recover=True)["index_changed"])
        self.assertEqual(self.current()["reason"], "interrupted_unknown")
        self.assertEqual(self.current()["attempt"], 2)
        runner = Mock(return_value=fake_doc())
        self.run_collection(runner, resume=True)
        runner.assert_not_called()
        self.run_collection(runner, resume=True, retry_incomplete=True)
        self.assertTrue(runner.call_args.kwargs["checkpoint"].endswith(".attempt3.json"))
        self.assertFalse(runner.call_args.kwargs["resume"])
        self.assertEqual(self.retry.read_bytes(), before)

    def test_resume_clean_prefix_same_attempt(self):
        self.initial_failure()
        self.orphan([{"status": "ok", "probe": "choice0", "digit": "7"}])
        runner = Mock(return_value=fake_doc())
        result = self.run_collection(runner, resume=True, retry_incomplete=True)
        self.assertEqual(result["completed"], 1)
        self.assertEqual(runner.call_args.kwargs, {"checkpoint": str(self.retry), "resume": True})
        self.assertEqual(self.current()["attempt"], 2)

    def test_invalid_prefix_does_not_send_tail(self):
        self.initial_failure()
        self.orphan([{"status": "ok", "probe": "choice0", "digit": None}])
        never = Mock()
        self.run_collection(never, resume=True)
        never.assert_not_called()
        self.assertEqual(self.current()["reason"], "rows_not_ok")

    def test_orphan_base_without_index_is_not_adopted(self):
        plan, sources = c._prepare(self.data, self.root)
        self.batch = plan["batches"][0]
        self.source = sources["local"]
        self.retry = Path(self.batch["checkpoint"])
        self.retry.parent.mkdir(parents=True)
        self.index = Path(plan["root"]) / "index.json"
        for rows, reason in (([], "unverified_origin"), ([None], "interrupted_unknown")):
            self.orphan(rows)
            self.assertTrue(c.inspect_collection(self.data, self.root)["recovery_needed"])
            self.assertFalse(self.index.exists())
            state = c._new_state(plan["collection_id"])
            c._reconcile_attempts(state, plan, sources)
            self.assertEqual(state["items"][self.batch["batch_id"]]["reason"], reason)
        before = self.retry.read_bytes()
        with patch("stinger.run", side_effect=AssertionError("вызов runner")):
            result = c.execute_collection(self.data, self.root, resume=True)
        self.assertEqual(result["incomplete"], 1)
        self.assertEqual(self.retry.read_bytes(), before)

    def test_commit_rollback_without_checkpoint_needs_explicit_retry(self):
        with patch.object(c, "_save_report", side_effect=OSError), self.assertRaises(OSError):
            self.run_collection(Mock(return_value=fake_doc()))
        with patch("stinger.run", side_effect=AssertionError("вызов runner")):
            result = c.execute_collection(self.data, self.root, resume=True)
        self.assertEqual(result["incomplete"], 1)
        runner = Mock(return_value=fake_doc())
        self.run_collection(runner, resume=True, retry_incomplete=True)
        self.assertTrue(runner.call_args.kwargs["checkpoint"].endswith("attempt2.json"))

    def test_explicit_scheduler_and_wrapped_runner_do_not_adopt_base(self):
        for explicit in (True, False):
            with tempfile.TemporaryDirectory() as tmp, patch("stinger.run", side_effect=AssertionError("вызов runner")):
                self.root = Path(tmp)
                plan, sources = c._prepare(self.data, self.root)
                self.source = sources["local"]
                self.retry = Path(plan["batches"][0]["checkpoint"])
                self.retry.parent.mkdir(parents=True)
                self.orphan([None])
                before = self.retry.read_bytes()
                runner = stinger.run if explicit else Mock(side_effect=AssertionError("вызов runner"))
                self.assertEqual(self.run_collection(runner, resume=True)["incomplete"], 1)
                self.assertEqual(self.retry.read_bytes(), before)

    def test_external_base_and_scheduler_retry_without_index_fail_before_write(self):
        self.data = manifest([source("official", "official_api", official_profile())])
        plan, sources = c._prepare(self.data, self.root)
        self.source = sources["official"]
        self.assertGreater(self.source["estimate_batch"], 0)
        base = Path(plan["batches"][0]["checkpoint"])
        base.parent.mkdir(parents=True)
        scheduler._save(base, {"old": True})
        self.retry = c._attempt_checkpoint(plan["batches"][0], 2)
        self.orphan([None])
        before = base.read_bytes(), self.retry.read_bytes()
        never = Mock()
        with patch.object(self, "env", never), self.assertRaisesRegex(c.CollectionError, "Смешанные"):
            self.run_collection(never, resume=True, retry_incomplete=True)
        self.assertFalse(never.mock_calls)
        self.assertFalse((Path(plan["root"]) / "index.json").exists())
        self.assertEqual((base.read_bytes(), self.retry.read_bytes()), before)

    def test_random_guard_budget_keeps_original_estimate(self):
        profile = official_profile(input_usd_m="1", output_usd_m="0", guard_probes=["vision"])
        self.data = manifest([source("official", "official_api", profile)])
        short = c.batch_jobs(profile)
        # Два синтетических размера изображения при том же профиле.
        long = list(short)
        index = next(i for i, j in enumerate(short) if j[1] == "guard_vision")
        job = long[index]
        long[index] = (*job[:4], job[4] + b" " * 500, job[5], job[6] + 500, job[7])
        low = sum(j[6] for j in short)
        self.data["budget_usd"] = format(Decimal(2 * low + 1) / 1000000, "f")
        self.assertGreater(low, 500)
        with patch.object(c, "batch_jobs", return_value=long):
            self.initial_failure()
        self.assertEqual(Decimal(self.current()["reserved_usd"]), Decimal(low + 500) / 1000000)
        with patch.object(c, "batch_jobs", return_value=short):
            never = Mock()
            with self.assertRaisesRegex(c.CollectionError, "Бюджет"):
                self.run_collection(never, resume=True, retry_incomplete=True)
            never.assert_not_called()
            state = json.loads(self.index.read_text(encoding="utf8"))
            state["items"][self.batch["batch_id"]].pop("reserved_usd")
            scheduler._save(self.index, state)
            with self.assertRaisesRegex(c.CollectionError, "резерв"):
                self.run_collection(never, resume=True)
            never.assert_not_called()

    def test_random_guard_plan_is_not_resumed_with_different_nonce(self):
        self.data = manifest([source("local", "local_model", local_profile(guard_probes=["cache"]))])
        def stop(profile, jobs, *args, checkpoint, **kwargs):
            scheduler._save(Path(checkpoint), dict(version=1, plan=scheduler._signature(profile, jobs), entries=[]))
            raise KeyboardInterrupt
        with patch("guard_check_advanced.secrets.token_hex", return_value="123456789abc"), self.assertRaises(KeyboardInterrupt):
            self.run_collection(stop)
        with patch("guard_check_advanced.secrets.token_hex", return_value="abcdef123456"):
            never = Mock()
            result = self.run_collection(never, resume=True)
            never.assert_not_called()
            self.assertEqual(result["incomplete"], 1)
            runner = Mock(return_value={"stop": "timeout"})
            self.run_collection(runner, resume=True, retry_incomplete=True)
            self.assertFalse(runner.call_args.kwargs["resume"])
            self.assertTrue(runner.call_args.kwargs["checkpoint"].endswith("attempt2.json"))

    def test_cancellation_journal_precedes_runner_and_excludes_competitor(self):
        self.initial_failure()
        def cancel(*args, **kwargs):
            self.assertEqual(self.current()["attempt"], 2)
            self.assertEqual(self.current()["status"], "in_progress")
            with self.assertRaises(OSError):
                self.run_collection(Mock(), resume=True)
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_collection(cancel, resume=True, retry_incomplete=True)
        never = Mock()
        self.run_collection(never, resume=True)
        never.assert_not_called()
        self.assertEqual(self.current()["reason"], "interrupted_unknown")

    def test_bad_signature_or_gap_fails_before_request(self):
        self.initial_failure()
        before = self.index.read_bytes()
        scheduler._save(self.retry, dict(version=1, plan="other", entries=[]))
        never = Mock()
        with self.assertRaises(c.CollectionError):
            self.run_collection(never, resume=True, retry_incomplete=True)
        self.retry.rename(c._attempt_checkpoint(self.batch, 3))
        with self.assertRaises(c.CollectionError):
            self.run_collection(never, resume=True, retry_incomplete=True)
        never.assert_not_called()
        self.assertEqual(self.index.read_bytes(), before)

    def test_orphan_consumes_source_or_manifest_budget_before_key(self):
        for source_limit in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                self.root = Path(tmp)
                self.data = manifest([source("official", "official_api", official_profile())])
                cost = Decimal(c.plan_collection(self.data)["estimated_usd_total"])
                target = self.data["sources"][0]["profile"] if source_limit else self.data
                target["budget_usd"] = format(2 * cost, "f")
                self.initial_failure()
                self.orphan([None])
                never = Mock()
                with patch.object(self, "env", never), self.assertRaisesRegex(c.CollectionError, "Бюджет"):
                    self.run_collection(never, resume=True, retry_incomplete=True)
                self.assertFalse(never.mock_calls)
                self.assertEqual(self.current()["attempt"], 2)
                summary = self.run_collection(never, resume=True)
                self.assertEqual(Decimal(summary["estimated_usd_cumulative"]), cost * 2)
