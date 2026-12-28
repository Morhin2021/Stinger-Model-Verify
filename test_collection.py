"""SMV-5.3A/B: тесты инфраструктуры сбора эталонов (без сети и реальных API)."""
import contextlib
from decimal import Decimal
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import collection
import probes
import registry


def official_profile(**changes):
    profile = {
        "provider": "Official", "base": "https://api.example.com/v1",
        "model": "official-model", "apis": ["chat"],
        "input_usd_m": "0.10", "output_usd_m": "0.40", "budget_usd": "10",
        "timeout": 30, "rpm": 120, "repeats": 1, "context_words": [],
    }
    profile.update(changes)
    return profile


def local_profile(**changes):
    profile = {
        "provider": "Local", "base": "http://127.0.0.1:1234/v1",
        "model": "local-model", "apis": ["chat"],
        "input_usd_m": "0", "output_usd_m": "0", "budget_usd": "0",
        "timeout": 10, "rpm": 600, "repeats": 1, "context_words": [],
    }
    profile.update(changes)
    return profile


def source(source_id, source_type, profile, batches=1, **provenance_changes):
    provenance = {
        "category": "official" if source_type == "official_api" else (
            "user" if source_type == "local_model" else "third-party"),
        "revision": "rev-1", "source": "https://source.example/spec",
        "license": "MIT", "attestation": "operator-confirmed",
    }
    if source_type == "local_model":
        provenance["weights_sha256"] = "a" * 64
    provenance.update(provenance_changes)
    return {"id": source_id, "type": source_type, "batches": batches,
            "profile": profile, "provenance": provenance}


def manifest(sources, **changes):
    value = {
        "schema": collection.SCHEMA, "version": collection.VERSION,
        "collection_id": "smv53-test", "budget_usd": "100",
        "split_weights": {"reference": 0.25, "calibration": 0.25, "holdout": 0.50},
        "sources": sources,
    }
    value.update(changes)
    return value


def fake_doc(model="local-model", provider="Local", timestamp="2026-12-28T00:00:00+00:00",
             variant=0):
    digit = str(variant % 10)
    sequence_value = (variant % 355) + 1
    rows = [dict(probe=f"choice{i}", kind="plain", round=1, timestamp=timestamp,
                 status="ok", digit=digit, input=10, output=5, model_tag="m",
                 alias=False, latency_s=0.1, ttft_s=None, tokens_s=None)
            for i in range(3)]
    rows.append(dict(probe="math", kind="stream", round=1, timestamp=timestamp,
                     status="ok", input=11, output=5, correct=True, latency_s=0.1,
                     ttft_s=None, tokens_s=None))
    rows.extend(dict(probe=f"dubias_{n}", kind="plain", round=1, timestamp=timestamp,
                     status="ok", input=12, output=5, sequence=[sequence_value] * n,
                     evidence=True, latency_s=0.1, ttft_s=None, tokens_s=None)
                for n in collection.NUMERIC_COUNTS)
    return {
        "version": probes.VERSION, "provider": provider, "model": model, "family": None,
        "timestamp": timestamp, "generation": {}, "mode": "collection", "planned": 7,
        "results": {"chat": {"rows": rows, "fingerprint": probes.fingerprint(rows)}},
        "estimate_usd": "0", "usage_usd": "0", "usage_complete": True, "stop": None,
    }


class CollectionPlanTests(unittest.TestCase):
    def test_plan_sources_requests_cost_and_splits(self):
        official = source("official-1", "official_api", official_profile(), batches=20)
        local = source("local-1", "local_model", local_profile(), batches=20)
        unverified = source("proxy-1", "unverified_intermediary",
                            official_profile(model="gpt-5.4"), batches=3)
        data = manifest([official, local, unverified])
        plan = collection.plan_collection(data, root="collected")
        self.assertEqual(plan["schema"], collection.SCHEMA)
        self.assertEqual(plan["version"], collection.VERSION)
        self.assertEqual(plan["requests_total"], 43 * 7)
        self.assertEqual(len(plan["batches"]), 43)
        self.assertTrue(plan["budget_ok"])
        self.assertTrue(plan["sources"][0]["confirmed"])
        self.assertEqual(plan["sources"][0]["provenance_tier"], "official-api-attested")
        self.assertTrue(plan["sources"][0]["eligible_for_validation"])
        self.assertTrue(plan["sources"][1]["confirmed"])
        self.assertEqual(plan["sources"][1]["provenance_tier"], "local-weights-attested")
        self.assertTrue(plan["sources"][1]["eligible_for_validation"])
        self.assertFalse(plan["sources"][2]["confirmed"])
        self.assertFalse(plan["sources"][2]["eligible_for_validation"])
        self.assertEqual(plan["sources"][2]["partition"], "quarantine")
        self.assertEqual(plan["sources"][2]["quarantine_batches"], 3)
        self.assertEqual(plan["sources"][2]["split_counts"], {})
        for idx in (0, 1):
            self.assertEqual(sum(plan["sources"][idx]["split_counts"].values()), 20)
            self.assertEqual(set(plan["sources"][idx]["split_counts"]), set(collection.SPLITS))
        batch_ids = [batch["batch_id"] for batch in plan["batches"]]
        self.assertEqual(len(batch_ids), len(set(batch_ids)))
        self.assertEqual(len({batch["checkpoint"] for batch in plan["batches"]}), len(batch_ids))
        for batch in plan["batches"]:
            if batch["source_id"] == "proxy-1":
                self.assertEqual(batch["partition"], "quarantine")
                self.assertFalse(batch["confirmed"])
            else:
                self.assertIn(batch["partition"], collection.SPLITS)
                self.assertTrue(batch["confirmed"])
        self.assertEqual(plan["batches"][0]["requests"], 7)
        self.assertEqual(collection.plan_collection(data, root="collected"), plan)

    def test_estimate_matches_existing_stinger_scheduler_charge(self):
        profile = official_profile()
        jobs = collection.batch_jobs(profile)
        self.assertEqual(len(jobs), 7)
        self.assertEqual(sum(job[1].startswith("dubias_") for job in jobs), 3)
        expected = sum((collection.stinger.charge(profile, job[6], job[7]) for job in jobs),
                       Decimal(0))
        timing = collection.scheduler.plan(profile, jobs)
        plan = collection.plan_collection(
            manifest([source("official-1", "official_api", profile, batches=4)]))
        self.assertEqual(plan["estimated_usd_total"], format(expected * 4, "f"))
        self.assertEqual(plan["requests_total"], 28)
        self.assertEqual(plan["input_tokens_total"], timing["input_tokens"] * 4)
        self.assertEqual(plan["output_tokens_total"], timing["output_tokens"] * 4)
        self.assertEqual(plan["seconds_total"], timing["seconds"] * 4)

    def test_split_assignment_deterministic(self):
        weights = collection.DEFAULT_SPLIT_WEIGHTS
        first = [collection.assign_split("cid", "src", i, weights) for i in range(1, 51)]
        second = [collection.assign_split("cid", "src", i, weights) for i in range(1, 51)]
        self.assertEqual(first, second)
        self.assertTrue(set(first) <= set(collection.SPLITS))
        self.assertEqual(collection.assign_split("cid", "src", 1, weights),
                         collection.assign_split("cid", "src", 1, weights))

    def test_provenance_validation_and_model_name_not_proof(self):
        valid = manifest([source("official-1", "official_api", official_profile())])
        self.assertTrue(collection.plan_collection(valid)["budget_ok"])
        bad_cases = [
            (source("official-1", "official_api", official_profile(),
                    attestation=""), "official attestation"),
            (source("official-1", "official_api", official_profile(),
                    category="third-party"), "official category"),
            (source("official-1", "official_api", official_profile(base="http://127.0.0.1:1234/v1")),
             "official https"),
            (source("official-1", "local_model", local_profile(), attestation=""),
             "local attestation"),
            (source("official-1", "local_model", local_profile(), artifact_sha256="bad"),
             "local artifact"),
            (source("official-1", "local_model", local_profile(), category="official"),
             "local category"),
            (source("official-1", "local_model", local_profile(base="https://example.com/v1")),
             "local endpoint"),
            (source("proxy-1", "unverified_intermediary", official_profile(), category="official"),
             "unverified category"),
        ]
        for item, case in bad_cases:
            with self.subTest(case=case), self.assertRaises(collection.CollectionError):
                collection.plan_collection(manifest([item]))
        proxy = source("proxy-1", "unverified_intermediary",
                       official_profile(model="gpt-5.4"))
        plan = collection.plan_collection(manifest([proxy]))
        self.assertFalse(plan["sources"][0]["confirmed"])
        self.assertEqual(plan["sources"][0]["partition"], "quarantine")
        self.assertEqual(plan["batches"][0]["partition"], "quarantine")
        self.assertTrue(plan["sources"][0]["provenance"]["attestation_present"])
        # Дубли источника или профиля не допускаются.
        one = source("same", "official_api", official_profile())
        with self.assertRaises(collection.CollectionError):
            collection.plan_collection(manifest([one, dict(one)]))
        with self.assertRaises(collection.CollectionError):
            collection.plan_collection(manifest([
                one, source("other", "official_api", official_profile())]))
        missing = source("official-1", "official_api", official_profile())
        del missing["provenance"]["license"]
        with self.assertRaises(collection.CollectionError):
            collection.plan_collection(manifest([missing]))

    def test_manifest_validation_and_budget_limit(self):
        invalid = [
            manifest([], schema="wrong"),
            manifest([], collection_id="../bad"),
            manifest([], split_weights={"reference": 0.5, "calibration": 0.5, "holdout": 0.5}),
            manifest([]),
            manifest([source("official-1", "official_api", official_profile(), batches=0)]),
            manifest([source("official-1", "bad-type", official_profile())]),
            manifest([source("official-1", "official_api", official_profile(), batches=1)],
                     budget_usd="not-money"),
        ]
        for item in invalid:
            with self.subTest(item=item.get("collection_id")), self.assertRaises(collection.CollectionError):
                collection.plan_collection(item)
        tight = manifest([source("official-1", "official_api", official_profile(budget_usd="0.000001"),
                                 batches=1)])
        plan = collection.plan_collection(tight)
        self.assertFalse(plan["budget_ok"])
        self.assertFalse(plan["sources"][0]["budget_ok"])
        calls = []
        with self.assertRaises(collection.CollectionError):
            collection.execute_collection(tight, root="collected",
                                          runner=lambda *a, **k: calls.append(a))
        self.assertEqual(calls, [])

    def test_dry_run_cli_no_env_no_network(self):
        class FakeEnv(dict):
            def __init__(self):
                super().__init__()
                self.calls = []

            def get(self, name, default=None):
                self.calls.append(name)
                if name == "STINGER_API_KEY":
                    raise AssertionError("dry-run не должен читать STINGER_API_KEY")
                return super().get(name, default)

        data = manifest([source("official-1", "official_api", official_profile(), batches=2)])
        env = FakeEnv()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "manifest.json")
            output = Path(folder, "plan.json")
            path.write_text(json.dumps(data), encoding="utf-8")
            with patch.object(os, "environ", env), \
                    patch("stinger.run", side_effect=AssertionError("сеть запрещена")), \
                    patch("sys.argv", ["collection", str(path), "--root",
                                       str(Path(folder, "root")), "--output", str(output)]), \
                    contextlib.redirect_stdout(io.StringIO()) as log:
                collection.main()
            saved = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(saved, collection.plan_collection(
                data, root=str(Path(folder, "root"))))
            summary = json.loads(log.getvalue())
            self.assertEqual(summary["requests_total"], 14)
            self.assertEqual(summary["batches_count"], 2)
            self.assertNotIn("batches", summary)
            self.assertNotIn("STINGER_API_KEY", env.calls)


class CollectionExecuteTests(unittest.TestCase):
    def test_execute_local_runner_resume_and_skip_completed(self):
        data = manifest([source("local-1", "local_model", local_profile(), batches=2)],
                        budget_usd="0")
        calls = []

        def runner(profile, jobs, key, estimate, refs, mode, checkpoint=None, resume=False):
            calls.append((key, resume, checkpoint, list(jobs)))
            index = len(calls)
            timestamp = f"2026-12-28T00:00:0{index}+00:00"
            return fake_doc(timestamp=timestamp, variant=index)

        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder, "collected"))
            result = collection.execute_collection(data, root=root, runner=runner)
            self.assertEqual(result["planned_batches"], 2)
            self.assertEqual(result["completed"], 2)
            self.assertEqual(result["confirmed_complete"], 2)
            self.assertTrue(all(key is None for key, _, _, _ in calls))
            self.assertTrue(all(len(jobs) == 7 for _, _, _, jobs in calls))
            index_path = Path(result["index"])
            state = json.loads(index_path.read_text(encoding="utf-8"))
            self.assertEqual(set(state["items"]), {"local-1-b0001", "local-1-b0002"})
            self.assertEqual(len(state["measurements"]), 2)
            for item in state["items"].values():
                self.assertEqual(item["status"], "complete")
                self.assertTrue(item["confirmed"])
                self.assertTrue(item["eligible_for_validation"])
                self.assertIn(item["partition"], collection.SPLITS)
                self.assertTrue(Path(item["report"]).exists())
                item_path = (Path(root) / "smv53-test" / item["partition"] / "registry"
                             / (item["registry_item_id"] + ".json"))
                self.assertTrue(item_path.exists())
                stored_item = json.loads(item_path.read_text(encoding="utf-8"))
                self.assertEqual(stored_item["collection_provenance"]["source_type"], "local_model")
                self.assertEqual(stored_item["collection_provenance"]["category"], "user")
                self.assertEqual(stored_item["collection_provenance"]["weights_sha256"], "a" * 64)
                self.assertEqual(stored_item["collection_provenance"]["attestation"],
                                 "operator-confirmed")
                self.assertEqual(item["provenance"]["weights_sha256"], "a" * 64)
                self.assertTrue(item["provenance"]["attestation"])
            # Количество item-файлов равно числу принятых батчей.
            registry_files = list(Path(root).glob("**/*.json"))
            registry_json = [p for p in registry_files if p.parent.name == "registry"]
            self.assertEqual(len(registry_json), 2)
            # Повторный запуск с resume пропускает завершённые батчи без вызовов.
            before = len(calls)
            again = collection.execute_collection(data, root=root, resume=True, runner=runner)
            self.assertEqual(len(calls), before)
            self.assertEqual(again["completed"], 2)
            with self.assertRaises(collection.CollectionError):
                collection.execute_collection(data, root=root, resume=False, runner=runner)
            changed = manifest([
                source("local-1", "local_model", local_profile(model="other-local"), batches=2)
            ], budget_usd="0")
            before_changed = len(calls)
            with self.assertRaises(collection.CollectionError):
                collection.execute_collection(changed, root=root, resume=True, runner=runner)
            self.assertEqual(len(calls), before_changed)
            changed_provenance = manifest([
                source("local-1", "local_model", local_profile(), batches=2,
                       weights_sha256="b" * 64)
            ], budget_usd="0")
            with self.assertRaises(collection.CollectionError):
                collection.execute_collection(changed_provenance, root=root, resume=True,
                                              runner=runner)
            self.assertEqual(len(calls), before_changed)
            # Новый батч с тем же measurement_id отклоняется как дубликат.
            data3 = manifest([source("local-1", "local_model", local_profile(), batches=3)],
                             budget_usd="0")
            calls.clear()

            def duplicate_runner(profile, jobs, key, estimate, refs, mode, checkpoint=None,
                                 resume=False):
                calls.append(1)
                return fake_doc(timestamp="2026-12-28T00:00:09+00:00", variant=1)

            result3 = collection.execute_collection(data3, root=root, resume=True,
                                                    runner=duplicate_runner)
            self.assertEqual(len(calls), 1)
            self.assertEqual(result3["completed"], 2)
            self.assertEqual(result3["duplicate_skipped"], 1)
            state = json.loads(Path(result3["index"]).read_text(encoding="utf-8"))
            self.assertEqual(state["items"]["local-1-b0003"]["status"], "duplicate_skipped")
            self.assertEqual(state["items"]["local-1-b0003"]["duplicate_of"], "local-1-b0001")

    def test_execute_uses_checkpoint_resume_and_blocks_unsafe_resume(self):
        data = manifest([source("local-1", "local_model", local_profile(), batches=1)],
                        budget_usd="0")
        seen = []
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "collected"
            plan = collection.plan_collection(data, root=str(root))
            checkpoint = Path(plan["batches"][0]["checkpoint"])
            checkpoint.parent.mkdir(parents=True)
            checkpoint.write_text("{}", encoding="utf-8")

            def runner(profile, jobs, key, estimate, refs, mode, checkpoint=None, resume=False):
                seen.append(resume)
                return fake_doc()

            with self.assertRaises(collection.CollectionError):
                collection.execute_collection(data, root=str(root), resume=False, runner=runner)
            self.assertEqual(seen, [])
            result = collection.execute_collection(data, root=str(root), resume=True, runner=runner)
            self.assertEqual(seen, [True])
            self.assertEqual(result["completed"], 1)
            checkpoint.unlink(missing_ok=True)

    def test_execute_key_handling_and_https_requirement(self):
        official = source("official-1", "official_api", official_profile(), batches=1)
        local = source("local-1", "local_model", local_profile(), batches=1)
        data = manifest([official, local], budget_usd="100")

        class FakeEnv(dict):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.calls = []

            def get(self, name, default=None):
                self.calls.append(name)
                return super().get(name, default)

        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder, "collected"))
            env = FakeEnv(STINGER_API_KEY="secret-key")
            seen = []

            def runner(profile, jobs, key, estimate, refs, mode, checkpoint=None, resume=False):
                seen.append((profile["provider"], key))
                return fake_doc(model=profile["model"], provider=profile["provider"],
                                timestamp=f"2026-12-28T00:00:{len(seen):02d}+00:00",
                                variant=len(seen))

            result = collection.execute_collection(data, root=root, runner=runner, environ=env)
            self.assertEqual(result["completed"], 2)
            self.assertEqual(env.calls, ["STINGER_API_KEY"])
            self.assertEqual(dict(seen), {"Local": None, "Official": "secret-key"})

        local_only = manifest([local], budget_usd="0")
        class NoGetEnv(dict):
            def get(self, name, default=None):
                raise AssertionError("локальный сбор не должен читать env")

        with tempfile.TemporaryDirectory() as folder:
            collection.execute_collection(local_only, root=str(Path(folder, "c")),
                                          runner=lambda *a, **k: fake_doc(),
                                          environ=NoGetEnv())
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(collection.CollectionError):
                collection.execute_collection(
                    manifest([official], budget_usd="100"), root=str(Path(folder, "c")),
                    runner=lambda *a, **k: fake_doc(), environ={})
        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder, "c"))
            env = FakeEnv(STINGER_API_KEY="secret-key")
            collection.execute_collection(
                manifest([official], budget_usd="100"), root=root,
                runner=lambda *a, **k: fake_doc(variant=1), environ=env)
            env.calls.clear()
            result = collection.execute_collection(
                manifest([official], budget_usd="100"), root=root, resume=True,
                runner=lambda *a, **k: self.fail("completed HTTPS-батч не должен выполняться"),
                environ=NoGetEnv())
            self.assertEqual(env.calls, [])
            self.assertEqual(result["completed"], 1)
        with tempfile.TemporaryDirectory() as folder:
            leaked = manifest([official], budget_usd="100")
            leaked["sources"][0]["provenance"]["source"] = "https://x/secret-key"
            with self.assertRaises(collection.CollectionError):
                collection.execute_collection(leaked, root=str(Path(folder, "c")),
                                              runner=lambda *a, **k: fake_doc(),
                                              environ={"STINGER_API_KEY": "secret-key"})

    def test_execute_stop_and_incomplete_rows_are_marked_and_continue(self):
        data = manifest([source("local-1", "local_model", local_profile(), batches=1)],
                        budget_usd="0")
        for doc, case in (
            (dict(fake_doc(variant=1), stop="HTTP 429"), "stop"),
            ({**fake_doc(variant=1), "results": {"chat": {"rows": [], "fingerprint": None}}},
             "incomplete"),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as folder:
                root = str(Path(folder, "collected"))
                result = collection.execute_collection(
                    data, root=root, runner=lambda *a, _doc=doc, **k: _doc)
                self.assertEqual(result["completed"], 0)
                self.assertEqual(result["incomplete"], 1)
                self.assertEqual(result["incomplete_batches"], ["local-1-b0001"])
                index = Path(root) / "smv53-test" / "index.json"
                state = json.loads(index.read_text(encoding="utf-8"))
                self.assertEqual(state["items"]["local-1-b0001"]["status"], "incomplete")
                self.assertEqual(list(Path(root).glob("**/registry/*.json")), [])
                calls = []
                result_resume = collection.execute_collection(
                    data, root=root, resume=True,
                    runner=lambda *a, **k: calls.append(1) or fake_doc(variant=2))
                self.assertEqual(calls, [])
                self.assertEqual(result_resume["incomplete"], 1)
        # Сбой одного батча не блокирует остальные; resume не повторяет failed.
        data2 = manifest([source("local-1", "local_model", local_profile(), batches=2)],
                         budget_usd="0")
        calls = []

        def one_failed(profile, jobs, key, estimate, refs, mode, checkpoint=None, resume=False):
            calls.append(1)
            if len(calls) == 1:
                return dict(fake_doc(variant=1), stop="timeout")
            return fake_doc(variant=2, timestamp="2026-12-28T00:00:02+00:00")

        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder, "collected"))
            result = collection.execute_collection(data2, root=root, runner=one_failed)
            self.assertEqual(result["completed"], 1)
            self.assertEqual(result["incomplete"], 1)
            self.assertEqual(result["incomplete_batches"], ["local-1-b0001"])
            before = len(calls)
            again = collection.execute_collection(data2, root=root, resume=True,
                                                  runner=one_failed)
            self.assertEqual(len(calls), before)
            self.assertEqual(again["completed"], 1)
            self.assertEqual(again["incomplete"], 1)

    def test_end_to_end_with_existing_stinger_scheduler_without_network(self):
        data = manifest([source("local-1", "local_model", local_profile(), batches=1)],
                        budget_usd="0")
        calls = []

        def fake_request(profile, job, key):
            calls.append((job[1], key))
            name = job[1]
            row = dict(status="ok", input=10, output=5, latency_s=0.1,
                       ttft_s=None, tokens_s=None, evidence=True)
            if name.startswith("choice"):
                row.update(digit="0", correct=None)
            elif name == "math":
                row["correct"] = True
            elif name.startswith("dubias_"):
                row["sequence"] = [1] * int(name.split("_")[1])
            return row

        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder, "collected"))
            with patch("stinger.request", side_effect=fake_request), \
                    patch("http.client.HTTPConnection", side_effect=AssertionError("сеть")), \
                    patch("http.client.HTTPSConnection", side_effect=AssertionError("сеть")):
                result = collection.execute_collection(data, root=root)
            self.assertEqual(result["completed"], 1)
            self.assertEqual(len(calls), 7)
            self.assertTrue(all(key is None for _, key in calls))
            state = json.loads(Path(result["index"]).read_text(encoding="utf-8"))
            item = state["items"]["local-1-b0001"]
            self.assertEqual(item["status"], "complete")
            report = json.loads(Path(item["report"]).read_text(encoding="utf-8"))
            self.assertEqual(report["results"]["chat"]["attempts"], 7)
            self.assertEqual(sum(bool(row.get("sequence")) for row in report["results"]["chat"]["rows"]), 3)

    def test_duplicate_scope_separates_confirmed_and_quarantine(self):
        proxy = source("proxy-1", "unverified_intermediary",
                       official_profile(model="gpt-5.4"), batches=1)
        local = source("local-1", "local_model", local_profile(), batches=1)
        data = manifest([proxy, local], budget_usd="100")
        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder, "collected"))
            result = collection.execute_collection(
                data, root=root, environ={"STINGER_API_KEY": "secret-key"},
                runner=lambda *a, **k: fake_doc(timestamp="2026-12-28T00:00:00+00:00",
                                                 variant=1))
            self.assertEqual(result["completed"], 2)
            self.assertEqual(result["confirmed_complete"], 1)
            self.assertEqual(result["quarantine_complete"], 1)
            self.assertEqual(result["duplicate_skipped"], 0)

    def test_unverified_goes_to_quarantine_only(self):
        proxy = source("proxy-1", "unverified_intermediary",
                       official_profile(model="gpt-5.4"), batches=1)
        data = manifest([proxy], budget_usd="100")

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "collected"
            result = collection.execute_collection(
                data, root=str(root), runner=lambda *a, **k: fake_doc(model="gpt-5.4",
                                                                       provider="Official"),
                environ={"STINGER_API_KEY": "secret-key"})
            self.assertEqual(result["completed"], 1)
            self.assertEqual(result["quarantine_complete"], 1)
            self.assertEqual(result["confirmed_complete"], 0)
            state = json.loads(Path(result["index"]).read_text(encoding="utf-8"))
            item = state["items"]["proxy-1-b0001"]
            self.assertEqual(item["partition"], "quarantine")
            self.assertFalse(item["confirmed"])
            self.assertFalse(item["eligible_for_validation"])
            self.assertTrue(list((root / "smv53-test" / "quarantine" / "registry").glob("*.json")))
            self.assertEqual([p for p in (root / "smv53-test").glob("*/reports/*.json")
                              if p.parent.parent.name in collection.SPLITS], [])


    def test_profile_file_and_crash_reconciliation(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            profile_path = folder / "local-profile.json"
            profile_path.write_text(json.dumps(local_profile()), encoding="utf-8")
            item = source("local-1", "local_model", {}, batches=1)
            item.pop("profile")
            item["profile_file"] = "local-profile.json"
            data = manifest([item], budget_usd="0")
            plan = collection.plan_collection(data, root=str(folder / "collected"),
                                              base_dir=folder)
            self.assertEqual(plan["requests_total"], 7)
            self.assertEqual(plan["budget_ok"], True)
            self.assertNotIn("profile", plan["sources"][0])
            profile_path.write_text(json.dumps(local_profile(model="other")), encoding="utf-8")
            changed = collection.plan_collection(data, root=str(folder / "collected"),
                                                 base_dir=folder)
            self.assertNotEqual(plan["sources"][0]["source_digest"],
                                changed["sources"][0]["source_digest"])
            mixed = source("local-1", "local_model", local_profile(), batches=1)
            mixed["profile_file"] = "local-profile.json"
            with self.assertRaises(collection.CollectionError):
                collection.plan_collection(manifest([mixed]), base_dir=folder)
            with self.assertRaises(collection.CollectionError):
                collection.plan_collection(manifest([
                    source("local-1", "local_model", {}, batches=1)
                ]), base_dir=folder, )

    def test_retry_incomplete_uses_new_attempt_and_budget_guard(self):
        data = manifest([source("local-1", "local_model", local_profile(), batches=1)],
                        budget_usd="0")
        calls = []

        def first(profile, jobs, key, estimate, refs, mode, checkpoint=None, resume=False):
            calls.append(("first", checkpoint, resume))
            return dict(fake_doc(variant=1), stop="timeout")

        def second(profile, jobs, key, estimate, refs, mode, checkpoint=None, resume=False):
            calls.append(("second", checkpoint, resume))
            return fake_doc(variant=2)

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "collected"
            plan = collection.plan_collection(data, root=str(root))
            old_checkpoint = Path(plan["batches"][0]["checkpoint"])
            old_checkpoint.parent.mkdir(parents=True)
            old_checkpoint.write_text('{"old": true}', encoding="utf-8")
            result = collection.execute_collection(
                data, root=str(root), runner=first, resume=True)
            self.assertEqual(result["incomplete"], 1)
            state = json.loads(Path(result["index"]).read_text(encoding="utf-8"))
            self.assertEqual(state["items"]["local-1-b0001"]["attempt"], 1)
            result_retry = collection.execute_collection(
                data, root=str(root), runner=second, resume=True, retry_incomplete=True)
            self.assertEqual(result_retry["completed"], 1)
            self.assertEqual(result_retry["retried"], 1)
            self.assertEqual(calls[1][0], "second")
            self.assertNotEqual(calls[1][1], str(old_checkpoint))
            self.assertIn("attempt2", calls[1][1])
            self.assertFalse(calls[1][2])
            self.assertEqual(old_checkpoint.read_text(encoding="utf-8"), '{"old": true}')
            state = json.loads(Path(result_retry["index"]).read_text(encoding="utf-8"))
            self.assertEqual(state["items"]["local-1-b0001"]["attempt"], 2)
            self.assertEqual(state["items"]["local-1-b0001"]["status"], "complete")
        # Повтор incomplete-батча не должен превысить бюджет.
        profile = official_profile()
        high = collection.plan_collection(manifest([
            source("official-1", "official_api", profile, batches=1)], budget_usd="10"))
        estimate = high["estimated_usd_total"]
        tight_profile = official_profile(budget_usd=estimate)
        tight = manifest([source("official-1", "official_api", tight_profile, batches=1)],
                         budget_usd=estimate)
        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder) / "collected")
            class Env(dict):
                def get(self, name, default=None):
                    return "secret+key/=="
            collection.execute_collection(
                tight, root=root, environ=Env(),
                runner=lambda *a, **k: dict(fake_doc(variant=1), stop="timeout"))
            called = []
            with self.assertRaises(collection.CollectionError):
                collection.execute_collection(
                    tight, root=root, resume=True, retry_incomplete=True,
                    environ=Env(), runner=lambda *a, **k: called.append(1) or fake_doc(variant=2))
            self.assertEqual(called, [])
        # Кумулятивный бюджет: вторая ручная попытка retry не должна обходить лимит.
        double = format(Decimal(estimate) * 2, "f")
        profile2 = official_profile(budget_usd=double)
        data2 = manifest([source("official-1", "official_api", profile2, batches=1)],
                         budget_usd=double)
        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder) / "collected")
            class Env2(dict):
                def get(self, name, default=None):
                    return "secret+key/=="
            runner_stop = lambda *a, **k: dict(fake_doc(variant=1), stop="timeout")
            collection.execute_collection(data2, root=root, environ=Env2(), runner=runner_stop)
            retried = collection.execute_collection(
                data2, root=root, resume=True, retry_incomplete=True,
                environ=Env2(), runner=runner_stop)
            self.assertEqual(retried["incomplete"], 1)
            state = json.loads(Path(retried["index"]).read_text(encoding="utf-8"))
            self.assertEqual(state["items"]["official-1-b0001"]["attempt"], 2)
            called = []
            with self.assertRaises(collection.CollectionError):
                collection.execute_collection(
                    data2, root=root, resume=True, retry_incomplete=True,
                    environ=Env2(), runner=lambda *a, **k: called.append(1) or fake_doc(variant=2))
            self.assertEqual(called, [])

    def test_crash_between_registry_and_state_is_reconciled(self):
        data = manifest([source("local-1", "local_model", local_profile(), batches=1)],
                        budget_usd="0")
        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder) / "collected")
            original = collection._save_state
            saves = []

            def crash_on_complete(path, state):
                saves.append([(i.get("status")) for i in state["items"].values()])
                if any(i.get("status") == "complete" for i in state["items"].values()):
                    raise OSError("crash after registry store")
                original(path, state)

            with patch.object(collection, "_save_state", side_effect=crash_on_complete):
                with self.assertRaises(OSError):
                    collection.execute_collection(
                        data, root=root, runner=lambda *a, **k: fake_doc(variant=1))
            state = json.loads((Path(root) / "smv53-test" / "index.json").read_text(encoding="utf-8"))
            self.assertEqual(state["items"]["local-1-b0001"]["status"], "committing")
            self.assertEqual(len(list(Path(root).glob("**/registry/*.json"))), 1)
            result = collection.execute_collection(
                data, root=root, resume=True,
                runner=lambda *a, **k: self.fail("reconciliation не должен повторять батч"))
            self.assertEqual(result["completed"], 1)
            state = json.loads(Path(result["index"]).read_text(encoding="utf-8"))
            self.assertEqual(state["items"]["local-1-b0001"]["status"], "complete")
            self.assertEqual(len(list(Path(root).glob("**/registry/*.json"))), 1)
        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder) / "collected")
            with patch.object(collection, "_save_report", side_effect=OSError("crash before report")):
                with self.assertRaises(OSError):
                    collection.execute_collection(
                        data, root=root, runner=lambda *a, **k: fake_doc(variant=1))
            state = json.loads((Path(root) / "smv53-test" / "index.json").read_text(encoding="utf-8"))
            self.assertEqual(state["items"]["local-1-b0001"]["status"], "committing")
            self.assertEqual(list(Path(root).glob("**/registry/*.json")), [])
            result = collection.execute_collection(
                data, root=root, resume=True,
                runner=lambda *a, **k: fake_doc(variant=2))
            self.assertEqual(result["completed"], 1)
            self.assertEqual(len(list(Path(root).glob("**/registry/*.json"))), 1)
        # Повреждённый partial registry-файл удаляется при откате и не ломает registry.
        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder) / "collected")
            original = collection._save_state

            def crash_complete(path, state):
                if any(i.get("status") == "complete" for i in state["items"].values()):
                    raise OSError("crash after registry")
                original(path, state)

            with patch.object(collection, "_save_state", side_effect=crash_complete):
                with self.assertRaises(OSError):
                    collection.execute_collection(
                        data, root=root, runner=lambda *a, **k: fake_doc(variant=1))
            registry_files = list(Path(root).glob("**/registry/*.json"))
            self.assertEqual(len(registry_files), 1)
            registry_files[0].write_text("{broken", encoding="utf-8")
            result = collection.execute_collection(
                data, root=root, resume=True,
                runner=lambda *a, **k: fake_doc(variant=2, timestamp="2026-12-28T00:00:05+00:00"))
            self.assertEqual(result["completed"], 1)
            valid_files = list(Path(root).glob("**/registry/*.json"))
            self.assertEqual(len(valid_files), 1)
            json.loads(valid_files[0].read_text(encoding="utf-8"))
            state = json.loads(Path(result["index"]).read_text(encoding="utf-8"))
            self.assertEqual(state["items"]["local-1-b0001"]["status"], "complete")
            # Повреждённый attempt в индексе отклоняется как CollectionError.
            state["items"]["local-1-b0001"]["attempt"] = "bad"
            Path(result["index"]).write_text(json.dumps(state), encoding="utf-8")
            with self.assertRaises(collection.CollectionError):
                collection.execute_collection(
                    data, root=root, resume=True,
                    runner=lambda *a, **k: self.fail("не должен выполняться"))

    def test_key_with_base64_symbols_and_no_leak(self):
        official = source("official-1", "official_api", official_profile(), batches=1)
        local = source("local-1", "local_model", local_profile(), batches=1)
        data = manifest([official, local], budget_usd="100")
        seen = []

        def runner(profile, jobs, key, estimate, refs, mode, checkpoint=None, resume=False):
            seen.append((profile["provider"], key))
            return fake_doc(model=profile["model"], provider=profile["provider"],
                            timestamp=f"2026-12-28T00:00:{len(seen):02d}+00:00",
                            variant=len(seen))
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "collected"
            result = collection.execute_collection(
                data, root=str(root), runner=runner,
                environ={"STINGER_API_KEY": "abc+DEF/ghi=="})
            self.assertEqual(result["completed"], 2)
            self.assertEqual(dict(seen), {"Local": None, "Official": "abc+DEF/ghi=="})
            for path in Path(root).rglob("*.json"):
                self.assertNotIn("abc+DEF/ghi==", path.read_text(encoding="utf-8"))
        leaked = manifest([official], budget_usd="100")
        leaked["sources"][0]["provenance"]["source"] = "https://x/abc+DEF/ghi=="
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(collection.CollectionError):
                collection.execute_collection(
                    leaked, root=str(Path(folder) / "c"),
                    runner=lambda *a, **k: fake_doc(), environ={"STINGER_API_KEY": "abc+DEF/ghi=="})
        # Слишком короткий/некорректный ключ отклоняется.
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(collection.CollectionError):
                collection.execute_collection(
                    data, root=str(Path(folder) / "c"),
                    runner=lambda *a, **k: self.fail("не должен выполняться"),
                    environ={"STINGER_API_KEY": "short"})

    def test_statistical_design_and_cross_split_dedup(self):
        data = manifest([
            source("local-1", "local_model", local_profile(), batches=10)
        ], budget_usd="0")
        plan = collection.plan_collection(data, root="collected")
        design = plan["statistical_design"]
        self.assertIn("batch", design["unit"])
        self.assertFalse(design["holdout_used_for_calibration"])
        self.assertTrue(design["split_disjoint_by_batch"])
        self.assertTrue(design["checks"]["unique_batch_ids"])
        counts = design["source_split_counts"]["local-1"]
        self.assertEqual(sum(counts.values()), 10)
        self.assertEqual(counts, {
            name: plan["sources"][0]["split_counts"][name] for name in collection.SPLITS})
        self.assertEqual(design["partition_counts"],
                         {name: sum(b["partition"] == name for b in plan["batches"])
                          for name in collection.PARTITIONS})
        self.assertTrue(any("Псевдорепликация" in text for text in design["warnings"]))
        self.assertTrue(any("Менее двух" in text for text in design["warnings"]))
        # Одинаковые ответы в разных подтверждённых split'ах блокируются content-hash.
        parts = {batch["partition"] for batch in plan["batches"]}
        self.assertGreaterEqual(len(parts), 2)
        root = "collected"
        with tempfile.TemporaryDirectory() as folder:
            root = str(Path(folder) / "collected")
            result = collection.execute_collection(
                data, root=root,
                runner=lambda *a, **k: fake_doc(timestamp="2026-12-28T00:00:00+00:00",
                                                 variant=1))
            self.assertEqual(result["completed"], 1)
            self.assertEqual(result["duplicate_skipped"], 9)

    def test_local_pilot_manifest_dry_run_and_commands_prepared(self):
        manifest_path = Path("validation", "smv53_local_pilot_manifest.json")
        self.assertTrue(manifest_path.exists())
        profile_path = Path("local-qwen.json")
        if not profile_path.exists():
            self.skipTest("local-qwen.json отсутствует в рабочей копии")
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(raw["collection_id"], "smv53-local-pilot-02")
        self.assertEqual(raw["sources"][0]["batches"], 10)
        self.assertEqual(raw["sources"][0]["provenance"]["config_sha256"],
                         hashlib.sha256(profile_path.read_bytes()).hexdigest())
        plan = collection.plan_from_file(manifest_path, root="reports/collection")
        self.assertEqual(plan["requests_total"], 70)
        self.assertFalse(plan["sources"][0]["eligible_for_validation"])
        self.assertTrue(plan["budget_ok"])
        self.assertEqual(plan["estimated_usd_total"], "0")
        self.assertEqual(plan["sources"][0]["model"],
                         json.loads(profile_path.read_text(encoding="utf-8"))["model"])
        design = plan["statistical_design"]
        self.assertEqual(design["holdout_source_coverage"], "1/1")
        self.assertEqual(sum(design["partition_counts"][name]
                             for name in collection.SPLITS), 10)
        self.assertTrue(all(design["partition_counts"][name] > 0
                            for name in collection.SPLITS))


if __name__ == "__main__":
    unittest.main()
