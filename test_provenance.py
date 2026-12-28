"""SMV-5.3D: границы доверия коллекции, только синтетика и локальные файлы."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import collection as c
import registry
from test_collection import fake_doc, local_profile, manifest, official_profile, source


def local(**hashes):
    spec = source("local", "local_model", local_profile())
    spec["provenance"].pop("weights_sha256")
    spec["provenance"].update(hashes)
    return manifest([spec], budget_usd="0")


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = registry.digest(local_profile())
        self.weights = "d" * 64
        self.runner = Mock(return_value=fake_doc(variant=1))
        # variant не меняет math: для независимого замера нужно другое время строк.
        self.independent = fake_doc(variant=2, timestamp="2026-12-28T00:01:00+00:00")

    def collect(self, data):
        result = c.execute_collection(data, self.root, runner=self.runner)
        index = Path(result["index"])
        state = read(index)
        row = state["items"]["local-b0001"]
        folder = index.parent / row["partition"] / "registry"
        return result, index, row, folder, read(folder / (row["registry_item_id"] + ".json"))

    def test_config_legacy_and_missing_weights_are_diagnostic(self):
        for hashes in ({}, {"config_sha256": self.config}, {"artifact_sha256": self.config},
                       {"artifact_sha256": self.weights}):
            with self.subTest(fields=list(hashes)):
                data = local(**hashes)
                data["sources"][0]["provenance"]["eligible_for_validation"] = True
                plan = c.plan_collection(data)
                src = plan["sources"][0]
                self.assertTrue(src["confirmed"])
                self.assertEqual(src["provenance_tier"], "local-diagnostic")
                self.assertEqual(src["provenance"]["config_sha256"], self.config)
                self.assertIsNone(src["provenance"]["weights_sha256"])
                self.assertFalse(src["eligible_for_validation"])
                self.assertFalse(plan["batches"][0]["eligible_for_validation"])
                design = plan["statistical_design"]
                self.assertEqual(design["eligible_sources"], [])
                self.assertEqual(sum(design["eligible_partition_counts"].values()), 0)
                self.assertEqual(design["eligible_holdout_source_coverage"], "0/0")

    def test_hash_types_format_and_false_attestation(self):
        for fields in ({"weights_sha256": self.config}, {"weights_sha256": None},
                       {"config_sha256": self.weights}, {"config_sha256": ""},
                       {"weights_sha256": "X" * 64}, {"weights_sha256": 4},
                       {"artifact_sha256": "bad"}, {"artifact_sha256": self.config, "weights_sha256": self.weights},
                       {"artifact_sha256": self.config, "config_sha256": self.config}):
            with self.subTest(fields=list(fields)), self.assertRaises(c.CollectionError):
                c.execute_collection(local(**fields), self.root, runner=self.runner)
        self.runner.assert_not_called()

    def test_exact_file_hash_including_bom_and_changed_bytes(self):
        path = self.root / "synthetic.json"
        raw = json.dumps(local_profile(), indent=2).encode("utf-8-sig")
        path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        data = local(config_sha256=digest)
        spec = data["sources"][0]
        spec.pop("profile")
        spec["profile_file"] = path.name
        plan = c.plan_collection(data, base_dir=self.root)
        self.assertEqual(plan["sources"][0]["provenance"]["config_sha256"], digest)
        self.assertFalse(plan["sources"][0]["eligible_for_validation"])
        for wrong in (digest, self.config):
            spec["provenance"]["weights_sha256"] = wrong
            with self.assertRaises(c.CollectionError):
                c.plan_collection(data, base_dir=self.root)
        spec["provenance"]["weights_sha256"] = self.weights
        self.assertTrue(c.plan_collection(data, base_dir=self.root)["sources"][0]["eligible_for_validation"])
        path.write_bytes(raw + b"\n")
        with self.assertRaises(c.CollectionError):
            c.plan_collection(data, base_dir=self.root)

    def test_diagnostic_report_and_registry_retained_but_not_references(self):
        data = local(config_sha256=self.config)
        result, index, row, folder, item = self.collect(data)
        self.assertEqual((result["completed"], result["eligible_complete"]), (1, 0))
        report = read(row["report"])
        for block in (row, row["provenance"], item["collection_provenance"], report["collection_provenance"]):
            self.assertFalse(block["eligible_for_validation"])
        self.assertEqual(list(registry.load(folder)), [])
        again = registry.record(report, "official", "rev", "source", "license")
        self.assertEqual(registry.compatible(self.independent, [item, report, again]), [])
        with self.assertRaises(c.CollectionError):
            c.execute_collection(local(weights_sha256=self.weights), self.root, resume=True, runner=self.runner)
        self.runner.assert_called_once()
        self.assertEqual(read(index)["items"]["local-b0001"], row)

    def test_positive_weights_and_tampered_fields(self):
        data = local(weights_sha256=self.weights)
        data["collection_id"] = next(f"case-{i}" for i in range(100)
                                     if c.assign_split(f"case-{i}", "local", 1, c.DEFAULT_SPLIT_WEIGHTS) == "reference")
        result, index, row, folder, item = self.collect(data)
        self.assertEqual(result["eligible_complete"], 1)
        self.assertEqual(list(registry.load(folder)), [item])
        overlap = fake_doc(variant=2)
        ids = registry.observation_ids(item)
        self.assertEqual(len(ids & registry.observation_ids(overlap)), 1)
        self.assertEqual(registry.compatible(overlap, [item]), [])
        self.assertTrue(ids.isdisjoint(registry.observation_ids(self.independent)))
        self.assertEqual(registry.compatible(self.independent, [item]), [item])
        report = read(row["report"])
        self.assertEqual(report["collection_provenance"], item["collection_provenance"])
        self.assertEqual(report["collection_provenance"]["config_sha256"], self.config)
        self.assertEqual(report["collection_provenance"]["weights_sha256"], self.weights)
        for values in ({"partition": "holdout"}, {"partition": "calibration"},
                       {"weights_sha256": self.config}, {"weights_sha256": None},
                       {"eligible_for_validation": 1}, {"confirmed": "true"}, {"partition": "quarantine"},
                       {"artifact_sha256": self.config}, {"provenance_tier": "local-artifact-attested"}):
            bad = deepcopy(item)
            bad["collection_provenance"].update(values)
            self.assertEqual(registry.compatible(self.independent, [bad]), [])
        state = read(index)
        state["items"]["local-b0001"]["provenance"]["weights_sha256"] = "b" * 64
        c._save_state(index, state)
        with self.assertRaises(c.CollectionError):
            c.inspect_collection(data, self.root, recover=True)

    def test_orphan_retry_not_bound_to_attested_weights(self):
        data = local(weights_sha256=self.weights)
        plan, prepared = c._prepare(data, self.root)
        batch = plan["batches"][0]
        source = prepared["local"]
        self.runner.return_value = {"stop": "timeout"}
        c.execute_collection(data, self.root, runner=self.runner)
        path = c._attempt_checkpoint(batch, 2)
        diagnostic = c._prepare(local(), self.root)[1]["local"]
        signature = c.scheduler._signature(diagnostic["profile"], diagnostic["jobs"])
        self.assertEqual(signature, c.scheduler._signature(source["profile"], source["jobs"]))
        rows = fake_doc()["results"]["chat"]["rows"]
        c.scheduler._save(path, dict(version=1, plan=signature, entries=[dict(start=100+i, row=r)
                                                                      for i, r in enumerate(rows)]))
        before = path.read_bytes()
        result = c.execute_collection(data, self.root, resume=True, runner=self.runner)
        self.assertEqual(result["eligible_complete"], 0)
        row = read(result["index"])["items"][batch["batch_id"]]
        self.assertEqual((row["attempt"], row["reason"]), (2, "unverified_origin"))
        self.runner.assert_called_once()
        self.assertEqual(path.read_bytes(), before)

    def test_published_provenance_conflict_or_missing_report_blocks_formal_count(self):
        data = local(weights_sha256=self.weights)
        _, index, row, folder, _ = self.collect(data)
        target = folder / (row["registry_item_id"] + ".json")
        before = target.read_bytes()
        path = Path(row["report"])
        report = read(path)
        report["collection_provenance"]["eligible_for_validation"] = False
        c._save_report(path, report)
        with self.assertRaises(c.CollectionError):
            c.inspect_collection(data, self.root)
        state = read(index)
        state["items"]["local-b0001"]["status"] = "committing"
        c._save_state(index, state)
        with self.assertRaises(c.CollectionError):
            c.execute_collection(data, self.root, resume=True, runner=self.runner)
        path.rename(path.with_suffix(".missing"))
        with self.assertRaises(FileNotFoundError):
            c.execute_collection(data, self.root, resume=True, runner=self.runner)
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(state, read(index))
        self.runner.assert_called_once()

    def test_committing_permission_error_preserves_publication(self):
        data = local(weights_sha256=self.weights)
        _, index, row, folder, _ = self.collect(data)
        target = folder / (row["registry_item_id"] + ".json")
        before = target.read_bytes()
        state = read(index)
        entry = state["items"]["local-b0001"]
        entry.update(status="committing", report="untrusted-old-location.json")
        c._save_state(index, state)
        original = Path.read_text

        def deny_report(path, *args, **kwargs):
            if path == Path(row["report"]):
                raise PermissionError
            return original(path, *args, **kwargs)

        with patch.object(Path, "read_text", deny_report), self.assertRaises(PermissionError):
            c.execute_collection(data, self.root, resume=True, runner=self.runner)
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(state, read(index))
        result = c.execute_collection(data, self.root, resume=True, runner=self.runner)
        self.assertEqual(result["eligible_complete"], 1)
        self.runner.assert_called_once()

    def test_legacy_index_is_demoted_without_rewriting_artifacts(self):
        legacy = local(artifact_sha256=self.config)
        typed = local(config_sha256=self.config)
        digest = registry.digest({"type": "local_model", "profile": local_profile(), "confirmed": True,
                                  "tier": "local-artifact-attested", "provenance": legacy["sources"][0]["provenance"]})
        for data in (legacy, typed):
            self.assertEqual(c.plan_collection(data)["batches"][0]["source_digest"], digest)
        _, index, row, folder, item = self.collect(legacy)
        state = read(index)
        row = state["items"]["local-b0001"]
        for block in (row, row["provenance"], item["collection_provenance"]):
            block.update(eligible_for_validation=True, provenance_tier="local-artifact-attested")
            block.pop("config_sha256", None)
        row.pop("publication_version")
        item.pop("publication_version")
        path = registry.store(folder, item)
        row["registry_item_id"] = path.stem
        c._save_state(index, state)
        before = index.read_bytes(), path.read_bytes(), Path(row["report"]).read_bytes()
        self.assertEqual(list(registry.load(folder)), [])
        self.assertEqual(registry.compatible(self.independent, [item]), [])
        view = c.inspect_collection(typed, self.root)
        self.assertTrue(view["recovery_needed"])
        self.assertEqual(view["eligible_complete"], 0)
        self.assertEqual(index.read_bytes(), before[0])
        self.assertTrue(c.inspect_collection(typed, self.root, recover=True)["index_changed"])
        self.assertFalse(c.inspect_collection(legacy, self.root, recover=True)["index_changed"])
        fixed = read(index)["items"]["local-b0001"]
        self.assertFalse(fixed["eligible_for_validation"])
        self.assertFalse(fixed["provenance"]["eligible_for_validation"])
        self.assertEqual(fixed["provenance"]["config_sha256"], self.config)
        self.assertEqual(fixed["registry_item_id"], path.stem)
        self.assertEqual((path.read_bytes(), Path(row["report"]).read_bytes()), before[1:])
        result = c.execute_collection(typed, self.root, resume=True, runner=self.runner)
        self.assertEqual((result["completed"], result["eligible_complete"]), (1, 0))
        self.runner.assert_called_once()

    def test_raw_legacy_report_cannot_be_re_registered_as_formal(self):
        report = fake_doc(variant=1)
        ref = registry.record(report, "official", "revision", "source", "license")
        self.assertTrue(registry.observation_ids(report).isdisjoint(registry.observation_ids(self.independent)))
        self.assertEqual(registry.compatible(self.independent, [report, ref]), [])
        legacy = dict(report, mode="quick")
        ordinary = registry.record(legacy, "user", "revision", "source", "license")
        self.assertEqual(registry.compatible(self.independent, [ordinary]), [ordinary])

    def test_legacy_local_inference_commit_recovery_never_promotes(self):
        data = local(config_sha256=self.config)
        data["sources"][0]["local_inference"] = c.LOCAL_INFERENCE
        spec = data["sources"][0]
        original = registry.digest({"type": "local_model", "profile": spec["profile"]})
        old = dict(spec["provenance"])
        old["artifact_sha256"] = old.pop("config_sha256")
        expected = registry.digest({"type": "local_model", "confirmed": True,
                                    "profile": dict(spec["profile"], timeout=600, _collection_local_inference=c.LOCAL_INFERENCE),
                                    "tier": "local-artifact-attested", "provenance": old,
                                    "local_inference": c.LOCAL_INFERENCE, "original": original})
        _, index, row, folder, stored = self.collect(data)
        self.assertEqual(row["source_digest"], expected)
        state = read(index)
        for field in ("contents", "observations", "measurements"):
            state[field] = {}
        entry = state["items"]["local-b0001"]
        entry["status"] = "committing"
        entry.pop("publication_version")
        stored.pop("publication_version")
        for block in (entry, entry["provenance"]):
            block.update(eligible_for_validation=True, provenance_tier="local-artifact-attested")
        entry["provenance"].update(old)
        entry["provenance"].pop("config_sha256")
        stored["collection_provenance"] = dict(entry["provenance"], collection_id=data["collection_id"],
                                                batch_id="local-b0001")
        entry["registry_item_id"] = registry.store(folder, stored).stem
        report = read(entry["report"])
        report.pop("collection_provenance")
        c._save_report(Path(entry["report"]), report)
        c._save_state(index, state)
        result = c.execute_collection(data, self.root, resume=True, runner=self.runner)
        self.assertEqual((result["completed"], result["eligible_complete"]), (1, 0))
        self.assertFalse(read(index)["items"]["local-b0001"]["eligible_for_validation"])
        self.runner.assert_called_once()

    def test_official_source_stays_eligible_and_proxy_never_qualifies(self):
        data = manifest([source("api", "official_api", official_profile()),
                         source("proxy", "unverified_intermediary", official_profile(model="other"),
                                weights_sha256=self.weights)])
        result = c.execute_collection(data, self.root, runner=self.runner, environ={"STINGER_API_KEY": "synthetic"})
        self.assertEqual((result["completed"], result["eligible_complete"]), (2, 1))
        state = read(result["index"])
        for name, expected in (("api-b0001", 1), ("proxy-b0001", 0)):
            row = state["items"][name]
            folder = Path(result["root"]) / row["partition"] / "registry"
            self.assertEqual(len(list(registry.load(folder))), expected)

    def test_official_missing_report_provenance_requires_legacy_publication(self):
        data = manifest([source("api", "official_api", official_profile())])
        result = c.execute_collection(data, self.root, runner=self.runner, environ={"STINGER_API_KEY": "synthetic"})
        index = Path(result["index"])
        state = read(index)
        entry = state["items"]["api-b0001"]
        report = read(entry["report"])
        report.pop("collection_provenance")
        c._save_report(Path(entry["report"]), report)
        with self.assertRaises(c.CollectionError):
            c.inspect_collection(data, self.root)
        entry.pop("publication_version")
        c._save_state(index, state)
        with self.assertRaises(c.CollectionError):
            c.inspect_collection(data, self.root)
        folder = index.parent / entry["partition"] / "registry"
        stored = read(folder / (entry["registry_item_id"] + ".json"))
        stored.pop("publication_version")
        entry["registry_item_id"] = registry.store(folder, stored).stem
        c._save_state(index, state)
        self.assertEqual(c.inspect_collection(data, self.root)["eligible_complete"], 1)

    def test_migration_interrupt_and_exclusive_index_lock(self):
        data = local(artifact_sha256=self.config)
        _, index, _, _, _ = self.collect(data)
        state = read(index)
        state["items"]["local-b0001"]["eligible_for_validation"] = True
        c._save_state(index, state)
        original = index.read_bytes()
        with c.scheduler._lock(index), self.assertRaises(OSError):
            c.inspect_collection(data, self.root, recover=True)
        with patch.object(c, "_save_state", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            c.inspect_collection(data, self.root, recover=True)
        self.assertEqual(index.read_bytes(), original)
        self.assertTrue(c.inspect_collection(data, self.root, recover=True)["index_changed"])

    def test_shipped_diagnostics_use_only_config_hash(self):
        for name in ("local_pilot", "local_diagnostic", "strata_diagnostic"):
            data = json.loads(Path(f"validation/smv53_{name}_manifest.json").read_text(encoding="utf-8-sig"))
            spec = data["sources"][0]
            provenance = spec["provenance"]
            self.assertEqual(set(provenance) & {"artifact_sha256", "weights_sha256", "config_sha256"}, {"config_sha256"})
            with patch.object(c, "_resolve_profile", return_value=(local_profile(), provenance["config_sha256"])):
                view = c.inspect_collection(data, self.root)
            self.assertFalse(view["sources"][0]["eligible_for_validation"])
            self.assertEqual(view["eligible_complete"], 0)
