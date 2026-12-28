"""Регрессионные тесты SMV-5.2: Fusion Engine и open-set диагностика."""
import inspect
import json
from pathlib import Path
import unittest

import dubias_backends
import fusion


def _default_ranking(decision):
    return tuple(dict.fromkeys(item for item in (decision, "a", "b") if item))


def h_record(decision="a", *, samples=3, ranking=None, excluded=None):
    return {
        "decision": decision,
        "ranking": list(_default_ranking(decision) if ranking is None else ranking),
        "samples": samples,
        "excluded": excluded,
        "truth": "a",
        "source_label": "a",
        "group": "group-1",
        "params": "p",
        "result_decision": "scored",
        "prediction": decision,
        "probability": 0.9,
    }


def n_record(result_decision="scored", prediction="a", probability=0.9, *,
             samples=3, ranking=None, excluded=None):
    decision = prediction if (result_decision == "scored" and prediction is not None
                              and probability is not None and probability >= 0.5) else None
    return {
        "decision": decision,
        "ranking": list(_default_ranking(prediction) if ranking is None else ranking),
        "samples": samples,
        "excluded": excluded,
        "truth": "a",
        "source_label": "a",
        "group": "group-1",
        "params": "p",
        "result_decision": result_decision,
        "prediction": prediction,
        "probability": probability,
    }


def make_doc(truth="a"):
    group = {
        "source_label": "a", "group": "g1", "truth": truth, "samples": 3,
        "params": "p", "decision": "a", "ranking": ["a"], "excluded": None,
        "result_decision": "scored", "prediction": "a", "probability": 0.9,
    }
    return {
        "groups": [dict(group)], "bank_models": ["a"],
        "commit": "c", "holdout": "h", "dataset_hash": "d",
    }


class FusionEngineTests(unittest.TestCase):
    def test_separate_channels_and_no_authenticity_probability(self):
        result = fusion.assess(h_record(), n_record(), claimed="a", bank_models=["a", "b"])
        self.assertEqual(result["classification"], "identified")
        self.assertEqual(result["decision"], "a")
        self.assertIsNone(result["refusal_reason"])
        self.assertTrue(result["evidence_sufficient"])
        self.assertNotIn("probability", result)
        self.assertNotIn("authenticity_probability", result)
        self.assertNotIn("score", result)
        self.assertEqual(result["probability_note"], fusion.PROBABILITY_NOTE)
        self.assertEqual(result["version"], 1)
        channels = result["channels"]
        self.assertEqual(set(channels), {"hellinger", "native", "envelope"})
        required = {"channel", "status", "decision", "score", "probability",
                    "probability_scope", "scope", "evidence_sufficient",
                    "provenance", "version", "limitations"}
        for channel in channels.values():
            self.assertTrue(required <= set(channel))
            self.assertEqual(channel["version"], 1)
        self.assertIsNone(channels["hellinger"]["probability"])
        self.assertEqual(channels["hellinger"]["scope"], "reference-closed-set")
        self.assertAlmostEqual(channels["native"]["probability"], 0.9)
        self.assertEqual(channels["native"]["probability_scope"], "reference-closed-set")
        self.assertEqual(channels["envelope"]["status"], "matched")
        self.assertIsNone(channels["envelope"]["probability"])

    def test_channel_top1_and_bank_membership_checked(self):
        wrong_hellinger = fusion.assess(
            h_record("a", ranking=("b", "a")), n_record(prediction="a"),
            claimed="a", bank_models=["a", "b"])
        self.assertEqual(wrong_hellinger["classification"], "insufficient_data")
        self.assertIsNone(wrong_hellinger["decision"])
        self.assertEqual(wrong_hellinger["channels"]["hellinger"]["status"], "invalid")
        wrong_native = fusion.assess(
            h_record("a"), n_record(prediction="a", ranking=("b", "a")),
            claimed="a", bank_models=["a", "b"])
        self.assertEqual(wrong_native["classification"], "insufficient_data")
        self.assertIsNone(wrong_native["decision"])
        self.assertEqual(wrong_native["channels"]["native"]["status"], "invalid")
        outside = fusion.assess(
            h_record("x"), n_record(prediction="x"),
            claimed="x", bank_models=["a", "b"])
        self.assertEqual(outside["classification"], "unknown_model")
        self.assertIsNone(outside["decision"])
        self.assertIn("отсутствует в банке", outside["refusal_reason"])

    def test_consensus_requires_both_channels_and_predeclared_threshold(self):
        conflict = fusion.assess(h_record("b"), n_record(prediction="a"),
                                 claimed="a", bank_models=["a", "b"])
        self.assertEqual(conflict["classification"], "insufficient_data")
        self.assertIsNone(conflict["decision"])
        self.assertIsNone(conflict["candidate"])
        low = fusion.assess(h_record(), n_record(probability=0.49),
                            claimed="a", bank_models=["a", "b"])
        self.assertEqual(low["classification"], "insufficient_data")
        self.assertIsNone(low["decision"])
        edge = fusion.assess(h_record(), n_record(probability=0.5),
                             claimed="a", bank_models=["a", "b"])
        self.assertEqual(edge["classification"], "identified")
        self.assertEqual(edge["decision"], "a")
        for bad_probability in (True, float("nan"), float("inf"), -0.1, 1.1):
            with self.subTest(probability=bad_probability):
                invalid = fusion.assess(
                    h_record(), n_record(probability=bad_probability),
                    claimed="a", bank_models=["a", "b"])
                self.assertEqual(invalid["classification"], "insufficient_data")
                self.assertIsNone(invalid["decision"])
        partial = fusion.assess(h_record(), n_record(result_decision="partial"),
                                claimed="a", bank_models=["a", "b"])
        self.assertEqual(partial["classification"], "insufficient_data")
        self.assertIn("Native: insufficient", partial["refusal_reason"])
        short = fusion.assess(h_record(samples=2), n_record(samples=2),
                              claimed="a", bank_models=["a", "b"])
        self.assertEqual(short["classification"], "insufficient_data")
        self.assertFalse(short["evidence_sufficient"])
        malformed = fusion.assess(None, None, claimed=None, bank_models=[])
        self.assertEqual(malformed["classification"], "insufficient_data")
        self.assertIsNone(malformed["decision"])

    def test_open_set_unknown_refusal(self):
        accepted_unknown = fusion.assess(
            h_record("muse-spark-1.3"), n_record(prediction="muse-spark-1.3"),
            claimed="muse-spark-1.3-contributor", bank_models=["muse-spark-1.3", "gpt-5.4"])
        self.assertEqual(accepted_unknown["classification"], "unknown_model")
        self.assertIsNone(accepted_unknown["decision"])
        self.assertEqual(accepted_unknown["candidate"], "muse-spark-1.3")
        self.assertEqual(accepted_unknown["channels"]["envelope"]["status"], "mismatch")
        self.assertIn("Неизвестная модель", accepted_unknown["refusal_reason"])
        no_consensus = fusion.assess(
            h_record(None), n_record(prediction="gpt-5.4"),
            claimed="openpangu-2.0-pro", bank_models=["gpt-5.4"])
        self.assertEqual(no_consensus["classification"], "unknown_model")
        self.assertIsNone(no_consensus["decision"])
        self.assertIn("open-set", no_consensus["refusal_reason"])

    def test_probable_substitution_is_flag_not_acceptance(self):
        result = fusion.assess(
            h_record("b"), n_record(prediction="b"),
            claimed="a", bank_models=["a", "b"])
        self.assertEqual(result["classification"], "probable_substitution")
        self.assertIsNone(result["decision"])
        self.assertEqual(result["candidate"], "b")
        self.assertEqual(result["channels"]["envelope"]["status"], "mismatch")
        self.assertIn("Вероятная подмена", result["refusal_reason"])
        single = fusion.assess(
            h_record(None), n_record(prediction="b"),
            claimed="a", bank_models=["a", "b"])
        self.assertEqual(single["classification"], "probable_substitution")
        self.assertIsNone(single["decision"])
        self.assertIn("Native уверенно", single["refusal_reason"])

    def test_envelope_normalization_conformance(self):
        for claimed in ("anthropic/claude-opus-4.6[free]", "claude-opus-4-6",
                        "claude-opus-4-6-20251001"):
            with self.subTest(claimed=claimed):
                matched = fusion.assess(
                    h_record("claude-opus-4.6"), n_record(prediction="claude-opus-4.6"),
                    claimed=claimed, bank_models=["claude-opus-4.6"])
                self.assertEqual(matched["classification"], "identified")
                self.assertEqual(matched["decision"], "claude-opus-4.6")
        dated = fusion.assess(
            h_record("claude-opus-4-6-20251001"), n_record(prediction="claude-opus-4-6-20251001"),
            claimed="claude-opus-4-6-20241022", bank_models=["claude-opus-4-6-20251001", "claude-opus-4.6"])
        self.assertNotEqual(dated["classification"], "identified")
        self.assertEqual(dated["channels"]["envelope"]["status"], "mismatch")
        self.assertIsNone(dated["decision"])

    def test_excluded_false_accept_is_refused(self):
        excluded = fusion.assess_excluded(
            h_record(excluded="b"), n_record(excluded="b"),
            claimed="a", bank_models=["a", "b"])
        self.assertEqual(excluded["classification"], "probable_substitution")
        self.assertIsNone(excluded["decision"])
        self.assertEqual(excluded["candidate"], "b")
        insufficient = fusion.assess_excluded(
            h_record(samples=2, excluded="b"), n_record(samples=2, excluded="b"),
            claimed="a", bank_models=["a", "b"])
        self.assertEqual(insufficient["classification"], "insufficient_data")
        self.assertIsNone(insufficient["decision"])

    def test_separate_metrics(self):
        records = [
            {"truth": "a", "fusion": {"decision": "a", "classification": "identified"},
             "excluded": {"decision": None, "classification": "probable_substitution"},
             "hybrid": {"decision": "a", "excluded": "b"}},
            {"truth": "b", "fusion": {"decision": None, "classification": "unknown_model"},
             "excluded": {"decision": "b", "classification": "identified"},
             "hybrid": {"decision": None, "excluded": None}},
        ]
        known = fusion._metrics(records, "fusion")
        self.assertEqual(known["precision"], 1.0)
        self.assertEqual(known["recall"], 0.5)
        self.assertEqual(known["coverage"], 0.5)
        self.assertEqual(known["excluded_false_accepts"], 1)
        self.assertEqual(known["excluded_fpr"], 0.5)
        self.assertIsNone(known["unknown_rejection"])
        unknown = fusion._metrics(records, "fusion", unknown_stratum=True)
        self.assertEqual(unknown["unknown_rejection"], 0.5)
        hybrid = fusion._metrics(records, "hybrid")
        self.assertEqual(hybrid["coverage"], 0.5)
        self.assertEqual(hybrid["excluded_false_accepts"], 1)

    def test_offline_validation_against_hybrid(self):
        report = fusion.validate_files("validation")
        controls = report["control_groups"]
        self.assertEqual(controls["total_groups"], 188)
        self.assertEqual(controls["selected_all"], 182)
        self.assertEqual(controls["selected_complete"], 180)
        self.assertEqual(controls["unknown_complete"], 6)
        self.assertTrue(controls["identical_keys"])
        self.assertEqual(controls["baseline_consensus_matches"], 188)
        selected = report["selected_complete"]
        self.assertEqual(selected["fusion"]["accepted"], 28)
        self.assertEqual(selected["fusion"]["correct"], 28)
        self.assertEqual(selected["fusion"]["precision"], 1.0)
        self.assertEqual(selected["fusion"]["recall"], selected["hybrid"]["recall"])
        self.assertEqual(selected["fusion"]["coverage"], selected["hybrid"]["coverage"])
        self.assertEqual(selected["fusion"]["excluded_false_accepts"], 0)
        self.assertEqual(selected["hybrid"]["excluded_false_accepts"], 1)
        self.assertEqual(selected["delta"]["excluded_false_accepts"], -1)
        unknown = report["unknown_complete"]
        self.assertEqual(unknown["fusion"]["unknown_rejection"], 1.0)
        self.assertAlmostEqual(unknown["hybrid"]["unknown_rejection"], 5 / 6)
        self.assertEqual(unknown["fusion"]["accepted"], 0)
        self.assertEqual(unknown["fusion"]["classifications"], {"unknown_model": 6})
        self.assertGreater(unknown["delta"]["unknown_rejection"], 0)
        gate = report["gate"]
        self.assertEqual(gate["status"], "not_met")
        self.assertFalse(gate["common_conditions"]["independent_validation"])
        self.assertTrue(gate["common_conditions"]["precision_not_below_hybrid"])
        self.assertTrue(gate["common_conditions"]["unknown_rejection_not_below_hybrid"])
        self.assertTrue(gate["common_conditions"]["excluded_fpr_not_above_hybrid"])
        self.assertLess(gate["precision_wilson95_lower"], 0.99)
        self.assertFalse(gate["alternative_criteria"]["precision_wilson95_lower_ge_0_99"])
        self.assertFalse(gate["alternative_criteria"]["coverage_gain_ge_5pp"])
        self.assertIn("OR", gate["rule"])
        self.assertFalse(report["default_backend_changed"])
        self.assertTrue(report["no_authenticity_probability"])
        self.assertFalse(report["threshold_policy"]["holdout_tuning"])
        self.assertEqual(report["threshold_policy"]["native_threshold"], 0.5)
        self.assertEqual(dubias_backends.DEFAULT_BACKEND, "hellinger")
        for record in report["groups"]:
            self.assertNotIn("probability", record["fusion"])
            self.assertNotIn("authenticity_probability", record["fusion"])
            self.assertNotIn("probability", record["excluded"])

    def test_validation_rejects_misaligned_groups(self):
        base = fusion.validate_files("validation")
        self.assertEqual(base["control_groups"]["identical_keys"], True)
        first = {"groups": [{"source_label": "a", "group": "g1", "truth": "a",
                             "samples": 3, "params": "p"}]}
        empty = {"groups": [], "bank_models": ["a"]}
        with self.assertRaises(ValueError):
            fusion.validate(first, empty, empty)
        with self.assertRaises(ValueError):
            fusion.validate(first, first, first)

    def test_gate_or_semantics_and_common_conditions(self):
        selected = {
            "accepted": 400, "correct": 400, "precision": 1.0,
            "coverage": 0.20, "excluded_fpr": 0.0,
        }
        hybrid = {"precision": 1.0, "coverage": 0.20, "excluded_fpr": 0.0}
        unknown = {"unknown_rejection": 1.0}
        precision_gate = fusion.gate_assessment(
            selected, hybrid, unknown, unknown, independent_validation=True)
        self.assertEqual(precision_gate["status"], "met")
        self.assertTrue(precision_gate["alternative_criteria"]["precision_wilson95_lower_ge_0_99"])
        self.assertFalse(precision_gate["alternative_criteria"]["coverage_gain_ge_5pp"])
        coverage_selected = {
            "accepted": 50, "correct": 50, "precision": 1.0,
            "coverage": 0.20, "excluded_fpr": 0.0,
        }
        coverage_hybrid = {"precision": 1.0, "coverage": 0.10, "excluded_fpr": 0.0}
        coverage_gate = fusion.gate_assessment(
            coverage_selected, coverage_hybrid, unknown, unknown, independent_validation=True)
        self.assertEqual(coverage_gate["status"], "met")
        self.assertFalse(coverage_gate["alternative_criteria"]["precision_wilson95_lower_ge_0_99"])
        self.assertTrue(coverage_gate["alternative_criteria"]["coverage_gain_ge_5pp"])
        small = {"accepted": 28, "correct": 28, "precision": 1.0,
                 "coverage": 0.15, "excluded_fpr": 0.0}
        small_hybrid = {"precision": 1.0, "coverage": 0.15, "excluded_fpr": 0.0}
        self.assertEqual(fusion.gate_assessment(
            small, small_hybrid, unknown, unknown, independent_validation=True)["status"], "not_met")
        for mutated, context in (
            ({"common": {"excluded_fpr": 0.01}}, "excluded_fpr"),
            ({"common": {"precision": 0.99}}, "precision"),
            ({"unknown": {"unknown_rejection": 0.5}}, "unknown"),
            ({"independent": False}, "independent"),
        ):
            with self.subTest(condition=context):
                fusion_selected = dict(selected)
                hybrid_selected = dict(hybrid)
                fusion_unknown = dict(unknown)
                independent = True
                if "common" in mutated:
                    fusion_selected.update(mutated["common"])
                if "unknown" in mutated:
                    fusion_unknown.update(mutated["unknown"])
                if "independent" in mutated:
                    independent = mutated["independent"]
                decision = fusion.gate_assessment(
                    fusion_selected, hybrid_selected, fusion_unknown, unknown,
                    independent_validation=independent)
                self.assertEqual(decision["status"], "not_met")
        self.assertGreaterEqual(fusion.wilson_lower(400, 400), 0.99)
        self.assertLess(fusion.wilson_lower(28, 28), 0.99)
        for correct, accepted in ((0, 0), (2, 1), (True, 1), (1, 1.0)):
            self.assertIsNone(fusion.wilson_lower(correct, accepted))

    def test_truth_label_not_used_by_classifier(self):
        self.assertNotIn("truth", inspect.signature(fusion.assess).parameters)
        self.assertNotIn("truth", inspect.signature(fusion.assess_excluded).parameters)
        h, n = h_record(), n_record()
        base = fusion.assess(h, n, claimed="a", bank_models=["a", "b"])
        mutated = fusion.assess(dict(h, truth="z"), dict(n, truth="z"),
                                claimed="a", bank_models=["a", "b"])
        self.assertEqual(base, mutated)
        h_ex = h_record(excluded="b")
        n_ex = n_record(excluded="b")
        base_ex = fusion.assess_excluded(h_ex, n_ex, claimed="a", bank_models=["a", "b"])
        mutated_ex = fusion.assess_excluded(
            dict(h_ex, truth="z"), dict(n_ex, truth="z"),
            claimed="a", bank_models=["a", "b"])
        self.assertEqual(base_ex, mutated_ex)
        report_a = fusion.validate(make_doc("a"), make_doc("a"), make_doc("a"))
        report_z = fusion.validate(make_doc("z"), make_doc("z"), make_doc("z"))
        self.assertEqual(
            [(r["fusion"], r["excluded"]) for r in report_a["groups"]],
            [(r["fusion"], r["excluded"]) for r in report_z["groups"]])

    def test_validation_rejects_inconsistent_documents_and_records(self):
        report = fusion.validate(make_doc(), make_doc(), make_doc())
        self.assertEqual(report["control_groups"]["selected_complete"], 1)
        for field, value in (("truth", "b"), ("samples", 2), ("params", "q")):
            other = make_doc()
            other["groups"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                fusion.validate(make_doc(), make_doc(), other)
        duplicate = make_doc()
        duplicate["groups"].append(dict(duplicate["groups"][0]))
        with self.assertRaises(ValueError):
            fusion.validate(duplicate, duplicate, duplicate)
        for field, value in (("bank_models", ["b"]), ("commit", "x"),
                             ("holdout", "x"), ("dataset_hash", "x")):
            other = make_doc()
            other[field] = value
            with self.subTest(metadata=field), self.assertRaises(ValueError):
                fusion.validate(make_doc(), make_doc(), other)
        for field in ("commit", "holdout", "dataset_hash"):
            for missing in (None, "", "   ", 1):
                docs = [make_doc(), make_doc(), make_doc()]
                for document in docs:
                    document[field] = missing
                with self.subTest(required=field, value=missing), self.assertRaises(ValueError):
                    fusion.validate(*docs)
        for bank in (None, [], [""], ["  "], "a"):
            docs = [make_doc(), make_doc(), make_doc()]
            for document in docs:
                document["bank_models"] = bank
            with self.subTest(bank=bank), self.assertRaises(ValueError):
                fusion.validate(*docs)

    def test_validation_artifact_is_current_and_reproducible(self):
        first = fusion.validate_files("validation")
        second = fusion.validate_files("validation")
        self.assertEqual(first, second)
        path = Path("validation", "smv52_fusion_holdout.json")
        content = path.read_text(encoding="utf-8")
        self.assertEqual(json.loads(content), first)
        expected = json.dumps(first, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        self.assertEqual(content, expected)


if __name__ == "__main__":
    unittest.main()
