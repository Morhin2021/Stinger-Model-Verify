"""Independent checks for archived Stage 3 reports, without fitting any parameters."""
from collections import Counter
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import dubias
import dubias_native
import dubias_validate as validation


def key(row):
    return row["source_label"], row["group"]


class Acceptance(unittest.TestCase):
    def test_published_groups(self):
        upstream = json.loads(dubias.read_blob("ref/dubias", "holdout/report/latest.json"))
        reference = {key(g): g for g in upstream["groups"] if g["complete"]}
        self.assertEqual(len(reference), 180)
        documents = [json.loads(Path("validation", f"dubias{suffix}_holdout.json").read_bytes())
                     for suffix in ("", "_native", "_hybrid")]
        h, n, hybrid = documents
        for doc in documents:
            self.assertEqual(doc["commit"], dubias.COMMIT)
            self.assertEqual(doc["dataset_hash"], dubias.HASHES["holdout/samples.jsonl"])
            self.assertEqual(doc["bank_models"], h["bank_models"])
            self.assertEqual(len(doc["bank_models"]), 90)
            # 90 идентичностей банка + алиас gpt-6.1-sol: 182 плановые группы
            # известных меток (включая 12 новых для 6 добавленных моделей) и
            # 6 групп неизвестных меток (3 метки × 2 группы) = 188.
            self.assertEqual(len(doc["groups"]), 188)
            self.assertEqual(len(set(map(key, doc["groups"]))), 188)
            unknown = [row for row in doc["groups"] if row["truth"] not in doc["bank_models"]]
            self.assertEqual(len(unknown), 6)
            self.assertEqual(unknown, doc["unknown_models"]["details"])
            self.assertEqual(sum(r["decision"] is None for r in unknown),
                             doc["unknown_models"]["abstained_unknown_complete"])
            for complete, section in [(False, "selected_all"), (True, "selected_complete")]:
                rows = [r for r in doc["groups"] if r["truth"] in doc["bank_models"]
                        and (not complete or r["samples"] == 3)]
                self.assertEqual(len(rows), 180 if complete else 182)
                stats = doc[section]
                accepted = sum(r["decision"] is not None for r in rows)
                hits = sum(r["decision"] == r["truth"] for r in rows)
                excluded = sum(r["excluded"] is not None for r in rows)
                for k, v in dict(n=len(rows), accepted=accepted, correct=hits,
                                 precision=hits / accepted, recall=hits / len(rows),
                                 abstention=(len(rows)-accepted) / len(rows),
                                 excluded_false_accepts=excluded, fpr=excluded / len(rows),
                                 fnr=(len(rows)-accepted) / len(rows)).items():
                    self.assertEqual(stats[k], v)
                for k in (1, 3):
                    self.assertEqual(stats[f"top{k}"], sum(r["truth"] in r["ranking"][:k]
                                                           for r in rows) / len(rows))
                matrix = Counter((r["truth"], r["decision"] or "<unknown>") for r in rows)
                self.assertEqual(matrix, {(a, b): count for a, col in stats["confusion_matrix"].items()
                                          for b, count in col.items()})
        for a, b, c in zip(h["groups"], n["groups"], hybrid["groups"], strict=True):
            self.assertEqual(key(a), key(b))
            self.assertEqual(key(b), key(c))
            self.assertEqual(b["ranking"], c["ranking"])
            self.assertEqual(b["probability"], c["probability"])
            self.assertEqual(c["hellinger_decision"], a["decision"])
            self.assertEqual(c["hellinger_excluded"], a["excluded"])
            for field in ("decision", "excluded"):
                self.assertEqual(c[field], b[field] if b[field] == a[field] else None)
            self.assertEqual(b["decision"], b["prediction"] if b["result_decision"] == "scored"
                             and b["probability"] >= .5 else None)
            if key(b) not in reference:
                continue
            pub = reference[key(b)]
            result = pub["result"]
            self.assertEqual(b["truth"], pub["model"])
            self.assertEqual(b["ranking"][:3], [r["model"] for r in result["top3"]])
            self.assertEqual(b["ranking"].index(b["truth"]) + 1, result["truth_rank"])
            self.assertAlmostEqual(b["probability"], result["top1_probability"], delta=1e-6)
            # Conditional probability after masking, independently from the upstream top-3.
            best = next(r for r in result["top3"] if r["model"] != pub["model"])
            masked = best["probability"] / (1 - result["truth_probability"])
            self.assertEqual(b["excluded"], best["model"] if masked >= .5 else None)

    def test_local_git_only(self):
        with patch("dubias.subprocess.check_output", return_value=b"invalid") as git:
            for module in (dubias, dubias_native):
                with self.assertRaises(ValueError):
                    module.read_blob("repo", next(iter(module.HASHES)))
                env = git.call_args.kwargs["env"]
                self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "")
                self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
                self.assertNotIn("STINGER_API_KEY", env)
                git.reset_mock()
                with self.assertRaises(ValueError):
                    module.read_blob("repo", "not-pinned")
                git.assert_not_called()

    def test_checkpoint_integrity(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "state")
            header = validation._checkpoint_header("native", [{"key": "x"}])
            cp = validation.Checkpoint(path, header)
            cp.reset()
            cp.append("x", {"samples": 3})
            with self.assertRaises(ValueError):
                validation.Checkpoint(path, validation._checkpoint_header("native", [])).load()
            saved = path.read_bytes()
            cp.append("x", {"samples": 3})
            with self.assertRaises(ValueError):
                cp.load()
            path.write_bytes(saved.replace(b'"samples":3', b'"samples":2'))
            with self.assertRaises(ValueError):
                cp.load()
            path.write_bytes(saved + b'{"bad":"\xd0')
            self.assertEqual(cp.load(), {"x": {"samples": 3}})
            path.write_bytes(saved + b'bad\n')
            with self.assertRaises(ValueError):
                cp.load()

    def test_atomic_output_and_alias(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stderr(io.StringIO()):
            target = Path(folder, "result.json")
            target.write_bytes(b"old")
            with self.assertRaises(SystemExit):
                validation.main(["--backend", "native", "--checkpoint", str(target), "--output", str(target)])
            with self.assertRaises(ValueError):
                validation._save_report(target, {"value": float("nan")})
            self.assertEqual(target.read_bytes(), b"old")
            self.assertEqual(list(Path(folder).iterdir()), [target])
