"""Re-score the published Dubias holdout using the local Stinger number ranker."""
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
import argparse
import json
import math
import multiprocessing
import os
from pathlib import Path
import sys
import time
import tempfile
from contextlib import contextmanager

import dubias
import dubias_backends
import dubias_native
import scheduler
from evaluation import evaluate


NATIVE_THRESHOLDS = (0.5, 0.8, 0.9, 0.95)
NATIVE_PRIMARY_THRESHOLD = dubias_backends.NATIVE_PRIMARY_THRESHOLD
METRIC_KEYS = ("n", "top1", "top3", "accepted", "correct", "precision", "recall",
               "fpr", "fnr", "abstention", "excluded_accuracy", "excluded_false_accepts")
CHECKPOINT_VERSION = 2
MAX_WORKERS = 4


ALIASES = {
    "claude-haiku-4-5-20251001": "claude-haiku-4.5",
    "claude-sonnet-4-6": "claude-sonnet-4.6",
    "claude-opus-4-6": "claude-opus-4.6",
    "claude-opus-4-7": "claude-opus-4.7",
    "claude-opus-4-8": "claude-opus-4.8",
    "gpt-6.1-sol": "gpt-6-astra",
}


def collect(repo, revision=None):
    manifest = json.loads(dubias.read_blob(repo, "holdout/manifest.json", revision))
    if manifest["purpose"] != "holdout":
        raise ValueError("Invalid holdout manifest")
    models = {item["label"]: item for item in manifest["models"]}
    groups = {item["id"]: item for item in manifest["groups"]}
    attempt_rows = defaultdict(list)
    identities = set()
    for line in dubias.read_blob(repo, "holdout/samples.jsonl", revision).splitlines():
        row = json.loads(line)
        expected_id = ":".join([manifest["id"], row["model"], row["group_id"], row["challenge_id"]])
        identity = (row["sample_id"], row["attempt"])
        if (row["purpose"] != "holdout" or row["test_set_id"] != manifest["id"]
                or row["sample_id"] != expected_id or row["model"] not in models
                or row["group_id"] not in groups or identity in identities
                or dubias.digest((row["text"] or "").encode()) != row["text_sha256"]):
            raise ValueError("Holdout identity or integrity error")
        challenge = next(c for c in groups[row["group_id"]]["challenges"] if c["id"] == row["challenge_id"])
        if challenge["expected_count"] != row["expected_count"]:
            raise ValueError("Incorrect challenge length")
        identities.add(identity)
        attempt_rows[expected_id].append(row)
    return manifest, attempt_rows


def group_params(rows):
    params = []
    for row in rows:
        if row and row["status"] == "accepted":
            req = row["request"]
            reasoning = req.get("reasoning_effort") or (req.get("reasoning") or {}).get("effort") or "default"
            params.append(f'{row["format"]}/T={req.get("temperature")}/R={reasoning}')
    return "|".join(sorted(set(params))) or "no accepted output"


def score_group(rows, truth, bank):
    seqs = [x for row in rows
            if row and row["status"] == "accepted"
            and (x := dubias.parse_sequence(row["text"], row["expected_count"]))]
    result = dubias.rank(seqs, bank)
    excluded = dubias.rank(seqs, bank, exclude=(truth,))
    return {"truth": truth, "ranking": [item["model"] for item in result["ranking"]],
            "decision": result["decision"], "excluded": excluded["decision"],
            "params": group_params(rows), "samples": len(seqs)}


def validate(repo, bank_file, revision=None):
    commit, hashes, _ = dubias.resolve_revision(revision)
    # Regenerate from pinned input to prevent arbitrary modified imported banks being evaluated.
    bank = dubias.build_verified_bank(repo, revision)
    dubias.save_bank(bank, bank_file, revision)
    manifest, attempts = collect(repo, revision)
    published = json.loads(dubias.read_blob(repo, "holdout/report/latest.json", revision))
    selected, first, unknown, observations = [], [], [], []
    for model in manifest["models"]:
        label = model["label"]
        truth = ALIASES.get(label, label)
        for group in manifest["groups"]:
            latest_rows, first_rows = [], []
            for challenge in group["challenges"]:
                identity = ":".join([manifest["id"], label, group["id"], challenge["id"]])
                rows = sorted(attempts[identity], key=lambda row: row["attempt"])
                start = manifest["resample_from_attempt"].get(identity, 1)
                latest_rows.append(next((row for row in rows if row["attempt"] >= start
                                         and row["status"] == "accepted"), None))
                first_rows.append(rows[0] if rows else None)
            case = score_group(latest_rows, truth, bank)
            case.update(source_label=label, group=group["id"])
            if truth in bank["models"]:
                selected.append(case)
                first.append(score_group(first_rows, truth, bank))
            else:
                unknown.append(case)
            observations.append(case)
    complete = [case for case in selected if case["samples"] == 3]
    unknown_complete = [case for case in unknown if case["samples"] == 3]
    return {
        "source": dubias.SOURCE, "commit": commit,
        "scope": "local re-scoring of upstream-collected public holdout; no independent model calls",
        "holdout": manifest["id"], "dataset_hash": hashes["holdout/samples.jsonl"],
        "bank_models": sorted(bank["models"]), "model_count": len(bank["models"]),
        "split": bank["split"], "calibrated_models": len(bank["thresholds"]),
        "train_samples": sum(item["samples"] for item in bank["models"].values()),
        "calibration_samples": sum(item["calibration_samples"] for item in bank["models"].values()),
        "published_summary": {key: published["metrics"][key] for key in
                              ("planned_groups", "complete_groups", "correct_complete_groups",
                               "full_group_top1_over_complete", "full_group_top3_over_complete",
                               "insufficient_evidence_complete_groups")},
        "selected_all": evaluate(selected), "selected_complete": evaluate(complete),
        "first_attempt": evaluate(first),
        "unknown_models": {"groups": len(unknown), "complete_groups": len(unknown_complete),
                           "accepted_unknown_complete": sum(case["decision"] is not None
                                                            for case in unknown_complete),
                           "abstained_unknown_complete": sum(case["decision"] is None
                                                             for case in unknown_complete),
                           "details": unknown},
        "parameter_observations": dict(Counter(case["params"] for case in complete)),
        "limitations": ["Parameter strata are observational and confounded with model/provider. "
                        "Temperature robustness cannot be established without matched controlled measurements.",
                        "Numeric and textual duplicate detection cannot prove open-source provenance.",
                        "Removing a true model at ranking time retains reference-trained calibration thresholds.",
                        "The local ranker uses frequency and adjacent differences, not Dubias neural reranking."],
        "groups": observations,
    }


def _native_decision(raw, threshold):
    if raw["result_decision"] != "scored" or raw["probability"] is None:
        return None
    return raw["prediction"] if raw["probability"] >= threshold else None


def _native_excluded(raw, threshold):
    if raw["result_decision"] != "scored":
        return None
    best, probability = raw["excluded_best"], raw["excluded_probability"]
    if best is None or probability is None or probability < threshold:
        return None
    return best


def _native_case(raw, threshold):
    return {"truth": raw["truth"], "ranking": raw["ranking"],
            "decision": _native_decision(raw, threshold),
            "excluded": _native_excluded(raw, threshold),
            "params": raw["params"], "samples": raw["samples"]}


def _hybrid_decision(raw, threshold):
    """Гибридное принятие: уверенный Native и согласие Hellinger с его лидером."""
    native = _native_decision(raw, threshold)
    if native is None or raw.get("hellinger_decision") != native:
        return None
    return native


def _hybrid_excluded(raw, threshold):
    native = _native_excluded(raw, threshold)
    if native is None or raw.get("hellinger_excluded") != native:
        return None
    return native


def _hybrid_case(raw, threshold):
    return {"truth": raw["truth"], "ranking": raw["ranking"],
            "decision": _hybrid_decision(raw, threshold),
            "excluded": _hybrid_excluded(raw, threshold),
            "params": raw["params"], "samples": raw["samples"]}


def _native_raw_from_result(result, truth, params, detector):
    results = result["results"]
    ranking = [item["model"] for item in results]
    excluded_best = excluded_probability = None
    if truth in detector.model_ids and result["decision"] == "scored" and results:
        remaining = [(item["score"], item["model"]) for item in results if item["model"] != truth]
        if remaining:
            excluded_best = remaining[0][1]
            tau = detector.scorer.ranker.tau
            if tau is not None:
                logits = [tau * score for score, _ in remaining]
                peak = max(logits)
                weights = [math.exp(value - peak) for value in logits]
                excluded_probability = weights[0] / sum(weights)
    return {"truth": truth, "ranking": ranking, "params": params,
            "samples": result["used_outputs"], "result_decision": result["decision"],
            "prediction": result["prediction"] or None, "probability": result["probability"],
            "excluded_best": excluded_best, "excluded_probability": excluded_probability}


def score_group_native(rows, counts, truth, detector, cache):
    """Один прогон upstream-анализа Dubias по трём ответам группы holdout."""
    outputs = [{"text": row["text"] if row and row["status"] == "accepted" else "",
                "expected_count": expected}
               for row, expected in zip(rows, counts)]
    key = tuple((output["text"], output["expected_count"]) for output in outputs)
    if key not in cache:
        cache[key] = detector.analyze(outputs)
    return _native_raw_from_result(cache[key], truth, group_params(rows), detector)


def _metric_subset(stats):
    return {key: stats[key] for key in METRIC_KEYS}


def _outputs(rows, counts):
    return [{"text": row["text"] if row and row["status"] == "accepted" else "",
             "expected_count": expected}
            for row, expected in zip(rows, counts)]


def _accepted_sequences(rows):
    return [x for row in rows
            if row and row["status"] == "accepted"
            and (x := dubias.parse_sequence(row["text"], row["expected_count"]))]


def build_case_groups(repo, revision=None):
    manifest, attempts = collect(repo, revision)
    groups = []
    for model in manifest["models"]:
        label = model["label"]
        truth = ALIASES.get(label, label)
        for group in manifest["groups"]:
            counts = [challenge["expected_count"] for challenge in group["challenges"]]
            latest_rows, first_rows = [], []
            for challenge in group["challenges"]:
                identity = ":".join([manifest["id"], label, group["id"], challenge["id"]])
                rows = sorted(attempts[identity], key=lambda row: row["attempt"])
                start = manifest["resample_from_attempt"].get(identity, 1)
                latest_rows.append(next((row for row in rows if row["attempt"] >= start
                                         and row["status"] == "accepted"), None))
                first_rows.append(rows[0] if rows else None)
            groups.append({"label": label, "truth": truth, "group": group["id"],
                           "counts": counts, "latest_rows": latest_rows, "first_rows": first_rows})
    return manifest, groups


def _task_key(manifest_id, label, group_id, kind):
    return f"{manifest_id}:{label}:{group_id}:{kind}"


def _frozen_tasks(manifest, groups, detector, backend):
    tasks = []
    model_ids = set(detector.model_ids)
    for item in groups:
        selected = item["truth"] in model_ids
        for kind, rows in (("latest", item["latest_rows"]), ("first", item["first_rows"])):
            if kind == "first" and not selected:
                continue
            tasks.append({
                "key": _task_key(manifest["id"], item["label"], item["group"], kind),
                "backend": backend, "truth": item["truth"], "params": group_params(rows),
                "outputs": _outputs(rows, item["counts"]),
                "seqs": _accepted_sequences(rows) if backend == "hybrid" else None,
            })
    return tasks


def _format_duration(seconds):
    if seconds is None:
        return "--"
    total = int(round(seconds))
    hours, remainder = divmod(total, 3600)
    minutes, secs = divmod(remainder, 60)
    return f"{hours}:{minutes:02d}:{secs:02d}" if hours else f"{minutes:02d}:{secs:02d}"


class Progress:
    """Простой построчный вывод прогресса и ETA с ограничением частоты строк."""

    def __init__(self, total, label, stream=None, interval=5.0, clock=time.monotonic, start=0):
        self.total = total
        self.label = label
        self.stream = stream if stream is not None else sys.stdout
        self.interval = interval
        self.clock = clock
        self.start = start
        self.started = clock()
        self.last = None

    def update(self, done, force=False):
        now = self.clock()
        elapsed = now - self.started
        processed = done - self.start
        eta = elapsed / processed * (self.total - done) if processed > 0 else None
        if (force or done >= self.total or self.last is None
                or now - self.last >= self.interval):
            percent = 100.0 * done / self.total if self.total else 100.0
            print(f"{self.label}: {done}/{self.total} ({percent:.1f}%) "
                  f"elapsed {_format_duration(elapsed)} ETA {_format_duration(eta)}",
                  file=self.stream, flush=True)
            self.last = now


@contextmanager
def atomic_text(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = Path(handle.name)
    try:
        with handle as file:
            yield file
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _entry(key, raw):
    checksum = dubias.digest(dubias.canonical([key, raw]))
    return json.dumps(dict(key=key, raw=raw, sha256=checksum), ensure_ascii=False,
                      allow_nan=False, separators=(",", ":")) + "\n"


class Checkpoint:
    """JSONL-контрольная точка: заголовок с отпечатком входов и строки key/raw."""

    def __init__(self, path, header):
        self.path = Path(path)
        self.header = header

    def load(self):
        if not self.path.exists():
            return {}
        if self.path.stat().st_size > 32 * 1024 * 1024:
            raise ValueError("Oversized checkpoint")
        lines = self.path.read_bytes().splitlines(keepends=True)
        if not lines:
            raise ValueError("Empty checkpoint")
        try:
            stored = json.loads(lines[0])
        except json.JSONDecodeError:
            raise ValueError("Corrupted checkpoint header") from None
        if stored != self.header:
            raise ValueError("Checkpoint does not match current inputs")
        results = {}
        entries = lines[1:]
        for index, line in enumerate(entries):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                if index == len(entries) - 1 and not line.endswith(b"\n"):
                    break
                raise ValueError("Corrupted checkpoint entry") from None
            if (not isinstance(item, dict) or not isinstance(item.get("key"), str)
                    or item["key"] in results or not isinstance(item.get("raw"), dict)
                    or item.get("sha256") != dubias.digest(dubias.canonical([item["key"], item["raw"]]))):
                raise ValueError("Invalid checkpoint entry")
            results[item["key"]] = item["raw"]
        return results

    def _rewrite(self, results):
        with atomic_text(self.path) as handle:
            handle.write(json.dumps(self.header, ensure_ascii=False, sort_keys=True) + "\n")
            for key, raw in results.items():
                handle.write(_entry(key, raw))

    def reset(self):
        self._rewrite({})

    def append(self, key, raw):
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(_entry(key, raw))
            handle.flush()
            os.fsync(handle.fileno())

    def remove(self):
        self.path.unlink(missing_ok=True)


def _checkpoint_header(backend, tasks=(), revision=None):
    commit, hashes, bank_sha = dubias.resolve_revision(revision)
    header = {"checkpoint_version": CHECKPOINT_VERSION, "backend": backend,
              "commit": commit, "tasks_sha256": dubias.digest(dubias.canonical(tasks)),
              "dataset_hash": hashes["holdout/samples.jsonl"],
              "detector_sha256": hashes["data/shared_detector.bin"]}
    if backend == "hybrid":
        header["hellinger_bank_sha256"] = bank_sha
    return header


_WORKER_DETECTOR = None
_WORKER_BANK = None
_WORKER_BACKEND = None
_WORKER_LAST_KEY = None
_WORKER_LAST_RESULT = None


def _configure_worker(detector, bank, backend):
    global _WORKER_DETECTOR, _WORKER_BANK, _WORKER_BACKEND, _WORKER_LAST_KEY, _WORKER_LAST_RESULT
    _WORKER_DETECTOR = detector
    _WORKER_BANK = bank
    _WORKER_BACKEND = backend
    _WORKER_LAST_KEY = None
    _WORKER_LAST_RESULT = None


def _init_worker(repo, backend, bank=None, revision=None):
    detector = dubias_native.load(repo, revision)
    if backend == "hybrid" and bank is None:
        bank = dubias.build_verified_bank(repo, revision)
    _configure_worker(detector, bank, backend)


def _score_task(task):
    global _WORKER_LAST_KEY, _WORKER_LAST_RESULT
    if _WORKER_DETECTOR is None:
        raise RuntimeError("Worker detector is not configured")
    outputs = task["outputs"]
    cache_key = tuple((output["text"], output["expected_count"]) for output in outputs)
    if cache_key == _WORKER_LAST_KEY and _WORKER_LAST_RESULT is not None:
        result = _WORKER_LAST_RESULT
    else:
        result = _WORKER_DETECTOR.analyze(outputs)
        _WORKER_LAST_KEY, _WORKER_LAST_RESULT = cache_key, result
    raw = _native_raw_from_result(result, task["truth"], task["params"], _WORKER_DETECTOR)
    if task.get("backend") == "hybrid" or _WORKER_BACKEND == "hybrid":
        bank = _WORKER_BANK
        if bank is None:
            raise RuntimeError("Worker bank is not configured")
        result_full = dubias.rank(task["seqs"], bank)
        result_excluded = dubias.rank(task["seqs"], bank, exclude=(task["truth"],))
        raw["hellinger_decision"] = result_full["decision"]
        raw["hellinger_excluded"] = result_excluded["decision"]
    return raw


def _resolve_jobs(jobs):
    if isinstance(jobs, bool) or not isinstance(jobs, int) or jobs < 1:
        raise ValueError("jobs must be a positive integer")
    return min(jobs, MAX_WORKERS)


def run_tasks(repo, backend, tasks, jobs=1, checkpoint=None, resume=False,
              show_progress=True, stream=None, detector=None, bank=None, label=None,
              revision=None):
    """Детерминированно выполнить задачи с прогрессом, чекпоинтом и пулом процессов."""
    workers = _resolve_jobs(jobs)
    keys = [task["key"] for task in tasks]
    if len(set(keys)) != len(keys):
        raise ValueError("Duplicate task key")
    control = (Checkpoint(checkpoint, _checkpoint_header(backend, tasks, revision))
               if checkpoint else None)
    completed = {}
    if control is not None:
        if resume:
            if not control.path.exists():
                raise ValueError("Missing checkpoint")
            completed = control.load()
            unexpected = set(completed) - set(keys)
            if unexpected:
                raise ValueError("Checkpoint contains unexpected tasks")
            for task in tasks:
                raw = completed.get(task["key"])
                if raw is not None and (raw.get("truth") != task["truth"] or
                                        raw.get("params") != task["params"]):
                    raise ValueError("Checkpoint task mismatch")
            control._rewrite(completed)
        else:
            if control.path.exists():
                raise FileExistsError("Checkpoint exists. Use --resume or a new path.")
            control.reset()
    remaining = [task for task in tasks if task["key"] not in completed]
    results = dict(completed)
    progress = Progress(len(tasks), label or backend, stream=stream, start=len(completed)) \
        if show_progress else None
    if progress is not None:
        progress.update(len(completed), force=True)
    done = len(completed)
    if not remaining:
        if progress is not None:
            progress.update(done, force=True)
        return results
    if workers == 1:
        if detector is None:
            detector = dubias_native.load(repo, revision)
        if backend == "hybrid" and bank is None:
            bank = dubias.build_verified_bank(repo, revision)
        _configure_worker(detector, bank, backend)
        for task in remaining:
            raw = _score_task(task)
            results[task["key"]] = raw
            if control is not None:
                control.append(task["key"], raw)
            done += 1
            if progress is not None:
                progress.update(done)
    else:
        if backend == "hybrid" and bank is None:
            bank = dubias.build_verified_bank(repo, revision)
        context = multiprocessing.get_context("spawn")
        with ProcessPoolExecutor(max_workers=workers, mp_context=context,
                                 initializer=_init_worker,
                                 initargs=(repo, backend, bank, revision)) as pool:
            futures = {pool.submit(_score_task, task): task for task in remaining}
            for future in as_completed(futures):
                task = futures[future]
                raw = future.result()
                results[task["key"]] = raw
                if control is not None:
                    control.append(task["key"], raw)
                done += 1
                if progress is not None:
                    progress.update(done)
    if progress is not None:
        progress.update(done, force=True)
    return results


def _decorate(case, raw, label, group_id):
    case.update(source_label=label, group=group_id,
                result_decision=raw["result_decision"], prediction=raw["prediction"],
                probability=raw["probability"])
    if "hellinger_decision" in raw:
        case.update(hellinger_decision=raw["hellinger_decision"],
                    hellinger_excluded=raw["hellinger_excluded"])
    return case


def _derive_report(backend, threshold, manifest, groups, detector, results, published,
                   algorithm, limitations, revision=None):
    commit, hashes, _ = dubias.resolve_revision(revision)
    case_function = _native_case if backend == "native" else _hybrid_case
    model_ids = set(detector.model_ids)
    selected_entries, unknown_entries, first_entries = [], [], []
    for item in groups:
        latest_key = _task_key(manifest["id"], item["label"], item["group"], "latest")
        latest_raw = results[latest_key]
        if item["truth"] in model_ids:
            selected_entries.append((item, latest_raw))
            first_key = _task_key(manifest["id"], item["label"], item["group"], "first")
            first_entries.append((item, results[first_key]))
        else:
            unknown_entries.append((item, latest_raw))

    def cases(entries, value):
        return [_decorate(case_function(raw, value), raw, item["label"], item["group"])
                for item, raw in entries]

    selected_all = cases(selected_entries, threshold)
    selected_complete_entries = [entry for entry in selected_entries if entry[1]["samples"] == 3]
    unknown_complete_entries = [entry for entry in unknown_entries if entry[1]["samples"] == 3]
    selected_complete = cases(selected_complete_entries, threshold)
    first = cases(first_entries, threshold)
    unknown = cases(unknown_entries, threshold)
    unknown_complete = cases(unknown_complete_entries, threshold)
    observations = []
    for item in groups:
        latest_key = _task_key(manifest["id"], item["label"], item["group"], "latest")
        raw = results[latest_key]
        case = _decorate(case_function(raw, threshold), raw, item["label"], item["group"])
        observations.append(case)
    sensitivity = {}
    for value in NATIVE_THRESHOLDS:
        value_unknown = cases(unknown_complete_entries, value)
        accepted_unknown = sum(case["decision"] is not None for case in value_unknown)
        sensitivity[str(value)] = {
            "selected_all": _metric_subset(evaluate(cases(selected_entries, value))),
            "selected_complete": _metric_subset(evaluate(cases(selected_complete_entries, value))),
            "first_attempt": _metric_subset(evaluate(cases(first_entries, value))),
            "unknown_complete": {
                "groups": len(value_unknown),
                "accepted": accepted_unknown,
                "abstained": len(value_unknown) - accepted_unknown,
                "open_set_rejection": ((len(value_unknown) - accepted_unknown) / len(value_unknown)
                                       if value_unknown else None),
            },
        }
    unknown_accepted = sum(case["decision"] is not None for case in unknown_complete)
    return {
        "backend": backend,
        "algorithm": algorithm,
        "source": dubias.SOURCE, "commit": commit,
        "scope": "local re-scoring of upstream-collected public holdout; no independent model calls",
        "holdout": manifest["id"], "dataset_hash": hashes["holdout/samples.jsonl"],
        "bank_models": sorted(detector.model_ids), "model_count": len(detector.model_ids),
        "published_summary": {key: published["metrics"][key] for key in
                              ("planned_groups", "complete_groups", "correct_complete_groups",
                               "full_group_top1_over_complete", "full_group_top3_over_complete",
                               "insufficient_evidence_complete_groups")},
        "selected_all": evaluate(selected_all), "selected_complete": evaluate(selected_complete),
        "first_attempt": evaluate(first),
        "unknown_models": {"groups": len(unknown), "complete_groups": len(unknown_complete),
                           "threshold": threshold,
                           "accepted_unknown_complete": unknown_accepted,
                           "abstained_unknown_complete": len(unknown_complete) - unknown_accepted,
                           "open_set_rejection": (len(unknown_complete) - unknown_accepted)
                           / len(unknown_complete) if unknown_complete else None,
                           "details": unknown},
        "threshold_sensitivity": sensitivity,
        "parameter_observations": dict(Counter(case["params"] for case in selected_complete)),
        "limitations": limitations,
        "groups": observations,
    }


def _native_algorithm(detector, threshold, revision=None):
    commit, hashes, _ = dubias.resolve_revision(revision)
    return {
        "name": "dubias-shared-detector-v2-native-port",
        "source": dubias.SOURCE, "commit": commit,
        "license": "MIT (original Dubias, Copyright (c) 2026 xqy2006); stdlib port",
        "detector_sha256": hashes["data/shared_detector.bin"],
        "bank_sha256": hashes["data/unified_bank.json"],
        "tau": detector.scorer.ranker.tau,
        "rerank": detector.scorer.ranker.shortlist is not None,
        "threshold_primary": threshold,
        "threshold_policy": ("closed-set top-1 probability >= threshold after ranking-temperature "
                             "calibration; evidence.insufficient stays true and upstream does not "
                             "auto-confirm identities"),
    }


NATIVE_LIMITATIONS = [
    "Upstream marks every complete group evidence.insufficient; the accepted decision here is a "
    "declared closed-set probability threshold, reported for several thresholds and not tuned on holdout.",
    "Excluded-model mode removes the true model from the final sorted scores and recomputes closed-set "
    "probabilities over the remaining models; shortlist-rerank candidates are not refitted without it.",
    "Parameter strata are observational and confounded with model/provider.",
    "Numeric and textual duplicate detection cannot prove open-source provenance.",
    "The reference backend runs on a clean pure-Python stdlib port; float32 decoder data matches upstream.",
]

HYBRID_LIMITATIONS = [
    "Hybrid acceptance is a declared conjunction (Native closed-set probability >= threshold, Hellinger "
    "decision present and equal to the Native top-1). Thresholds are pre-declared, not fitted on holdout.",
    "Both component calibrations come from the pinned reference data (Native ranking-temperature and "
    "Hellinger per-identity thresholds); the combination adds no learned weights or holdout calibration split.",
    "Closed-set probability is not evidence of provenance, and upstream Dubias still marks every complete "
    "group evidence.insufficient.",
    "Excluded-model Hellinger ranking keeps reference-trained thresholds; Native excluded scores remove "
    "the true model without refitting shortlist-rerank.",
    "Parameter strata are observational and confounded with model/provider.",
]


def validate_native(repo, threshold=NATIVE_PRIMARY_THRESHOLD, jobs=1, checkpoint=None,
                    resume=False, show_progress=True, stream=None, revision=None):
    manifest, groups = build_case_groups(repo, revision)
    detector = dubias_native.load(repo, revision)
    published = json.loads(dubias.read_blob(repo, "holdout/report/latest.json", revision))
    tasks = _frozen_tasks(manifest, groups, detector, "native")
    results = run_tasks(repo, "native", tasks, jobs=jobs, checkpoint=checkpoint, resume=resume,
                        show_progress=show_progress, stream=stream, detector=detector,
                        label="native", revision=revision)
    return _derive_report("native", threshold, manifest, groups, detector, results, published,
                          _native_algorithm(detector, threshold, revision), NATIVE_LIMITATIONS,
                          revision)


def validate_hybrid(repo, threshold=NATIVE_PRIMARY_THRESHOLD, jobs=1, checkpoint=None,
                    resume=False, show_progress=True, stream=None, revision=None):
    commit, hashes, bank_sha = dubias.resolve_revision(revision)
    manifest, groups = build_case_groups(repo, revision)
    detector = dubias_native.load(repo, revision)
    bank = dubias.build_verified_bank(repo, revision)
    published = json.loads(dubias.read_blob(repo, "holdout/report/latest.json", revision))
    tasks = _frozen_tasks(manifest, groups, detector, "hybrid")
    results = run_tasks(repo, "hybrid", tasks, jobs=jobs, checkpoint=checkpoint, resume=resume,
                        show_progress=show_progress, stream=stream, detector=detector, bank=bank,
                        label="hybrid", revision=revision)
    algorithm = {
        "name": "hybrid-native-hellinger-gate-v1",
        "source": dubias.SOURCE, "commit": commit,
        "components": {
            "ranking": "dubias-shared-detector-v2 native stdlib port",
            "gate": "local Hellinger bank (frequency + signed adjacent difference)",
        },
        "acceptance_rule": ("Native decision == scored AND calibrated Native probability >= threshold "
                            "AND Hellinger decision is not None AND Hellinger decision == Native top-1"),
        "excluded_rule": ("Native excluded top-1 probability >= threshold AND Hellinger excluded decision "
                          "is not None AND Hellinger excluded decision == Native excluded top-1"),
        "threshold_primary": threshold,
        "calibration": {
            "holdout_used_for_calibration": False,
            "native": {"tau": detector.scorer.ranker.tau,
                       "source": "detector shared-confidence-v2 ranking-temperature bound to pinned reference SHA-256",
                       "status": "reference_calibrated"},
            "hellinger": {"bank_sha256": bank_sha,
                          "split": bank["split"],
                          "calibrated_models": len(bank["thresholds"]),
                          "source": "reference-only deterministic calibration split of the pinned bank"},
            "combination": ("a-priori conjunctive rule with pre-declared probability thresholds; "
                            "no hybrid weights or thresholds fitted on holdout"),
        },
        "license": "Dubias MIT (Copyright (c) 2026 xqy2006), clean stdlib port; Stinger bank original code",
    }
    return _derive_report("hybrid", threshold, manifest, groups, detector, results, published,
                          algorithm, HYBRID_LIMITATIONS, revision)


def _default_output(backend, revision=None):
    name = {
        "hellinger": "validation/dubias_holdout.json",
        "native": "validation/dubias_native_holdout.json",
        "hybrid": "validation/dubias_hybrid_holdout.json",
    }[backend]
    commit, _, _ = dubias.resolve_revision(revision)
    if commit != dubias.COMMIT:
        return f"validation/legacy/{commit[:8]}/{Path(name).name}"
    return name


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default="ref/dubias")
    parser.add_argument("--backend", choices=dubias_backends.BACKENDS,
                        default=dubias_backends.DEFAULT_BACKEND)
    parser.add_argument("--bank", default=None)
    parser.add_argument("--output", default=None)
    parser.add_argument("--threshold", type=float, default=NATIVE_PRIMARY_THRESHOLD)
    parser.add_argument("--revision", default=None,
                        help="Dubias commit or unique prefix (default: active revision)")
    parser.add_argument("--jobs", type=int, default=1,
                        help=f"worker processes for native/hybrid, capped at {MAX_WORKERS}")
    parser.add_argument("--checkpoint", default=None)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    if args.backend == "hellinger":
        if args.resume or args.checkpoint or args.jobs != 1:
            parser.error("--jobs/--checkpoint/--resume are only available for native/hybrid")
        bank = args.bank or dubias.default_bank_path(args.revision)
        output = args.output or _default_output("hellinger", args.revision)
        if Path(output).resolve() == Path(bank).resolve():
            parser.error("Output and bank must differ")
        report = validate(args.repo, bank, args.revision)
        _save_report(Path(output), report)
    else:
        if not 0.0 < args.threshold <= 1.0:
            parser.error("--threshold must be in (0, 1]")
        if args.jobs < 1:
            parser.error("--jobs must be a positive integer")
        output = args.output or _default_output(args.backend, args.revision)
        checkpoint = Path(args.checkpoint) if args.checkpoint else Path(str(output) + ".checkpoint.jsonl")
        if checkpoint.is_symlink() or Path(output).resolve() in (
                checkpoint.resolve(), Path(str(checkpoint) + ".lock").resolve()):
            parser.error("Use distinct output and checkpoint paths without checkpoint symlinks")
        validate_function = validate_native if args.backend == "native" else validate_hybrid
        checkpoint.parent.mkdir(parents=True, exist_ok=True)
        with scheduler._lock(checkpoint):
            report = validate_function(args.repo, args.threshold, jobs=args.jobs,
                                       checkpoint=checkpoint, resume=args.resume,
                                       revision=args.revision)
            _save_report(Path(output), report)
            checkpoint.unlink(missing_ok=True)
    print(f"Scored {len(report['groups'])} planned groups; {output}")


def _save_report(path, report):
    with atomic_text(path) as file:
        json.dump(report, file, ensure_ascii=False, indent=2, allow_nan=False)


if __name__ == "__main__":
    main()
