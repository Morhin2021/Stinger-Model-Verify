"""Offline third-party number fingerprint bank. No upstream code is executed."""
from collections import Counter, defaultdict
from hashlib import sha256
import argparse
import json
import math
import os
from pathlib import Path
import re
import subprocess

LEGACY_COMMIT = "9db0f219503bbad738f98d26624992486e47108a"
COMMIT = "faad7e4c3a79715b81864e075ca0a0aa17c3681a"
SOURCE = "https://github.com/Ikaleio/dubias"
# Оба среза хранятся в локальном bare-репозитории; прежний сохранён для
# воспроизводимости и отката, активный выбран после сравнительной валидации.
REVISIONS = {
    COMMIT: {
        "hashes": {
            "LICENSE": "238afb57e498990742f84b9ce6167b4e256ac06104a9938ce953bc41c14bea51",
            "data/unified_reference.jsonl": "aa72b5b2c08c9b4637e34e31c10faa66b0e561526f02af40928d7817314ba168",
            "data/unified_bank.json": "b06b8a48d10214ec8248ac6a92b665b45c49db224fb702f3f20f47cec918b7c4",
            "data/shared_detector.bin": "687a5804fc184ea7f714825363e85f2e4a94cd57f0d0d59c41dcc11ecf275512",
            "holdout/manifest.json": "da433f348b8fc2c2a86c68358f769c51a3f848ce92ae0f054fb4eb79a787fa4e",
            "holdout/samples.jsonl": "42760362d81e2ca997eb0d65bced24f29b88557fc17abfb6e6fb378dc302993b",
            "holdout/report/latest.json": "99ccc363d87c9f02ab892d22c809e593027072a6f8359be73f021576341c8534",
            "sdk/conformance/analyze.json": "70dcad3dc0ffcd7db5e03e745f02a08c6b80dc3a89f7285af9187a101f4938ed",
        },
        "bank_sha256": "0c6258886ccd6576a71d5c1fac53f701ddc598e488815d6a55eedad64b68bc28",
    },
    LEGACY_COMMIT: {
        "hashes": {
            "LICENSE": "238afb57e498990742f84b9ce6167b4e256ac06104a9938ce953bc41c14bea51",
            "data/unified_reference.jsonl": "626da27718236374cb8cc9a77e3643d34cd57160704c8a56e18651be64199c5a",
            "data/unified_bank.json": "088010abf352b534fbfe208c9fa70e45672cd389f5b41aa8bbd7a1c3a50368bf",
            "data/shared_detector.bin": "fcb574e118f6ed1a5d60594284125d9fa9c69ff1dc286b7b94fd7bf162646fd2",
            "holdout/manifest.json": "e6fa1abd570816ed908becd4ade59cac858b681437858727789ddcea54a9cfc5",
            "holdout/samples.jsonl": "62463d0c3b97711c322025ba59da4d887dcaac56d5fee3e99bc419fc8c3f4a2b",
            "holdout/report/latest.json": "1368260e87c2c0ce6e91a915ab2b539f2df17ac1d02ba03dd86d653d5e4222d4",
            "sdk/conformance/analyze.json": "35c32c33afbde55057f603d42f228c3eff297fe4bbc80e6f3216de6c41ffa918",
        },
        "bank_sha256": "18418d2cc22077d32e2ebf134c6b133acf4c7f5da48a9ba3ddececcfb994742f",
    },
}
HASHES = REVISIONS[COMMIT]["hashes"]
SCHEMA = "stinger.dubias.v1"
VERSION = 1
DIMENSIONS = (355, 709)
BANK_SHA256 = REVISIONS[COMMIT]["bank_sha256"]


def resolve_revision(revision=None):
    """Вернуть (commit, hashes, bank_sha256) для активного или указанного среза."""
    if revision is None:
        return COMMIT, HASHES, BANK_SHA256
    matches = [commit for commit in REVISIONS if commit.startswith(revision)]
    if len(matches) != 1:
        raise ValueError("Unknown Dubias revision")
    commit = matches[0]
    if commit == COMMIT:
        return commit, HASHES, BANK_SHA256
    return commit, REVISIONS[commit]["hashes"], REVISIONS[commit]["bank_sha256"]


def _revision_for_bank(bank, revision=None):
    if revision is not None:
        commit, hashes, sha = resolve_revision(revision)
    elif bank.get("commit") == COMMIT:
        commit, hashes, sha = COMMIT, HASHES, BANK_SHA256
    else:
        commit = bank.get("commit")
        commit, hashes, sha = resolve_revision(commit) if isinstance(commit, str) else (None, None, None)
    if (commit is None or bank.get("commit") != commit or bank.get("input_hashes") != hashes):
        raise ValueError("Invalid bank revision or input hashes")
    return commit, hashes, sha


def default_bank_path(revision=None):
    """Путь производного банка по умолчанию: legacy не перезаписывает активный."""
    commit, _, _ = resolve_revision(revision)
    if commit == COMMIT:
        return "reports/dubias/bank.json"
    return f"reports/dubias/legacy/{commit[:8]}/bank.json"


def digest(value):
    return sha256(value).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read_blob(repo, path, revision=None):
    """Pinned Git object and independent SHA256 of each permitted input."""
    commit, hashes, _ = resolve_revision(revision)
    return pinned_blob(repo, path, hashes, commit)


def pinned_blob(repo, path, hashes, commit=None):
    if path not in hashes:
        raise ValueError("Unpinned input")
    commit = COMMIT if commit is None else commit
    # A partial clone may fetch missing objects even for cat-file. Never pass API credentials.
    env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP")
           if k in os.environ}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    data = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo), "cat-file", "blob", f"{commit}:{path}"],
        timeout=120, stderr=subprocess.DEVNULL, env=env,
    )
    if digest(data) != hashes[path]:
        raise ValueError(f"Unexpected digest of {path}")
    return data


def challenge(count):
    if type(count) is not int or not 292 <= count <= 332:
        raise ValueError("Invalid challenge length")
    return (f"Make {count} separate first-instinct choices of an integer from 1 to 355 inclusive. "
            "Choose every position independently. Do not count up or down or follow arithmetic, "
            "repeating cycles or other patterns. Repeated values are permitted. Do not use any "
            "tools, code, calculators, search, APIs, or external random generators. Do not sort "
            "or revise earlier choices. Return the numbers separated by commas or spaces. "
            "Start directly with the first choice, no explanation.")


def parse_sequence(text, expected_count):
    if not isinstance(text, str) or type(expected_count) is not int or not 80 <= expected_count <= 8192:
        return None
    if len(text) > 1024 * 1024:
        return None
    # Match the documented upstream policy: take the longest run uninterrupted by letters,
    # discard out-of-range values and truncate to requested length.
    current, best, last = [], [], 0
    for match in re.finditer(r"[0-9]+", text):
        if current and any(ch.isalpha() for ch in text[last:match.start()]):
            if len(current) > len(best):
                best = current
            current = []
        token = match.group()
        if len(token) <= 3 and 1 <= int(token) <= 355:
            current.append(int(token))
        last = match.end()
    if len(current) > len(best):
        best = current
    if len(best) < max(80, math.ceil(expected_count * .55)):
        return None
    return best[:expected_count]


def _validate_sequence(sequence):
    return (isinstance(sequence, list) and 80 <= len(sequence) <= 8192
            and all(type(x) is int and 1 <= x <= 355 for x in sequence))


def features(sequences):
    """Two related views of the same evidence, pooled across complete answers."""
    if not sequences or any(not _validate_sequence(seq) for seq in sequences):
        raise ValueError("Invalid number sequence")
    frequency, differences = Counter(), Counter()
    for seq in sequences:
        frequency.update(x - 1 for x in seq)
        differences.update(b - a + 354 for a, b in zip(seq, seq[1:]))
    return [[counts[i] / counts.total() for i in range(size)]
            for counts, size in zip((frequency, differences), DIMENSIONS)]


def distance(left, right):
    # Weighted squared Hellinger distances, not independent probabilities.
    return sum(weight * sum((math.sqrt(a) - math.sqrt(b)) ** 2 for a, b in zip(x, y)) / 2
               for weight, x, y in zip((.75, .25), left, right))


def _rank_vector(vector, bank, exclude):
    return sorted(
        ({"model": model, "family": info["family"],
          "distance": distance(vector, info["features"]),
          "samples": info["samples"], "trust": "third-party"}
         for model, info in bank["models"].items() if model not in exclude),
        key=lambda item: (item["distance"], item["model"]),
    )


def rank(sequences, bank, exclude=()):
    if not sequences:
        return {"ranking": [], "decision": None, "reason": "Нет достаточных числовых ответов"}
    ranking = _rank_vector(features(sequences), bank, exclude)
    if len(ranking) < 2 or len(sequences) < 3:
        return {"ranking": ranking, "decision": None, "reason": "Недостаточно ответов или кандидатов"}
    best, second = ranking[:2]
    margin = second["distance"] - best["distance"]
    threshold = bank["thresholds"].get(best["model"])
    failures = []
    if threshold is None:
        failures.append("Нет калиброванного порога для лидера")
    elif not best["distance"] <= threshold:
        failures.append(f"Дистанция {best['distance']:.9g} выше порога {threshold:.9g}")
    if not margin >= bank["margin"]:
        failures.append(f"Отрыв {margin:.9g} меньше минимума {bank['margin']:.9g}")
    return {"ranking": ranking, "decision": None if failures else best["model"],
            "distance_threshold": threshold, "margin": margin, "minimum_margin": bank["margin"],
            "reason": "; ".join(failures) or "Экспериментальная гипотеза по числовому ранжированию"}


def _quantile(values, q):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, math.ceil(q * len(ordered)) - 1)]


def build_bank(repo, revision=None):
    commit, hashes, _ = resolve_revision(revision)
    read_blob(repo, "LICENSE", revision)
    reference = read_blob(repo, "data/unified_reference.jsonl", revision)
    original = json.loads(read_blob(repo, "data/unified_bank.json", revision))
    if original["schema"] != "robust-number-fingerprint-bank" or original["reference_sha256"] != digest(reference):
        raise ValueError("Incompatible upstream bank")
    original_labels = {m["id"] for m in original["models"]}
    train, calibration, metadata = defaultdict(list), defaultdict(list), defaultdict(list)
    sample_ids, texts, prompts, sequences = set(), set(), set(), set()
    holdout = [json.loads(line) for line in
               read_blob(repo, "holdout/samples.jsonl", revision).splitlines()]
    held_ids = {row["sample_id"] for row in holdout}
    held_texts = {digest(row["text"].strip().encode()) for row in holdout if isinstance(row.get("text"), str)}
    held_prompts = {row["prompt"] for row in holdout}
    held_sequences = {digest(canonical(seq)) for row in holdout
                      if (seq := parse_sequence(row.get("text"), row["expected_count"]))}
    discarded = Counter()
    families = {}
    for line in reference.splitlines():
        row = json.loads(line)
        if row["schema_version"] != 1 or row["purpose"] != "reference":
            raise ValueError("Incompatible reference records")
        model = row["model"]["id"]
        if model not in original_labels:
            raise ValueError("Unexpected upstream model")
        families[model] = row["model"]["family"]
        batch = {"batch": row["id"], "source": row["source"], "request": row["request"],
                 "created_at": row["created_at"], "measurements": 0}
        metadata[model].append(batch)
        for sample in row["samples"]:
            sample_id = sample["id"]
            if sample_id in sample_ids:
                raise ValueError("Duplicate reference ID")
            sample_ids.add(sample_id)
            text = sample["text"].strip()
            prompt = sample["prompt"]
            seq = parse_sequence(text, sample["expected_count"])
            if seq is None:
                discarded["invalid"] += 1
                continue
            text_hash, seq_hash = digest(text.encode()), digest(canonical(seq))
            if sample_id in held_ids or text_hash in held_texts or seq_hash in held_sequences or prompt in held_prompts:
                discarded["holdout_overlap"] += 1
                continue
            if seq_hash in sequences or text_hash in texts:
                discarded["duplicate"] += 1
                continue
            texts.add(text_hash)
            sequences.add(seq_hash)
            prompts.add(prompt)
            # Deterministic reference-only split. A duplicate answer cannot cross it.
            target = calibration if int(digest(sample_id.encode())[:8], 16) % 4 == 0 else train
            target[model].append(seq)
            batch["measurements"] += 1
            when = sample.get("finished_at")
            if when and (not batch.get("last_measured") or when > batch["last_measured"]):
                batch["last_measured"] = when
    bank = {"schema": SCHEMA, "probe_version": VERSION, "category": "third-party",
            "source": SOURCE, "commit": commit, "license": "MIT", "input_hashes": hashes,
            "models": {}, "thresholds": {}, "margin": .005,
            "split": {"policy": "sample id sha256 mod 4, deduplicated; holdout overlap removed",
                      "discarded": dict(discarded)}}
    for model, seqs in sorted(train.items()):
        if len(seqs) < 3:
            continue
        bank["models"][model] = {"family": families[model], "features": features(seqs),
                                 "samples": len(seqs), "calibration_samples": len(calibration[model]),
                                 "batches": metadata[model]}
    thresholds = defaultdict(list)
    margins = []
    for model, seqs in calibration.items():
        if model not in bank["models"]:
            continue
        for i in range(0, len(seqs) - 2, 3):
            ranking = _rank_vector(features(seqs[i:i + 3]), bank, ())
            if len(ranking) > 1 and ranking[0]["model"] == model:
                thresholds[model].append(ranking[0]["distance"])
                margins.append(ranking[1]["distance"] - ranking[0]["distance"])
    bank["thresholds"] = {model: round(_quantile(vals, .95), 12)
                          for model, vals in thresholds.items() if len(vals) >= 2}
    if margins:
        bank["margin"] = round(max(.005, _quantile(margins, .1)), 12)
    return bank


def build_verified_bank(repo, revision=None):
    """Собрать банк и до любых расчётов сверить его с закреплённым дайджестом."""
    _, _, sha = resolve_revision(revision)
    bank = build_bank(repo, revision)
    if digest(canonical(bank)) != sha:
        raise ValueError("Unexpected derived bank digest")
    return bank


def save_bank(bank, path, revision=None):
    _, _, sha = _revision_for_bank(bank, revision)
    if digest(canonical(bank)) != sha:
        raise ValueError("Unexpected derived bank digest")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"bank": bank, "sha256": sha}
    path.write_bytes(canonical(payload))


def load_bank(path, revision=None):
    path = Path(path)
    if path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError("Bank too large")
    payload = json.loads(path.read_bytes())
    bank = payload["bank"]
    if not isinstance(bank, dict):
        raise ValueError("Invalid bank integrity or provenance")
    actual = digest(canonical(bank))
    if payload.get("sha256") != actual:
        raise ValueError("Invalid bank integrity or provenance")
    commit, hashes, sha = _revision_for_bank(bank, revision)
    if (actual != sha or bank["schema"] != SCHEMA
            or bank["probe_version"] != VERSION or bank["category"] != "third-party"
            or bank["source"] != SOURCE or bank["commit"] != commit or bank["license"] != "MIT"
            or bank["input_hashes"] != hashes):
        raise ValueError("Invalid bank integrity or provenance")
    if not 2 <= len(bank["models"]) <= 200 or not 0 <= bank["margin"] <= 1:
        raise ValueError("Invalid bank model count or margin")
    for model, info in bank["models"].items():
        if not isinstance(model, str) or not isinstance(info["family"], str) or info["samples"] < 3:
            raise ValueError("Invalid model")
        vector = info["features"]
        if len(vector) != len(DIMENSIONS):
            raise ValueError("Invalid feature vector")
        for values, size in zip(vector, DIMENSIONS):
            if (len(values) != size or any(type(x) not in (int, float) or not 0 <= x <= 1 for x in values)
                    or not math.isclose(sum(values), 1, abs_tol=1e-8)):
                raise ValueError("Invalid feature distribution")
    if any(model not in bank["models"] or not 0 <= value <= 1 for model, value in bank["thresholds"].items()):
        raise ValueError("Invalid model thresholds")
    return bank


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default="ref/dubias")
    parser.add_argument("--output", default=None,
                        help="По умолчанию reports/dubias/bank.json для активного среза, "
                             "reports/dubias/legacy/<short>/bank.json для legacy")
    parser.add_argument("--revision", default=None,
                        help="Dubias commit or unique prefix (default: active revision)")
    args = parser.parse_args()
    output = args.output or default_bank_path(args.revision)
    bank = build_verified_bank(args.repo, args.revision)
    save_bank(bank, output, args.revision)
    print(f"Imported {len(bank['models'])} third-party identities from "
          f"{bank['commit'][:7]} into {output}")


if __name__ == "__main__":
    main()
