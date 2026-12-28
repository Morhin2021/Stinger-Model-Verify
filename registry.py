"""Content-addressed, append-only local Stinger v1 references."""
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re

import probes

CATEGORIES = ("official", "third-party", "user")


def eligible_provenance(block):
    """Правило допуска коллекции при чтении, независимо от возраста индекса."""
    if (not isinstance(block, dict) or block.get("eligible_for_validation") is not True
            or block.get("confirmed") is not True
            or block.get("partition") not in ("reference", "calibration", "holdout")
            or not isinstance(block.get("attestation"), str) or not block["attestation"].strip()):
        return False
    if block.get("source_type") == "official_api":
        return block.get("category") == "official" and block.get("provenance_tier") == "official-api-attested"
    config, weights = block.get("config_sha256"), block.get("weights_sha256")
    return (block.get("source_type") == "local_model" and block.get("category") == "user"
            and block.get("provenance_tier") == "local-weights-attested"
            and "artifact_sha256" not in block and config != weights
            and all(isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h) for h in (config, weights)))


def _admissible(ref, *, as_reference=False):
    # Отчёты прежних коллекций не содержали блока происхождения. Нельзя
    # считать их обычными пользовательскими эталонами через --reference.
    if "collection_provenance" not in ref:
        generation = ref.get("generation", {})
        return (ref.get("mode") != "collection" and isinstance(generation, dict)
                and "local_inference" not in generation)
    block = ref["collection_provenance"]
    return (eligible_provenance(block) and ref.get("category", block["category"]) == block["category"]
            and (not as_reference or block["partition"] == "reference"))


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False,
                                     separators=(",", ":")).encode()).hexdigest()


def measurement_id(doc):
    return digest({api: group.get("rows") for api, group in doc["results"].items()})


def observation_ids(doc):
    # A resumed prefix must not become a reference for its own completed run.
    if "observation_ids" in doc:
        return set(doc["observation_ids"])
    return {digest([api, row]) for api, group in doc["results"].items()
            for row in group.get("rows", []) if row.get("timestamp") and row.get("status") == "ok"}


def validate_input(doc, history=False):
    probes.check_reference(doc)
    if not isinstance(doc.get("generation", {}), dict):
        raise ValueError("Invalid generation parameters")
    for key in ("category", "revision", "measurement_id"):
        if key in doc and not isinstance(doc[key], str):
            raise ValueError("Invalid reference metadata")
    observation_ids(doc)
    if doc.get("family") is not None and not isinstance(doc["family"], str):
        raise ValueError("Invalid family")
    if history:
        for group in doc["results"].values():
            if not isinstance(group.get("rows"), list):
                raise ValueError("Missing history rows")
            if probes.fingerprint(group["rows"]) != group["fingerprint"]:
                raise ValueError("History fingerprint mismatch")
            for row in group["rows"]:
                if not isinstance(row["probe"], str) or any(row.get(k) is not None and
                        not isinstance(row[k], str) for k in ("digit", "model_tag")):
                    raise ValueError("Invalid history row")


def record(doc, category, revision, source, license_name):
    probes.check_reference(doc)
    if category not in CATEGORIES or not all(isinstance(v, str) and v.strip()
            for v in (revision, source, license_name, doc["model"])):
        raise ValueError("Missing origin metadata")
    datetime.fromisoformat(doc["timestamp"])
    results = {}
    counts = {}
    for api, data in doc["results"].items():
        rows = data["rows"]
        if not rows or probes.fingerprint(rows) != data["fingerprint"]:
            raise ValueError("Reference disagrees with measurements")
        counts[api] = sum(r["status"] == "ok" for r in rows)
        results[api] = {"fingerprint": data["fingerprint"], "features": data.get("features", {})}
    if not any(counts.values()):
        raise ValueError("Empty reference")
    item = dict(schema=1, version=doc["version"], category=category, revision=revision,
                trust="user-attested" if category == "official" else "unverified",
                source=source, license=license_name, timestamp=doc["timestamp"],
                provider=doc["provider"], model=doc["model"], family=doc.get("family"),
                generation=doc.get("generation", {}), measurements=counts, results=results,
                observation_ids=sorted(observation_ids(doc)), measurement_id=measurement_id(doc))
    if "collection_provenance" in doc:
        item["collection_provenance"] = doc["collection_provenance"]
    elif doc.get("mode") == "collection":
        # Сохранить запрет и при повторной регистрации старого сырого отчёта.
        item["collection_provenance"] = {"eligible_for_validation": False}
    return item


def store(folder, item):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (digest(item) + ".json")
    with path.open("x", encoding="utf8") as file:
        json.dump(item, file, ensure_ascii=False, indent=2)
    return path


def load(folder):
    folder = Path(folder)
    if not folder.is_dir():
        raise ValueError("Unknown registry")
    for path in sorted(folder.glob("*.json")):
        item = json.loads(path.read_text(encoding="utf8"))
        if digest(item) != path.stem or item["schema"] != 1 or item["category"] not in CATEGORIES:
            raise ValueError("Reference integrity error")
        probes.check_reference(item)
        if _admissible(item):
            yield item


def compatible(doc, refs):
    seen = {measurement_id(doc)}
    observations = observation_ids(doc)
    valid = []
    for ref in refs:
        if not _admissible(ref, as_reference=True):
            continue
        probes.check_reference(ref)
        ident = ref.get("measurement_id") if ref.get("schema") else measurement_id(ref)
        ids = observation_ids(ref)
        if ident in seen or observations & ids or doc.get("generation", {}) != ref.get("generation", {}):
            continue
        seen.add(ident)
        observations.update(ids)
        valid.append(ref)
    return valid
