"""SMV-5.3A Reference Collection Infrastructure.

Тонкий слой поверх существующих stinger/scheduler/registry/probes/wire/dubias:
- явная проверка provenance источников (официальный API, локальная модель,
  непроверенный посредник);
- детерминированный split reference/calibration/holdout и карантин для
  непроверенных ответов;
- предварительная оценка расходов, dry-run, лимит бюджета, checkpoint/resume
  и защита от дублирования;
- реальные запросы выполняются только при явном --execute; API-ключ читается
  из окружения только для HTTPS-источников и никогда не сохраняется.
"""
from decimal import Decimal
import argparse
import asyncio
from functools import partial
import hashlib
import inspect
import json
import os
from pathlib import Path
import re

import dubias
import dubias_backends
from progress import Progress
import registry
import scheduler
import stinger
import wire


SCHEMA = "stinger.collection.v1"
STATE_SCHEMA = "stinger.collection.state.v1"
VERSION = 1
PUBLICATION_VERSION = 2
SPLITS = ("reference", "calibration", "holdout")
PARTITIONS = SPLITS + ("quarantine",)
SOURCE_TYPES = ("official_api", "local_model", "unverified_intermediary")
DEFAULT_SPLIT_WEIGHTS = {"reference": 0.25, "calibration": 0.25, "holdout": 0.50}
NUMERIC_COUNTS = (300, 311, 323)
COLLECTION_MODE = "collection"
LOCAL_INFERENCE = "lmstudio-reasoning-v1"
_SOURCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_SAFE_KEY = re.compile(r"[A-Za-z0-9._:/+=-]{8,4096}", re.ASCII)
SPLIT_BUCKETS = 1_000_000

LIMITATIONS = [
    "Само название модели в ответе API не является подтверждением подлинности; "
    "подтверждение источника задаётся только явной provenance-аттестацией.",
    "Ответы непроверенных посредников помещаются в quarantine и не входят в "
    "reference/calibration/holdout.",
    "Оценка расходов консервативна (по лимитам output-токенов); провайдер может "
    "списать больше фактически.",
    "Holdout не используется для настройки порогов/выбора признаков; это должно "
    "соблюдаться последующими процедурами оценки.",
]


class CollectionError(ValueError):
    """Явная ошибка плана или выполнения сбора эталонов."""


def _money(value, label):
    try:
        return stinger.money(value)
    except (ValueError, TypeError):
        raise CollectionError(f"Некорректная сумма: {label}") from None


def _nonempty_string(value):
    return isinstance(value, str) and bool(value.strip())


def _contains_key(value, key):
    if isinstance(value, str):
        return key in value
    if isinstance(value, dict):
        return any(_contains_key(k, key) or _contains_key(v, key)
                   for k, v in value.items())
    if isinstance(value, list):
        return any(_contains_key(item, key) for item in value)
    return False


def _split_weights(value):
    weights = DEFAULT_SPLIT_WEIGHTS if value is None else value
    if not isinstance(weights, dict) or set(weights) != set(SPLITS):
        raise CollectionError("split_weights должен содержать reference/calibration/holdout")
    result = {}
    total = 0.0
    for name in SPLITS:
        weight = weights[name]
        if isinstance(weight, bool) or not isinstance(weight, (int, float)) or weight <= 0:
            raise CollectionError("Некорректный вес split")
        result[name] = float(weight)
        total += float(weight)
    if abs(total - 1.0) > 1e-9:
        raise CollectionError("Сумма split_weights должна быть 1")
    return result


def assign_split(collection_id, source_id, batch_index, weights):
    """Детерминированный split по SHA-256 ключу батча (без пересечений)."""
    material = f"{collection_id}:{source_id}:{batch_index}".encode()
    bucket = Decimal(int.from_bytes(hashlib.sha256(material).digest()[:8], "big")
                     % SPLIT_BUCKETS) / Decimal(SPLIT_BUCKETS)
    threshold = Decimal(0)
    for name in SPLITS:
        threshold += Decimal(str(weights[name]))
        if bucket < threshold:
            return name
    return SPLITS[-1]


def batch_jobs(profile, local_inference=None):
    """Батч = quick-пробы (поведение) + одна Dubias numeric-серия 300/311/323."""
    jobs = stinger.plan(profile, "quick")
    for api in profile["apis"]:
        for count in NUMERIC_COUNTS:
            suffix, body = wire.build(api, profile["model"], "plain",
                                      dubias.challenge(count), 2048)
            body.update(stinger.generation(profile))
            raw = json.dumps(body, ensure_ascii=False).encode()
            jobs.append((api, f"dubias_{count}", "plain", suffix, raw, None,
                         len(raw) + 256, 2048))
    if local_inference is None:
        return jobs
    if (local_inference != LOCAL_INFERENCE or profile["apis"] != ["chat"]
            or stinger.validate_base(profile["base"]).scheme != "http" or profile.get("guard_probes")):
        raise CollectionError("Локальный режим требует только локальный HTTP chat без guard_probes")
    # Меняются только транспортное поле лимита и запас на скрытую генерацию.
    # Содержимое messages, sampling, порядок, тип и число проб остаются исходными.
    adapted = []
    for api, name, kind, suffix, raw, answer, _, _ in jobs:
        body = json.loads(raw)
        del body["max_completion_tokens"]
        limit = 4096 if name.startswith("dubias_") else 256
        body["max_tokens"] = limit
        raw = json.dumps(body, ensure_ascii=False).encode()
        adapted.append((api, name, kind, suffix, raw, answer, len(raw) + 256, limit))
    return adapted


def _validate_provenance(source_id, source, source_type, endpoint, config_hash, profile):
    provenance = source.get("provenance")
    if not isinstance(provenance, dict):
        raise CollectionError(f"{source_id}: отсутствует provenance")
    for field in ("category", "revision", "source", "license"):
        if not _nonempty_string(provenance.get(field)):
            raise CollectionError(f"{source_id}: отсутствует provenance.{field}")
    category = provenance["category"]
    if category not in registry.CATEGORIES:
        raise CollectionError(f"{source_id}: неизвестная категория provenance")
    attestation = provenance.get("attestation")
    if source_type == "official_api":
        if endpoint.scheme != "https":
            raise CollectionError(f"{source_id}: official_api требует https://")
        if category != "official" or not _nonempty_string(attestation):
            raise CollectionError(f"{source_id}: official_api требует category=official и аттестацию")
        return True, "official-api-attested", False
    if source_type == "local_model":
        if endpoint.scheme != "http" or not stinger._local_http_host(endpoint.hostname):
            raise CollectionError(f"{source_id}: local_model требует локальный http:// адрес")
        if category != "user" or not _nonempty_string(attestation):
            raise CollectionError(f"{source_id}: local_model требует аттестацию и category=user")
        for key in ("artifact_sha256", "config_sha256", "weights_sha256"):
            if key in provenance and (not isinstance(provenance[key], str) or not _SHA256.fullmatch(provenance[key])):
                raise CollectionError(f"{source_id}: некорректный {key}")
        if "artifact_sha256" in provenance and ("config_sha256" in provenance or "weights_sha256" in provenance):
            raise CollectionError(f"{source_id}: нельзя смешивать старый и типизированные хеши")
        if provenance.get("config_sha256", config_hash) != config_hash:
            raise CollectionError(f"{source_id}: хеш конфигурации не совпадает")
        if "weights_sha256" not in provenance:
            return True, "local-diagnostic", True
        if provenance["weights_sha256"] in (config_hash, registry.digest(profile)):
            raise CollectionError(f"{source_id}: хеш конфигурации указан вместо хеша весов")
        return True, "local-weights-attested", False
    if category not in ("third-party", "user"):
        raise CollectionError(
            f"{source_id}: unverified_intermediary не может иметь category=official")
    return False, "unverified-intermediary", True


def _resolve_profile(source_id, source, base_dir):
    profile = source.get("profile")
    profile_file = source.get("profile_file")
    if (profile is None) == (profile_file is None):
        raise CollectionError(f"{source_id}: нужен один из profile/profile_file")
    if profile_file is not None:
        if not _nonempty_string(profile_file):
            raise CollectionError(f"{source_id}: некорректный profile_file")
        path = Path(profile_file)
        if not path.is_absolute():
            path = Path(base_dir if base_dir is not None else Path.cwd()) / path
        try:
            raw = path.read_bytes()
            profile = json.loads(raw.decode("utf-8-sig"))
        except (OSError, ValueError, UnicodeError):
            raise CollectionError(f"{source_id}: не удалось прочитать profile_file") from None
    if not isinstance(profile, dict):
        raise CollectionError(f"{source_id}: профиль должен быть JSON-объектом")
    # Хешируем те же байты, которые разобраны, без второго чтения файла.
    return dict(profile), (hashlib.sha256(raw).hexdigest() if profile_file is not None else registry.digest(profile))


def _prepare_sources(manifest, base_dir=None):
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        raise CollectionError("Неверная схема манифеста сбора")
    if manifest.get("version", VERSION) != VERSION:
        raise CollectionError("Неподдерживаемая версия манифеста")
    collection_id = manifest.get("collection_id")
    if not isinstance(collection_id, str) or not _SOURCE_ID.fullmatch(collection_id):
        raise CollectionError("Некорректный collection_id")
    manifest_budget = _money(manifest.get("budget_usd"), "budget_usd")
    weights = _split_weights(manifest.get("split_weights"))
    sources = manifest.get("sources")
    if not isinstance(sources, list) or not sources:
        raise CollectionError("Список sources пуст")
    prepared = []
    seen_ids = set()
    seen_profiles = set()
    for source in sources:
        if not isinstance(source, dict):
            raise CollectionError("Некорректный источник")
        source_id = source.get("id")
        if not isinstance(source_id, str) or not _SOURCE_ID.fullmatch(source_id):
            raise CollectionError("Некорректный id источника")
        if source_id in seen_ids:
            raise CollectionError(f"Повтор id источника: {source_id}")
        seen_ids.add(source_id)
        source_type = source.get("type")
        if source_type not in SOURCE_TYPES:
            raise CollectionError(f"{source_id}: неизвестный тип источника")
        batches = source.get("batches")
        if type(batches) is not int or not 1 <= batches <= 100000:
            raise CollectionError(f"{source_id}: некорректное число батчей")
        profile, config_hash = _resolve_profile(source_id, source, base_dir)
        try:
            endpoint = stinger.validate(profile)
        except (ValueError, KeyError, TypeError):
            raise CollectionError(f"{source_id}: некорректный профиль stinger") from None
        for field in ("input_usd_m", "output_usd_m", "budget_usd"):
            if field not in profile or profile[field] is None:
                raise CollectionError(f"{source_id}: профиль должен задавать {field}")
            _money(profile[field], f"{source_id}.{field}")
        profile_budget = _money(profile["budget_usd"], f"{source_id}.budget_usd")
        confirmed, tier, audit_only = _validate_provenance(
            source_id, source, source_type, endpoint, config_hash, profile)
        profile_key = registry.digest({"type": source_type, "profile": profile})
        if profile_key in seen_profiles:
            raise CollectionError(f"{source_id}: дублирующийся профиль источника")
        seen_profiles.add(profile_key)
        local_inference = source.get("local_inference")
        if local_inference is not None:
            if source_type != "local_model" or local_inference != LOCAL_INFERENCE:
                raise CollectionError(f"{source_id}: недопустимый режим локального вывода")
            profile = dict(profile, timeout=600, _collection_local_inference=local_inference)
        provenance = dict(source["provenance"])
        identity = dict(provenance)
        if source_type == "local_model":
            provenance["config_sha256"] = config_hash
            if tier == "local-diagnostic" and "config_sha256" in identity:
                # Точное переименование старого хеша профиля не меняет идентичность
                # попыток. Такая совместимость никогда не применяется к весам.
                identity["artifact_sha256"] = identity.pop("config_sha256")
            elif tier == "local-weights-attested":
                identity["config_sha256"] = config_hash
        source_digest = registry.digest({
            "type": source_type, "profile": profile, "confirmed": confirmed,
            "tier": "local-artifact-attested" if tier == "local-diagnostic" else tier,
            "provenance": identity,
            **({"local_inference": local_inference, "original": profile_key} if local_inference else {}),
        })
        try:
            jobs = batch_jobs(profile, local_inference)
            timing = scheduler.plan(profile, jobs)
            estimate_batch = sum((stinger.charge(profile, job[6], job[7]) for job in jobs),
                                 Decimal(0))
        except (ValueError, KeyError, TypeError):
            raise CollectionError(f"{source_id}: профиль несовместим с планом сбора") from None
        prepared.append({
            "id": source_id, "type": source_type, "confirmed": confirmed,
            "local_inference": local_inference,
            "tier": tier, "audit_only": audit_only,
            "profile": profile, "provenance": provenance,
            "source_digest": source_digest,
            "endpoint": endpoint, "batches": batches, "jobs": jobs,
            "timing": timing, "estimate_batch": estimate_batch,
            "budget": profile_budget,
        })
    return collection_id, manifest_budget, weights, prepared


def _statistical_design(prepared, batches):
    source_split_counts = {}
    for source in prepared:
        source_split_counts[source["id"]] = {
            name: 0 for name in (SPLITS if source["confirmed"] else ("quarantine",))
        }
    for batch in batches:
        source_split_counts[batch["source_id"]][batch["partition"]] += 1
    confirmed = [source for source in prepared if source["confirmed"]]
    eligible = [source for source in prepared if not source["audit_only"]]
    formal = [b for b in batches if b["eligible_for_validation"]]
    formal_holdout = sorted({b["source_id"] for b in formal if b["partition"] == "holdout"})
    holdout_sources = sorted({batch["source_id"] for batch in batches
                              if batch["partition"] == "holdout"})
    warnings = []
    if len(eligible) < len(confirmed):
        warnings.append("Диагностические батчи без хеша весов исключены из формальной валидации.")
    if len(eligible) < 2:
        warnings.append(
            "Менее двух независимых подтверждённых источников: выводы нельзя обобщать "
            "на модели/провайдеров за пределами пилота.")
    missing_splits = [
        source["id"] for source in eligible
        if any(source_split_counts[source["id"]][name] == 0 for name in SPLITS)
    ]
    if missing_splits:
        warnings.append(
            "У источников с пустым split (reference/calibration/holdout): "
            + ", ".join(sorted(missing_splits)) + "; пилот не покрывает все split-ветки.")
    warnings.append(
        "Псевдорепликация: несколько батчей одного source_id/model — повторные "
        "наблюдения, а не независимые модели; доверительные интервалы и сравнение "
        "порогов должны учитывать кластеризацию по source_id/model и провайдеру.")
    warnings.append(
        "Батчи одного источника используют одинаковые шаблоны промптов; ответы могут "
        "быть коррелированы по сессии/времени провайдера — holdout независим по "
        "выборкам, но не по модели.")
    return {
        "unit": "complete batch (7-request group: quick + dubias_300/311/323)",
        "split_assignment": (
            "SHA-256(collection_id:source_id:batch_index) -> reference/calibration/"
            "holdout; весь батч неделим и попадает ровно в один partition"),
        "holdout_used_for_calibration": False,
        "split_disjoint_by_batch": True,
        "partition_counts": {name: sum(batch["partition"] == name for batch in batches)
                             for name in PARTITIONS},
        "eligible_partition_counts": {name: sum(b["partition"] == name for b in formal) for name in SPLITS},
        "eligible_sources": [s["id"] for s in eligible],
        "eligible_holdout_source_coverage": f"{len(formal_holdout)}/{len(eligible)}",
        "source_split_counts": source_split_counts,
        "holdout_source_coverage": f"{len(holdout_sources)}/{len(confirmed)}",
        "sources_in_holdout": holdout_sources,
        "checks": {
            "unique_batch_ids": len({batch["batch_id"] for batch in batches}) == len(batches),
            "confirmed_sources": len(confirmed),
            "unverified_sources": len(prepared) - len(confirmed),
            "content_duplicate_scope": "confirmed (reference+calibration+holdout) / quarantine",
        },
        "warnings": warnings,
    }


def _prepare(manifest, root="reports/collection", base_dir=None):
    collection_id, manifest_budget, weights, prepared = _prepare_sources(manifest, base_dir)
    collection_dir = Path(root) / collection_id
    batches = []
    sources_summary = []
    total_estimate = Decimal(0)
    total_requests = total_input = total_output = total_seconds = 0
    for source in prepared:
        source_id = source["id"]
        split_counts = {name: 0 for name in SPLITS}
        quarantine = 0
        for index in range(1, source["batches"] + 1):
            batch_id = f"{source_id}-b{index:04d}"
            if source["confirmed"]:
                partition = assign_split(collection_id, source_id, index, weights)
                split_counts[partition] += 1
            else:
                partition = "quarantine"
                quarantine += 1
            batches.append({
                "batch_id": batch_id,
                "source_id": source_id,
                "source_type": source["type"],
                "confirmed": source["confirmed"],
                "eligible_for_validation": not source["audit_only"],
                "config_sha256": source["provenance"].get("config_sha256"),
                "weights_sha256": source["provenance"].get("weights_sha256"),
                "source_digest": source["source_digest"],
                "partition": partition,
                "checkpoint": str(collection_dir / "checkpoints" / f"{batch_id}.json"),
                "report": str(collection_dir / partition / "reports" / f"{batch_id}.json"),
                "registry": str(collection_dir / partition / "registry"),
                "requests": len(source["jobs"]),
                "estimated_usd": format(source["estimate_batch"], "f"),
            })
        source_requests = len(source["jobs"]) * source["batches"]
        source_estimate = source["estimate_batch"] * source["batches"]
        source_seconds = source["timing"]["seconds"] * source["batches"]
        source_budget_ok = source_estimate <= source["budget"]
        total_estimate += source_estimate
        total_requests += source_requests
        total_input += source["timing"]["input_tokens"] * source["batches"]
        total_output += source["timing"]["output_tokens"] * source["batches"]
        total_seconds += source_seconds
        provenance = source["provenance"]
        sources_summary.append({
            "id": source_id,
            "local_inference": source["local_inference"],
            "timeout_s": source["profile"]["timeout"],
            "requests_per_batch": [dict(api=j[0], probe=j[1], payload_bytes=len(j[4]),
                                        output_limit=j[7]) for j in source["jobs"]],
            "type": source["type"],
            "confirmed": source["confirmed"],
            "provenance_tier": source["tier"],
            "eligible_for_validation": not source["audit_only"],
            "partition": None if source["confirmed"] else "quarantine",
            "provider": source["profile"]["provider"],
            "model": source["profile"]["model"],
            "apis": list(source["profile"]["apis"]),
            "source_digest": source["source_digest"],
            "batches": source["batches"],
            "requests": source_requests,
            "input_tokens": source["timing"]["input_tokens"] * source["batches"],
            "output_tokens": source["timing"]["output_tokens"] * source["batches"],
            "seconds": source_seconds,
            "estimated_usd": format(source_estimate, "f"),
            "budget_usd": format(source["budget"], "f"),
            "budget_ok": source_budget_ok,
            "split_counts": split_counts if source["confirmed"] else {},
            "quarantine_batches": quarantine if not source["confirmed"] else 0,
            "provenance": {
                "category": provenance["category"],
                "revision": provenance["revision"],
                "source": provenance["source"],
                "license": provenance["license"],
                "attestation_present": _nonempty_string(provenance.get("attestation")),
                "artifact_sha256": provenance.get("artifact_sha256")
                if source["type"] == "local_model" else None,
                "config_sha256": provenance.get("config_sha256") if source["type"] == "local_model" else None,
                "weights_sha256": provenance.get("weights_sha256") if source["type"] == "local_model" else None,
            },
        })
    total_budget_ok = total_estimate <= manifest_budget and all(
        source["budget_ok"] for source in sources_summary)
    plan = {
        "schema": SCHEMA,
        "version": VERSION,
        "collection_id": collection_id,
        "root": str(collection_dir),
        "split_weights": weights,
        "budget_usd": format(manifest_budget, "f"),
        "estimated_usd_total": format(total_estimate, "f"),
        "budget_ok": total_budget_ok,
        "requests_total": total_requests,
        "input_tokens_total": total_input,
        "output_tokens_total": total_output,
        "seconds_total": total_seconds,
        "probe_policy": "quick (4 requests) + dubias_300/311/323 (3 requests) per API",
        "statistical_design": _statistical_design(prepared, batches),
        "sources": sources_summary,
        "batches": batches,
        "limitations": list(LIMITATIONS),
    }
    prepared_by_id = {source["id"]: source for source in prepared}
    return plan, prepared_by_id


def plan_collection(manifest, root="reports/collection", base_dir=None):
    """Dry-run: проверить манифест, разделить батчи и оценить расходы без сети."""
    plan, _ = _prepare(manifest, root, base_dir)
    return plan


def plan_from_file(path, root="reports/collection"):
    path = Path(path)
    manifest = json.loads(path.read_text(encoding="utf-8-sig"))
    return plan_collection(manifest, root, base_dir=path.parent)


def _state_path(collection_dir):
    return Path(collection_dir) / "index.json"


def _new_state(collection_id):
    return {"schema": STATE_SCHEMA, "version": VERSION,
            "collection_id": collection_id,
            "items": {}, "measurements": {}, "observations": {}, "contents": {}}


def _load_state(path, collection_id, resume):
    if path.exists():
        if not resume:
            raise CollectionError("Состояние сбора уже существует; используйте --resume")
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError):
            raise CollectionError("Повреждённое состояние сбора") from None
        if (not isinstance(state, dict) or state.get("schema") != STATE_SCHEMA
                or state.get("version") != VERSION
                or state.get("collection_id") != collection_id
                or not isinstance(state.get("items"), dict)
                or not isinstance(state.get("measurements"), dict)
                or not isinstance(state.get("observations"), dict)
                or not isinstance(state.get("contents"), dict)):
            raise CollectionError("Повреждённое или несовместимое состояние сбора")
        return state
    return _new_state(collection_id)


def _save_state(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    scheduler._save(path, state)


def _save_report(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    scheduler._save(path, doc)


def _validate_state_against_plan(state, batches):
    plan_by_id = {batch["batch_id"]: batch for batch in batches}
    changed = False
    for batch_id, item in state["items"].items():
        batch = plan_by_id.get(batch_id)
        if batch is None:
            raise CollectionError("Состояние содержит неизвестный батч")
        if not isinstance(item, dict) or item.get("status") not in (
                "complete", "duplicate_skipped", "incomplete", "committing", "in_progress"):
            raise CollectionError("Некорректный статус батча")
        if (item.get("source_id") != batch["source_id"]
                or item.get("source_type") != batch["source_type"]
                or item.get("confirmed") is not batch["confirmed"]
                or item.get("partition") != batch["partition"]
                or item.get("source_digest") != batch["source_digest"]):
            raise CollectionError("Состояние не совпадает с планом сбора")
        attempt = item.get("attempt", 1)
        if type(attempt) is not int or attempt < 1:
            raise CollectionError("Некорректный номер попытки в состоянии сбора")
        if item["status"] in ("complete", "committing"):
            block = item.get("provenance")
            if not isinstance(block, dict) or any(block.get(k) != batch[k] for k in (
                    "source_id", "source_type", "source_digest", "partition")):
                raise CollectionError("Происхождение измерения не совпадает с планом")
            # Старый флаг — не доказательство. Разрешено только понижать допуск.
            if batch["source_type"] == "local_model" and batch["eligible_for_validation"]:
                if any(block.get(k) != batch[k] for k in ("config_sha256", "weights_sha256")):
                    raise CollectionError("Хеши происхождения не совпадают с планом")
            eligible = (batch["eligible_for_validation"] and item.get("eligible_for_validation") is True
                        and registry.eligible_provenance(block))
            for record in (item, block):
                if record.get("eligible_for_validation") is not eligible:
                    record["eligible_for_validation"] = eligible
                    changed = True
                if (batch["source_type"] == "local_model" and not eligible
                        and record.get("provenance_tier") != "local-diagnostic"):
                    record["provenance_tier"] = "local-diagnostic"
                    changed = True
            if (batch["source_type"] == "local_model" and "config_sha256" not in block
                    and block.get("artifact_sha256") == batch["config_sha256"]):
                block["config_sha256"] = batch["config_sha256"]
                changed = True
        if item.get("status") == "complete":
            scope = "confirmed" if item.get("confirmed") else "quarantine"
            measurement = item.get("measurement_id")
            if (not isinstance(measurement, str)
                    or state["measurements"].get(f"{scope}:{measurement}") != batch_id):
                raise CollectionError("Индекс измерений не согласован с состоянием")
            for observation in item.get("observation_ids", []):
                if state["observations"].get(f"{scope}:{observation}") != batch_id:
                    raise CollectionError("Индекс наблюдений не согласован с состоянием")
            content = item.get("content_digest")
            if not isinstance(content, str) or state["contents"].get(f"{scope}:{content}") != batch_id:
                raise CollectionError("Индекс содержимого не согласован с состоянием")
    return changed


def _content_digest(doc):
    """Хеш наблюдаемых ответов без timestamp/latency/стоимости (защита от дублей)."""
    rows = []
    for api in sorted(doc["results"]):
        group = doc["results"][api]
        for row in group.get("rows", []):
            rows.append({
                "api": api,
                "probe": row.get("probe"),
                "kind": row.get("kind"),
                "round": row.get("round"),
                "status": row.get("status"),
                "digit": row.get("digit"),
                "correct": row.get("correct"),
                "evidence": row.get("evidence"),
                "sequence": row.get("sequence"),
                "response_code": row.get("response_code"),
                "alias": row.get("alias"),
            })
    return registry.digest(rows)


def _usable_row(row, name):
    if not isinstance(row, dict) or row.get("status") != "ok" or row.get("probe") != name:
        return False
    if name in ("choice0", "choice1", "choice2"):
        digit = row.get("digit")
        return isinstance(digit, str) and bool(re.fullmatch(r"[0-9]", digit))
    if name == "math":
        # Неверная арифметика — наблюдение, отсутствие видимого ответа — нет.
        return row.get("evidence") is not False and not row.get("response_code")
    if name in dubias_backends.EXPECTED_COUNTS:
        count = dubias_backends.EXPECTED_COUNTS[name]
        seq = row.get("sequence")
        return (row.get("evidence") is True and isinstance(seq, list)
                and dubias_backends.minimum_length(count) <= len(seq) <= count
                and all(type(n) is int and 1 <= n <= 355 for n in seq))
    return True


def _all_rows_ok(doc, jobs):
    results = doc.get("results") if isinstance(doc, dict) else None
    if not isinstance(results, dict) or not results:
        return False
    if set(results) != {job[0] for job in jobs}:
        return False
    for api, group in results.items():
        if not isinstance(group, dict) or not isinstance(group.get("rows"), list):
            return False
        rows = group["rows"]
        names = [job[1] for job in jobs if job[0] == api]
        if len(rows) != len(names) or not all(_usable_row(r, n) for r, n in zip(rows, names)):
            return False
    return True


def _call_runner(runner, profile, jobs, key, estimate, checkpoint, resume):
    result = runner(profile, jobs, key, estimate, [], COLLECTION_MODE,
                    checkpoint=str(checkpoint), resume=resume)
    if inspect.isawaitable(result):
        result = asyncio.run(result)
    return result


def _provenance_block(batch, source):
    provenance = source["provenance"]
    block = {
        "source_id": batch["source_id"],
        "source_type": batch["source_type"],
        "confirmed": batch["confirmed"],
        "provenance_tier": source["tier"],
        "eligible_for_validation": batch["eligible_for_validation"],
        "partition": batch["partition"],
        "source_digest": batch["source_digest"],
        "category": provenance["category"],
        "revision": provenance["revision"],
        "source": provenance["source"],
        "license": provenance["license"],
    }
    if "attestation" in provenance:
        block["attestation"] = provenance["attestation"]
    if source["type"] == "local_model":
        for key in ("config_sha256", "weights_sha256", "artifact_sha256"):
            if key in provenance:
                block[key] = provenance[key]
    return block


def _attempt_checkpoint(batch, attempt):
    path = Path(batch["checkpoint"])
    if attempt == 1:
        return path
    return path.with_name(f"{path.stem}.attempt{attempt}{path.suffix}")


def _retry_prefix(batch, existing, profile, jobs):
    # Каждая попытка идёт с начала батча, но может остановиться раньше предыдущей.
    signature = scheduler._signature(profile, jobs)
    prefix = 0
    try:
        for attempt in range(existing.get("attempt", 1), 0, -1):
            path = _attempt_checkpoint(batch, attempt)
            state = scheduler._load(path, signature, jobs, True)
            prefix = max(prefix, len(state["entries"]))
            if prefix == len(jobs):
                break
        return prefix
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
        return None  # Старый checkpoint недоступен: число повторов неизвестно.


def _incomplete_item(batch, reason=None, stop=None, attempt=1, checkpoint=None):
    item = {
        "source_id": batch["source_id"],
        "source_type": batch["source_type"],
        "confirmed": batch["confirmed"],
        "source_digest": batch["source_digest"],
        "partition": batch["partition"],
        "status": "incomplete",
        "attempt": attempt,
    }
    if checkpoint is not None:
        item["checkpoint"] = str(checkpoint)
    if reason is not None:
        item["reason"] = reason
    if stop is not None:
        item["stop"] = stop
    return item


def _published(state, batch, item, source, *, committing=False):
    """Сверить формальный результат с каноническими файлами, а не с путями из индекса."""
    item_id = item.get("registry_item_id")
    if not isinstance(item_id, str) or not _SHA256.fullmatch(item_id):
        raise CollectionError("Неверный идентификатор опубликованной записи")
    target = Path(batch["registry"]) / f"{item_id}.json"
    try:
        raw = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        if committing:
            return False  # Сбой до публикации registry: можно вернуться к checkpoint.
        raise CollectionError("Нет опубликованной записи registry") from None
    try:
        stored = json.loads(raw)
    except json.JSONDecodeError:
        if not committing:
            raise CollectionError("Повреждена опубликованная запись registry") from None
        # Старый сценарий отката только для доказанно повреждённого частичного JSON.
        # Ошибки доступа, неверный путь или конфликт происхождения сюда не попадают.
        target.unlink()
        return False
    try:
        report = json.loads(Path(batch["report"]).read_text(encoding="utf-8"))
        valid = (registry.digest(stored) == item_id
                 and stored["measurement_id"] == item["measurement_id"] == registry.measurement_id(report)
                 and _content_digest(report) == item["content_digest"])
        if item["eligible_for_validation"]:
            expected = _provenance_block(batch, source)
            tagged = dict(expected, collection_id=state["collection_id"], batch_id=batch["batch_id"])
            # Старый формат определяем по индексу и защищённой digest записи, не по отчёту.
            old_official = (batch["source_type"] == "official_api" and "publication_version" not in item
                            and "publication_version" not in stored)
            current = (item.get("publication_version") == PUBLICATION_VERSION
                       and stored.get("publication_version") == PUBLICATION_VERSION)
            valid = (valid and item["provenance"] == expected and stored["collection_provenance"] == tagged
                     and registry.eligible_provenance(stored["collection_provenance"])
                     and stored["category"] == expected["category"]
                     and ((old_official and "collection_provenance" not in report)
                          or (current and report.get("collection_provenance") == tagged
                              and registry.eligible_provenance(report["collection_provenance"]))))
    except (ValueError, TypeError, KeyError, AttributeError):
        valid = False
    if not valid:
        raise CollectionError("Опубликованные измерения или происхождение не совпадают с планом")
    return True


def _verify_complete(state, plan, prepared):
    for batch in plan["batches"]:
        item = state["items"].get(batch["batch_id"])
        if item and item["status"] == "complete" and item["eligible_for_validation"]:
            _published(state, batch, item, prepared[batch["source_id"]])


def _reconcile_committing(state, plan_batches, prepared):
    """Довести незавершённую транзакцию state/registry/report после сбоя."""
    by_id = {batch["batch_id"]: batch for batch in plan_batches}
    changed = False
    for batch_id, item in list(state["items"].items()):
        if item.get("status") != "committing":
            continue
        changed = True
        batch = by_id.get(batch_id)
        if batch is None:
            raise CollectionError("Неизвестный committing батч в состоянии")
        if not _published(state, batch, item, prepared[batch["source_id"]], committing=True):
            # Не терять номер оплаченной попытки при откате публикации.
            attempt = item.get("attempt", 1)
            rollback = dict(_incomplete_item(
                batch, attempt=attempt, checkpoint=_attempt_checkpoint(batch, attempt)),
                status="in_progress", reason="commit_rollback")
            for key in ("plan", "reserved_usd"):
                if key in item:
                    rollback[key] = item[key]
            state["items"][batch_id] = rollback
            continue
        scope = "confirmed" if item.get("confirmed") else "quarantine"
        completed = dict(item)
        completed["status"] = "complete"
        completed["report"] = batch["report"]
        state["items"][batch_id] = completed
        measurement = item["measurement_id"]
        state["measurements"][f"{scope}:{measurement}"] = batch_id
        for observation in item.get("observation_ids", []):
            state["observations"][f"{scope}:{observation}"] = batch_id
        content = item["content_digest"]
        state["contents"][f"{scope}:{content}"] = batch_id
    return changed


def _store_registry_item(registry_dir, item):
    """Атомарно записать registry-item; идемпотентно при совпадающем содержимом."""
    registry_dir = Path(registry_dir)
    registry_dir.mkdir(parents=True, exist_ok=True)
    item_id = registry.digest(item)
    target = registry_dir / (item_id + ".json")
    if target.exists():
        try:
            stored = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError):
            stored = None
        if stored is not None and stored != item:
            raise CollectionError("Конфликт registry item")
        if stored == item:
            return item_id
    scheduler._save(target, item)
    return item_id


def _randomized(source):
    return bool(set(source["profile"].get("guard_probes", ())) & {"cache", "vision", "long_context"})


def _reserved(source, item):
    if not item:
        return Decimal(0)
    estimate = source["estimate_batch"]
    fallback = estimate * item.get("attempt", 1)
    if "reserved_usd" not in item:
        if estimate and _randomized(source):
            raise CollectionError("Неизвестен прошлый резерв случайного плана Guard; сбор заблокирован")
        return fallback
    value = item["reserved_usd"]
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
        raise CollectionError("Повреждён резерв попыток")
    amount = Decimal(value)
    if (estimate and not amount) or (not _randomized(source) and amount < fallback):
        raise CollectionError("Занижен резерв попыток")
    return amount


def _recover_attempt(batch, source, attempt, existing, signature, *, external):
    checkpoint = _attempt_checkpoint(batch, attempt)
    item = _incomplete_item(batch, attempt=attempt, checkpoint=checkpoint)
    if not checkpoint.exists():
        if (external and not source["estimate_batch"] and existing.get("reason") == "commit_rollback"
                and attempt == 1):
            # Внешний runner мог работать без checkpoint.
            return existing
        return dict(item, reason="interrupted_unknown")

    # Не ослабляем подпись scheduler: изменившиеся случайные Guard-пробы
    # допускают только новую оплачиваемую попытку, не resume другого плана.
    randomized = _randomized(source)
    same_attempt = existing.get("attempt", 1) == attempt
    saved = existing.get("plan") if randomized and same_attempt else None
    if randomized and not saved:
        return dict(item, reason="unverified_randomized_plan")
    jobs = source["jobs"]
    try:
        entries = scheduler._load(checkpoint, saved or signature, jobs, True)["entries"]
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
        raise CollectionError(f"{batch['batch_id']}: несовместимый checkpoint попытки {attempt}") from None
    if any(e["row"] is None or e["row"]["status"] == "interrupted_unknown" for e in entries):
        return dict(item, reason="interrupted_unknown")
    if saved and saved != signature:
        return dict(item, reason="randomized_plan_changed")
    if any(not _usable_row(e["row"], job[1]) for e, job in zip(entries, jobs)):
        return dict(item, reason="rows_not_ok")
    if not existing or (batch["eligible_for_validation"] and
                        (not same_attempt or existing.get("plan") != signature)):
        # Подпись scheduler не подтверждает provenance осиротевшего батча.
        return dict(item, reason="unverified_origin")
    return dict(item, status="in_progress", plan=signature)


def _reconcile_attempts(state, plan, prepared, *, external=False, resume=True):
    """Восстановить попытки по каноническим именам, не изменяя checkpoint."""
    directory = Path(plan["root"]) / "checkpoints"
    batches = {b["batch_id"]: b for b in plan["batches"]}
    found = {}
    if directory.exists():
        for path in directory.iterdir():
            match = re.fullmatch(r"(.+-b[0-9]+)(?:\.attempt([0-9]+))?\.json", path.name, re.I)
            if not match:
                continue
            batch_id, number = match.groups()
            attempt = int(number) if number else 1
            if (batch_id not in batches or attempt < 1 or
                    path.name != _attempt_checkpoint(batches[batch_id], attempt).name):
                raise CollectionError("Неизвестный checkpoint попытки")
            if not resume:
                raise CollectionError("Найден checkpoint; используйте resume или новый каталог")
            found.setdefault(batch_id, []).append(attempt)
    changed = False
    for batch_id, batch in batches.items():
        existing = state["items"].get(batch_id, {})
        current = existing.get("attempt", 1) if existing else 0
        if not current and external and 1 in found.get(batch_id, ()):
            # Только собственный формат внешнего runner; scheduler.v1 проверяется всегда.
            base = json.loads(Path(batch["checkpoint"]).read_text(encoding="utf-8"))
            if isinstance(base, dict) and not {"version", "plan", "entries"}.intersection(base):
                if len(found[batch_id]) != 1:
                    raise CollectionError("Смешанные форматы checkpoint без истории в индексе")
                current = 1
        newer = sorted(n for n in found.get(batch_id, ()) if n > current)
        if newer and existing.get("status") not in (None, "incomplete", "in_progress"):
            raise CollectionError("Лишняя попытка у завершённого батча")
        if not newer and existing.get("status") != "in_progress":
            continue
        source = prepared[batch["source_id"]]
        signature = scheduler._signature(source["profile"], source["jobs"])
        reserved = _reserved(source, existing)
        for attempt in newer or [current]:
            if attempt > current + 1:
                raise CollectionError("Пропуск номера попытки в checkpoint")
            item = _recover_attempt(batch, source, attempt, existing, signature, external=external)
            if attempt > current:
                if source["estimate_batch"] and _randomized(source):
                    raise CollectionError("Неизвестна стоимость осиротевшей попытки Guard")
                reserved += source["estimate_batch"]
            item["reserved_usd"] = format(reserved, "f")
            current = attempt
            if item != existing:
                state["items"][batch_id] = item
                changed = True
    return changed


def _retry_history_estimate(state, plan, prepared):
    by_batch = {batch["batch_id"]: batch for batch in plan["batches"]}
    total = Decimal(0)
    by_source = {}
    for batch_id, item in state["items"].items():
        batch = by_batch.get(batch_id)
        if batch is None:
            continue
        source_id = batch["source_id"]
        source = prepared[source_id]
        # В базовом плане уже включена одна попытка по сегодняшней цене.
        cost = _reserved(source, item) - source["estimate_batch"]
        total += cost
        by_source[source_id] = by_source.get(source_id, Decimal(0)) + cost
    return total, by_source


def _check_retry_budget(plan, prepared, state, retry_batches):
    prior_total, prior_by_source = _retry_history_estimate(state, plan, prepared)
    new_by_source = {}
    new_total = Decimal(0)
    for batch in retry_batches:
        source_id = batch["source_id"]
        cost = prepared[source_id]["estimate_batch"]
        new_total += cost
        new_by_source[source_id] = new_by_source.get(source_id, Decimal(0)) + cost
    cumulative = Decimal(plan["estimated_usd_total"]) + prior_total + new_total
    if cumulative > Decimal(plan["budget_usd"]):
        raise CollectionError("Бюджет превышен с учётом retry")
    base_by_source = {source["id"]: Decimal(source["estimated_usd"])
                      for source in plan["sources"]}
    for source_id in set(prior_by_source) | set(new_by_source):
        total = (base_by_source.get(source_id, Decimal(0))
                 + prior_by_source.get(source_id, Decimal(0))
                 + new_by_source.get(source_id, Decimal(0)))
        if total > prepared[source_id]["budget"]:
            raise CollectionError(f"Бюджет источника {source_id} превышен с учётом retry")
    return cumulative


def execute_collection(manifest, root="reports/collection", resume=False,
                       runner=None, environ=None, base_dir=None,
                       retry_incomplete=False, *, show_progress=False):
    """Выполнить сбор батчей (явный вызов; dry-run — plan_collection)."""
    plan, prepared = _prepare(manifest, root, base_dir)
    if not plan["budget_ok"]:
        raise CollectionError("Бюджет превышен")
    if environ is None:
        environ = os.environ
    for batch in plan["batches"]:
        if batch["source_type"] not in SOURCE_TYPES:
            raise CollectionError("Неизвестный тип источника в плане")
    collection_dir = Path(plan["root"])
    index_path = _state_path(collection_dir)
    collection_dir.mkdir(parents=True, exist_ok=True)
    with scheduler._lock(index_path):
        state = _load_state(index_path, plan["collection_id"], resume)
        changed = _validate_state_against_plan(state, plan["batches"])
        _verify_complete(state, plan, prepared)
        changed = _reconcile_committing(state, plan["batches"], prepared) or changed
        external = runner is not None and runner is not stinger.run
        if _reconcile_attempts(state, plan, prepared, external=external, resume=resume) or changed:
            _save_state(index_path, state)
        _validate_state_against_plan(state, plan["batches"])
        pending = []
        retry_batches = []
        for batch in plan["batches"]:
            item = state["items"].get(batch["batch_id"])
            status = item.get("status") if isinstance(item, dict) else None
            if status in ("complete", "duplicate_skipped"):
                continue
            if status == "incomplete":
                if retry_incomplete:
                    retry_batches.append(batch)
                continue
            pending.append(batch)
        cumulative = _check_retry_budget(plan, prepared, state, retry_batches)
        work = [(batch, False) for batch in pending] + [(batch, True) for batch in retry_batches]
        key = None
        if any(prepared[batch["source_id"]]["endpoint"].scheme == "https"
               for batch, _ in work):
            key = environ.get("STINGER_API_KEY")
            if not isinstance(key, str) or not _SAFE_KEY.fullmatch(key):
                raise CollectionError("Для HTTPS-источников нужен корректный STINGER_API_KEY")
            if (_contains_key(manifest, key)
                    or any(_contains_key(source["profile"], key)
                           for source in prepared.values())):
                raise CollectionError("API-ключ не должен храниться в манифесте")
        retried_ids = []
        for batch, is_retry in work:
            batch_id = batch["batch_id"]
            source = prepared[batch["source_id"]]
            existing = state["items"].get(batch_id)
            if is_retry:
                attempt = existing.get("attempt", 1) + 1
            else:
                attempt = existing.get("attempt", 1) if existing else 1
            checkpoint = _attempt_checkpoint(batch, attempt)
            uses_resume = checkpoint.exists()
            if uses_resume and (is_retry or not resume or (not existing and not external)):
                raise CollectionError("Найден checkpoint; проверьте состояние и используйте resume")
            if existing and not is_retry and not uses_resume and (not external or attempt > 1):
                raise CollectionError("Отсутствует checkpoint незавершённой попытки")
            checkpoint.parent.mkdir(parents=True, exist_ok=True)
            source_key = key if source["endpoint"].scheme == "https" else None
            jobs = source["jobs"]
            estimate = source["estimate_batch"]
            batch_runner = runner if runner is not None else stinger.run
            if runner is None and show_progress:
                prefix = _retry_prefix(batch, existing, source["profile"], jobs) if is_retry else 0
                batch_runner = partial(stinger.run, progress=Progress(COLLECTION_MODE, retry_prefix=prefix))
            # Журнал до runner: даже Ctrl+C до первой записи scheduler не обнулит резерв.
            reserved = _reserved(source, existing)
            if is_retry or not existing:
                reserved += estimate
            reserve = format(reserved, "f")
            state["items"][batch_id] = dict(_incomplete_item(
                batch, attempt=attempt, checkpoint=checkpoint), status="in_progress",
                plan=scheduler._signature(source["profile"], jobs), reserved_usd=reserve)
            _save_state(index_path, state)
            doc = _call_runner(batch_runner, source["profile"], jobs, source_key,
                               estimate, checkpoint, uses_resume)
            if is_retry:
                retried_ids.append(batch_id)
            if not isinstance(doc, dict):
                raise CollectionError("Некорректный результат сбора")
            if doc.get("stop"):
                state["items"][batch_id] = dict(_incomplete_item(
                    batch, stop=str(doc["stop"]), attempt=attempt, checkpoint=checkpoint), reserved_usd=reserve)
                _save_state(index_path, state)
                continue
            if not _all_rows_ok(doc, jobs):
                state["items"][batch_id] = dict(_incomplete_item(
                    batch, reason="rows_not_ok", attempt=attempt, checkpoint=checkpoint), reserved_usd=reserve)
                _save_state(index_path, state)
                continue
            if source["local_inference"]:
                doc["generation"] = dict(doc.get("generation", {}), local_inference=source["local_inference"])
            measurement = registry.measurement_id(doc)
            observations = sorted(registry.observation_ids(doc))
            content = _content_digest(doc)
            scope = "confirmed" if batch["confirmed"] else "quarantine"
            duplicate_of = state["measurements"].get(f"{scope}:{measurement}")
            if duplicate_of is None:
                duplicate_of = next((
                    state["observations"][f"{scope}:{obs}"] for obs in observations
                    if f"{scope}:{obs}" in state["observations"]), None)
            if duplicate_of is None:
                duplicate_of = state["contents"].get(f"{scope}:{content}")
            if duplicate_of is not None:
                state["items"][batch_id] = {
                    "source_id": batch["source_id"],
                    "source_type": batch["source_type"],
                    "confirmed": batch["confirmed"],
                    "source_digest": batch["source_digest"],
                    "partition": batch["partition"],
                    "status": "duplicate_skipped",
                    "reserved_usd": reserve,
                    "attempt": attempt,
                    "duplicate_of": duplicate_of,
                }
                _save_state(index_path, state)
                continue
            provenance = source["provenance"]
            block = _provenance_block(batch, source)
            doc = dict(doc, collection_provenance=dict(block, collection_id=plan["collection_id"],
                                                       batch_id=batch_id))
            item = registry.record(doc, provenance["category"], provenance["revision"],
                                   provenance["source"], provenance["license"])
            item["publication_version"] = PUBLICATION_VERSION
            item_id = registry.digest(item)
            registry_dir = Path(batch["registry"])
            registry_dir.mkdir(parents=True, exist_ok=True)
            committing = {
                "publication_version": PUBLICATION_VERSION,
                "reserved_usd": reserve,
                "plan": state["items"][batch_id]["plan"],
                "source_id": batch["source_id"],
                "source_type": batch["source_type"],
                "confirmed": batch["confirmed"],
                "source_digest": batch["source_digest"],
                "provenance_tier": source["tier"],
                "eligible_for_validation": batch["eligible_for_validation"],
                "partition": batch["partition"],
                "status": "committing",
                "attempt": attempt,
                "registry_item_id": item_id,
                "measurement_id": measurement,
                "observation_ids": observations,
                "content_digest": content,
                "report": batch["report"],
                "provenance": block,
            }
            state["items"][batch_id] = dict(committing)
            _save_state(index_path, state)
            _save_report(Path(batch["report"]), doc)
            _store_registry_item(registry_dir, item)
            completed = dict(committing)
            completed["status"] = "complete"
            state["items"][batch_id] = completed
            state["measurements"][f"{scope}:{measurement}"] = batch_id
            for observation in observations:
                state["observations"][f"{scope}:{observation}"] = batch_id
            state["contents"][f"{scope}:{content}"] = batch_id
            _save_state(index_path, state)
    items = list(state["items"].values())
    return {
        "collection_id": plan["collection_id"],
        "root": plan["root"],
        "index": str(index_path),
        "planned_batches": len(plan["batches"]),
        "completed": sum(item.get("status") == "complete" for item in items),
        "eligible_complete": sum(item["status"] == "complete" and item["eligible_for_validation"] for item in items),
        "duplicate_skipped": sum(item.get("status") == "duplicate_skipped" for item in items),
        "incomplete": sum(item.get("status") == "incomplete" for item in items),
        "incomplete_batches": sorted(batch_id for batch_id, item in state["items"].items()
                                     if item.get("status") == "incomplete"),
        "retried": len(retried_ids),
        "retried_batches": sorted(retried_ids),
        "estimated_usd_total": plan["estimated_usd_total"],
        "estimated_usd_cumulative": format(cumulative, "f"),
        "budget_ok": plan["budget_ok"],
        "confirmed_complete": sum(item.get("status") == "complete" and item.get("confirmed")
                                  for item in items),
        "quarantine_complete": sum(item.get("status") == "complete"
                                   and item.get("partition") == "quarantine" for item in items),
    }


def inspect_collection(manifest, root="reports/collection", base_dir=None, *, recover=False):
    """Офлайн-проверка плана и попыток. Только recover может записать индекс."""
    plan, prepared = _prepare(manifest, root, base_dir)
    path = _state_path(Path(plan["root"]))
    summary = {k: plan[k] for k in ("collection_id", "requests_total", "estimated_usd_total", "budget_ok")}
    summary["batches_count"] = len(plan["batches"])
    summary["sources"] = [{k: s[k] for k in ("id", "local_inference", "timeout_s", "requests_per_batch",
                                            "provenance_tier", "eligible_for_validation")}
                          for s in plan["sources"]]
    if recover and not path.exists():
        raise CollectionError("Для восстановления нужен существующий индекс")

    def inspect_index():
        state = _load_state(path, plan["collection_id"], True)
        changed = _validate_state_against_plan(state, plan["batches"])
        _verify_complete(state, plan, prepared)
        changed = _reconcile_attempts(state, plan, prepared) or changed
        total = _check_retry_budget(plan, prepared, state, [])
        if recover and changed:
            _save_state(path, state)
        summary.update(index_changed=changed and recover, recovery_needed=changed and not recover,
                       eligible_complete=sum(v["status"] == "complete" and v["eligible_for_validation"]
                                             for v in state["items"].values()),
                       estimated_usd_cumulative=format(total, "f"),
                       attempts={k: v.get("attempt", 1) for k, v in state["items"].items()},
                       interrupted_unknown=sorted(k for k, v in state["items"].items()
                                                  if v.get("reason") == "interrupted_unknown"))
        return summary

    if recover:
        with scheduler._lock(path):
            return inspect_index()
    return inspect_index()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest")
    parser.add_argument("--root", default="reports/collection")
    parser.add_argument("--output", help="Сохранить полный dry-run план в JSON")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--inspect", action="store_true", help="Проверить план и попытки без записи и сети")
    actions.add_argument("--recover-index", action="store_true", help="Согласовать попытки в индексе без сети")
    actions.add_argument("--execute", action="store_true",
                        help="Выполнить реальный сбор (требует сеть/ключи)")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--no-progress", action="store_true", help="Отключить прогресс в stderr")
    parser.add_argument("--retry-incomplete", action="store_true",
                        help="Повторить incomplete-батчи с новым attempt/checkpoint")
    args = parser.parse_args(argv)
    if (args.resume or args.retry_incomplete) and not args.execute:
        parser.error("--resume/--retry-incomplete requires --execute")
    if (args.inspect or args.recover_index) and args.output:
        parser.error("--output несовместим с проверкой индекса")
    manifest_path = Path(args.manifest)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        if args.inspect or args.recover_index:
            summary = inspect_collection(manifest, args.root, manifest_path.parent, recover=args.recover_index)
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            if not summary["budget_ok"]:
                raise SystemExit("Бюджет превышен")
            return
        plan = plan_collection(manifest, root=args.root, base_dir=manifest_path.parent)
    except CollectionError as error:
        raise SystemExit(f"Ошибка сбора: {error}") from None
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit("Ошибка. Проверьте манифест, provenance и профили источников.") from None
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        scheduler._save(output, plan)
    summary = {key: value for key, value in plan.items() if key != "batches"}
    if any(s["local_inference"] for s in plan["sources"]):
        summary["sources"] = [{k: v for k, v in s.items() if k not in ("provider", "model")}
                              for s in plan["sources"]]
    summary["batches_count"] = len(plan["batches"])
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if not plan["budget_ok"]:
        raise SystemExit("Бюджет превышен")
    if not args.execute:
        return
    try:
        result = execute_collection(
            manifest, root=args.root, resume=args.resume,
            base_dir=manifest_path.parent, retry_incomplete=args.retry_incomplete,
            show_progress=not args.no_progress)
    except KeyboardInterrupt:
        raise SystemExit("Сбор прерван пользователем.") from None
    except CollectionError as error:
        raise SystemExit(f"Ошибка сбора: {error}") from None
    except (ValueError, OSError):
        raise SystemExit("Ошибка. Проверьте manifest, бюджет, checkpoint и доступ к API.") from None
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
