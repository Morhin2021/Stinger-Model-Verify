"""Офлайн-механизмы Guard Check, выборочно перенесённые в Stinger Model Verify.

Происхождение и лицензия:
- Источник: https://github.com/guardrelay/guard-check
- Коммит: b149c5626882e2cb5f8ba157651c10d4d6f5e15f
- Лицензия: MIT, Copyright (c) 2026 Guard Check Contributors (LICENSE.guard-check)

Перенесены только детерминированные офлайн-вычисления без сети и внешних
зависимостей:
- тексты 16 дифференциальных проб токенизатора и генератор нейтральной базы
  (guard_check/engine/layer2_tokenizer.py);
- формула ранжирования вектора токенизатора match_tokenizer_vector
  (исправлена диагностическая семантика доказательности: similarity — эвристика,
  не вероятность; пороги не калиброваны; evidence_sufficient=false);
- формула паритета usage stream/non-stream;
- метрики SSE-потока (стандартная медиана, p95 nearest-rank, burstiness,
  приблизительная оценка токенов/с по реальному интервалу, отдельная
  end-to-end оценка и эвристика буферизованной выдачи)
  (guard_check/engine/layer5_streaming.py).

Не переносились: сетевой клиент и SSRF-политика, сервер, SQLite-хранилище,
криптоподпись, capability/vision тесты, единый scorer и пороги вердикта,
модельные профили Dubias/Relaycheck Guard Check. Пороговые правила оставлены
только как явно помеченные диагностические эвристики и не смешиваются с
вероятностью идентификации, качеством ответов, скоростью и маршрутизацией.
Модуль ничего не запрашивает по сети и не исполняет внешний код.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import sys

UPSTREAM_REPO = "https://github.com/guardrelay/guard-check"
UPSTREAM_COMMIT = "b149c5626882e2cb5f8ba157651c10d4d6f5e15f"
UPSTREAM_LICENSE = "MIT"
UPSTREAM_COPYRIGHT = "Copyright (c) 2026 Guard Check Contributors"
UPSTREAM_NOTICE = "LICENSE.guard-check"

PROFILE_KIND = "stinger.guard-check-profile"
MEASUREMENTS_KIND = "stinger.guard-measurements"
ANALYSIS_KIND = "stinger.guard-check-offline-analysis"
VERSION = 1

MAX_PROFILE_BYTES = 8 * 1024 * 1024
MAX_MEASUREMENTS_BYTES = 2 * 1024 * 1024
MAX_TOKENIZERS = 64
MAX_MODEL_MAPPINGS = 2000
MAX_STREAM_CHUNKS = 4096
MAX_TEXT_CHARS = 10_000_000
MAX_TOKEN_COUNT = 100_000_000
MAX_TOKEN_DELTA = 100_000.0
MAX_TIME_MS = 1_000_000_000.0
MAX_REPORT_SAMPLES = 64
MIN_TOKENIZER_PROBES = 4
MAX_JSON_INT_DIGITS = 20

PARITY_DIFF_RATIO_MAX = 0.15
PARITY_ABS_DIFF_MAX = 12
STREAM_BUFFER_MIN_CHARS = 240
STREAM_BUFFER_MAX_CHUNKS = 3
STREAM_BUFFER_TTFT_MS = 1200.0
STREAM_BUFFER_SPAN_MS = 45.0
STREAM_TIME_TOLERANCE_MS = 1.0
SIMILARITY_SCALE = 2.2
AMBIGUITY_REL_ERR_MARGIN = 0.01  # диагностический маркер неоднозначности, не доказательство и не калиброванный порог
P95_METHOD = "nearest-rank: sorted_gaps[ceil(0.95 * n) - 1]"
MEDIAN_METHOD = "standard median: middle value or mean of two middle values"
CALIBRATION_NOTE = (
    "Пороги соответствия токенизатора не калиброваны на данных Stinger; "
    "ранжирование, полное покрытие, similarity и разрыв между кандидатами не доказывают идентичность."
)
VERIFICATION_NOTE = (
    "SHA-256 подтверждает только содержимое импортированного файла; "
    "принадлежность upstream-коммиту, происхождение и лицензия данных не проверены."
)

_MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+\[\]-]{0,159}")
_TOKENIZER_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_PROTOCOL_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_UTC_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z")

# Перенесено из Guard Check guard_check/engine/layer2_tokenizer.py (MIT).
TOKENIZER_PROBES = {
    "en_prose": "The quick brown fox jumps calmly over thirteen weathered granite stepping stones.",
    "ru_cyrillic": "Сверхпроводящие резонаторы стабильно работают при криогенных температурах в вакууме.",
    "cjk_mixed": "光学プリズムによる分光実験と高精度な波長測定装置の研究記録です。",
    "arabic": "تعتمد القياسات البصرية الدقيقة على استقرار درجة الحرارة ومعايرة العدسات الزجاجية.",
    "emoji_zwj": "🔬🧪🧭⚙️🛰️👨‍👩‍👧‍👦🏳️‍🌈✨",
    "digits_12": "123456789012 987654321098 409612345678",
    "python_code": "def bisect_left(arr: list[int], target: int) -> int:\n    lo, hi = 0, len(arr)\n    return lo",
    "json_compact": '{"protocol":"v2","weights":[0.125,0.25,0.625],"flags":{"strict":true,"cache":false}}',
    "whitespace_tabs": "    \t\t  \n    \t   col_a\t\tcol_b    \n",
    "punct_symbols": "=> !== === :: -> %>% /**/ && || ?? ::=",
    "math_unicode": "∑_{i=1}^{n} √(x_i² + y_i²) ≤ π · Δλ / 2",
    "url_uuid": "https://example.org/api/v2/items/550e8400-e29b-41d4-a716-446655440000?mode=full&lang=ru",
    "contractions": "won't shouldn't've y'all'd've o'clock rock'n'roll",
    "camel_snake": "HttpConnectionPoolManager get_cached_token_delta_v2 XMLHttpRequestParser",
    "rare_latin": "antidisestablishmentarianism floccinaucinihilipilification pseudopseudohypoparathyroidism",
    "base64_chunk": "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5+/==",
}

OFFLINE_LIMITATIONS = (
    "Перенесённые механизмы являются диагностическими сигналами и не доказывают подлинность, подмену модели или качество ответов.",
    "Совпадение токенизаторного вектора не доказывает модель: возможны обёртки, прокси, алиасы и смена версии.",
    "Буферизованная выдача SSE не доказывает подмену: прокси, шлюзы и повторная упаковка потока дают похожую картину.",
    "Паритет usage проверяет только согласованность заявленных счётчиков и не обнаруживает скрытые списания или замену модели.",
    "Similarity токенизатора — эвристическая оценка близости, не вероятность подлинности; сравнение выполняется только внутри сопоставимой группы проб, а кандидаты с иной полнотой показываются отдельно.",
    "Пороги соответствия токенизатора не калиброваны на данных Stinger: один сопоставимый кандидат, полное покрытие 16 проб и большой разрыв между кандидатами сами по себе не доказывают идентичность; evidence_sufficient остаётся false, а абсолютная близость показывается отдельно от ранжирования.",
    "Несколько несопоставимых групп одинакового размера не сводятся к произвольному победителю; ожидаемый токенизатор показывается как присутствующий в сопоставимой группе с позицией и метриками, а не как matched.",
    "Скорость потока по видимому тексту приблизительна (оценка по символам); заявленные API-токены, оценка видимого текста и reasoning tokens разделены, источник, реальный интервал и приблизительность указаны явно.",
    "Медиана интервалов потока — стандартная, p95 — nearest-rank; при нулевой длительности или одном чанке скорость генерации видимого текста равна null, для одного чанка отдельно показывается end-to-end оценка по общей задержке.",
    "buffered_suspected равно null при недостаточных данных; превышение приблизительной оценки видимых токенов не доказывает скрытый reasoning; для truncated-телеметрии число сохранённых меток не считается полным числом чанков.",
    "Формула similarity (1 - min(1, rel * 2.2)), отбрасывание одного всплеска, пороги паритета 0.15/12 и эвристика буферизации унаследованы из Guard Check как эвристики и не калибровались на данных Stinger; условие буферизации по TTFT и разделение throughput намеренно исправлены относительно upstream.",
    "Живые проверки Guard Check (криптоподпись, кеш, vision, инструменты, строгий JSON, длинный контекст, эталонная калибровка) в Stage 4.4A.2 не выполнялись.",
    "Эталонные токенизаторные профили не встроены в репозиторий; импортируется только проверенный пользователем совместимый JSON. SHA-256 импортированного файла подтверждает только содержимое этого файла и не подтверждает принадлежность upstream-коммиту, происхождение или лицензию данных; эти сведения разделены на заявленные и проверенные (baselines.json Guard Check без подтверждения лицензии не импортируется).",
)


def attribution():
    return {
        "repository": UPSTREAM_REPO,
        "commit": UPSTREAM_COMMIT,
        "license": UPSTREAM_LICENSE,
        "copyright": UPSTREAM_COPYRIGHT,
        "notice": UPSTREAM_NOTICE,
    }


def make_neutral_base(target_chars=14800):
    """Перенесено из Guard Check: нейтральная база (~3300+ токенов)."""
    if type(target_chars) is not int or not 1 <= target_chars <= 1_000_000:
        raise ValueError("Недопустимый размер нейтральной базы")
    paras = [
        "Coastal lighthouses along northern maritime routes combined dressed granite masonry with cast-iron lantern rooms and precision catadioptric Fresnel glass lenses.",
        "Alpine meadow surveys document elevation bands where sedges, dwarf willows, and saxifrages adapt to short summers and thin limestone mineral soils.",
        "Nineteenth-century hydrographers compiled tidal forecasts by correlating lunar transits with barometric logs using brass harmonic tide-predicting machines.",
        "Traditional ceramic glaze chemistry balances silica glass formers, alumina stabilizers, and alkaline earth fluxes across controlled reduction and oxidation kilns.",
        "Climatological stations in temperate river basins record diurnal temperature range, evaporation pan losses, and winter snowpack water equivalent.",
        "Precision mechanical horology relies on temperature-compensated balance wheels, synthetic ruby pallet jewels, and isochronous Elinvar alloy hairsprings.",
    ]
    out = []
    i = 0
    n = 0
    while n < target_chars:
        part = f"Paragraph {i + 1}. " + paras[i % len(paras)]
        out.append(part)
        n += len(part) + 2
        i += 1
    return "\n\n".join(out)


# --- Строгая загрузка JSON -------------------------------------------------

def _pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Повторяющееся поле JSON")
        obj[key] = value
    return obj


def _reject_constant(value):
    raise ValueError("Недопустимое числовое значение JSON")


def _parse_float(value):
    try:
        number = float(value)
    except (ValueError, OverflowError):
        raise ValueError("Недопустимое число JSON") from None
    if not math.isfinite(number):
        raise ValueError("Недопустимое число JSON")
    return number


def _parse_int(value):
    digits = value[1:] if value.startswith("-") else value
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("Слишком длинное целое число JSON")
    try:
        return int(value)
    except (ValueError, OverflowError):
        raise ValueError("Недопустимое целое число JSON") from None


def _decode_json(raw, limit, label):
    if len(raw) > limit:
        raise ValueError(f"{label}: превышен допустимый размер файла")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError(f"{label}: файл не в кодировке UTF-8") from None
    try:
        return json.loads(text, object_pairs_hook=_pairs,
                          parse_constant=_reject_constant,
                          parse_float=_parse_float, parse_int=_parse_int)
    except (ValueError, OverflowError, RecursionError):
        raise ValueError(f"{label}: некорректный JSON") from None


def _read_json(path, limit, label):
    file = Path(path)
    if not file.is_file():
        raise ValueError(f"{label}: файл не найден")
    try:
        with file.open("rb") as stream:
            raw = stream.read(limit + 1)
    except OSError:
        raise ValueError(f"{label}: файл не удалось прочитать") from None
    if len(raw) > limit:
        raise ValueError(f"{label}: превышен допустимый размер файла")
    return _decode_json(raw, limit, label), raw


def _write_new_json(path, doc):
    file = Path(path)
    try:
        with file.open("x", encoding="utf-8") as stream:
            json.dump(doc, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
    except FileExistsError:
        raise ValueError("Файл уже существует; перезапись запрещена") from None
    except OSError:
        raise ValueError("Файл результата не удалось записать") from None
    return file


# --- Валидация значений ----------------------------------------------------

def _finite(value, *, low=None, high=None, positive=False):
    if type(value) is bool or not isinstance(value, (int, float)):
        raise ValueError("Ожидается конечное число")
    try:
        value = float(value)
    except OverflowError:
        raise ValueError("Ожидается конечное число") from None
    if not math.isfinite(value):
        raise ValueError("Ожидается конечное число")
    if positive and value <= 0:
        raise ValueError("Число должно быть положительным")
    if low is not None and value < low:
        raise ValueError("Число вне допустимого диапазона")
    if high is not None and value > high:
        raise ValueError("Число вне допустимого диапазона")
    return value


def _integer(value, *, low=0, high=None):
    if type(value) is not int:
        raise ValueError("Ожидается целое число")
    if value < low or (high is not None and value > high):
        raise ValueError("Целое число вне допустимого диапазона")
    return value


def _version_matches(value, expected=VERSION):
    return type(value) is int and value == expected


def _canonical_sha(value):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# --- Импорт совместимых эталонных профилей ---------------------------------

def _validate_tokenizers(raw):
    if not isinstance(raw, dict) or not raw:
        raise ValueError("Профиль не содержит эталонов токенизаторов")
    if len(raw) > MAX_TOKENIZERS:
        raise ValueError("Слишком много токенизаторов в профиле")
    result = {}
    for name, vector in raw.items():
        if not isinstance(name, str) or not _TOKENIZER_RE.fullmatch(name):
            raise ValueError("Недопустимое имя токенизатора")
        if not isinstance(vector, dict) or not (
                MIN_TOKENIZER_PROBES <= len(vector) <= len(TOKENIZER_PROBES)):
            raise ValueError("Недопустимый набор проб токенизатора")
        clean = {}
        for probe, value in vector.items():
            if probe not in TOKENIZER_PROBES:
                raise ValueError("Неизвестная проба токенизатора")
            clean[probe] = _finite(value, positive=True, high=MAX_TOKEN_DELTA)
        result[name] = clean
    return result


def _validate_model_names(raw, tokenizers, *, require_known_tokenizer):
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > MAX_MODEL_MAPPINGS:
        raise ValueError("Недопустимая таблица моделей профиля")
    result = {}
    seen = {}
    for model, tokenizer in raw.items():
        if (not isinstance(model, str) or not _MODEL_RE.fullmatch(model)
                or ".." in model or "//" in model or model.endswith("/")):
            raise ValueError("Недопустимый идентификатор модели в профиле")
        if not isinstance(tokenizer, str) or not _TOKENIZER_RE.fullmatch(tokenizer):
            raise ValueError("Недопустимое семейство токенизатора модели")
        if require_known_tokenizer and tokenizer not in tokenizers:
            raise ValueError("Модель ссылается на неизвестный токенизатор")
        folded = model.casefold()
        if folded in seen:
            raise ValueError("Коллизия идентификаторов модели после casefold")
        seen[folded] = model
        result[folded] = tokenizer
    return result


def _extract_model_tokenizers(models, tokenizers):
    if models is None:
        return {}
    if not isinstance(models, dict) or len(models) > MAX_MODEL_MAPPINGS:
        raise ValueError("Недопустимый раздел models профиля")
    raw = {}
    seen = set()
    for model, entry in models.items():
        if (not isinstance(model, str) or not _MODEL_RE.fullmatch(model)
                or ".." in model or "//" in model or model.endswith("/")):
            raise ValueError("Недопустимый идентификатор модели в профиле")
        folded = model.casefold()
        if folded in seen:
            raise ValueError("Коллизия идентификаторов модели после casefold")
        seen.add(folded)
        if not isinstance(entry, dict):
            raise ValueError("Недопустимая запись модели в профиле")
        tokenizer = entry.get("tokenizer_family")
        if tokenizer is None:
            continue
        if not isinstance(tokenizer, str) or not _TOKENIZER_RE.fullmatch(tokenizer):
            raise ValueError("Недопустимое семейство токенизатора модели")
        if tokenizer not in tokenizers:
            raise ValueError("Модель ссылается на неизвестный токенизатор")
        raw[model] = tokenizer
    return _validate_model_names(raw, tokenizers, require_known_tokenizer=True)


def _validate_utc(value):
    if not isinstance(value, str) or not _UTC_RE.fullmatch(value):
        raise ValueError("Недопустимая дата калибровки профиля")
    return value


def _validate_declared_origin(declared):
    if not isinstance(declared, dict):
        raise ValueError("Недопустимое заявленное происхождение профиля")
    allowed = {"source_repository", "source_path", "upstream_commit",
               "calibrated_at_utc", "license", "note"}
    if set(declared) - allowed:
        raise ValueError("Неизвестные поля заявленного происхождения профиля")
    result = {}
    for key in ("source_repository", "source_path", "license"):
        value = declared.get(key)
        if value is not None and (not isinstance(value, str) or len(value) > 250):
            raise ValueError("Недопустимое заявленное поле происхождения профиля")
        result[key] = value
    commit = declared.get("upstream_commit")
    if commit is not None and (not isinstance(commit, str)
                               or not re.fullmatch(r"[0-9a-f]{40}", commit)):
        raise ValueError("Недопустимый заявленный коммит источника профиля")
    result["upstream_commit"] = commit
    result["calibrated_at_utc"] = _validate_utc(declared.get("calibrated_at_utc"))
    note = declared.get("note")
    if note is not None and (not isinstance(note, str) or len(note) > 1000):
        raise ValueError("Недопустимое примечание заявленного происхождения")
    result["note"] = note
    return result


def _validate_verified_origin(verified):
    if not isinstance(verified, dict):
        raise ValueError("Недопустимый блок проверенного происхождения профиля")
    allowed = {"source_sha256", "checksum_scope", "upstream_commit_verified",
               "origin_verified", "license_verified", "note"}
    if set(verified) - allowed:
        raise ValueError("Неизвестные поля проверенного происхождения профиля")
    sha = verified.get("source_sha256")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ValueError("Недопустимый SHA-256 источника профиля")
    if verified.get("checksum_scope") != "imported_file_content_only":
        raise ValueError("Контрольная сумма профиля подтверждает только содержимое файла")
    flags = {}
    for key in ("upstream_commit_verified", "origin_verified", "license_verified"):
        value = verified.get(key)
        if type(value) is not bool:
            raise ValueError("Флаги проверки происхождения должны быть логическими")
        if value:
            raise ValueError(
                "Неподтверждённые происхождение или лицензия данных не могут быть отмечены как проверенные")
        flags[key] = value
    note = verified.get("note")
    if note is not None and (not isinstance(note, str) or len(note) > 1000):
        raise ValueError("Недопустимое примечание проверенного происхождения")
    return {
        "source_sha256": sha,
        "checksum_scope": "imported_file_content_only",
        **flags,
        "note": note,
    }


def _validate_origin(origin):
    if not isinstance(origin, dict):
        raise ValueError("Недопустимое происхождение профиля")
    if "declared" in origin or "verified" in origin:
        if set(origin) != {"declared", "verified"}:
            raise ValueError("Несовместимая схема происхождения профиля")
        return {
            "declared": _validate_declared_origin(origin["declared"]),
            "verified": _validate_verified_origin(origin["verified"]),
        }
    # Совместимость с плоской схемой origin из Stage 4.4A/4.4A.1:
    # старые поля переносятся как заявленные, флаги проверки всегда False.
    allowed = {"source_repository", "source_path", "upstream_commit",
               "upstream_schema_version", "calibrated_at_utc", "license",
               "source_sha256", "note"}
    if set(origin) - allowed:
        raise ValueError("Неизвестные поля происхождения профиля")
    if not isinstance(origin.get("source_repository"), str) or len(origin["source_repository"]) > 250:
        raise ValueError("Недопустимый источник профиля")
    if not isinstance(origin.get("source_path"), str) or len(origin["source_path"]) > 250:
        raise ValueError("Недопустимый путь источника профиля")
    commit = origin.get("upstream_commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Недопустимый коммит источника профиля")
    _integer(origin.get("upstream_schema_version"), low=1, high=1000)
    _validate_utc(origin.get("calibrated_at_utc"))
    if not isinstance(origin.get("license"), str) or len(origin["license"]) > 250:
        raise ValueError("Недопустимая лицензия профиля")
    sha = origin.get("source_sha256")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ValueError("Недопустимый SHA-256 источника профиля")
    if "note" in origin and (not isinstance(origin["note"], str) or len(origin["note"]) > 1000):
        raise ValueError("Недопустимое примечание профиля")
    return {
        "declared": {
            "source_repository": origin["source_repository"],
            "source_path": origin["source_path"],
            "upstream_commit": commit,
            "calibrated_at_utc": origin["calibrated_at_utc"],
            "license": origin["license"],
            "note": origin.get("note"),
        },
        "verified": {
            "source_sha256": sha,
            "checksum_scope": "imported_file_content_only",
            "upstream_commit_verified": False,
            "origin_verified": False,
            "license_verified": False,
            "note": VERIFICATION_NOTE,
        },
    }


def _normalize_profile_doc(doc):
    """Приводит сырой baselines Guard Check или профиль Stinger к единому виду."""
    if not isinstance(doc, dict):
        raise ValueError("Профиль должен быть JSON-объектом")
    if doc.get("kind") == PROFILE_KIND:
        allowed = {"kind", "version", "origin", "tokenizers", "model_tokenizers",
                   "limitations", "digest"}
        if set(doc) - allowed or not _version_matches(doc.get("version")):
            raise ValueError("Несовместимая версия или поля профиля")
        tokenizers = _validate_tokenizers(doc.get("tokenizers"))
        model_tokenizers = _validate_model_names(doc.get("model_tokenizers", {}), tokenizers,
                                                 require_known_tokenizer=True)
        digest = _canonical_sha({"tokenizers": tokenizers, "model_tokenizers": model_tokenizers})
        if doc.get("digest") != digest:
            raise ValueError("Профиль повреждён: несовпадающая контрольная сумма")
        limitations = doc.get("limitations", list(OFFLINE_LIMITATIONS))
        if (not isinstance(limitations, list) or len(limitations) > 32
                or any(not isinstance(item, str) or len(item) > 1000 for item in limitations)):
            raise ValueError("Недопустимые ограничения профиля")
        return {
            "kind": PROFILE_KIND,
            "version": VERSION,
            "origin": dict(_validate_origin(doc.get("origin"))),
            "tokenizers": tokenizers,
            "model_tokenizers": model_tokenizers,
            "limitations": list(limitations),
            "digest": digest,
        }
    allowed = {"schema_version", "calibrated_at_utc", "tokenizers", "models"}
    if set(doc) - allowed or not _version_matches(doc.get("schema_version"), 1):
        raise ValueError("Несовместимая схема профиля Guard Check")
    _validate_utc(doc.get("calibrated_at_utc"))
    tokenizers = _validate_tokenizers(doc.get("tokenizers"))
    model_tokenizers = _extract_model_tokenizers(doc.get("models"), tokenizers)
    return tokenizers, model_tokenizers, doc["calibrated_at_utc"]


def load_profile(path):
    doc, raw = _read_json(path, MAX_PROFILE_BYTES, "Профиль")
    if not isinstance(doc, dict):
        raise ValueError("Профиль должен быть JSON-объектом")
    if doc.get("kind") == PROFILE_KIND:
        return _normalize_profile_doc(doc)
    tokenizers, model_tokenizers, calibrated = _normalize_profile_doc(doc)
    digest = _canonical_sha({"tokenizers": tokenizers, "model_tokenizers": model_tokenizers})
    return {
        "kind": PROFILE_KIND,
        "version": VERSION,
        "origin": {
            "declared": {
                "source_repository": None,
                "source_path": None,
                "upstream_commit": None,
                "calibrated_at_utc": calibrated,
                "license": None,
                "note": (
                    "Импортирован raw JSON в схеме baselines Guard Check; "
                    "источник, upstream-коммит и лицензия данных не заявлены и не проверены."
                ),
            },
            "verified": {
                "source_sha256": hashlib.sha256(raw).hexdigest(),
                "checksum_scope": "imported_file_content_only",
                "upstream_commit_verified": False,
                "origin_verified": False,
                "license_verified": False,
                "note": VERIFICATION_NOTE,
            },
        },
        "tokenizers": tokenizers,
        "model_tokenizers": model_tokenizers,
        "limitations": list(OFFLINE_LIMITATIONS),
        "digest": digest,
    }


def import_profile(source, output=None):
    profile = load_profile(source)
    if output is not None:
        _write_new_json(output, profile)
    return profile


# --- Дифференциальный анализ токенизации -----------------------------------

def extract_input_tokens(usage):
    """Безопасно извлекает входные токены; учитывает cache-поля Anthropic."""
    if not isinstance(usage, dict):
        return None
    value = usage.get("input_tokens")
    if value is None:
        value = usage.get("prompt_tokens")
    if type(value) is not int or value < 0 or value > MAX_TOKEN_COUNT:
        return None
    total = 0
    for key in ("cache_creation_input_tokens", "cache_read_input_tokens"):
        extra = usage.get(key, 0)
        if extra is None:
            extra = 0
        if type(extra) is not int or extra < 0 or extra > MAX_TOKEN_COUNT:
            return None
        total += extra
    if value + total > MAX_TOKEN_COUNT:
        return None
    return value + total


def validate_measured_vector(measured):
    if not isinstance(measured, dict) or not 1 <= len(measured) <= len(TOKENIZER_PROBES):
        raise ValueError("Недопустимый набор измеренных проб токенизатора")
    clean = {}
    for probe, value in measured.items():
        if probe not in TOKENIZER_PROBES:
            raise ValueError("Неизвестная проба токенизатора")
        clean[probe] = _finite(value, positive=True, high=MAX_TOKEN_DELTA)
    return clean


def build_tokenizer_vector(base_input_tokens, probes, k=10):
    """Вычисляет дельты (tokens(base + K*probe) - tokens(base)) / K."""
    base = _integer(base_input_tokens, low=1, high=MAX_TOKEN_COUNT)
    repeats = _integer(k, low=1, high=1000)
    if not isinstance(probes, dict) or not 1 <= len(probes) <= len(TOKENIZER_PROBES):
        raise ValueError("Недопустимый набор измерений токенизатора")
    vector = {}
    for probe, value in probes.items():
        if probe not in TOKENIZER_PROBES:
            raise ValueError("Неизвестная проба токенизатора")
        total = _integer(value, low=1, high=MAX_TOKEN_COUNT)
        delta = round((total - base) / float(repeats), 2)
        if delta <= 0:
            raise ValueError("Дельта токенов должна быть положительной")
        if not math.isfinite(delta) or delta > MAX_TOKEN_DELTA:
            raise ValueError("Дельта токенов вне допустимого диапазона")
        vector[probe] = delta
    return vector


def _score_tokenizer_candidate(tok_name, ref_vec, measured):
    """Оценивает одного кандидата; возвращает (строка, набор учтённых проб)."""
    common = [key for key in measured if key in ref_vec and not key.startswith("_")]
    if len(common) < MIN_TOKENIZER_PROBES:
        return None
    per_probe = [
        (abs(measured[key] - ref_vec[key]) / max(ref_vec[key], 1.0),
         abs(measured[key] - ref_vec[key]),
         key)
        for key in common
    ]
    dropped = []
    if len(per_probe) >= 12:
        ordered = sorted(per_probe, key=lambda item: item[0])
        worst_rel, worst_abs, worst_key = ordered[-1]
        if worst_rel >= 1.5 and worst_abs >= 25.0:
            per_probe = [item for item in per_probe if item[2] != worst_key]
            dropped.append(worst_key)
    used = tuple(sorted(item[2] for item in per_probe))
    l1 = sum(item[1] for item in per_probe) / len(per_probe)
    rel = sum(item[0] for item in per_probe) / len(per_probe)
    similarity = max(0.0, round(1.0 - min(1.0, rel * SIMILARITY_SCALE), 4))
    excluded = sorted(key for key in measured if key not in used)
    row = {
        "tokenizer": tok_name,
        "mean_l1": round(l1, 2),
        "mean_rel_err": round(rel, 4),
        "similarity": similarity,
        "similarity_kind": "heuristic_distance_score_not_probability",
        "probes_compared": len(used),
        "probes_used": list(used),
        "excluded_probes": excluded,
        "spike_dropped": dropped or None,
        "coverage_measured": round(len(used) / len(measured), 4),
        "coverage_upstream": round(len(used) / len(TOKENIZER_PROBES), 4),
    }
    return row, used


def _tokenizer_groups(measured, references):
    """Группирует кандидатов по фактическому набору сравнимых проб."""
    groups = {}
    for tok_name, ref_vec in references.items():
        scored = _score_tokenizer_candidate(tok_name, ref_vec, measured)
        if scored is None:
            continue
        row, used = scored
        groups.setdefault(used, []).append(row)
    built = []
    for probes, rows in groups.items():
        rows.sort(key=lambda item: (item["mean_rel_err"], item["mean_l1"],
                                    item["tokenizer"]))
        built.append({"probes": probes, "rows": rows})
    built.sort(key=lambda group: (-len(group["probes"]), group["probes"]))
    return built


def _ambiguity_info(rows):
    if len(rows) < 2:
        single = len(rows) == 1
        return {
            "ambiguous": None,
            "ambiguity_status": ("not_assessable_single_candidate" if single else "not_assessed"),
            "top_two_gap_rel_err": None,
            "top_two_gap_l1": None,
            "top_two": None,
            "ambiguity_reason": (
                "В сопоставимой группе только один кандидат: неоднозначность не оценивается, "
                "и единственный кандидат не доказывает соответствие."
                if single else None
            ),
        }
    first, second = rows[0], rows[1]
    gap_rel = round(second["mean_rel_err"] - first["mean_rel_err"], 4)
    gap_l1 = round(second["mean_l1"] - first["mean_l1"], 2)
    ambiguous = gap_rel <= AMBIGUITY_REL_ERR_MARGIN
    return {
        "ambiguous": ambiguous,
        "ambiguity_status": "ambiguous" if ambiguous else "distinct",
        "top_two_gap_rel_err": gap_rel,
        "top_two_gap_l1": gap_l1,
        "top_two": {
            "tokenizer": second["tokenizer"],
            "mean_rel_err": second["mean_rel_err"],
            "mean_l1": second["mean_l1"],
            "similarity": second["similarity"],
        },
        "ambiguity_reason": (
            f"Разрыв mean_rel_err между первым и вторым кандидатом "
            f"{gap_rel} не превышает диагностический некалиброванный порог "
            f"{AMBIGUITY_REL_ERR_MARGIN}; это маркер неоднозначности, а не доказательство подлинности"
            if ambiguous else None
        ),
    }


def _public_group(group, measured):
    rows = group["rows"]
    probes = list(group["probes"])
    ambiguity = _ambiguity_info(rows)
    used = set(probes)
    return {
        "probes_used": probes,
        "probes_compared": len(probes),
        "coverage_measured": round(len(probes) / len(measured), 4),
        "coverage_upstream": round(len(probes) / len(TOKENIZER_PROBES), 4),
        "full_coverage_measured": len(probes) == len(measured),
        "excluded_measured_probes": sorted(key for key in measured if key not in used),
        "candidates_total": len(rows),
        "single_candidate": len(rows) == 1,
        "best": dict(rows[0]),
        "ranking": [dict(row) for row in rows[:10]],
        **ambiguity,
    }


def _primary_group(groups):
    """Возвращает единственную наибольшую группу; при равенстве размера — None."""
    if not groups:
        return None
    top_size = len(groups[0]["probes"])
    tied = [group for group in groups if len(group["probes"]) == top_size]
    if len(tied) != 1:
        return None
    return groups[0]


def match_tokenizer_vector(measured, baselines_tok):
    """Ранжирование эталонов только внутри сопоставимой группы проб.

    Формула similarity перенесена из Guard Check (MIT), но сравнение
    ограничено кандидатами с одинаковым фактическим набором проб.
    При нескольких несопоставимых группах одинакового максимального размера
    произвольный победитель не выбирается, возвращается пустой список.
    """
    measured = validate_measured_vector(measured)
    references = _validate_tokenizers(baselines_tok)
    groups = _tokenizer_groups(measured, references)
    primary = _primary_group(groups)
    if primary is None:
        return []
    return [dict(row) for row in primary["rows"]]


def _expected_evidence(expected, references, primary_rows=None):
    expected = expected if isinstance(expected, str) else None
    if expected is None:
        return {
            "expected_tokenizer": None,
            "expected_tokenizer_status": None,
            "expected_rank": None,
            "expected_metrics": None,
            "expected": None,
        }
    if primary_rows is not None:
        found = next(
            ((index + 1, row) for index, row in enumerate(primary_rows)
             if row["tokenizer"] == expected), None)
        if found is not None:
            rank, row = found
            metrics = dict(row)
            return {
                "expected_tokenizer": expected,
                "expected_tokenizer_status": "present_in_comparable_group",
                "expected_rank": rank,
                "expected_metrics": metrics,
                "expected": metrics,
            }
        status = ("present_in_profile_not_in_comparable_group"
                  if expected in references else "not_in_profile")
        return {
            "expected_tokenizer": expected,
            "expected_tokenizer_status": status,
            "expected_rank": None,
            "expected_metrics": None,
            "expected": None,
        }
    status = ("present_in_profile_not_ranked"
              if expected in references else "not_in_profile")
    return {
        "expected_tokenizer": expected,
        "expected_tokenizer_status": status,
        "expected_rank": None,
        "expected_metrics": None,
        "expected": None,
    }


def analyze_tokenizer(measured, profile, expected_tokenizer=None):
    measured = validate_measured_vector(measured)
    if profile is None:
        return {
            "version": VERSION,
            "status": "insufficient",
            "evidence_status": "insufficient",
            "evidence_sufficient": False,
            "calibrated": False,
            "ranking_possible": False,
            "reason": "Не передан проверенный профиль эталонов токенизатора",
            "insufficient_reasons": ["Не передан проверенный профиль эталонов токенизатора"],
            "probes_measured": len(measured),
        }
    tokenizers = profile.get("tokenizers") if isinstance(profile, dict) else None
    references = _validate_tokenizers(tokenizers)
    groups = _tokenizer_groups(measured, references)
    unmeasured = sorted(set(TOKENIZER_PROBES) - set(measured))
    notes = [
        "similarity — эвристическая оценка близости (0..1), не вероятность подлинности модели и не вероятность совпадения.",
        "Сравнение выполняется только внутри группы с одинаковым набором проб; кандидаты с другой полнотой вынесены в отдельные группы сравнимости.",
        "Ранжирование, полное покрытие и большой разрыв между кандидатами сами по себе не доказывают хорошее абсолютное совпадение или идентичность токенизатора.",
        "Совпадение токенизатора не доказывает модель.",
        "Пороги соответствия не калиброваны: до калибровки достаточность доказательств не подтверждается (evidence_sufficient=false).",
        "Порог 0.08/0.16 и правило конфликта вендоров Guard Check в Stinger не применяются как вердикт.",
    ]
    calibration = {
        "calibrated": False,
        "note": CALIBRATION_NOTE,
    }
    if not groups:
        reason = "Меньше четырёх общих проб с эталонами профиля"
        return {
            "version": VERSION,
            "status": "insufficient",
            "evidence_status": "insufficient",
            "evidence_sufficient": False,
            "calibrated": False,
            "ranking_possible": False,
            "reason": reason,
            "insufficient_reasons": [reason],
            "method": "differential_usage",
            "diagnostic_only": True,
            "calibration": calibration,
            "probes_measured": len(measured),
            "unmeasured_probes": unmeasured,
            "coverage": {
                "measured_probes": len(measured),
                "upstream_probes": len(TOKENIZER_PROBES),
                "compared_probes": 0,
                "coverage_measured": 0.0,
                "coverage_upstream": 0.0,
                "excluded_measured_probes": sorted(measured),
                "unmeasured_probes": unmeasured,
            },
            "comparability_groups": [],
            "candidates_total": len(references),
            "comparable_candidates": 0,
            "primary_group_selected": False,
            "single_comparable_candidate": False,
            "ambiguous": None,
            "ambiguity_status": "not_assessed",
            "absolute_fit": None,
            "measured": measured,
            "notes": notes,
            **_expected_evidence(expected_tokenizer, references),
        }
    public_groups = [_public_group(group, measured) for group in groups]
    max_size = len(groups[0]["probes"])
    tied_top = [group for group in groups if len(group["probes"]) == max_size]
    primary = _primary_group(groups)
    base_common = {
        "version": VERSION,
        "method": "differential_usage",
        "diagnostic_only": True,
        "calibration": calibration,
        "probes_measured": len(measured),
        "unmeasured_probes": unmeasured,
        "comparability_groups": public_groups,
        "candidates_total": len(references),
        "measured": measured,
    }
    if primary is None:
        reason = (
            f"Несколько несопоставимых групп одинакового максимального размера ({max_size}); "
            "произвольный победитель между ними не выбирается"
        )
        return {
            **base_common,
            "status": "insufficient",
            "evidence_status": "insufficient",
            "evidence_sufficient": False,
            "ranking_possible": False,
            "reason": reason,
            "insufficient_reasons": [reason],
            "coverage": {
                "measured_probes": len(measured),
                "upstream_probes": len(TOKENIZER_PROBES),
                "compared_probes": None,
                "coverage_measured": None,
                "coverage_upstream": None,
                "excluded_measured_probes": None,
                "unmeasured_probes": unmeasured,
                "top_group_probes": max_size,
                "tied_top_groups": len(tied_top),
            },
            "comparable_candidates": 0,
            "primary_group_selected": False,
            "single_comparable_candidate": False,
            "ambiguous": None,
            "ambiguity_status": "not_comparable_groups",
            "absolute_fit": None,
            "notes": notes + [
                "Группы одинакового размера несопоставимы друг с другом; ожидаемый кандидат не выбирается победителем произвольно.",
            ],
            **_expected_evidence(expected_tokenizer, references),
        }
    primary_rows = primary["rows"]
    probes = list(primary["probes"])
    coverage_measured = round(len(probes) / len(measured), 4)
    coverage_upstream = round(len(probes) / len(TOKENIZER_PROBES), 4)
    full_measured = len(probes) == len(measured)
    coverage = {
        "measured_probes": len(measured),
        "upstream_probes": len(TOKENIZER_PROBES),
        "compared_probes": len(probes),
        "coverage_measured": coverage_measured,
        "coverage_upstream": coverage_upstream,
        "excluded_measured_probes": sorted(key for key in measured if key not in probes),
        "unmeasured_probes": unmeasured,
    }
    base = {
        **base_common,
        "coverage": coverage,
        "comparable_candidates": len(primary_rows),
        "primary_group_selected": True,
        "single_comparable_candidate": len(primary_rows) == 1,
        "absolute_fit": {
            "calibrated": False,
            "verdict": None,
            "best_mean_rel_err": primary_rows[0]["mean_rel_err"],
            "best_mean_l1": primary_rows[0]["mean_l1"],
            "best_similarity": primary_rows[0]["similarity"],
            "interpretation": (
                "Абсолютная близость приведена как метрики без калиброванного порога; "
                "она не подтверждает хорошее совпадение или идентичность."
            ),
        },
    }
    if not full_measured:
        reason = (
            "Нет сопоставимой группы эталонов, покрывающей все измеренные пробы "
            f"({len(probes)} из {len(measured)}); ранжирование по несопоставимым наборам не выполняется"
        )
        return {
            **base,
            "status": "insufficient",
            "evidence_status": "insufficient",
            "evidence_sufficient": False,
            "ranking_possible": False,
            "reason": reason,
            "insufficient_reasons": [reason],
            "excluded_probes": coverage["excluded_measured_probes"],
            "ambiguous": None,
            "ambiguity_status": "not_assessed",
            "notes": notes,
            "expected_tokenizer_status": (
                None if not isinstance(expected_tokenizer, str) else
                "present_in_profile_not_ranked" if expected_tokenizer in references else
                "not_in_profile"
            ),
            "expected_tokenizer": (expected_tokenizer
                                    if isinstance(expected_tokenizer, str) else None),
            "expected_rank": None,
            "expected_metrics": None,
            "expected": None,
        }
    ambiguity = _ambiguity_info(primary_rows)
    if ambiguity["ambiguous"] is True:
        evidence_status = "ambiguous"
    elif coverage_upstream < 1.0:
        evidence_status = "limited"
    else:
        evidence_status = "uncalibrated"
    evidence_gaps = [CALIBRATION_NOTE]
    if len(primary_rows) == 1:
        evidence_gaps.append(
            "В сопоставимой группе только один кандидат; отсутствие альтернативы не доказывает соответствие."
        )
    if ambiguity["ambiguous"] is True:
        evidence_gaps.append(
            "Совпадение неоднозначно: разрыв между первым и вторым кандидатом мал; не выбирайте кандидата как единственный."
        )
    if coverage_upstream < 1.0:
        evidence_gaps.append(
            f"Покрытие эталонных проб неполное: сравнено {len(probes)} из {len(TOKENIZER_PROBES)} "
            "проб Guard Check; доказательства ограничены."
        )
    for gap in evidence_gaps:
        if gap not in notes:
            notes.append(gap)
    expected_evidence = _expected_evidence(expected_tokenizer, references, primary_rows)
    if expected_evidence["expected_tokenizer_status"] == "present_in_profile_not_in_comparable_group":
        notes.append(
            "Ожидаемый токенизатор есть в профиле, но отсутствует в выбранной сопоставимой группе; его позиция не определена."
        )
    return {
        **base,
        "status": "ok",
        "evidence_status": evidence_status,
        "evidence_sufficient": False,
        "calibrated": False,
        "ranking_possible": True,
        "insufficient_reasons": [],
        "evidence_gaps": evidence_gaps,
        "best": dict(primary_rows[0]),
        "ranking": [dict(row) for row in primary_rows[:10]],
        "excluded_probes": coverage["excluded_measured_probes"],
        **ambiguity,
        **expected_evidence,
        "notes": notes,
    }


# --- Согласованность usage stream / non-stream -----------------------------

def usage_parity(non_stream_input, stream_input):
    for value in (non_stream_input, stream_input):
        if value is not None:
            _integer(value, low=0, high=MAX_TOKEN_COUNT)
    base = {
        "version": VERSION,
        "non_stream_input": non_stream_input,
        "stream_input": stream_input,
        "abs_diff": None,
        "diff_ratio": None,
        "within_upstream_tolerance": None,
        "heuristic": {
            "diff_ratio_max": PARITY_DIFF_RATIO_MAX,
            "abs_diff_max": PARITY_ABS_DIFF_MAX,
            "source": "Guard Check layer2 (эвристика, не вывод о подмене)",
        },
    }
    if None in (non_stream_input, stream_input) or non_stream_input <= 0 or stream_input <= 0:
        return {**base, "status": "insufficient",
                "reason": "Нужны положительные счётчики входа для обоих режимов"}
    abs_diff = abs(non_stream_input - stream_input)
    raw_ratio = abs_diff / max(non_stream_input, stream_input)
    within = raw_ratio <= PARITY_DIFF_RATIO_MAX or abs_diff <= PARITY_ABS_DIFF_MAX
    return {
        **base,
        "status": "consistent" if within else "discrepant",
        "abs_diff": abs_diff,
        "diff_ratio": round(raw_ratio, 4),
        "within_upstream_tolerance": within,
        "diagnostic_only": True,
        "notes": [
            "Проверяется только согласованность заявленных счётчиков; это не доказательство подмены и не аудит биллинга.",
        ],
    }


# --- Потоковая телеметрия SSE ----------------------------------------------

_STREAM_KEYS = {"version", "chunks_ms", "text_chars", "ttft_ms", "latency_ms",
                "output_tokens", "thoughts_tokens", "reasoning_chunks",
                "truncated", "source"}


def validate_stream_record(record):
    if not isinstance(record, dict):
        raise ValueError("Потоковая телеметрия должна быть объектом")
    if set(record) - _STREAM_KEYS:
        raise ValueError("Неизвестные поля потоковой телеметрии")
    if "version" in record and not _version_matches(record["version"]):
        raise ValueError("Несовместимая версия потоковой телеметрии")
    chunks = record.get("chunks_ms")
    if not isinstance(chunks, list) or len(chunks) > MAX_STREAM_CHUNKS:
        raise ValueError("Недопустимый список меток времени потока")
    stamps = []
    previous = -1.0
    for item in chunks:
        value = _finite(item, low=0.0, high=MAX_TIME_MS)
        if value < previous:
            raise ValueError("Метки времени потока должны быть неубывающими")
        stamps.append(value)
        previous = value
    text_chars = _integer(record.get("text_chars"), low=0, high=MAX_TEXT_CHARS)
    result = {
        "version": VERSION,
        "chunks_ms": stamps,
        "text_chars": text_chars,
        "ttft_ms": None,
        "latency_ms": None,
        "output_tokens": None,
        "thoughts_tokens": None,
        "reasoning_chunks": None,
        "truncated": False,
    }
    for key in ("ttft_ms", "latency_ms"):
        if record.get(key) is not None:
            result[key] = _finite(record[key], low=0.0, high=MAX_TIME_MS)
    if record.get("output_tokens") is not None:
        result["output_tokens"] = _integer(record["output_tokens"], low=0, high=MAX_TOKEN_COUNT)
    if record.get("thoughts_tokens") is not None:
        result["thoughts_tokens"] = _integer(record["thoughts_tokens"], low=0, high=MAX_TOKEN_COUNT)
    if record.get("reasoning_chunks") is not None:
        result["reasoning_chunks"] = _integer(record["reasoning_chunks"], low=0, high=MAX_STREAM_CHUNKS)
    if "truncated" in record:
        if type(record["truncated"]) is not bool:
            raise ValueError("Поле truncated должно быть логическим")
        result["truncated"] = record["truncated"]
    if "source" in record:
        if not isinstance(record["source"], str) or len(record["source"]) > 100:
            raise ValueError("Недопустимый источник потоковой телеметрии")
        result["source"] = record["source"]
    stamps = result["chunks_ms"]
    if stamps and stamps[0] != 0.0:
        raise ValueError("Первая относительная метка времени текстового чанка должна быть 0")
    if text_chars == 0 and stamps:
        raise ValueError("Метки времени текстовых чанков заданы при нулевой длине текста")
    if text_chars > 0 and not stamps:
        raise ValueError("Для непустого текста отсутствуют метки времени чанков")
    if text_chars > 0 and len(stamps) > text_chars:
        raise ValueError("Число текстовых чанков превышает число символов текста")
    ttft = result["ttft_ms"]
    latency = result["latency_ms"]
    if ttft is not None and latency is not None and ttft > latency + STREAM_TIME_TOLERANCE_MS:
        raise ValueError("TTFT превышает общую задержку потока")
    if latency is not None and stamps and stamps[-1] > latency + STREAM_TIME_TOLERANCE_MS:
        raise ValueError("Относительная длительность потока превышает общую задержку")
    if (latency is not None and ttft is not None and stamps
            and ttft + stamps[-1] > latency + STREAM_TIME_TOLERANCE_MS):
        raise ValueError("TTFT и относительные метки времени не согласованы с общей задержкой")
    return result


def _stream_rate(tokens, duration_ms):
    """Скорость по реальной длительности; при нулевой/недостаточной длительности — null."""
    if tokens is None or duration_ms is None or duration_ms <= 0:
        return None
    return round(tokens / (duration_ms / 1000.0), 1)


def _median(values):
    ordered = sorted(values)
    size = len(ordered)
    middle = size // 2
    if size % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def _p95_nearest_rank(values):
    ordered = sorted(values)
    rank = math.ceil(0.95 * len(ordered))
    index = max(0, min(len(ordered) - 1, rank - 1))
    return ordered[index]


def _stream_insufficient(rec, reason, ts):
    reason_ts = rec["reasoning_chunks"]
    truncated = rec["truncated"]
    text_chunks = None if truncated else len(ts)
    total_chunks = None if (truncated or reason_ts is None) else len(ts) + reason_ts
    return {
        "version": VERSION,
        "status": "insufficient",
        "diagnostic_only": True,
        "reason": reason,
        "truncated": truncated,
        "ttft_ms": rec["ttft_ms"],
        "total_ms": rec["latency_ms"],
        "tokens_per_sec": None,
        "tokens_per_sec_source": None,
        "tokens_per_sec_approximate": True,
        "end_to_end_visible_tokens_per_sec": None,
        "end_to_end_visible_tokens_per_sec_source": None,
        "end_to_end_visible_interval": None,
        "chunk_count": text_chunks,
        "chunks_saved_count": len(ts),
        "median_gap_ms": None,
        "p95_gap_ms": None,
        "p95_method": P95_METHOD,
        "median_method": MEDIAN_METHOD,
        "burstiness": None,
        "buffered_suspected": None,
        "buffered_reason": None,
        "stream_span_ms": None,
        "stream_span_source": None,
        "stream_span_reliable": None,
        "text_chars": rec["text_chars"],
        "text_chunks_count": text_chunks,
        "reasoning_chunks_count": reason_ts,
        "total_chunks_count": total_chunks,
        "estimated_visible_tokens": (max(1, round(rec["text_chars"] / 4.0))
                                     if rec["text_chars"] else 0),
        "output_tokens_reported": rec["output_tokens"],
        "reported_reasoning_tokens": rec["thoughts_tokens"],
        "reported_api_tokens_per_sec": None,
        "reported_api_tokens_per_sec_source": None,
        "reported_output_exceeds_visible_estimate": None,
        "reported_output_vs_visible_estimate_ratio": None,
        "reported_output_exceeds_visible_estimate_note": (
            "Сравнение не выполнялось из-за недостаточных или обрезанных данных."
        ),
        "throughput": {
            "visible_text": {"tokens": None, "tokens_source": "estimated_visible_text_chars_div_4",
                             "tokens_per_sec": None, "approximate": True,
                             "is_generation_rate": True, "interval": None},
            "visible_text_end_to_end": {
                "tokens": None, "tokens_per_sec": None,
                "source": "estimated_visible_text_over_total_latency_end_to_end",
                "approximate": True, "is_generation_rate": False, "interval": None,
            },
            "reported_api": {"tokens": rec["output_tokens"],
                             "tokens_source": "api_output_tokens",
                             "tokens_per_sec": None, "approximate": True,
                             "is_generation_rate": False,
                             "includes_possible_reasoning": True, "interval": None},
            "reasoning": {"tokens": rec["thoughts_tokens"],
                          "tokens_source": "api_thoughts_tokens",
                          "chunks": reason_ts, "tokens_per_sec": None, "interval": None,
                          "source": "api_thoughts_tokens"},
        },
        "notes": [
            "Метрики не рассчитывались из-за недостаточных или обрезанных данных; отсутствующие значения равны null, а не нулю.",
            "Число сохранённых меток времени не выдаётся за полное число чанков при truncated=true.",
        ],
    }


def analyze_stream(record):
    rec = validate_stream_record(record)
    ts = rec["chunks_ms"]
    reason_ts = rec["reasoning_chunks"]
    if rec["truncated"]:
        return _stream_insufficient(
            rec, "Список меток времени обрезан; метрики не рассчитывались", ts)
    if not ts or rec["text_chars"] == 0:
        reason = ("Потоковый ответ не содержал видимого текста"
                  + (f" ({reason_ts} чанков размышлений)" if reason_ts else ""))
        return _stream_insufficient(rec, reason, ts)
    gaps = [round(ts[index] - ts[index - 1], 2) for index in range(1, len(ts))]
    if gaps:
        med_gap = round(_median(gaps), 2)
        p95_gap = round(_p95_nearest_rank(gaps), 2)
        burstiness = round(p95_gap / med_gap, 2) if med_gap > 0 else None
    else:
        med_gap = None
        p95_gap = None
        burstiness = None

    est_text_tok = max(1, round(rec["text_chars"] / 4.0)) if rec["text_chars"] else 0
    raw_out_tok = rec["output_tokens"]
    thoughts_tok = rec["thoughts_tokens"]
    if reason_ts is None:
        total_chunks = None
    else:
        total_chunks = len(ts) + reason_ts

    if len(ts) >= 2:
        stream_span_ms = round(ts[-1] - ts[0], 3)
        span_source = "text_chunks_span"
        span_reliable = stream_span_ms > 0
    else:
        # Для одного чанка нет межчанкового интервала: общую задержку нельзя
        # выдавать за скорость генерации видимого текста.
        stream_span_ms = None
        span_source = None
        span_reliable = None

    visible_rate = (_stream_rate(est_text_tok, stream_span_ms)
                    if span_reliable else None)
    if stream_span_ms is not None:
        visible_interval = {
            "start_ms": 0.0,
            "end_ms": round(ts[-1], 3),
            "duration_ms": round(stream_span_ms, 3),
            "source": span_source,
            "reliable": bool(span_reliable),
        }
    else:
        visible_interval = None

    latency = rec["latency_ms"]
    api_rate = _stream_rate(raw_out_tok, latency)
    if latency is not None and latency > 0:
        api_interval = {
            "start_ms": 0.0,
            "end_ms": round(latency, 3),
            "duration_ms": round(latency, 3),
            "source": "total_request_latency",
            "reliable": True,
        }
        end_to_end_interval = dict(api_interval)
    else:
        api_interval = None
        end_to_end_interval = None
    e2e_visible_rate = _stream_rate(est_text_tok, latency) if est_text_tok > 0 else None

    if raw_out_tok is None or est_text_tok <= 0:
        hidden_excess = None
        hidden_ratio = None
        hidden_note = (
            "output_tokens отсутствует или видимый текст пуст; сравнение невозможно."
        )
    else:
        hidden_ratio = round(raw_out_tok / est_text_tok, 3)
        hidden_excess = raw_out_tok > est_text_tok * 1.8
        hidden_note = (
            "Превышение приблизительной оценки видимых токенов (символы / 4) не доказывает "
            "скрытый reasoning: причины включают токенизацию, форматирование, служебные поля и кэш."
        )

    reasoning_note = (
        "reasoning_chunks и thoughts_tokens не указаны: значения неизвестны, а не измеренный ноль."
        if reason_ts is None and thoughts_tok is None
        else "Отдельные метки времени reasoning-чанков не переданы; скорость reasoning не оценивается."
    )

    if rec["text_chars"] < STREAM_BUFFER_MIN_CHARS:
        buffered = False
        buffered_reason = (
            f"Текст ({rec['text_chars']} симв.) короче порога эвристики "
            f"{STREAM_BUFFER_MIN_CHARS:g}; признак не применим"
        )
    elif len(ts) <= STREAM_BUFFER_MAX_CHUNKS:
        buffered = True
        buffered_reason = f"всего {len(ts)} чанков на {rec['text_chars']} симв."
    elif rec["ttft_ms"] is None or stream_span_ms is None:
        buffered = None
        buffered_reason = (
            "Недостаточно данных для эвристики буферизации: отсутствует TTFT или интервал текстовых чанков."
        )
    else:
        buffered = (rec["ttft_ms"] > STREAM_BUFFER_TTFT_MS
                    and stream_span_ms < STREAM_BUFFER_SPAN_MS)
        buffered_reason = (
            f"TTFT {rec['ttft_ms']:.0f} мс, затем все {len(ts)} чанков "
            f"выданы за {stream_span_ms:.1f} мс"
        ) if buffered else None

    step = max(1, len(ts) // 60)
    series = [round(item, 1) for item in ts[::step]]
    return {
        "version": VERSION,
        "status": "ok",
        "diagnostic_only": True,
        "truncated": False,
        "ttft_ms": rec["ttft_ms"],
        "total_ms": rec["latency_ms"],
        "tokens_per_sec": visible_rate,
        "tokens_per_sec_source": "estimated_visible_text_chars_div_4" if visible_rate is not None else None,
        "tokens_per_sec_approximate": True,
        "end_to_end_visible_tokens_per_sec": e2e_visible_rate,
        "end_to_end_visible_tokens_per_sec_source": (
            "estimated_visible_text_over_total_latency_end_to_end"
            if e2e_visible_rate is not None else None),
        "end_to_end_visible_interval": end_to_end_interval,
        "reported_api_tokens_per_sec": api_rate,
        "reported_api_tokens_per_sec_source": (
            "api_output_tokens_over_total_latency" if api_rate is not None else None),
        "chunk_count": len(ts),
        "chunks_saved_count": len(ts),
        "median_gap_ms": med_gap,
        "p95_gap_ms": p95_gap,
        "p95_method": P95_METHOD,
        "median_method": MEDIAN_METHOD,
        "burstiness": burstiness,
        "buffered_suspected": buffered,
        "buffered_reason": buffered_reason,
        "stream_span_ms": round(stream_span_ms, 3) if stream_span_ms is not None else None,
        "stream_span_source": span_source,
        "stream_span_reliable": span_reliable,
        "text_chars": rec["text_chars"],
        "text_chunks_count": len(ts),
        "reasoning_chunks_count": reason_ts,
        "total_chunks_count": total_chunks,
        "chunk_series_ms": series,
        "estimated_visible_tokens": est_text_tok,
        "output_tokens_reported": raw_out_tok,
        "reported_reasoning_tokens": thoughts_tok,
        "reported_output_exceeds_visible_estimate": hidden_excess,
        "reported_output_vs_visible_estimate_ratio": hidden_ratio,
        "reported_output_exceeds_visible_estimate_note": hidden_note,
        "throughput": {
            "visible_text": {
                "tokens": est_text_tok,
                "tokens_source": "estimated_visible_text_chars_div_4",
                "tokens_per_sec": visible_rate,
                "approximate": True,
                "is_generation_rate": True,
                "interval": visible_interval,
            },
            "visible_text_end_to_end": {
                "tokens": est_text_tok,
                "tokens_per_sec": e2e_visible_rate,
                "source": "estimated_visible_text_over_total_latency_end_to_end",
                "approximate": True,
                "is_generation_rate": False,
                "interval": end_to_end_interval,
            },
            "reported_api": {
                "tokens": raw_out_tok,
                "tokens_source": "api_output_tokens",
                "tokens_per_sec": api_rate,
                "approximate": True,
                "is_generation_rate": False,
                "includes_possible_reasoning": True,
                "interval": api_interval,
            },
            "reasoning": {
                "tokens": thoughts_tok,
                "tokens_source": "api_thoughts_tokens",
                "chunks": reason_ts,
                "tokens_per_sec": None,
                "interval": None,
                "reason": reasoning_note,
            },
        },
        "notes": [
            "Метрики потока диагностические: буферизация не доказывает подмену, скорость не измеряет качество.",
            "Скорость по видимому тексту приблизительна (оценка символов / 4) и не является точной скоростью генерации; реальный интервал измерения и приблизительная оценка токенов разделены.",
            "Медиана интервалов — стандартная (для чётного числа — среднее двух средних); p95 — метод nearest-rank; при нулевой медиане burstiness не рассчитывается.",
            "При нулевой длительности интервала скорость генерации равна null; для одного чанка скорость по общей задержке не считается скоростью генерации видимого текста и вынесена в отдельную end-to-end метрику.",
            "API output_tokens и reasoning tokens не суммируются: API output_tokens может уже включать reasoning; отдельной скорости reasoning нет из-за отсутствия меток времени reasoning.",
            "Превышение приблизительной оценки видимых токенов не доказывает скрытый reasoning; отсутствующие reasoning_chunks/thoughts_tokens равны null, а не нулю.",
            "buffered_suspected равно null, если данных для эвристики недостаточно; false допустимо только при возможности её оценить.",
        ],
    }


# --- Офлайн-измерения и анализ ---------------------------------------------

_MEASUREMENT_KEYS = {"version", "kind", "protocol", "tokenizer", "usage_parity", "stream", "note"}


def validate_measurements(doc):
    if not isinstance(doc, dict) or set(doc) - _MEASUREMENT_KEYS:
        raise ValueError("Несовместимая схема офлайн-измерений")
    if not _version_matches(doc.get("version")) or doc.get("kind") != MEASUREMENTS_KIND:
        raise ValueError("Несовместимая версия или тип офлайн-измерений")
    result = {"version": VERSION, "kind": MEASUREMENTS_KIND}
    if "protocol" in doc:
        if not isinstance(doc["protocol"], str) or not _PROTOCOL_RE.fullmatch(doc["protocol"]):
            raise ValueError("Недопустимое имя протокола в измерениях")
        result["protocol"] = doc["protocol"]
    if "note" in doc:
        if not isinstance(doc["note"], str) or len(doc["note"]) > 1000:
            raise ValueError("Недопустимое примечание к измерениям")
        result["note"] = doc["note"]
    sections = 0
    if "tokenizer" in doc:
        section = doc["tokenizer"]
        if not isinstance(section, dict):
            raise ValueError("Раздел tokenizer должен быть объектом")
        if set(section) == {"base_input_tokens", "k", "probes"}:
            vector = build_tokenizer_vector(section["base_input_tokens"], section["probes"],
                                            section.get("k", 10))
        elif set(section) == {"deltas"}:
            vector = validate_measured_vector(section["deltas"])
        else:
            raise ValueError("Несовместимая схема раздела tokenizer")
        result["tokenizer"] = {"deltas": vector}
        sections += 1
    if "usage_parity" in doc:
        section = doc["usage_parity"]
        allowed = {"non_stream_input", "stream_input", "label"}
        if not isinstance(section, dict) or set(section) - allowed or not (
                "non_stream_input" in section and "stream_input" in section):
            raise ValueError("Несовместимая схема раздела usage_parity")
        clean = {
            "non_stream_input": section["non_stream_input"],
            "stream_input": section["stream_input"],
        }
        for key in ("non_stream_input", "stream_input"):
            value = clean[key]
            if value is not None:
                _integer(value, low=0, high=MAX_TOKEN_COUNT)
        if "label" in section:
            if not isinstance(section["label"], str) or len(section["label"]) > 100:
                raise ValueError("Недопустимая метка проверки usage")
            clean["label"] = section["label"]
        result["usage_parity"] = clean
        sections += 1
    if "stream" in doc:
        result["stream"] = validate_stream_record(doc["stream"])
        sections += 1
    if sections == 0:
        raise ValueError("Измерения не содержат ни одного раздела")
    return result


def load_measurements(path):
    doc, _ = _read_json(path, MAX_MEASUREMENTS_BYTES, "Измерения")
    return validate_measurements(doc)


def analyze_measurements(measurements, profile=None, expected_tokenizer=None):
    normalized = validate_measurements(measurements)
    sections = {}
    if "tokenizer" in normalized:
        sections["tokenizer"] = analyze_tokenizer(
            normalized["tokenizer"]["deltas"], profile, expected_tokenizer)
    if "usage_parity" in normalized:
        section = normalized["usage_parity"]
        parity = usage_parity(section["non_stream_input"], section["stream_input"])
        if "label" in section:
            parity["label"] = section["label"]
        sections["usage_parity"] = parity
    if "stream" in normalized:
        sections["stream"] = analyze_stream(normalized["stream"])
    return {
        "version": VERSION,
        "kind": ANALYSIS_KIND,
        "attribution": attribution(),
        "limitations": list(OFFLINE_LIMITATIONS),
        "protocol": normalized.get("protocol"),
        "sections": sections,
    }


def _safe_scalar(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value if isinstance(value, int) or math.isfinite(value) else None
    return None


def analyze_document(doc, profile=None, measurements=None):
    """Добавляет версионируемый раздел к сохранённому отчёту Stinger."""
    if not isinstance(doc, dict) or not isinstance(doc.get("results"), dict):
        raise ValueError("Отчёт Stinger должен содержать объект results")
    apis = list(doc["results"])
    out = {
        "version": VERSION,
        "kind": ANALYSIS_KIND,
        "attribution": attribution(),
        "limitations": list(OFFLINE_LIMITATIONS),
        "results": {},
    }
    if profile is not None:
        if not isinstance(profile, dict) or profile.get("kind") != PROFILE_KIND:
            raise ValueError("Профиль Guard Check не был проверен загрузчиком")
        origin = profile["origin"]
        out["profile"] = {
            "digest": profile["digest"],
            "tokenizers": sorted(profile["tokenizers"]),
            "model_mappings": len(profile.get("model_tokenizers", {})),
            "origin": {
                "declared": dict(origin.get("declared", {})),
                "verified": dict(origin.get("verified", {})),
            },
            "origin_verification_note": VERIFICATION_NOTE,
        }
        if measurements is None:
            out["profile"]["note"] = (
                "Профиль загружен; для сравнения токенизатора передайте --guard-measurements "
                "с разделом tokenizer."
            )
    normalized = None
    target = None
    if measurements is not None:
        normalized = validate_measurements(measurements)
        protocol = normalized.get("protocol")
        if protocol is not None:
            if protocol in doc["results"]:
                target = protocol
            else:
                out["measurement_error"] = "Протокол измерений отсутствует в отчёте"
        elif len(apis) == 1:
            target = apis[0]
        else:
            out["measurement_error"] = (
                "Укажите protocol в измерениях: в отчёте несколько протоколов, "
                "смешивать их измерения нельзя"
            )
    for api in apis:
        group = doc["results"].get(api)
        rows = group.get("rows") if isinstance(group, dict) else None
        samples = []
        total = 0
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, dict) or "stream_telemetry" not in row:
                    continue
                total += 1
                if len(samples) >= MAX_REPORT_SAMPLES:
                    continue
                probe = row.get("probe") if isinstance(row.get("probe"), str) else None
                round_no = row.get("round") if type(row.get("round")) is int else None
                try:
                    analysis = analyze_stream(row["stream_telemetry"])
                except (ValueError, TypeError, OverflowError):
                    samples.append({
                        "probe": probe[:64] if probe else None,
                        "round": round_no,
                        "status": "invalid",
                        "reason": "Повреждённые данные потоковой телеметрии",
                    })
                    continue
                samples.append({
                    "probe": probe[:64] if probe else None,
                    "round": round_no,
                    "status": analysis["status"],
                    "analysis": analysis,
                })
        if total:
            ok = sum(sample["status"] == "ok" for sample in samples)
            complete = total <= MAX_REPORT_SAMPLES
            entry = {
                "stream_rows": {
                    "version": VERSION,
                    "status": "ok" if ok == total and complete else ("partial" if ok else "insufficient"),
                    "total_rows_with_telemetry": total,
                    "returned_samples": len(samples),
                    "samples": samples,
                }
            }
        else:
            entry = {
                "stream_rows": {
                    "version": VERSION,
                    "status": "insufficient",
                    "reason": "В сохранённых строках отчёта нет потоковой телеметрии; старые отчёты её не содержат.",
                }
            }
        if target == api and normalized is not None:
            expected = None
            if isinstance(profile, dict) and isinstance(doc.get("model"), str):
                expected = profile.get("model_tokenizers", {}).get(doc["model"].strip().casefold())
            entry["measurements"] = analyze_measurements(normalized, profile, expected)
        out["results"][api] = entry
    return out


# --- CLI -------------------------------------------------------------------

def _build_parser():
    parser = argparse.ArgumentParser(
        description="Локальный импорт профилей и офлайн-анализ Guard Check без сети.",
        allow_abbrev=False,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    imp = sub.add_parser("import-profile", help="Проверить и нормализовать совместимый профиль")
    imp.add_argument("source")
    imp.add_argument("--output", help="Новый путь для нормализованного профиля")

    ana = sub.add_parser("analyze", help="Офлайн-анализ записанных измерений")
    ana.add_argument("measurements")
    ana.add_argument("--profile", help="Проверенный профиль эталонов токенизатора")
    ana.add_argument("--model", help="Заявленная модель для выбора ожидаемого токенизатора")
    ana.add_argument("--output", help="Новый путь для JSON-результата")
    return parser


def main(argv=None):
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "import-profile":
            profile = import_profile(args.source, args.output)
            if args.output:
                print(args.output)
            else:
                print(json.dumps(profile, ensure_ascii=False, indent=2, allow_nan=False))
            return 0
        profile = load_profile(args.profile) if args.profile else None
        measurements = load_measurements(args.measurements)
        expected = None
        if args.model and profile:
            expected = profile.get("model_tokenizers", {}).get(args.model.strip().casefold())
        analysis = analyze_measurements(measurements, profile, expected)
        if args.output:
            _write_new_json(args.output, analysis)
            print(args.output)
        else:
            print(json.dumps(analysis, ensure_ascii=False, indent=2, allow_nan=False))
        return 0
    except ValueError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
