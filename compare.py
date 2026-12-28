"""Офлайн-сравнение сохранённых отчётов Stinger Model Verify.

Модуль читает существующие JSON-отчёты, не выполняет сетевых запросов,
не пересчитывает алгоритмы идентификации и не строит интегральный рейтинг.
Несопоставимые отчёты разделяются по явным записанным признакам; отсутствующие
данные отображаются как «—» и не заменяются нулями.
"""

import argparse
import json
import re
from datetime import datetime
from pathlib import Path

import report

UNKNOWN = report.UNKNOWN
OUTPUT = Path("reports") / "compare"
DASH = "—"

DEFAULT_LIMITS = (
    "Сравниваются только значения, записанные в исходных отчётах; новые запросы, пересчёт и калибровка не выполняются.",
    "Интегральный рейтинг не строится: идентификация модели, поддержка функций и скорость не складываются в одну оценку.",
    "Сигналы и совпадения не доказывают подлинность модели и не измеряют качество или интеллект ответов.",
    "Прочерк «—» означает отсутствие данных; пропуски не заменяются нулями и не усредняются.",
    "Порядок строк соответствует порядку переданных файлов и не является рейтингом.",
)


def display_path(path):
    """Безопасная метка файла без абсолютного локального пути."""
    if path is None:
        return DASH
    raw = str(path).strip()
    if not raw:
        return DASH
    parts = [part for part in re.split(r"[\\/]+", raw) if part]
    return parts[-1] if parts else DASH


KINDS = {
    "ready": ("Сравнение подготовлено", "neutral",
              "Отчёты сопоставимы по записанным условиям. Показатели приведены рядом; интегральный рейтинг не строится."),
    "limited": ("Сравнение ограничено", "warn",
                "Отчёты различаются по условиям или полноте. Сравнивайте показатели только внутри групп и учитывайте ограничения."),
    "empty": ("Нет данных для сравнения", "bad",
              "Ни один отчёт не загружен; сравнение не выполнялось."),
}

EXPLAINS = {
    "ready": "Совместимость определена только по записанным полям (версия, режим, протоколы, пробы, backend, "
             "параметры генерации, условия нагрузки). Данные не пересчитываются, отсутствующие значения не достраиваются.",
    "limited": "Группы совместимости разделяют отчёты с разными условиями или методиками; показатели между группами "
               "не смешиваются и не объединяются. Внутри групп сравнение ограничено полнотой записанных данных.",
    "empty": "Проверьте пути к сохранённым JSON-отчётам и причины ошибок ниже.",
}


# --- Загрузка ---------------------------------------------------------------

def read(path):
    """Возвращает (документ, ошибка); документ не проверяется по алгоритмам."""
    file = Path(path)
    try:
        text = file.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return None, "Файл не найден"
    except (OSError, UnicodeError):
        return None, "Файл не удалось прочитать"
    try:
        doc = json.loads(text)
    except ValueError:
        return None, "Некорректный JSON"
    if not isinstance(doc, dict):
        return None, "JSON не является объектом отчёта"
    if not isinstance(doc.get("results"), dict):
        return None, "В файле нет объекта results"
    return doc, None


def load(paths):
    entries = []
    for path in paths:
        doc, error = read(path)
        shown = display_path(path)
        entry = {"path": shown, "doc": doc, "error": error, "facts": None}
        if error is None:
            entry["facts"] = extract(doc, shown)
        entries.append(entry)
    return entries


# --- Извлечение записанных фактов -------------------------------------------

def _rate(value):
    if type(value) in (int, float):
        return report.number(value)
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,12})?", value):
        return float(value)
    return None


def _rates(doc):
    raw = doc.get("rates_usd_m")
    values = list(raw) if isinstance(raw, (list, tuple)) else []
    if len(values) != 2:
        return {"input": None, "output": None}
    return {"input": _rate(values[0]), "output": _rate(values[1])}


def _tokens(results):
    total_in = total_out = rows_seen = 0
    complete = bool(results)
    for raw in results.values():
        rows = report.mapping(raw).get("rows")
        if not isinstance(rows, list) or not rows:
            complete = False
            continue
        for row in rows:
            rows_seen += 1
            if not isinstance(row, dict):
                complete = False
                continue
            a, b = report.integer(row.get("input")), report.integer(row.get("output"))
            if a is None or b is None:
                complete = False
                continue
            total_in += a
            total_out += b
    if not rows_seen or not complete:
        return {"input": None, "output": None, "complete": False, "rows": rows_seen}
    return {"input": total_in, "output": total_out, "complete": True, "rows": rows_seen}


def _cost_split(tokens, rates):
    def part(tokens_value, rate):
        if not tokens["complete"] or rate is None:
            return None
        return tokens_value * rate / 1000000
    return {"input": part(tokens["input"], rates["input"]),
            "output": part(tokens["output"], rates["output"])}


def _confidence(data):
    texts = []
    for value in report.items(data.get("confidence")):
        if report.known(value) and str(value) not in texts:
            texts.append(str(value))
    return "; ".join(texts) if texts else UNKNOWN


def _features(data):
    result = {}
    for name, raw in report.mapping(data.get("features")).items():
        feature = report.mapping(raw)
        result[str(name)] = {"supported": report.integer(feature.get("supported")),
                             "attempts": report.integer(feature.get("attempts")),
                             "correct": report.integer(feature.get("correct"))}
    return result


def _metrics(data, doc=None, api=None, maps=None):
    result = {}
    for name, raw in report.mapping(data.get("metrics")).items():
        values = report.mapping(raw)
        item = {key: report.number(report.mapping(values.get(key)).get("median"))
                for key in ("latency_s", "ttft_s", "tokens_s")}
        if doc is not None and api is not None:
            item["tokens_s"] = report.safe_speed(doc, api, name, item["tokens_s"], maps)
        result[str(name)] = item
    return result


def _medians_of(metrics):
    result = {}
    for key in ("latency_s", "ttft_s", "tokens_s"):
        values = [item[key] for item in metrics.values() if item.get(key) is not None]
        result[key] = report.median(values) if values else None
    return result


def _guard_tokenizer(tok):
    best = report.mapping(tok.get("best"))
    compared = best.get("probes_compared")
    return {
        "status": tok.get("status"),
        "best": best.get("tokenizer") if report.known(best.get("tokenizer")) else None,
        "similarity": report.number(best.get("similarity")),
        "probes_compared": compared if type(compared) is int and compared >= 0 else None,
        "evidence_status": tok.get("evidence_status") if report.known(tok.get("evidence_status")) else None,
        "reason": tok.get("reason") if report.known(tok.get("reason")) else None,
    }


def _guard_usage(usage):
    return {
        "status": usage.get("status"),
        "abs_diff": report.number(usage.get("abs_diff")),
        "diff_ratio": report.number(usage.get("diff_ratio")),
        "within_tolerance": usage.get("within_upstream_tolerance")
        if isinstance(usage.get("within_upstream_tolerance"), bool) else None,
        "reason": usage.get("reason") if report.known(usage.get("reason")) else None,
    }


def _guard_stream(stream, rows):
    analysis, source = report.stream_source(stream, rows)
    if not analysis:
        return None
    status = report.effective_stream_status(analysis, rows, source)
    result = {"status": status, "source": source}
    for key in ("ttft_ms", "total_ms", "tokens_per_sec",
                "end_to_end_visible_tokens_per_sec", "reported_api_tokens_per_sec"):
        value = report.number(analysis.get(key))
        if value is not None:
            result[key] = value
    if isinstance(analysis.get("buffered_suspected"), bool):
        result["buffered"] = analysis["buffered_suspected"]
    reason = analysis.get("reason") or report.mapping(rows).get("reason")
    if report.known(reason):
        result["reason"] = reason
    return result


def _guard_facts(doc):
    """Компактные записанные диагностические факты Guard Check."""
    data = report.guard_data(doc)
    offline = {}
    for api, item in data["offline"].items():
        entry = {}
        if "tokenizer" in item:
            entry["tokenizer"] = _guard_tokenizer(item["tokenizer"])
        if "usage_parity" in item:
            entry["usage"] = _guard_usage(item["usage_parity"])
        stream = _guard_stream(item.get("stream"), item.get("stream_rows"))
        if stream:
            entry["stream"] = stream
        if entry:
            offline[api] = entry
    advanced = {}
    for api, item in data["advanced"].items():
        sections = {name: item[name].get("status") for name in report.GUARD_SECTION_NAMES
                    if name in item}
        if sections:
            advanced[api] = sections
    crypto = None
    if data["crypto"]:
        crypto = {
            "status": data["crypto"].get("status"),
            "records": len(report.items(data["crypto"].get("records"))),
        }
    profile = report.mapping(data["profile"]).get("digest")
    return {
        "profile": profile if report.known(profile) else None,
        "offline": offline,
        "advanced": advanced,
        "crypto": crypto,
        "measurement_error": data["measurement_error"]
        if report.known(data["measurement_error"]) else None,
    }


def _protocol(raw, claimed, doc=None, maps=None, api=None):
    corrupt = not isinstance(raw, dict)
    data = report.mapping(raw)
    channel = report.mapping(data.get("number_rank"))
    state = report.protocol_state(data, claimed)
    candidate, candidate_note = report.likely_candidate(data, state)
    if state == "error":
        candidate, candidate_note = None, "Не определён: техническая ошибка"
    backend = channel.get("backend") if report.known(channel.get("backend")) else None
    decision = channel.get("decision") if report.known(channel.get("decision")) else None
    abstained = channel.get("abstained") if isinstance(channel.get("abstained"), bool) else None
    context = report.integer(data.get("context_recalled_input_tokens"))
    metrics = _metrics(data, doc, api, maps)
    return {
        "success": report.integer(data.get("success")),
        "attempts": report.integer(data.get("attempts")),
        "state": state,
        "state_title": report.VERDICTS[state][0],
        "candidate": candidate,
        "candidate_note": candidate_note,
        "confidence": _confidence(data),
        "family": data.get("candidate_family") if report.known(data.get("candidate_family")) else None,
        "context": context,
        "backend": backend,
        "decision": decision,
        "abstained": abstained,
        "stability": report.first_known([data.get("stability")]),
        "corrupt": corrupt,
        "features": _features(data),
        "metrics": metrics,
        "medians": _medians_of(metrics),
    }


def extract(doc, path=""):
    """Факты отчёта только из записанных полей; ни один пропуск не достраивается."""
    results = report.mapping(doc.get("results"))
    claimed = doc.get("model")
    maps = report._telemetry_analyses(doc)
    protocols = {str(api): _protocol(raw, claimed, doc, maps, str(api))
                 for api, raw in results.items()}
    states = {api: data["state"] for api, data in protocols.items()}
    kind = report.overall_state(doc, list(states.values())) if protocols else None
    candidate, candidate_note = (report.overall_candidate(results, states) if protocols
                                 else (UNKNOWN, "Нет результатов протоколов"))
    if kind == "error":
        candidate, candidate_note = None, "Техническая ошибка: кандидат не определён"
    success_value, success_note = report.success_summary(results, doc)
    rates = _rates(doc)
    tokens = _tokens(results)
    generations = doc.get("generation") if isinstance(doc.get("generation"), dict) else None
    plan = doc.get("plan") if isinstance(doc.get("plan"), dict) else None
    probes = sorted({name for p in protocols.values() for name in (*p["features"], *p["metrics"])})
    backends = sorted({p["backend"] or UNKNOWN for p in protocols.values()})
    contexts = sorted({p["context"] for p in protocols.values() if p["context"] is not None})
    medians = report.metric_medians(results, doc)
    return {
        "path": display_path(path),
        "provider": doc.get("provider"),
        "model": claimed,
        "mode": doc.get("mode"),
        "timestamp": doc.get("timestamp"),
        "version": doc.get("version"),
        "load_label": doc.get("load_label") if report.known(doc.get("load_label")) else None,
        "endpoint": doc.get("endpoint"),
        "stop": doc.get("stop"),
        "synthetic": doc.get("synthetic") is True,
        "corrupt": any(p["corrupt"] for p in protocols.values()),
        "generation": generations,
        "plan": plan,
        "planned": doc.get("planned"),
        "cost": {"usage_usd": doc.get("usage_usd"),
                 "estimate_usd": doc.get("estimate_usd"),
                 "usage_complete": doc.get("usage_complete"),
                 "billing_usd": doc.get("billing_usd"),
                 "difference_usd": doc.get("difference_usd")},
        "rates": rates,
        "tokens": tokens,
        "cost_split": _cost_split(tokens, rates),
        "success": {"value": success_value, "note": success_note},
        "sufficiency": report.sufficiency(results),
        "candidate": {"value": candidate, "note": candidate_note},
        "kind": kind,
        "kind_title": report.VERDICTS[kind][0] if kind else None,
        "medians": {key: medians.get(key) for key in ("latency_s", "ttft_s", "tokens_s")},
        "contexts": contexts,
        "backends": backends,
        "apis": sorted(protocols),
        "probes": probes,
        "protocols": protocols,
        "guard": _guard_facts(doc),
    }


# --- Совместимость и ограничения --------------------------------------------

def _generation_key(generation):
    if not generation:
        return "{}"
    try:
        return json.dumps(generation, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return str(generation)


def compat_key(facts):
    version = facts.get("version")
    version_key = _generation_key({"version": version})
    backends = tuple(sorted({p["backend"] or UNKNOWN for p in facts["protocols"].values()})) or (UNKNOWN,)
    return (version_key, facts.get("mode") or UNKNOWN, tuple(facts.get("apis") or ()),
            tuple(facts.get("probes") or ()), backends,
            _generation_key(facts.get("generation")), facts.get("load_label") or "")


def group_title(facts):
    backends = ", ".join(sorted({p["backend"] or UNKNOWN for p in facts["protocols"].values()}) or [UNKNOWN])
    parts = [f"Режим · {facts.get('mode') or UNKNOWN}",
             "Протоколы · " + (", ".join(facts.get("apis") or []) or UNKNOWN),
             "Пробы · " + str(len(facts.get("probes") or [])),
             "Backend · " + backends]
    if facts.get("load_label"):
        parts.append("Нагрузка · " + str(facts["load_label"]))
    return " · ".join(parts)


def _name(facts):
    return f"{report.display(facts.get('provider'))} · {report.display(facts.get('model'))}"


def _unique(values):
    return list(dict.fromkeys(values))


def _guard_index(facts):
    guard = facts.get("guard")
    return guard if isinstance(guard, dict) else {}


def _group_limitations(entries):
    facts_list = [entry["facts"] for entry in entries]
    notes = []
    if len(entries) == 1:
        notes.append("В группе один отчёт: сравнительных выводов внутри группы нет, "
                     "показатели приведены как записанная сводка.")
    apis = sorted({api for facts in facts_list for api in facts["protocols"]})
    for api in apis:
        counts = {}
        for facts in facts_list:
            protocol = facts["protocols"].get(api)
            if protocol is None or protocol["attempts"] is None:
                continue
            counts.setdefault(protocol["attempts"], []).append(_name(facts))
        if len(counts) > 1:
            notes.append(f"Объёмы выборок протокола «{api}» различаются: " + "; ".join(
                f"{attempts} попыток — {', '.join(_unique(names))}"
                for attempts, names in sorted(counts.items())))
    stopped = _unique(_name(facts) for facts in facts_list if facts.get("stop"))
    if stopped:
        notes.append("Проверка остановлена до завершения: " + ", ".join(stopped))
    partial = _unique(_name(facts) for facts in facts_list
                      if facts["cost"].get("usage_complete") is False)
    if partial:
        notes.append("Счётчики usage получены частично: " + ", ".join(partial))
    no_rates = _unique(_name(facts) for facts in facts_list
                       if facts["rates"]["input"] is None and facts["rates"]["output"] is None)
    if no_rates:
        notes.append("Тарифы за миллион токенов не записаны: " + ", ".join(no_rates))
    half_rates = _unique(_name(facts) for facts in facts_list
                         if (facts["rates"]["input"] is None) != (facts["rates"]["output"] is None))
    if half_rates:
        notes.append("Тарифы за миллион токенов записаны не полностью: " + ", ".join(half_rates))
    no_tokens = _unique(_name(facts) for facts in facts_list if not facts["tokens"]["complete"])
    if no_tokens:
        notes.append("Нет полных строк usage для расчёта стоимости входа и выхода: " + ", ".join(no_tokens))
    corrupt = _unique(_name(facts) for facts in facts_list if facts.get("corrupt"))
    if corrupt:
        notes.append("Повреждённые поля протоколов: " + ", ".join(corrupt))
    empty = _unique(_name(facts) for facts in facts_list if not facts["protocols"])
    if empty:
        notes.append("Нет результатов протоколов: " + ", ".join(empty))
    if len(entries) > 1:
        metric_names = (("latency_s", "задержка"), ("ttft_s", "TTFT"),
                        ("tokens_s", "скорость"))
        for api in apis:
            profiles, sources = set(), set()
            tokenizer_rows = stream_rows = 0
            for facts in facts_list:
                guard = _guard_index(facts)
                offline = guard.get("offline") if isinstance(guard.get("offline"), dict) else {}
                item = offline.get(api)
                if not isinstance(item, dict):
                    continue
                if "tokenizer" in item:
                    tokenizer_rows += 1
                    profiles.add(guard.get("profile"))
                if "stream" in item:
                    stream_rows += 1
                    sources.add(report.mapping(item["stream"]).get("source"))
            if tokenizer_rows > 1 and (len(profiles) > 1 or None in profiles):
                notes.append(f"Профиль эталонов токенизатора Guard Check различается для протокола "
                             f"«{api}»: ранжирование токенизатора между отчётами не сравнивается.")
            if stream_rows > 1 and len(sources) > 1:
                notes.append(f"Источники потоковых измерений Guard Check различаются для протокола "
                             f"«{api}»: числовые TTFT и скорость между отчётами не сравниваются.")
            for key, label in metric_names:
                sets = []
                for facts in facts_list:
                    protocol = facts["protocols"].get(api)
                    if protocol is None:
                        continue
                    sets.append(frozenset(name for name, values in protocol["metrics"].items()
                                          if values.get(key) is not None))
                if len(sets) > 1 and len(set(sets)) > 1:
                    notes.append(f"Набор проб с измеренными метриками ({label}) для протокола "
                                 f"«{api}» различается: значения не сравниваются.")
    return notes


def analyze(entries):
    entries = list(entries)
    valid = [entry for entry in entries if entry.get("facts") is not None]
    errors = [entry for entry in entries if entry.get("facts") is None]
    grouped = {}
    for entry in valid:
        key = compat_key(entry["facts"])
        grouped.setdefault(key, []).append(entry)
    groups = [{"title": group_title(items[0]["facts"]), "entries": items,
               "limitations": _group_limitations(items)}
              for items in grouped.values()]
    limitations = list(DEFAULT_LIMITS)
    if len(groups) > 1:
        limitations.append(
            f"Отчёты разделены на {len(groups)} группы совместимости: различаются версия, режим, протоколы, "
            "наборы проб, backend, параметры генерации или условия нагрузки. Между группами показатели "
            "не сопоставляются и не объединяются.")
    if 0 < len(valid) < 2:
        limitations.append("Загружен один отчёт: сравнение сводится к его сводке; для сопоставления нужны минимум два отчёта.")
    if len(groups) > 1 and any(len(group["entries"]) == 1 for group in groups):
        limitations.append("В части групп совместимости только один отчёт: сравнивать показатели внутри них не с чем.")
    return {"entries": entries, "valid": valid, "errors": errors,
            "groups": groups, "limitations": limitations}


def _kind(analysis):
    if not analysis.get("valid"):
        return "empty"
    if len(analysis.get("groups") or []) > 1 or len(analysis["valid"]) < 2:
        return "limited"
    return "ready"


# --- HTML -------------------------------------------------------------------

def _money(value):
    number = report.number(value)
    if number is not None:
        return report.fmt(number)
    if isinstance(value, str) and value.strip() and value.strip() != UNKNOWN:
        return value.strip()
    return DASH


def _median(value):
    return DASH if value is None else report.fmt(value)


def _usd(value):
    return DASH if value is None else report.fmt(value)


def _ratio(supported, attempts):
    return report.success_ratio(supported, attempts)


def _candidate_text(candidate, note):
    value = candidate if report.known(candidate) else UNKNOWN
    return f"{value} · {note}" if note else value


def _protocol_candidate_text(protocol):
    return _candidate_text(protocol["candidate"], protocol["candidate_note"])


def _signal(protocol, predicate):
    texts = []
    for name, feature in protocol["features"].items():
        if not predicate(name):
            continue
        if feature["supported"] is None and feature["attempts"] is None:
            continue
        text = _ratio(feature["supported"], feature["attempts"])
        if name.startswith("context_"):
            text = f"{name.removeprefix('context_')} сл.: {text}"
        if text not in texts:
            texts.append(text)
    return "; ".join(texts) if texts else DASH


def _context(protocol):
    return str(protocol["context"]) if protocol["context"] is not None else DASH


def _stability(protocol):
    success = protocol.get("success")
    attempts = protocol.get("attempts")
    if success is None or success == 0 or attempts == 0:
        return DASH
    return protocol["stability"] or DASH


def _success_text(protocol):
    value = _ratio(protocol["success"], protocol["attempts"])
    success, attempts = protocol["success"], protocol["attempts"]
    if success is not None and attempts and success <= attempts:
        return f"{value} ({success / attempts:.0%})"
    return value


def _units(facts):
    return list(facts["protocols"].items()) or [(None, None)]


def _rates_text(facts):
    rates = facts["rates"]
    if rates["input"] is None and rates["output"] is None:
        return DASH
    return f"{_money(rates['input'])} / {_money(rates['output'])}"


def _tokens_text(facts):
    tokens = facts["tokens"]
    return f"{tokens['input']} / {tokens['output']}" if tokens["complete"] else DASH


def _expert(content):
    return f'<div class="expert-only">{content}</div>'


def _identification_rows(entries):
    rows = []
    for entry in entries:
        facts = entry["facts"]
        for api, protocol in _units(facts):
            if protocol is None:
                rows.append((report.cell(facts.get("provider")), report.cell(facts.get("model")),
                             DASH, report.cell(facts.get("timestamp")), "Нет результатов",
                             DASH, DASH, DASH))
                continue
            rows.append((report.cell(facts.get("provider")), report.cell(facts.get("model")),
                         api, report.cell(facts.get("timestamp")),
                         protocol["state_title"], _protocol_candidate_text(protocol),
                         protocol["confidence"], protocol["backend"] or DASH))
    return rows


def _cost_rows(entries):
    rows = []
    for entry in entries:
        facts = entry["facts"]
        rows.append((report.cell(facts.get("provider")), report.cell(facts.get("model")),
                     _money(facts["cost"].get("usage_usd")), _money(facts["cost"].get("estimate_usd")),
                     _usd(facts["cost_split"]["input"]), _usd(facts["cost_split"]["output"]),
                     _rates_text(facts), _tokens_text(facts)))
    return rows


def _metric_compatibility(entries):
    """Совместимость медиан: одинаковый набор проб с записанными значениями для API."""
    by_api = {}
    for entry in entries:
        for api, protocol in _units(entry["facts"]):
            if protocol is not None:
                by_api.setdefault(api, []).append(protocol)
    result = {}
    for api, protocols in by_api.items():
        if len(protocols) <= 1:
            for key in ("latency_s", "ttft_s", "tokens_s"):
                result[(api, key)] = True
            continue
        for key in ("latency_s", "ttft_s", "tokens_s"):
            sets = {frozenset(name for name, values in protocol["metrics"].items()
                              if values.get(key) is not None)
                    for protocol in protocols}
            result[(api, key)] = len(sets) == 1
    return result


def _speed_rows(entries):
    compatibility = _metric_compatibility(entries)
    rows = []
    for entry in entries:
        facts = entry["facts"]
        for api, protocol in _units(facts):
            if protocol is None:
                rows.append((report.cell(facts.get("provider")), report.cell(facts.get("model")),
                             DASH, DASH, DASH, DASH))
                continue
            medians = protocol["medians"]
            def value(key):
                if not compatibility.get((api, key), True):
                    return DASH
                return _median(medians.get(key))
            rows.append((report.cell(facts.get("provider")), report.cell(facts.get("model")),
                         api, value("latency_s"), value("ttft_s"), value("tokens_s")))
    return rows


def _success_rows(entries):
    rows = []
    for entry in entries:
        facts = entry["facts"]
        for api, protocol in _units(facts):
            if protocol is None:
                rows.append((report.cell(facts.get("provider")), report.cell(facts.get("model")),
                             DASH, DASH, DASH, DASH, DASH, DASH, DASH, DASH))
                continue
            rows.append((report.cell(facts.get("provider")), report.cell(facts.get("model")),
                         api, _success_text(protocol),
                         _signal(protocol, lambda name: name == "tool"),
                         _signal(protocol, lambda name: name == "reasoning"),
                         _signal(protocol, lambda name: name == "structured"),
                         _signal(protocol, lambda name: name.startswith("context_")),
                         _context(protocol), _stability(protocol)))
    return rows


def _guard_presence(facts):
    guard = _guard_index(facts)
    return bool(guard.get("offline") or guard.get("advanced") or guard.get("crypto")
                or guard.get("measurement_error"))


def _guard_compatibility(entries):
    result = {}
    if len(entries) <= 1:
        return result
    apis = {api for entry in entries for api in _guard_index(entry["facts"]).get("offline", {})}
    for api in apis:
        profiles, sources = [], []
        for entry in entries:
            offline = _guard_index(entry["facts"]).get("offline")
            item = offline.get(api) if isinstance(offline, dict) else None
            if not isinstance(item, dict):
                continue
            if "tokenizer" in item:
                profiles.append(_guard_index(entry["facts"]).get("profile"))
            if "stream" in item:
                sources.append(report.mapping(item["stream"]).get("source"))
        result[api] = {
            "tokenizer": len(profiles) <= 1 or (len(set(profiles)) == 1
                                                and profiles[0] is not None),
            "stream": len(sources) <= 1 or len(set(sources)) == 1,
        }
    return result


def _guard_tokenizer_cell(tokenizer, comparable=True):
    status = report.guard_status(tokenizer.get("status"), "tokenizer")
    if not comparable:
        return status
    parts = [status]
    best = tokenizer.get("best")
    if report.known(best):
        parts.append(str(best))
    similarity = report.number(tokenizer.get("similarity"))
    if similarity is not None:
        parts.append("similarity " + report.fmt(similarity))
    if len(parts) == 1 and report.known(tokenizer.get("reason")):
        parts.append(str(tokenizer["reason"]))
    return " · ".join(parts)


def _guard_usage_cell(usage):
    status = usage.get("status")
    parts = [report.guard_status(status, "usage_parity")]
    difference = report.number(usage.get("abs_diff"))
    if difference is not None:
        parts.append("Δ " + report.fmt(difference))
    ratio = report.number(usage.get("diff_ratio"))
    if ratio is not None:
        parts.append("ratio " + report.fmt(ratio))
    if status != "consistent" and report.known(usage.get("reason")):
        parts.append(str(usage["reason"]))
    return " · ".join(parts)


def _guard_stream_cell(stream, comparable=True):
    source = stream.get("source")
    status = report.guard_status(stream.get("status"),
                                 "stream" if source == "measurement" else "stream_rows")
    if not comparable:
        return status
    parts = [status]
    ttft = report.number(stream.get("ttft_ms"))
    if ttft is not None:
        parts.append("TTFT " + report.fmt(ttft) + " мс")
    speed = report.number(stream.get("tokens_per_sec"))
    if speed is not None:
        parts.append(report.fmt(speed) + " видимых ток/с (оценка)")
    elif stream.get("status") == "ok":
        parts.append("скорость генерации не рассчитана")
    end_to_end = report.number(stream.get("end_to_end_visible_tokens_per_sec"))
    if end_to_end is not None:
        parts.append(report.fmt(end_to_end) + " видимых ток/с end-to-end")
    reported = report.number(stream.get("reported_api_tokens_per_sec"))
    if reported is not None:
        parts.append(report.fmt(reported) + " ток/с API")
    if stream.get("buffered") is True:
        parts.append("признаки буферизации")
    if stream.get("status") != "ok" and report.known(stream.get("reason")):
        parts.append(str(stream["reason"]))
    return " · ".join(parts)


def _guard_advanced_cell(sections):
    parts = []
    for name in report.GUARD_SECTION_NAMES:
        if name in sections:
            parts.append(report.GUARD_SECTION_TITLES.get(name, name) + ": " +
                         report.guard_status(sections[name], name))
    return "; ".join(parts) if parts else DASH


def _guard_crypto_cell(crypto):
    if not crypto:
        return DASH
    status = report.guard_status(crypto.get("status"), "crypto")
    count = crypto.get("records")
    if type(count) is int and count >= 0:
        return f"{status} · записей: {count}"
    return status


def _guard_rows(entries):
    compatibility = _guard_compatibility(entries)
    rows = []
    for entry in entries:
        facts = entry["facts"]
        guard = _guard_index(facts)
        offline = guard.get("offline") if isinstance(guard.get("offline"), dict) else {}
        advanced = guard.get("advanced") if isinstance(guard.get("advanced"), dict) else {}
        crypto = guard.get("crypto")
        for api, protocol in _units(facts):
            if protocol is None:
                rows.append((report.cell(facts.get("provider")), report.cell(facts.get("model")),
                             DASH, DASH, DASH, DASH, DASH, DASH))
                continue
            item = report.mapping(offline.get(api))
            compat = compatibility.get(api, {})
            tokenizer = item.get("tokenizer")
            usage = item.get("usage")
            stream = item.get("stream")
            tokenizer_text = (_guard_tokenizer_cell(tokenizer, compat.get("tokenizer", True))
                              if isinstance(tokenizer, dict) else DASH)
            usage_text = _guard_usage_cell(usage) if isinstance(usage, dict) else DASH
            stream_text = (_guard_stream_cell(stream, compat.get("stream", True))
                           if isinstance(stream, dict) else DASH)
            advanced_text = _guard_advanced_cell(report.mapping(advanced.get(api))) \
                if api in advanced else DASH
            rows.append((report.cell(facts.get("provider")), report.cell(facts.get("model")),
                         api, tokenizer_text, usage_text, stream_text, advanced_text,
                         _guard_crypto_cell(crypto)))
    return rows


def _group_html(index, group):
    entries = group["entries"]
    single = len(entries) == 1
    intro = ("В этой группе только один отчёт: сравнительных выводов внутри группы нет, "
             "ниже приведена его сводка по записанным значениям."
             if single else
             "Показатели сравниваются только внутри этой группы по записанным значениям; "
             "порядок строк — порядок переданных файлов, не рейтинг.")
    eyebrow = "Отчёт в группе · 1" if single else f"Совместимые отчёты · {len(entries)}"
    parts = [f'<section class="panel" aria-labelledby="group-{index}">'
             '<div class="panel-top">'
             f'<h2 id="group-{index}">Группа {index + 1} · {report.escape(group["title"])}</h2>'
             f'<span class="eyebrow">{report.escape(eyebrow)}</span></div>',
             f'<p class="panel-note">{report.escape(intro)}</p>']
    if group["limitations"]:
        parts.append('<div class="callout"><h4>Ограничения сравнения в группе</h4>'
                     + report.listing(group["limitations"]) + "</div>")
    parts.append("<h3>Идентификация и достаточность доказательств</h3>")
    parts.append(report.table(
        f"Идентификация и достаточность · группа {index + 1}",
        ("Провайдер", "Заявленная модель", "Протокол", "Время отчёта", "Статус",
         "Наиболее вероятный кандидат", "Достаточность доказательств", "Backend"),
        _identification_rows(entries)))
    parts.append('<p class="small muted">Статус, кандидат, достаточность и backend приведены по каждому '
                 'протоколу отдельно; протоколы не объединяются. Статусы описаны в справке «Как читать '
                 'статусы» ниже.</p>')
    parts.append("<h3>Стоимость проверки</h3>")
    parts.append(report.table(
        f"Стоимость проверки · группа {index + 1}",
        ("Провайдер", "Заявленная модель", "Стоимость usage, USD", "Оценка, USD",
         "Вход, USD", "Выход, USD", "Тарифы вход / выход, USD/млн", "Токены вход / выход"),
        _cost_rows(entries)))
    parts.append('<p class="small muted">Стоимость входа и выхода рассчитывается по записанным тарифам '
                 'rates_usd_m и полным суммам input/output строк usage (если данных нет — прочерк); это '
                 'не фактический биллинг. Стоимость usage и оценка — как записано в отчёте.</p>')
    parts.append("<h3>Скорость</h3>")
    parts.append(report.table(
        f"Скорость · группа {index + 1}",
        ("Провайдер", "Заявленная модель", "Протокол", "Задержка, с", "TTFT, с", "Токенов/с"),
        _speed_rows(entries)))
    parts.append('<p class="small muted">Задержка, TTFT и скорость — медианы записанных медиан проб '
                 'внутри протокола; TTFT и токенов/с есть только у потоковых измерений. Прочерк — данных нет.</p>')
    parts.append("<h3>Успешность, функции и стабильность</h3>")
    parts.append(report.table(
        f"Успешность и функции · группа {index + 1}",
        ("Провайдер", "Заявленная модель", "Протокол", "Успешные ответы", "Инструмент", "Reasoning",
         "JSON Schema", "Контекст", "Проверенный контекст, токенов", "Стабильность"),
        _success_rows(entries)))
    parts.append('<p class="small muted">Успешные ответы — счётчик строк со статусом ok. Колонки функций — '
                 '«сигнал / попытки» проб: сигнал не является счётчиком успешных запросов и не измеряет '
                 'качество ответов. Проверенный контекст — записанные входные токены. Стабильность — '
                 'записанное текстовое поле отчёта; при нуле успешных ответов и нуле попыток она не '
                 'показывается.</p>')
    if any(_guard_presence(entry["facts"]) for entry in entries):
        parts.append("<h3>Guard Check · записанные диагностические сигналы</h3>")
        parts.append(report.table(
            f"Guard Check · группа {index + 1}",
            ("Провайдер", "Заявленная модель", "Протокол", "Токенизатор",
             "Согласованность usage", "SSE / TTFT", "Проверки API", "Криптонаблюдения"),
            _guard_rows(entries)))
        parts.append('<p class="small muted">Только записанные результаты Guard Check без пересчёта. '
                     'Эвристическая близость токенизатора, сигналы SSE и проверки возможностей API '
                     'некалиброваны и не являются вероятностью подлинности модели; отсутствие поддержки '
                     'не доказывает подмену. Несопоставимые профили токенизатора и источники потоковых '
                     'измерений не сравниваются.</p>')
    parts.append("</section>")
    return "".join(parts)


def _expert_entry(index, entry):
    facts = entry["facts"]
    parts = [f'<section class="panel expert-only" aria-labelledby="cmp-report-{index}">'
             '<div class="panel-top">'
             f'<h2 id="cmp-report-{index}">{report.escape(_name(facts))}</h2>'
             '<span class="eyebrow">Источник сравнения · экспертный режим</span></div>',
             f'<p class="muted small">{report.escape(display_path(entry["path"]))}</p>',
             '<div class="grid">' +
             report.card("Провайдер", facts.get("provider")) +
             report.card("Заявленная модель", facts.get("model")) +
             report.card("Режим", facts.get("mode")) +
             report.card("Время отчёта", facts.get("timestamp")) +
             report.card("Версия отчёта", facts.get("version")) +
             report.card("Endpoint", facts.get("endpoint")) +
             report.card("Нагрузка", facts.get("load_label")) +
             report.card("Стоимость usage, USD", facts["cost"].get("usage_usd"),
                         "Счётчики частичные" if facts["cost"].get("usage_complete") is False
                         else "По usage провайдера") +
             report.card("Оценка, USD", facts["cost"].get("estimate_usd")) +
             report.card("Биллинг, USD", facts["cost"].get("billing_usd")) +
             report.card("Биллинг минус usage, USD", facts["cost"].get("difference_usd")) +
             report.card("Тариф входа, USD/млн", _money(facts["rates"]["input"])) +
             report.card("Тариф выхода, USD/млн", _money(facts["rates"]["output"])) +
             report.card("Входные токены", _token_value(facts, "input"),
                         f"Полных строк: {facts['tokens']['rows']}" if facts["tokens"]["complete"]
                         else ("Строки usage отсутствуют" if not facts["tokens"]["rows"]
                               else "Часть строк без input/output")) +
             report.card("Выходные токены", _token_value(facts, "output")) +
             report.card("Стоимость входа, USD", _usd(facts["cost_split"]["input"]),
                         "Расчёт по записанному тарифу") +
             report.card("Стоимость выхода, USD", _usd(facts["cost_split"]["output"]),
                         "Расчёт по записанному тарифу") +
             '</div>']
    if facts.get("plan") is not None or facts.get("generation") is not None:
        parts.append(report.details("План и параметры", {
            "plan": facts.get("plan"), "planned": facts.get("planned"),
            "generation": facts.get("generation"), "load_label": facts.get("load_label")}))
    if facts.get("stop"):
        parts.append('<div class="callout"><h4>Проверка остановлена до завершения</h4><p>' +
                     report.escape(facts["stop"]) + "</p></div>")
    if facts["candidate"].get("value") is not None:
        parts.append('<div class="callout"><h4>Кандидат по записанным данным отчёта</h4><p>' +
                     report.escape(_candidate_text(facts["candidate"].get("value"),
                                                   facts["candidate"].get("note"))) + "</p></div>")
    raw_results = report.mapping(entry["doc"].get("results"))
    if not raw_results:
        parts.append('<p class="muted">В отчёте нет результатов протоколов.</p>')
    for api, protocol in facts["protocols"].items():
        parts.append(f"<h3>Протокол {report.escape(api)}</h3>")
        parts.append('<p class="muted">' + report.escape(
            f"{protocol['state_title']} · успешные ответы: "
            f"{_ratio(protocol['success'], protocol['attempts'])} · backend: "
            f"{protocol['backend'] or DASH} · решение backend: {protocol['decision'] or DASH}") + "</p>")
        rows = []
        for name in dict.fromkeys([*protocol["features"], *protocol["metrics"]]):
            feature = protocol["features"].get(name, {})
            values = protocol["metrics"].get(name, {})
            rows.append((report.probe_label(name),
                         _ratio(feature.get("supported"), feature.get("attempts")),
                         report.cell(feature.get("correct")),
                         _median(values.get("latency_s")), _median(values.get("ttft_s")),
                         _median(values.get("tokens_s"))))
        if rows:
            parts.append(report.table(f"Записанные метрики протокола {api}",
                                      ("Проба", "Сигнал / попытки", "Верные", "Время, с", "TTFT, с",
                                       "Токенов/с"), rows))
        else:
            parts.append('<p class="muted">Метрики и признаки проб отсутствуют.</p>')
        data = report.mapping(raw_results.get(api))
        if data:
            if data.get("parameter_comparison"):
                parts.append(report.details("Сравнение параметров", data["parameter_comparison"]))
            if data.get("issues") or data.get("routing"):
                parts.append(report.details("Замечания и маршрутизация",
                                            {"issues": data.get("issues"), "routing": data.get("routing")}))
            if protocol["state"] != "error":
                parts.append(report.candidates(data))
            else:
                parts.append('<p class="muted">Кандидат не показывается из-за технической ошибки; '
                             'записанные замечания доступны выше.</p>')
            parts.append(report.performance(data))
        else:
            parts.append('<p class="muted">Данные протокола отсутствуют или повреждены.</p>')
    for label, key in (("Guard Check Offline · записанные данные", "guard_check_offline"),
                       ("Guard Check Advanced · записанные данные", "guard_check_advanced")):
        if entry["doc"].get(key):
            parts.append(report.details(label, entry["doc"][key]))
    parts.append(report.details("Агрегированные факты сравнения", facts))
    parts.append("</section>")
    return "".join(parts)


def _token_value(facts, key):
    return facts["tokens"][key] if facts["tokens"]["complete"] else DASH


def render(analysis):
    analysis = analysis if isinstance(analysis, dict) else {}
    valid = analysis.get("valid") or []
    errors = analysis.get("errors") or []
    groups = analysis.get("groups") or []
    kind = _kind(analysis)
    title, tone, lead = KINDS[kind]
    limitations = analysis.get("limitations") or list(DEFAULT_LIMITS)

    page = ['<!doctype html><html lang="ru"><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            '<meta name="color-scheme" content="dark light">',
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
            '<title>Stinger Model Verify · Сравнение отчётов</title><style>' + report.STYLE + '</style></head><body>',
            '<input type="checkbox" id="expert" class="toggle" role="switch" aria-label="Экспертный режим">',
            '<input type="radio" name="theme" id="theme-auto" class="toggle" aria-label="Тема как в системе" checked>',
            '<input type="radio" name="theme" id="theme-light" class="toggle" aria-label="Светлая тема">',
            '<input type="radio" name="theme" id="theme-dark" class="toggle" aria-label="Тёмная тема">',
            '<a class="skip" href="#content">Перейти к сравнению</a><main>',
            '<header class="top"><div>',
            '<div class="brand"><span class="mark" aria-hidden="true"></span>STINGER MODEL VERIFY</div>',
            '<h1>Сравнительный отчёт</h1>',
            '<p class="meta"><span>Офлайн-сравнение сохранённых JSON-отчётов</span>'
            '<span>Только записанные значения, без пересчёта</span></p>',
            '</div><div class="controls">',
            '<div class="segmented" role="group" aria-label="Оформление">'
            '<label for="theme-auto">Авто</label><label for="theme-light">Светлая</label>'
            '<label for="theme-dark">Тёмная</label></div>',
            '<label class="mode" for="expert"><span class="mode-track" aria-hidden="true">'
            '<span class="mode-knob"></span></span>Экспертный режим'
            '<span class="mode-state" aria-hidden="true"></span></label>',
            '</div></header><div id="content">']

    if any(facts.get("synthetic") is True for facts in (e["facts"] for e in valid)):
        page.append('<div class="callout"><h4>Синтетические данные</h4><p>В сравнении есть '
                    'демонстрационные отчёты без запросов к LLM. Значения не отражают измерения '
                    'реального провайдера.</p></div>')

    page.append(f'<section class="hero tone-{tone}" aria-labelledby="verdict">'
                f'<div class="hero-top"><span class="badge">{report.escape(title)}</span>'
                '<span class="eyebrow">Итог сравнения</span></div>'
                f'<h2 id="verdict">{report.escape(lead)}</h2>'
                '<div class="grid">' +
                report.card("Отчёты в сравнении", len(valid), f"Передано файлов: {len(valid) + len(errors)}") +
                report.card("Группы совместимости", len(groups), "Показатели сравниваются внутри группы") +
                report.card("Файлы с ошибками", len(errors), "Не участвуют в сравнении") +
                '</div><p class="explain">' + report.escape(EXPLAINS[kind]) + "</p></section>")

    page.append('<section class="panel"><div class="panel-top"><h2>Ограничения сравнения</h2>'
                '<span class="eyebrow">Простой режим</span></div>' +
                report.listing(limitations, "Ограничения не указаны.") + "</section>")

    if errors:
        page.append('<section class="panel tone-warn" aria-labelledby="load-errors">'
                    '<div class="panel-top"><h2 id="load-errors">Файлы, которые не удалось загрузить</h2>'
                    '<span class="eyebrow">Не участвуют в сравнении</span></div>' +
                    report.table("Ошибки загрузки", ("Файл", "Причина"),
                                 [(display_path(entry["path"]), entry.get("error") or "Неизвестная ошибка")
                                  for entry in errors]) + "</section>")

    for index, group in enumerate(groups):
        page.append(_group_html(index, group))
        criteria = {
            "version": group["entries"][0]["facts"].get("version"),
            "mode": group["entries"][0]["facts"].get("mode"),
            "apis": group["entries"][0]["facts"].get("apis"),
            "probes": group["entries"][0]["facts"].get("probes"),
            "backends": sorted({p["backend"] or UNKNOWN
                                for p in group["entries"][0]["facts"]["protocols"].values()}),
            "generation": group["entries"][0]["facts"].get("generation"),
            "load_label": group["entries"][0]["facts"].get("load_label"),
        }
        page.append(_expert(report.details(f"Критерии совместимости · группа {index + 1}", criteria)))

    page.append(report.legend())
    page.append('<p class="hint small muted">Полная диагностика, факты по каждому отчёту и служебные '
                'поля — в экспертном режиме (переключатель выше).</p>')

    page.append('<section class="panel expert-only"><div class="panel-top">'
                '<h2>Полная диагностика сравнения</h2>'
                '<span class="eyebrow">Экспертный режим</span></div>'
                '<p class="muted">Факты извлечены из записанных полей отчётов без пересчёта измерений. '
                'Показатели проб и кандидаты приведены как есть; закрытая вероятность банка не является '
                'вероятностью подлинности модели; качество ответов не оценивается.</p></section>')
    for index, entry in enumerate(valid):
        page.append(_expert_entry(index, entry))

    page.append('</div>')
    page.append('<footer><h2>Ограничения интерпретации</h2>'
                '<p class="muted">Полный список ограничений сравнения приведён в одноимённом разделе выше. '
                'Прочерк «—» означает отсутствие данных; пропуски не заменяются нулями.</p>'
                '<p class="muted">Сравнительный отчёт · версия 1 · Локальный автономный документ '
                'без внешних ресурсов и сетевых запросов</p></footer>')
    page.append("</main></body></html>")
    return "".join(page)


# --- Машиночитаемая сводка и CLI --------------------------------------------

def summary(analysis):
    return {
        "version": 1,
        "kind": "stinger-comparison",
        "limitations": list(analysis.get("limitations") or []),
        "errors": [{"path": display_path(entry["path"]), "error": entry.get("error")}
                   for entry in analysis.get("errors") or []],
        "groups": [{"title": group["title"], "limitations": list(group["limitations"]),
                    "reports": [dict(entry["facts"]) for entry in group["entries"]]}
                   for group in analysis.get("groups") or []],
    }


def export(entries, folder=None):
    analysis = analyze(entries)
    folder = Path(folder) if folder else OUTPUT / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "compare.json").write_text(json.dumps(summary(analysis), ensure_ascii=False, indent=2),
                                         encoding="utf8")
    (folder / "compare.html").write_text(render(analysis), encoding="utf8")
    return folder


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Офлайн-сравнение сохранённых JSON-отчётов Stinger Model Verify.", allow_abbrev=False)
    parser.add_argument("reports", nargs="+", metavar="REPORT.json",
                        help="Сохранённые отчёты report.json для сравнения")
    parser.add_argument("--output", help="Каталог для compare.html и compare.json")
    args = parser.parse_args(argv)
    print(export(load(args.reports), args.output))


if __name__ == "__main__":
    main()
