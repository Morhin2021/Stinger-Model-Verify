"""Evidence channels stay separate: a proxy capability never boosts identity."""
from collections import Counter

import dubias
import dubias_backends
import fusion
import guard_check_advanced
import guard_check_offline
import probes
import registry


def shift(left, right):
    a, b = [Counter(r["digit"] for r in group if r.get("digit")) for group in (left, right)]
    if min(a.total(), b.total()) < 5:
        return None
    return sum(abs(a[k] / a.total() - b[k] / b.total()) for k in a.keys() | b.keys()) / 2


def routing(rows, previous):
    notes = []
    base = [r for r in rows if r["probe"] == "choice0"]
    half = len(base) // 2
    comparisons = [(base[:half], base[half:], "начало и конец серии")]
    for probe, label in (("complex", "сложность"), ("long", "длина контекста")):
        comparisons.append((base, [r for r in rows if r["probe"] == probe], label))
    for group, label in previous:
        comparisons.append((base, [r for r in group if r["probe"] == "choice0"], label))
    for left, right, label in comparisons:
        distance = shift(left, right)
        if distance is None:
            continue
        tags = [{r["model_tag"] for r in group if r.get("model_tag")} for group in (left, right)]
        changed = all(tags) and tags[0].isdisjoint(tags[1])
        if distance >= .8:
            notes.append(f"{label} · сдвиг частот {distance:.2f}" +
                         (", изменился ID, возможна смена маршрута" if changed else
                          ", возможен эффект задания или семплирования"))
        elif changed:
            notes.append(f"{label} · различаются ID посредника, поведенческий сдвиг не подтверждён")
    return list(dict.fromkeys(notes))


def candidates(result, refs, api):
    output = []
    for match, ref in zip(result["references"], (r for r in refs if api in r["results"]), strict=True):
        pro, con = [], []
        if min(match["samples"], result["fingerprint"]["samples"]) < 5:
            con.append("Меньше пяти повторов")
        d = match["distance"]
        if d is not None:
            (pro if d <= .25 else con).append(f"Расстояние частот {d:.3f}")
        else:
            con.append("Нет сравнимых ответов")
        same = match["tokenizer_match"]
        if same is not None:
            (pro if same else con).append("Дельты токенов совпали" if same else "Разные дельты токенов")
        if ref.get("category") != "official":
            con.append("Источник не подтверждён как официальный")
        output.append(dict(model=match["model"], samples=match["samples"], distance=d, pro=pro, con=con,
                           source=" · ".join([ref.get("category", "user"), ref["provider"],
                                              ref.get("revision", "версия не указана")])))
    return sorted(output, key=lambda x: x["distance"] if x["distance"] is not None else 2)


def _abstention_reason(series, votes):
    if len(votes) >= 2:
        return "Разные решения числовых серий; идентификация не принята"
    if sum(votes.values()) == 1:
        return "Только одна серия приняла гипотезу; требуется согласие минимум двух серий"
    reasons = []
    for item in series:
        if item.get("decision") is None:
            text = item.get("abstention_reason") or item.get("reason")
            if text and text not in reasons:
                reasons.append(text)
    return "; ".join(reasons) if reasons else "Недостаточно согласованных числовых серий"


def _family(backend, series, model):
    try:
        family = backend.family(model)
        if family:
            return family
    except Exception:
        pass
    for item in series:
        if item.get("decision") == model and item.get("candidate_family"):
            return item["candidate_family"]
    return probes.UNKNOWN


def _fusion_diagnostics(rank, batches, bank, claimed, rows, eligible):
    models = list(bank["models"])
    rounds = []
    for index, series in zip(batches, rank["series"], strict=True):
        series["round"] = index
        series["fusion"] = fusion.assess_hybrid(series, claimed, models)
        rounds.append(series["fusion"])
    leader = fusion.behavioral_match(rounds, models) if eligible and not rank["decision"] else None
    if leader and not fusion.consistent_behavior(rank["series"], rows, leader, claimed):
        leader = None
    rank["fusion"] = {
        "diagnostic_only": True, "bank_commit": bank.get("commit"),
        "classifications": dict(Counter(r["classification"] for r in rounds)),
        "behavioral_status": "strong" if leader else None, "behavioral_candidate": leader,
        "behavioral_threshold": fusion.BEHAVIOR_THRESHOLD,
    }


def numeric(rows, backend, result, claimed=None, stopped=False):
    if not hasattr(backend, "evaluate"):
        backend = dubias_backends.select("hellinger", bank=backend)
    batches = {}
    for row in rows:
        if row["probe"].startswith("dubias_"):
            batches.setdefault(row.get("round", 1), []).append(row)
    if not batches:
        return
    series = [backend.evaluate(group) for group in batches.values()]
    decisions = [v["decision"] for v in series]
    votes = Counter(d for d in decisions if d)
    winner = next(iter(votes)) if len(votes) == 1 and sum(votes.values()) >= 2 else None
    number_rank = dict(series=series, decision=winner, source="third-party", backend=backend.name)
    number_rank["abstained"] = winner is None
    number_rank["abstention_reason"] = None if winner is not None else _abstention_reason(series, votes)
    if backend.name != "hellinger":
        number_rank.update(backend.summary())
    if isinstance(backend, dubias_backends.HybridBackend):
        eligible = (not stopped and not result["routing"] and not result["issues"]
                    and result["candidate"] == probes.UNKNOWN)
        _fusion_diagnostics(number_rank, batches, backend.hellinger.bank, claimed, rows, eligible)
    result["number_rank"] = number_rank
    prefix = "Числовые серии" if backend.name == "hellinger" else f"Числовые серии ({backend.name})"
    result["stability"] = prefix + " · " + " / ".join(d or probes.UNKNOWN for d in decisions)
    if len(votes) >= 2:
        result["routing"].append("Разные лидеры числовых серий, возможна нестабильность классификатора")
    if winner and result["candidate"] not in (probes.UNKNOWN, winner):
        result["routing"].append("Методы расходятся, проверьте версии и алиасы")
    elif winner and not result["fingerprint"]["variable_usage"] and len(
            {r["model_tag"] for r in rows if r.get("model_tag")}) <= 1:
        confidence = (dubias_backends.HELLINGER_CONFIDENCE if backend.name == "hellinger"
                      else dubias_backends.BACKEND_CONFIDENCE[backend.name])
        result.update(candidate=winner, candidate_family=_family(backend, series, winner),
                      confidence=confidence)


def analyze(doc, references=(), history=(), bank=None, backend=None, repository="ref/dubias",
            revision=None, guard_profile=None, guard_measurements=None, guard_evidence=None,
            trusted_fingerprints=None):
    if doc["version"] != probes.VERSION:
        raise ValueError("Unsupported report")
    if backend is None:
        backend = dubias_backends.select("hellinger", bank=bank) if bank else None
    elif isinstance(backend, str):
        backend = dubias_backends.select(backend, bank=bank, repo=repository, revision=revision)
    refs = registry.compatible(doc, references)
    doc["filtered_references"] = len(references) - len(refs)
    for api, group in doc["results"].items():
        rows = group["rows"]
        previous, changes = [], []
        for item in history:
            if api not in item["results"] or any(item.get(k) != doc.get(k)
                    for k in ("version", "model", "provider", "endpoint")):
                continue
            old = item["results"][api]["rows"]
            if old == rows:
                continue
            if item.get("generation", {}) == doc.get("generation", {}):
                load = doc.get("load_label")
                prior = item.get("load_label")
                label = f"режим нагрузки {prior} → {load}" if load and prior and load != prior else "история"
                previous.append((old, label))
            else:
                distance = probes.compare(probes.fingerprint(rows), probes.fingerprint(old))
                changes.append(dict(parameters=item.get("generation", {}), distance=distance))
        result = probes.summarize(rows, api, doc["model"], refs)
        result["ranking"] = candidates(result, refs, api)
        result["routing"] = routing(rows, previous)
        result["parameter_comparison"] = changes
        for change in changes:
            result["issues"].append(f"Другие параметры {change['parameters']} · расстояние частот "
                                    f"{change['distance'] if change['distance'] is not None else probes.UNKNOWN}")
        result["stability"] = "Недостаточно повторных серий"
        result["infrastructure"] = {name: f for name, f in result["features"].items()
                                    if not name.startswith(("choice", "dubias"))}
        if backend is not None and backend.available:
            numeric(rows, backend, result, doc["model"], doc.get("stop"))
        if any("смена маршрута" in n or "Разные лидеры" in n or "Методы расходятся" in n
               for n in result["routing"]):
            result.update(candidate=probes.UNKNOWN, candidate_family=probes.UNKNOWN,
                          confidence="Противоречивые признаки")
            result["issues"] = [n for n in result["issues"] if not n.startswith("Возможна подмена")]
        doc["results"][api] = result
    has_stream = any(
        isinstance(row, dict) and "stream_telemetry" in row
        for group in doc["results"].values() if isinstance(group, dict)
        for row in (group.get("rows") if isinstance(group.get("rows"), list) else [])
    )
    if guard_profile is not None or guard_measurements is not None or has_stream:
        doc["guard_check_offline"] = guard_check_offline.analyze_document(
            doc, profile=guard_profile, measurements=guard_measurements)
    else:
        doc.pop("guard_check_offline", None)
    advanced_names = ("guard_cache_cold", "guard_cache_warm", "guard_vision",
                      "guard_long_context", "guard_logprobs")
    has_advanced = bool(doc.get("guard_probes"))
    if not has_advanced:
        for group in doc["results"].values():
            if not isinstance(group, dict) or not isinstance(group.get("rows"), list):
                continue
            for row in group["rows"]:
                if isinstance(row, dict) and (
                        "advanced" in row or "guard_details" in row
                        or row.get("probe") in advanced_names
                        or row.get("kind") in guard_check_advanced.JOB_KINDS):
                    has_advanced = True
                    break
            if has_advanced:
                break
    if guard_evidence is not None or has_advanced:
        section = guard_check_advanced.analyze_document(
            doc, evidence=guard_evidence, trusted_fingerprints=trusted_fingerprints)
        if section is not None:
            doc["guard_check_advanced"] = section
        else:
            doc.pop("guard_check_advanced", None)
    else:
        doc.pop("guard_check_advanced", None)
    return doc
