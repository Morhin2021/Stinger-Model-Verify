"""SMV-5.2 минимальный диагностический Fusion Engine и open-set detector.

Каналы доказательств сериализуются раздельно. Идентификация принимается только
по предобъявленному консенсусу Native + Hellinger и согласованной оболочке ID.
Fusion не меняет backend по умолчанию, не подбирает пороги на holdout и не
выдаёт вероятность подлинности модели: закрытая вероятность Native остаётся
оценкой только внутри закреплённого банка Dubias.
"""
from collections import Counter
import argparse
import json
import math
from pathlib import Path

import dubias_backends
import probes


VERSION = 1
SCHEMA = "stinger.fusion.v1"
CLASSIFICATIONS = ("identified", "probable_substitution", "unknown_model", "insufficient_data")
MINIMUM_SAMPLES = 3
NATIVE_THRESHOLD = dubias_backends.NATIVE_PRIMARY_THRESHOLD
BEHAVIOR_THRESHOLD = 0.99

PROBABILITY_NOTE = (
    "Fusion не вычисляет вероятность подлинности модели. Закрытая вероятность Native "
    "относится только к ранжированию внутри закреплённого банка Dubias и не является "
    "доказательством происхождения."
)

CHANNEL_LIMITATIONS = {
    "hellinger": [
        "Закрытая калибровка внутри закреплённого банка; порог не является open-set.",
        "Отказ Hellinger не доказывает подмену модели.",
    ],
    "native": [
        "Закрытая вероятность относится только к моделям закреплённого банка Dubias.",
        "Это не вероятность подлинности модели и не доказательство происхождения.",
        "Метрики holdout не переносятся на произвольные API без независимой валидации.",
    ],
    "envelope": [
        "Совпадение ID после безопасной нормализации — согласованность оболочки, не доказательство личности.",
        "Несовпадение ID — повод для отказа/флага, но не доказательство подмены.",
    ],
}

FUSION_LIMITATIONS = [
    "Диагностический режим: backend по умолчанию и вердикт engine не изменяются.",
    "Порог Native 0.5 предобъявлен существующим правилом Hybrid и не подбирался на holdout.",
    "Офлайн-валидация использует тот же публичный holdout Dubias, а не независимый срез.",
    "Fusion не выдаёт вероятность подлинности: каналы остаются раздельными.",
    "Вероятная подмена — флаг расхождения, а не доказательство подмены модели.",
]

DEFAULT_FILES = {
    "hellinger": "dubias_holdout.json",
    "native": "dubias_native_holdout.json",
    "hybrid": "dubias_hybrid_holdout.json",
}

DELTA_KEYS = ("precision", "recall", "coverage", "abstention", "unknown_rejection",
              "excluded_false_accepts", "excluded_fpr", "accepted", "correct")


def _text(value):
    if isinstance(value, str):
        text = value.strip()
        return text or None
    return None


def _sample_count(record):
    value = record.get("samples") if isinstance(record, dict) else None
    return value if type(value) is int and value >= 0 else 0


def _ranking(record):
    value = record.get("ranking") if isinstance(record, dict) else None
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]


def _closed_probability(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not 0.0 <= value <= 1.0:
        return None
    return float(value)


def _channel(channel, *, status, scope, evidence_sufficient, provenance, decision=None,
             score=None, probability=None, probability_scope=None):
    return {
        "channel": channel,
        "status": status,
        "decision": decision,
        "score": score,
        "probability": probability,
        "probability_scope": probability_scope,
        "scope": scope,
        "evidence_sufficient": bool(evidence_sufficient),
        "provenance": provenance,
        "version": VERSION,
        "limitations": list(CHANNEL_LIMITATIONS[channel]),
    }


def hellinger_observation(record):
    record = record if isinstance(record, dict) else {}
    samples = _sample_count(record)
    ranking = _ranking(record)
    raw_decision = _text(record.get("decision"))
    sufficient = samples >= MINIMUM_SAMPLES and bool(ranking)
    if raw_decision is not None and (not ranking or raw_decision != ranking[0]):
        decision = None
        status = "invalid"
        sufficient = False
    else:
        decision = raw_decision
        if not sufficient:
            status = "insufficient"
        elif decision is not None:
            status = "scored"
        else:
            status = "abstained"
    return _channel(
        "hellinger", status=status, scope="reference-closed-set",
        evidence_sufficient=sufficient, decision=decision,
        provenance={
            "source": "dubias",
            "ranker": "hellinger",
            "input": "recorded numeric series",
            "mode": "closed-set",
        },
    )


def native_observation(record):
    record = record if isinstance(record, dict) else {}
    samples = _sample_count(record)
    ranking = _ranking(record)
    result_decision = _text(record.get("result_decision"))
    prediction = _text(record.get("prediction"))
    probability = _closed_probability(record.get("probability"))
    scored = (result_decision == "scored" and prediction is not None
              and probability is not None and bool(ranking))
    inconsistent = scored and prediction != ranking[0]
    sufficient = samples >= MINIMUM_SAMPLES and scored and not inconsistent
    decision = (
        prediction if scored and not inconsistent and probability >= NATIVE_THRESHOLD
        else None
    )
    if inconsistent:
        status = "invalid"
    elif not sufficient:
        status = "insufficient"
    elif decision is not None:
        status = "scored"
    else:
        status = "abstained"
    return _channel(
        "native", status=status, scope="reference-closed-set",
        evidence_sufficient=sufficient, decision=decision,
        probability=probability,
        probability_scope="reference-closed-set" if probability is not None else None,
        provenance={
            "source": "dubias",
            "detector": "shared-detector-v2-native-port",
            "threshold": NATIVE_THRESHOLD,
            "mode": "closed-set",
        },
    )


def bank_identity(value, bank_models):
    text = _text(value)
    if text is None or not isinstance(bank_models, (list, tuple, set)):
        return None
    for model in bank_models:
        if not isinstance(model, str):
            continue
        if probes.same_model_identity(text, model):
            return model
    return None


def envelope_observation(claimed, candidate):
    claimed_text = _text(claimed)
    candidate_text = _text(candidate)
    if claimed_text is None or candidate_text is None:
        status = "unavailable"
        sufficient = False
    elif probes.same_model_identity(claimed_text, candidate_text):
        status = "matched"
        sufficient = True
    else:
        status = "mismatch"
        sufficient = True
    return _channel(
        "envelope", status=status, scope="envelope-identity",
        evidence_sufficient=sufficient,
        provenance={
            "source": "probes.same_model_identity",
            "normalization": "NFKC/casefold/provider/free/version/date",
            "mode": "identity-consistency",
        },
    )


def _classify(hellinger, native, claimed, bank_models, samples):
    hellinger_decision = hellinger["decision"]
    native_decision = native["decision"]
    consensus_candidate = (
        native_decision if native_decision is not None
        and hellinger_decision == native_decision else None
    )
    consensus_bank = (
        bank_identity(consensus_candidate, bank_models)
        if consensus_candidate is not None else None
    )
    claimed_identity = bank_identity(claimed, bank_models)
    envelope_candidate = consensus_bank if consensus_bank is not None else consensus_candidate
    envelope = envelope_observation(claimed, envelope_candidate)
    sufficient = (samples >= MINIMUM_SAMPLES and hellinger["evidence_sufficient"]
                  and native["evidence_sufficient"])
    reason = None
    candidate = consensus_candidate
    if not sufficient:
        classification = "insufficient_data"
        decision = None
        details = []
        if samples < MINIMUM_SAMPLES:
            details.append(f"полных ответов {samples} < {MINIMUM_SAMPLES}")
        if not hellinger["evidence_sufficient"]:
            details.append(f"Hellinger: {hellinger['status']}")
        if not native["evidence_sufficient"]:
            details.append(f"Native: {native['status']}")
        reason = "Недостаточно данных: " + "; ".join(details)
    elif consensus_candidate is not None:
        if consensus_bank is None:
            classification = "unknown_model"
            decision = None
            reason = (
                f"Неизвестная модель: консенсусный кандидат {consensus_candidate} "
                "отсутствует в банке; идентификация не принята"
            )
        elif probes.same_model_identity(claimed, envelope_candidate):
            classification = "identified"
            decision = consensus_bank
        elif claimed_identity is not None:
            classification = "probable_substitution"
            decision = None
            reason = (
                f"Вероятная подмена: заявлена модель банка {claimed_identity}, "
                f"согласованные каналы указывают на другую модель {consensus_bank}; "
                "идентификация не принята"
            )
        else:
            classification = "unknown_model"
            decision = None
            reason = (
                f"Неизвестная модель: заявленный ID {_text(claimed) or 'не указан'} "
                f"не подтверждается банком; согласованный кандидат {consensus_bank} "
                "не доказывает личность; идентификация не принята"
            )
    elif claimed_identity is None:
        classification = "unknown_model"
        decision = None
        reason = (
            "Неизвестная модель: заявленный ID отсутствует в банке и каналы не дали "
            "согласованного кандидата; open-set отказ"
        )
    elif (bank_identity(native_decision, bank_models) is not None
          and not probes.same_model_identity(claimed, native_decision)):
        classification = "probable_substitution"
        decision = None
        reason = (
            f"Вероятная подмена: Native уверенно указывает на {native_decision}, заявлена "
            f"модель банка {claimed_identity}; Hellinger не подтвердил согласие; "
            "идентификация не принята"
        )
    else:
        classification = "insufficient_data"
        decision = None
        reason = (
            "Недостаточно согласованных доказательств: Native и Hellinger не дали общего "
            "решения; отказ не является признаком подмены"
        )
    identity_consistent = (
        probes.same_model_identity(claimed, envelope_candidate)
        if envelope_candidate is not None and _text(claimed) is not None else None
    )
    return {
        "schema": SCHEMA,
        "version": VERSION,
        "classification": classification,
        "decision": decision,
        "candidate": candidate,
        "claimed": _text(claimed),
        "evidence_sufficient": sufficient,
        "refusal_reason": reason,
        "consensus": {
            "rule": (
                "Native scored and closed-set probability >= pre-declared threshold; "
                "Hellinger decision equals Native top-1; envelope identity matches claimed ID"
            ),
            "hellinger_decision": hellinger_decision,
            "native_decision": native_decision,
            "native_threshold": NATIVE_THRESHOLD,
            "consensus_candidate": consensus_candidate,
            "identity_consistent": identity_consistent,
        },
        "channels": {
            "hellinger": hellinger,
            "native": native,
            "envelope": envelope,
        },
        "probability_note": PROBABILITY_NOTE,
        "limitations": list(FUSION_LIMITATIONS),
    }


def assess(hellinger_record, native_record, claimed=None, bank_models=(), samples=None):
    hellinger = hellinger_observation(hellinger_record)
    native = native_observation(native_record)
    observed = [_sample_count(hellinger_record), _sample_count(native_record)]
    if samples is not None:
        observed.append(samples if type(samples) is int and samples >= 0 else 0)
    return _classify(hellinger, native, claimed, bank_models, min(observed) if observed else 0)


def assess_hybrid(series, claimed, bank_models):
    """Адаптер одной уже вычисленной серии Hybrid к формату каналов Fusion."""
    h = series["components"]["hellinger"]
    check = series["probe_check"]
    samples = len(check["observed_probes"]) if check["complete"] and check["order_ok"] else 0
    probability = _closed_probability(series.get("probability"))
    calibrated = (series.get("probability_scope") == "reference-closed-set"
                  and series.get("probability_status") == "reference_calibrated")
    # Не восстанавливаем решение из одного лишь рейтинга при отказе Native.
    prediction = series["native_decision"]
    if probability is not None and probability < NATIVE_THRESHOLD:
        prediction = series.get("prediction")
    return assess(
        dict(samples=samples, ranking=[r["model"] for r in h.get("ranking", [])],
             decision=h["decision"]),
        dict(samples=samples, ranking=[r.get("model") for r in series["ranking"] if isinstance(r, dict)],
             result_decision=series["result_decision"], prediction=prediction,
             probability=probability if calibrated else None),
        claimed=claimed, bank_models=bank_models,
    )


def behavioral_match(rounds, bank_models):
    """Только промежуточный сигнал, не решение. На входе — разные серии одного источника."""
    if len(rounds) < 2 or sum(r["decision"] is not None for r in rounds) >= 2:
        return None
    leader = rounds[0]["consensus"]["native_decision"]
    if not leader or leader not in bank_models:
        return None
    for item in rounds:
        consensus = item["consensus"]
        probability = _closed_probability(item["channels"]["native"]["probability"])
        if (not item["evidence_sufficient"] or probability is None or probability < BEHAVIOR_THRESHOLD
                or consensus["native_decision"] != leader
                or consensus["hellinger_decision"] not in (None, leader)
                or bank_identity(item["claimed"], bank_models) != leader):
            return None
    return leader


def consistent_behavior(series, rows, leader, claimed):
    """Проверка сохранённых свидетельств без загрузки банка или повторного ранжирования."""
    if not probes.same_model_identity(claimed, leader) or not isinstance(rows, list):
        return False
    batches = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("probe"), str):
            return False
        if row["probe"].startswith("dubias_"):
            index = row.get("round")
            if type(index) is not int or index < 1:
                return False
            batches.setdefault(index, []).append(row)
    if len(batches) < 2 or len(batches) != len(series):
        return False
    samples, rounds = set(), []
    for (index, group), s in zip(batches.items(), series):
        check, problems = dubias_backends._series_check(group)
        if (problems or not isinstance(s, dict) or type(s.get("round")) is not int or s.get("round") != index
                or s.get("probe_check") != check or s.get("error") is not False
                or s.get("result_decision") != "scored" or s.get("native_decision") != leader
                or s.get("probability_scope") != "reference-closed-set"
                or s.get("probability_status") != "reference_calibrated"
                or _closed_probability(s.get("probability")) is None):
            return False
        samples.add(tuple(tuple(row["sequence"]) for row in group))
        try:
            f = s["fusion"]
            n, h = s["components"]["native"], s["components"]["hellinger"]
            if (s["ranking"][0]["model"] != leader or s["ranking"][0]["probability"] != s["probability"]
                    or s["candidate"] != leader or s["prediction"] != leader
                    or n["decision"] != leader or n["candidate"] != leader or n["result_decision"] != "scored"
                    or n["probability"] != s["probability"] or h["decision"] != s["hellinger_decision"]
                    or not h["ranking"] or (h["decision"] and h["ranking"][0]["model"] != h["decision"])
                    or s["decision"] != h["decision"]
                    or f["claimed"] != _text(claimed) or f["decision"] != s["decision"]
                    or f["classification"] not in ("identified", "insufficient_data")
                    or f["consensus"]["native_decision"] != leader
                    or f["consensus"]["hellinger_decision"] != s["hellinger_decision"]
                    or f["channels"]["native"]["decision"] != leader
                    or f["channels"]["hellinger"]["decision"] != h["decision"]
                    or f["channels"]["native"]["probability"] != s["probability"]
                    or f["evidence_sufficient"] is not True):
                return False
            rounds.append(f)
        except (KeyError, TypeError, IndexError):
            return False
    return len(samples) == len(series) and behavioral_match(rounds, [leader]) == leader


def assess_excluded(hellinger_record, native_record, claimed=None, bank_models=()):
    hellinger_record = hellinger_record if isinstance(hellinger_record, dict) else {}
    native_record = native_record if isinstance(native_record, dict) else {}
    samples = min(_sample_count(hellinger_record), _sample_count(native_record))
    hellinger_excluded = _text(hellinger_record.get("excluded"))
    native_excluded = _text(native_record.get("excluded"))
    native_scored = (
        _text(native_record.get("result_decision")) == "scored"
        and _closed_probability(native_record.get("probability")) is not None
        and bool(_ranking(native_record))
    )
    sufficient = samples >= MINIMUM_SAMPLES and bool(_ranking(hellinger_record)) and native_scored
    hellinger = _channel(
        "hellinger", status="scored" if hellinger_excluded else
        ("abstained" if sufficient else "insufficient"),
        scope="reference-closed-set", evidence_sufficient=sufficient,
        decision=hellinger_excluded,
        provenance={
            "source": "dubias", "ranker": "hellinger",
            "input": "recorded numeric series (true model excluded)", "mode": "excluded",
        },
    )
    native = _channel(
        "native", status="scored" if native_excluded else
        ("abstained" if sufficient else "insufficient"),
        scope="reference-closed-set", evidence_sufficient=sufficient,
        decision=native_excluded,
        provenance={
            "source": "dubias", "detector": "shared-detector-v2-native-port",
            "input": "recorded numeric series (true model excluded)", "mode": "excluded",
        },
    )
    return _classify(hellinger, native, claimed, bank_models, samples)


def _ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def _classification_counts(records, field):
    counts = Counter(record[field]["classification"] for record in records)
    return {name: counts[name] for name in CLASSIFICATIONS if counts.get(name)}


def _metrics(records, strategy, *, unknown_stratum=False):
    n = len(records)
    decisions = []
    excluded_decisions = []
    for record in records:
        if strategy == "fusion":
            decisions.append(record["fusion"]["decision"])
            excluded_decisions.append(record["excluded"]["decision"])
        else:
            decisions.append(record["hybrid"]["decision"])
            excluded_decisions.append(record["hybrid"]["excluded"])
    accepted = sum(decision is not None for decision in decisions)
    correct = sum(decision == record["truth"] for decision, record in zip(decisions, records))
    refused = n - accepted
    excluded_false_accepts = sum(decision is not None for decision in excluded_decisions)
    result = {
        "n": n,
        "accepted": accepted,
        "correct": correct,
        "precision": _ratio(correct, accepted),
        "recall": _ratio(correct, n),
        "coverage": _ratio(accepted, n),
        "abstention": _ratio(refused, n),
        "unknown_rejection": _ratio(refused, n) if unknown_stratum else None,
        "excluded_false_accepts": excluded_false_accepts,
        "excluded_fpr": _ratio(excluded_false_accepts, n),
    }
    if strategy == "fusion":
        result["classifications"] = _classification_counts(records, "fusion")
        result["excluded_classifications"] = _classification_counts(records, "excluded")
    return result


def _delta(fusion, hybrid):
    result = {}
    for key in DELTA_KEYS:
        left, right = fusion.get(key), hybrid.get(key)
        if isinstance(left, bool) or isinstance(right, bool):
            result[key] = None
        elif isinstance(left, (int, float)) and isinstance(right, (int, float)):
            result[key] = left - right
        else:
            result[key] = None
    return result


def _stratum(records, *, unknown_stratum=False):
    fusion = _metrics(records, "fusion", unknown_stratum=unknown_stratum)
    hybrid = _metrics(records, "hybrid", unknown_stratum=unknown_stratum)
    return {"fusion": fusion, "hybrid": hybrid, "delta": _delta(fusion, hybrid)}


def wilson_lower(correct, accepted, z=1.959963984540054):
    """Нижняя граница Wilson 95% CI для доли correct/accepted (None без данных)."""
    if type(accepted) is not int or accepted <= 0 or type(correct) is not int:
        return None
    if not 0 <= correct <= accepted:
        return None
    p = correct / accepted
    denominator = 1 + z * z / accepted
    center = p + z * z / (2 * accepted)
    margin = z * math.sqrt((p * (1 - p) + z * z / (4 * accepted)) / accepted)
    return max(0.0, min(1.0, (center - margin) / denominator))


def gate_assessment(fusion_selected, hybrid_selected, fusion_unknown, hybrid_unknown, *,
                    independent_validation=False):
    """Gate по утверждённому плану: общие условия безопасности + OR-альтернатива."""
    accepted = fusion_selected.get("accepted", 0)
    correct = fusion_selected.get("correct", 0)
    lower = wilson_lower(correct, accepted)
    coverage_gain_pp = ((fusion_selected.get("coverage") or 0.0)
                        - (hybrid_selected.get("coverage") or 0.0)) * 100
    common = {
        "independent_validation": bool(independent_validation),
        "precision_not_below_hybrid": (
            (fusion_selected.get("precision") or 0.0)
            >= (hybrid_selected.get("precision") or 0.0)
        ),
        "unknown_rejection_not_below_hybrid": (
            (fusion_unknown.get("unknown_rejection") or 0.0)
            >= (hybrid_unknown.get("unknown_rejection") or 0.0)
        ),
        "excluded_fpr_not_above_hybrid": (
            (fusion_selected.get("excluded_fpr") or 0.0)
            <= (hybrid_selected.get("excluded_fpr") or 0.0)
        ),
    }
    alternatives = {
        "precision_wilson95_lower_ge_0_99": lower is not None and lower >= 0.99,
        "coverage_gain_ge_5pp": coverage_gain_pp >= 5.0,
    }
    met = all(common.values()) and any(alternatives.values())
    reasons = []
    if not common["independent_validation"]:
        reasons.append("Офлайн-пересчёт на том же публичном holdout Dubias, не независимый срез.")
    if not common["precision_not_below_hybrid"]:
        reasons.append("Precision ниже baseline Hybrid.")
    if not common["unknown_rejection_not_below_hybrid"]:
        reasons.append("Unknown rejection ниже baseline Hybrid.")
    if not common["excluded_fpr_not_above_hybrid"]:
        reasons.append("Excluded FPR выше baseline Hybrid.")
    if not any(alternatives.values()):
        lower_text = "недоступна" if lower is None else f"{lower:.4f}"
        reasons.append(
            "Не выполнен ни один альтернативный критерий gate: нижняя граница Wilson 95% CI "
            f"precision {lower_text} < 0.99 и прирост покрытия "
            f"{coverage_gain_pp:+.2f} п.п. < +5 п.п."
        )
    return {
        "status": "met" if met else "not_met",
        "rule": (
            "all(common_conditions) AND (precision_wilson95_lower_ge_0_99 "
            "OR coverage_gain_ge_5pp)"
        ),
        "common_conditions": common,
        "alternative_criteria": alternatives,
        "precision_wilson95_lower": lower,
        "coverage_gain_pp": coverage_gain_pp,
        "reasons": reasons,
    }


def _group_map(document, name):
    groups = document.get("groups") if isinstance(document, dict) else None
    if not isinstance(groups, list):
        raise ValueError(f"{name}: список groups отсутствует")
    mapping = {}
    for record in groups:
        if not isinstance(record, dict):
            raise ValueError(f"{name}: некорректная запись группы")
        key = (record.get("source_label"), record.get("group"))
        if not isinstance(key[0], str) or not isinstance(key[1], str):
            raise ValueError(f"{name}: некорректный ключ группы")
        if key in mapping:
            raise ValueError(f"{name}: повтор ключа группы {key!r}")
        mapping[key] = record
    return mapping


def validate(hellinger_document, native_document, hybrid_document):
    """Офлайн-валидация Fusion против Hybrid на одинаковых контрольных группах."""
    hellinger_map = _group_map(hellinger_document, "hellinger")
    native_map = _group_map(native_document, "native")
    hybrid_map = _group_map(hybrid_document, "hybrid")
    if not (set(hellinger_map) == set(native_map) == set(hybrid_map)):
        raise ValueError("Документы содержат разные контрольные группы")
    for field in ("commit", "holdout", "dataset_hash"):
        values = [document.get(field) for document in
                  (hellinger_document, native_document, hybrid_document)]
        if not all(isinstance(value, str) and value.strip() for value in values):
            raise ValueError(f"Отсутствует обязательное provenance-поле {field}")
        if len(set(values)) != 1:
            raise ValueError(f"Документы расходятся по полю {field}")
    bank_models = hybrid_document.get("bank_models")
    if (not isinstance(bank_models, list) or not bank_models
            or not all(isinstance(m, str) and m.strip() for m in bank_models)
            or hellinger_document.get("bank_models") != bank_models
            or native_document.get("bank_models") != bank_models):
        raise ValueError("Список моделей банка отсутствует или не совпадает между документами")
    bank_set = set(bank_models)
    records = []
    consensus_matches = 0
    for key in hybrid_map:
        h = hellinger_map[key]
        n = native_map[key]
        hy = hybrid_map[key]
        for field in ("truth", "samples", "params"):
            if h.get(field) != hy.get(field) or n.get(field) != hy.get(field):
                raise ValueError(f"Контрольная группа {key!r} не совпадает по полю {field}")
        if not isinstance(hy.get("truth"), str) or not hy["truth"]:
            raise ValueError(f"Контрольная группа {key!r} не содержит truth")
        if type(hy.get("samples")) is not int or hy["samples"] < 0:
            raise ValueError(f"Контрольная группа {key!r} содержит некорректный samples")
        claimed = key[0]
        samples = _sample_count(hy)
        fusion = assess(h, n, claimed=claimed, bank_models=bank_models, samples=samples)
        excluded = assess_excluded(h, n, claimed=claimed, bank_models=bank_models)
        if fusion["consensus"]["consensus_candidate"] == hy.get("decision"):
            consensus_matches += 1
        records.append({
            "truth": hy["truth"],
            "source_label": claimed,
            "group": key[1],
            "samples": samples,
            "params": hy.get("params"),
            "fusion": fusion,
            "excluded": {
                "classification": excluded["classification"],
                "decision": excluded["decision"],
                "candidate": excluded["candidate"],
                "evidence_sufficient": excluded["evidence_sufficient"],
                "refusal_reason": excluded["refusal_reason"],
            },
            "hybrid": {"decision": hy.get("decision"), "excluded": hy.get("excluded")},
        })
    selected_all = [r for r in records if r["truth"] in bank_set]
    selected_complete = [r for r in selected_all if r["samples"] == 3]
    unknown_all = [r for r in records if r["truth"] not in bank_set]
    unknown_complete = [r for r in unknown_all if r["samples"] == 3]
    selected_metrics = _stratum(selected_complete)
    unknown_metrics = _stratum(unknown_complete, unknown_stratum=True)
    gate = gate_assessment(
        selected_metrics["fusion"], selected_metrics["hybrid"],
        unknown_metrics["fusion"], unknown_metrics["hybrid"],
        independent_validation=False,
    )
    return {
        "schema": SCHEMA,
        "version": VERSION,
        "scope": "offline re-scoring of the same recorded validation groups; no live API calls",
        "source": hybrid_document.get("source"),
        "commit": hybrid_document.get("commit"),
        "holdout": hybrid_document.get("holdout"),
        "dataset_hash": hybrid_document.get("dataset_hash"),
        "bank_model_count": len(bank_models),
        "control_groups": {
            "identical_keys": True,
            "total_groups": len(records),
            "selected_all": len(selected_all),
            "selected_complete": len(selected_complete),
            "unknown_all": len(unknown_all),
            "unknown_complete": len(unknown_complete),
            "baseline_consensus_matches": consensus_matches,
        },
        "selected_all": _stratum(selected_all),
        "selected_complete": selected_metrics,
        "unknown_complete": unknown_metrics,
        "threshold_policy": {
            "native_threshold": NATIVE_THRESHOLD,
            "source": "предобъявленный порог Hybrid/Dubias 0.5; не подбирался на holdout",
            "holdout_tuning": False,
        },
        "probability_policy": PROBABILITY_NOTE,
        "no_authenticity_probability": True,
        "default_backend_changed": False,
        "gate": gate,
        "limitations": list(FUSION_LIMITATIONS),
        "groups": records,
    }


def validate_files(directory="validation"):
    base = Path(directory)
    documents = {}
    for name, filename in DEFAULT_FILES.items():
        path = base / filename
        documents[name] = json.loads(path.read_text(encoding="utf-8"))
    return validate(documents["hellinger"], documents["native"], documents["hybrid"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validation-dir", default="validation")
    parser.add_argument("--output", default="validation/smv52_fusion_holdout.json")
    args = parser.parse_args(argv)
    report = validate_files(args.validation_dir)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + ".tmp")
    temporary.write_text(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
                         encoding="utf-8")
    temporary.replace(output)
    print(f"Fusion validated {len(report['groups'])} control groups; {output}")


if __name__ == "__main__":
    main()
