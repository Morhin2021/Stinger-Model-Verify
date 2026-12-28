"""Единый выбор backend числовой идентификации: hellinger, native, hybrid.

Модуль не выполняет сетевых запросов и не запускает upstream-код. Математика
переиспользуется из существующих реализаций: ``dubias.rank`` (Hellinger) и
``dubias_native`` (чистый stdlib-порт shared-detector-v2). Hybrid объединяет
ранжирование Native с гейтом согласия Hellinger по заранее объявленному правилу
без обучения на holdout и без переноса метрик holdout на реальные API.
"""

from collections import Counter
import math

import dubias
import dubias_native

BACKENDS = ("hellinger", "native", "hybrid")
DEFAULT_BACKEND = "hellinger"
NATIVE_PRIMARY_THRESHOLD = 0.5
NUMERIC_PROBES = ("dubias_300", "dubias_311", "dubias_323")
EXPECTED_COUNTS = {"dubias_300": 300, "dubias_311": 311, "dubias_323": 323}
PROBABILITY_NOTE = (
    "Закрытая вероятность внутри закреплённого банка Dubias: это не вероятность "
    "подлинности модели и не доказательство происхождения."
)

HELLINGER_CONFIDENCE = "Низкая · повторяется гипотеза стороннего банка, версия не подтверждена"
BACKEND_CONFIDENCE = {
    "native": "Гипотеза · Native выше порога закрытой вероятности банка; "
              "не подтверждает подлинность модели",
    "hybrid": "Гипотеза · согласие Native и Hellinger по правилу backend; "
              "не подтверждает подлинность модели",
}


class BackendError(ValueError):
    """Явная ошибка выбора или загрузки backend, без скрытой подмены другим."""


def minimum_length(expected_count):
    return dubias_native.minimum_numbers(expected_count)


def _series_check(rows):
    """Проверить, что серия соответствует плану и требованиям Native/Hybrid."""
    names = [row.get("probe") for row in rows]
    expected = list(NUMERIC_PROBES)
    counts = Counter(names)
    missing = [name for name in expected if not counts.get(name)]
    unexpected = sorted({str(name) for name in names if name not in EXPECTED_COUNTS})
    duplicates = sorted(name for name, count in counts.items()
                        if count > 1 and name in EXPECTED_COUNTS)
    complete = set(names) == set(expected) and not duplicates
    order_ok = names == expected
    check = {
        "expected_probes": expected,
        "observed_probes": names,
        "expected_counts": dict(EXPECTED_COUNTS),
        "complete": complete,
        "order_ok": order_ok,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "lengths": {name: None for name in expected},
        "minimum": {name: minimum_length(EXPECTED_COUNTS[name]) for name in expected},
    }
    problems = []
    if missing:
        problems.append("неполный набор числовых проб: отсутствуют " + ", ".join(missing))
    if unexpected:
        problems.append("неизвестные числовые пробы: " + ", ".join(unexpected))
    if duplicates:
        problems.append("повторные пробы в серии: " + ", ".join(duplicates))
    if complete and not order_ok:
        problems.append("нарушен порядок проб: " + ", ".join(map(str, names)))
    for row in rows:
        probe = row.get("probe")
        if probe not in EXPECTED_COUNTS:
            continue
        expected_count = EXPECTED_COUNTS[probe]
        sequence = row.get("sequence")
        if check["lengths"][probe] is None and isinstance(sequence, list):
            check["lengths"][probe] = len(sequence)
        if row.get("status", "ok") != "ok":
            problems.append(f"{probe}: статус ответа {row.get('status')!r}")
            continue
        if not isinstance(sequence, list):
            problems.append(f"{probe}: последовательность отсутствует")
            continue
        minimum = minimum_length(expected_count)
        if len(sequence) < minimum:
            problems.append(f"{probe}: длина {len(sequence)} меньше минимума {minimum}")
        elif len(sequence) > expected_count:
            problems.append(f"{probe}: длина {len(sequence)} больше запрошенной {expected_count}")
        elif any(type(value) is not int or not 1 <= value <= 355 for value in sequence):
            problems.append(f"{probe}: последовательность содержит недопустимые значения")
    return check, problems


class HellingerBackend:
    name = "hellinger"

    def __init__(self, bank=None):
        self.bank = bank

    @property
    def available(self):
        return self.bank is not None

    def evaluate(self, rows):
        batch = {}
        for row in rows:
            if row.get("sequence"):
                batch[row["probe"]] = row["sequence"]
        sequences = list(batch.values()) if set(batch) == set(NUMERIC_PROBES) else []
        verdict = dubias.rank(sequences, self.bank)
        return dict(verdict, ranking=verdict["ranking"][:5])

    def family(self, model):
        return self.bank["models"][model]["family"]

    def summary(self):
        return {}


class NativeBackend:
    name = "native"

    def __init__(self, detector, threshold=NATIVE_PRIMARY_THRESHOLD):
        self.detector = detector
        self.threshold = threshold

    @property
    def available(self):
        return True

    def family(self, model):
        bank = getattr(self.detector, "bank", None)
        if isinstance(bank, dict):
            models = bank.get("models")
            if isinstance(models, list):
                for item in models:
                    if isinstance(item, dict) and item.get("id") == model:
                        return item.get("family")
            elif isinstance(models, dict):
                item = models.get(model)
                if isinstance(item, dict):
                    return item.get("family")
        return None

    def _abstain(self, check, reason, error=False):
        return {
            "backend": "native",
            "ranking": [],
            "candidate": None,
            "candidate_family": None,
            "probability": None,
            "probability_scope": None,
            "probability_status": None,
            "calibration": None,
            "result_decision": None,
            "method": None,
            "evidence": None,
            "decision": None,
            "abstained": True,
            "abstention_reason": reason,
            "reason": reason,
            "probe_check": check,
            "threshold": self.threshold,
            "confidence": {
                "probability": None,
                "scope": None,
                "status": "unavailable",
                "note": PROBABILITY_NOTE,
            },
            "error": error,
        }

    def _record(self, result, check):
        if not isinstance(result, dict):
            return self._abstain(check, "Ошибка backend native: некорректный результат", error=True)
        results = result.get("results")
        if not isinstance(results, list):
            results = []
        top = results[0] if results and isinstance(results[0], dict) else None
        candidate = top.get("model") if top else None
        candidate_family = top.get("family") if top else None
        probability = result.get("probability")
        status = result.get("probability_status")
        scope = result.get("probability_scope")
        result_decision = result.get("decision")
        prediction = result.get("prediction")
        decision = None
        reason = None
        if result_decision != "scored":
            reason = (f"Native не вынес рейтинговое решение ({result_decision or 'нет данных'}); "
                      "идентификация не принята")
        elif probability is None or status != "reference_calibrated" or scope != "reference-closed-set":
            reason = "Калиброванная closed-set вероятность неприменима или недоступна; идентификация не принята"
        elif (not isinstance(probability, (int, float)) or isinstance(probability, bool)
              or not math.isfinite(probability) or not 0 <= probability <= 1):
            reason = "Некорректное значение closed-set вероятности; идентификация не принята"
        elif probability < self.threshold:
            reason = (f"Closed-set вероятность {probability:.6g} ниже порога "
                      f"{self.threshold:.6g}; идентификация не принята")
        elif not prediction or prediction != candidate:
            reason = "Native top-1 не совпадает с прогнозом; идентификация не принята"
        else:
            decision = prediction
        return {
            "backend": "native",
            "ranking": [dict(item) if isinstance(item, dict) else item for item in results[:5]],
            "candidate": candidate,
            "candidate_family": candidate_family,
            "probability": probability,
            "probability_scope": scope,
            "probability_status": status,
            "calibration": result.get("calibration"),
            "result_decision": result_decision,
            "prediction": prediction,
            "method": result.get("method"),
            "evidence": result.get("evidence"),
            "decision": decision,
            "abstained": decision is None,
            "abstention_reason": reason,
            "reason": reason if decision is None else
            "Гипотеза принята правилом backend Native по порогу closed-set вероятности",
            "probe_check": check,
            "threshold": self.threshold,
            "confidence": {
                "probability": probability,
                "scope": scope,
                "status": status,
                "note": PROBABILITY_NOTE,
            },
            "error": False,
        }

    def evaluate(self, rows):
        check, problems = _series_check(rows)
        if problems:
            reason = "Несовместимые или неполные числовые серии: " + "; ".join(problems)
            return self._abstain(check, reason)
        outputs = [{
            "text": ", ".join(str(value) for value in row["sequence"]),
            "expected_count": EXPECTED_COUNTS[row["probe"]],
        } for row in rows]
        try:
            result = self.detector.analyze(outputs)
        except Exception:
            return self._abstain(check, "Ошибка backend native при расчёте серии", error=True)
        return self._record(result, check)

    def summary(self):
        return {
            "threshold": self.threshold,
            "probability_scope": "reference-closed-set",
            "probability_note": PROBABILITY_NOTE,
            "holdout_metrics_applied": False,
            "limitations": [
                "Closed-set вероятность над закреплённым банком не является вероятностью "
                "подлинности модели или доказательством происхождения.",
                "Отказ (abstention) при недостаточных или несовместимых данных не является "
                "доказательством подмены модели.",
                "Метрики holdout не переносятся на реальные API без независимой валидации.",
            ],
        }


class HybridBackend:
    name = "hybrid"

    def __init__(self, native, hellinger, threshold=None):
        self.native = native
        self.hellinger = hellinger
        self.threshold = native.threshold if threshold is None else threshold

    @property
    def available(self):
        return self.native.available and self.hellinger.available

    def family(self, model):
        family = self.native.family(model)
        if family is None:
            family = self.hellinger.family(model)
        return family

    def evaluate(self, rows):
        native = self.native.evaluate(rows)
        check = native.get("probe_check") or {}
        incompatible = (native.get("abstention_reason") or "").startswith(
            "Несовместимые или неполные")
        compatible = bool(check.get("complete")) and bool(check.get("order_ok")) and not incompatible
        hellinger_decision = None
        hellinger_reason = None
        hellinger_error = False
        hellinger = {}
        if compatible:
            try:
                verdict = self.hellinger.evaluate(rows)
                if not isinstance(verdict, dict):
                    raise TypeError("Некорректный результат Hellinger")
                hellinger_decision = verdict.get("decision")
                hellinger_reason = verdict.get("reason")
                hellinger = verdict
            except Exception:
                hellinger_error = True
                hellinger_reason = "Ошибка backend hellinger при расчёте серии"
        else:
            hellinger_reason = "Hellinger не запускался: числовые серии несовместимы с требованиями backend"
        native_decision = native.get("decision")
        decision = None
        reason = None
        if native_decision is None:
            reason = native.get("abstention_reason") or "Native не принял решение"
        elif hellinger_error:
            reason = "Ошибка backend hellinger; идентификация не принята"
        elif hellinger_decision is None:
            reason = "Hellinger не дал решения; гибрид не принят"
        elif hellinger_decision != native_decision:
            reason = (f"Hellinger выбрал {hellinger_decision}, Native — {native_decision}; "
                      "гибрид не принят")
        else:
            decision = native_decision
        record = dict(native)
        record.update({
            "backend": "hybrid",
            "hellinger_decision": hellinger_decision,
            "hellinger_reason": hellinger_reason,
            "native_decision": native_decision,
            "decision": decision,
            "abstained": decision is None,
            "abstention_reason": reason,
            "reason": reason if decision is None else
            "Гипотеза принята правилом Hybrid: Native и Hellinger согласны",
            "threshold": self.threshold,
            "error": bool(native.get("error")) or hellinger_error,
            "components": {
                "native": {
                    "decision": native_decision,
                    "candidate": native.get("candidate"),
                    "probability": native.get("probability"),
                    "result_decision": native.get("result_decision"),
                    "reason": native.get("reason"),
                },
                "hellinger": hellinger or {"decision": None, "reason": hellinger_reason},
            },
        })
        return record

    def summary(self):
        return {
            "threshold": self.threshold,
            "probability_scope": "reference-closed-set",
            "probability_note": PROBABILITY_NOTE,
            "acceptance_rule": "Native decision scored, closed-set probability >= threshold, "
                               "and Hellinger decision equals Native top-1",
            "holdout_metrics_applied": False,
            "components": {"ranking": "native", "gate": "hellinger"},
            "limitations": [
                "Closed-set вероятность Native не является вероятностью подлинности модели.",
                "Гибрид принимает только согласованные решения Native и Hellinger; отказ не "
                "доказывает подмену модели и не является оценкой open-set.",
                "Метрики holdout не переносятся на реальные API без независимой валидации.",
            ],
        }


def load_detector(repo, revision=None):
    try:
        if revision is None:
            return dubias_native.load(repo)
        return dubias_native.load(repo, revision)
    except Exception:
        raise BackendError(
            "Не удалось загрузить закреплённый детектор Dubias для backend native/hybrid"
        ) from None


def _model_ids(value):
    models = value.get("models") if isinstance(value, dict) else None
    if isinstance(models, dict):
        return set(models)
    if isinstance(models, list):
        return {item.get("id") for item in models if isinstance(item, dict)}
    ids = getattr(value, "model_ids", None)
    return set(ids) if isinstance(ids, (list, tuple)) else None


def _components_compatible(detector, bank):
    if not isinstance(bank, dict):
        return False
    detector_commit = getattr(detector, "commit", None) or dubias_native.COMMIT
    commit = bank.get("commit")
    if commit is not None and commit != detector_commit:
        return False
    try:
        _, pinned, _ = dubias.resolve_revision(detector_commit)
    except ValueError:
        return False
    hashes = bank.get("input_hashes")
    if isinstance(hashes, dict):
        reference = hashes.get("data/unified_reference.jsonl")
        if reference is not None and reference != pinned["data/unified_reference.jsonl"]:
            return False
    bank_models = _model_ids(bank)
    detector_models = _model_ids(detector)
    if bank_models is not None and detector_models is not None and bank_models != detector_models:
        return False
    return True


def select(name, *, bank=None, repo="ref/dubias", detector=None,
           threshold=NATIVE_PRIMARY_THRESHOLD, revision=None):
    """Вернуть backend по имени. Ошибки загрузки явные, без fallback."""
    if name not in BACKENDS:
        raise BackendError(f"Неизвестный backend: {name}")
    if (isinstance(threshold, bool) or not isinstance(threshold, (int, float))
            or not 0 < threshold <= 1):
        raise BackendError("Некорректный порог backend")
    if name == "hellinger":
        return HellingerBackend(bank)
    if name == "hybrid" and bank is None:
        raise BackendError("Backend hybrid требует локальный банк Hellinger (--bank)")
    if detector is None:
        detector = load_detector(repo, revision)
    elif revision is not None:
        commit, _, _ = dubias.resolve_revision(revision)
        if getattr(detector, "commit", commit) != commit:
            raise BackendError("Детектор Native не соответствует выбранному срезу Dubias")
    native = NativeBackend(detector, threshold)
    if name == "native":
        return native
    if not _components_compatible(detector, bank):
        raise BackendError(
            "Компоненты hybrid несовместимы: детектор Native и банк Hellinger не совпадают"
        )
    return HybridBackend(native, HellingerBackend(bank), threshold)
