"""Синтетические демонстрационные отчёты для проверки интерфейса Stinger Model Verify.

Все данные вымышлены и помечены как synthetic: они не являются измерениями
реального провайдера. Модуль не выполняет сетевых запросов и не читает ключи.

Запуск: py demo_report.py
Результат: reports/demo/<сценарий>/report.json и report.html
"""

import json
import sys
from pathlib import Path

import report

OUTPUT = Path("reports") / "demo"
COMPARE_OUTPUT = OUTPUT / "compare"

LIMITATIONS = [
    "Данные синтетические и не описывают реальный API.",
    "Статистическое совпадение не подтверждает происхождение модели.",
    "Закрытая вероятность банка не является вероятностью подлинности модели.",
]

GUARD_PROFILE_DIGEST = "demo-guard-profile-digest-v1"
GUARD_LIMITATIONS = [
    "Результаты Guard Check синтетические и не описывают реальный API.",
    "Эвристики и сигналы Guard Check некалиброваны и не являются вероятностью подлинности модели.",
]
GUARD_ATTRIBUTION = {"upstream": "Guard Check (MIT)", "scope": "synthetic demo"}


def guard_tokenizer_ok(best="demo-tokenizer-alpha", similarity=0.86):
    return {
        "status": "ok", "evidence_status": "uncalibrated", "evidence_sufficient": False,
        "calibrated": False, "ranking_possible": True,
        "best": {"tokenizer": best, "mean_l1": 0.12, "mean_rel_err": 0.07,
                 "similarity": similarity, "similarity_kind": "heuristic_diagnostic",
                 "probes_compared": 16},
        "ranking": [{"tokenizer": best, "similarity": similarity, "probes_compared": 16}],
        "coverage": {"measured_probes": 16, "upstream_probes": 16, "compared_probes": 16},
        "comparable_candidates": 2, "single_comparable_candidate": False,
        "ambiguous": False, "notes": ["similarity — эвристическая оценка, не вероятность подлинности."],
    }


def guard_tokenizer_insufficient(reason="Кандидаты токенизатора неразличимы или данных мало"):
    return {"status": "insufficient", "evidence_status": "insufficient",
            "evidence_sufficient": False, "calibrated": False, "ranking_possible": False,
            "reason": reason, "insufficient_reasons": [reason]}


def guard_usage(status="consistent", abs_diff=0.0, ratio=0.0, tolerance=True):
    return {"status": status, "non_stream_input": 1200,
            "stream_input": 1200 + abs_diff if status == "discrepant" else 1200,
            "abs_diff": abs_diff, "diff_ratio": ratio,
            "within_upstream_tolerance": tolerance, "heuristic": True}


def guard_stream_ok(ttft_ms=312.0, tokens_per_sec=46.7, buffered=False):
    return {
        "status": "ok", "ttft_ms": ttft_ms, "total_ms": 1450.0,
        "tokens_per_sec": tokens_per_sec, "tokens_per_sec_approximate": True,
        "end_to_end_visible_tokens_per_sec": 44.1, "reported_api_tokens_per_sec": 48.0,
        "chunk_count": 120, "median_gap_ms": 8.5, "p95_gap_ms": 19.0, "burstiness": 0.22,
        "buffered_suspected": buffered,
        "buffered_reason": "Первый текстовый чанк появился позже ожидаемого." if buffered else None,
        "notes": ["Скорость видимого текста приблизительна."],
    }


def guard_rows_partial(analysis=None):
    samples = [{"probe": "math", "round": 1, "status": "ok",
                "analysis": analysis or guard_stream_ok(ttft_ms=355.0, tokens_per_sec=40.0)}]
    samples.append({"probe": "reasoning", "round": 1, "status": "invalid",
                    "reason": "Повреждённые данные потоковой телеметрии"})
    return {"version": 1, "status": "partial", "total_rows_with_telemetry": 3,
            "returned_samples": 2, "samples": samples}


def guard_offline(tokenizer=None, usage=None, stream=None, stream_rows=None,
                  measurement_error=None):
    entry = {}
    sections = {}
    if tokenizer is not None:
        sections["tokenizer"] = tokenizer
    if usage is not None:
        sections["usage_parity"] = usage
    if stream is not None:
        sections["stream"] = stream
    if sections:
        entry["measurements"] = {"version": 1, "kind": "synthetic-measurements",
                                 "protocol": "chat", "sections": sections}
    if stream_rows is not None:
        entry["stream_rows"] = stream_rows
    doc = {"version": 1, "kind": "stinger.guard-check-offline",
           "attribution": dict(GUARD_ATTRIBUTION), "limitations": list(GUARD_LIMITATIONS),
           "results": {"chat": entry} if entry else {}}
    if tokenizer is not None:
        doc["profile"] = {"digest": GUARD_PROFILE_DIGEST, "tokenizers": ["demo-tokenizer-alpha"],
                          "origin": {"declared": {}, "verified": {}}}
    if measurement_error:
        doc["measurement_error"] = measurement_error
    return doc


def guard_cache(status="observed"):
    if status == "observed":
        return {"kind": "prompt_cache", "status": "observed", "cache_read_observed": True,
                "cold_read": 0, "warm_read": 2048, "delta_read": 2048,
                "cold_write": 2048, "warm_write": 0, "cold_input_total": 4096,
                "warm_input_total": 4096, "usage_consistent": True, "reason": None,
                "http_status": 200, "note": "Тёплый запрос вернул cache_read."}
    if status == "inconsistent_usage":
        return {"kind": "prompt_cache", "status": "inconsistent_usage",
                "cache_read_observed": True, "cold_read": 0, "warm_read": 0,
                "delta_read": 0, "usage_consistent": False,
                "reason": "cache_read не согласован с usage", "http_status": 200,
                "note": "Счётчики cache и usage расходятся."}
    if status == "not_observed":
        return {"kind": "prompt_cache", "status": "not_observed", "cache_read_observed": False,
                "cold_read": 0, "warm_read": 0, "delta_read": 0, "usage_consistent": True,
                "reason": None, "http_status": 200, "note": "cache_read не наблюдался."}
    return {"kind": "prompt_cache", "status": "insufficient",
            "reason": "missing_warm_measurement", "cold_read": 0, "warm_read": None,
            "usage_consistent": None, "note": "Нет тёплого измерения."}


def guard_vision(status="task_completed"):
    sample = {"status": status, "code_hit": status == "task_completed",
              "shape_hit": status in ("task_completed", "partial"),
              "expected_code": "VRF-1234", "expected_color": "red",
              "expected_shape": "circle",
              "reason": None if status == "task_completed" else "response_missing",
              "http_status": 200 if status != "insufficient" else None}
    return {"kind": "vision", "status": status, "code_hit": sample["code_hit"],
            "shape_hit": sample["shape_hit"], "expected_code": "VRF-1234",
            "expected_color": "red", "expected_shape": "circle",
            "reason": sample["reason"], "http_status": sample["http_status"],
            "samples": [sample], "note": "Vision-диагностика по синтетической картинке."}


def guard_long_context(status="all_found"):
    hits = {"all_found": 3, "partial": 2, "none_found": 0}.get(status, None)
    sample = {"status": status, "hits": hits, "expected_count": 3,
              "found_positions": ["RECORD-10", "RECORD-50", "RECORD-90"][:hits or 0],
              "missing_positions": ["RECORD-10", "RECORD-50", "RECORD-90"][(hits or 0):],
              "reason": None if hits is not None else "request_failed"}
    return {"kind": "long_context", "status": status, "samples": [sample],
            "note": "Проверка меток на трёх позициях длинного контекста."}


def guard_logprobs(status="valid"):
    sample = {"status": status, "has_logprobs": status != "unsupported",
              "errors": [] if status in ("valid", "unsupported") else [{"code": "logprobs_missing"}],
              "diagnostic_summary": {"entries_count": 5, "mean_top_probability_mass": 0.92}
              if status == "valid" else None,
              "reason": None if status in ("valid", "unsupported") else "logprobs_missing"}
    return {"kind": "logprobs", "status": status, "samples": [sample],
            "note": "Структурная проверка logprobs."}


def guard_tool_calls(status="valid"):
    errors = [] if status == "valid" else [{"code": "invalid_arguments"}]
    sample = {"status": status, "errors": errors, "call_count": 1,
              "valid_call_count": 1 if status == "valid" else 0}
    return {"kind": "tool_calls", "status": status, "errors": errors,
            "call_count": sample["call_count"], "valid_call_count": sample["valid_call_count"],
            "samples": [sample]}


def guard_structured(status="valid"):
    errors = [] if status != "invalid" else [{"code": "schema_mismatch"}]
    unsupported = ["patternProperties"] if status == "unsupported" else []
    sample = {"status": status, "errors": errors, "unsupported": unsupported}
    return {"kind": "structured_output", "status": status, "errors": errors,
            "unsupported": unsupported, "samples": [sample]}


def guard_crypto(status="unverified"):
    record = {
        "index": 0, "protocol": "anthropic", "family": "demo", "artifact_type": "signature",
        "status": status,
        "reasons": ["offline_evidence_not_authenticated"] if status == "unverified"
        else ["replay_detected"],
        "supported_protocol": True, "artifact_present": True,
        "artifact_sha256": "00" * 32, "challenge_binding": "bound",
        "replay_detected": status == "invalid",
        "replay_checks": {"valid_status": 200, "tamper_status": 200, "forged_status": 400},
        "verifier": {"kind": "local-diagnostic", "key_fingerprint": "demo-fp",
                     "trusted": False},
        "cross_verifier": {"status": "not_checked", "prefix_mismatch": None},
        "prefix_binding_status": "not_checked",
        "local_integrity": "verified_local_integrity_only",
        "tamper_accepted": None, "forged_accepted": None, "verifier_rejected": None,
        "proof_scope": "Диагностическое наблюдение, не доказательство происхождения.",
        "diagnostic_only": True,
    }
    return {"kind": "crypto", "status": status, "summary": {status: 1}, "records": [record],
            "all_valid": False, "any_invalid": status == "invalid",
            "proof_scope": "Диагностическое наблюдение, не доказательство происхождения.",
            "note": "Импортированные данные не аутентифицированы."}


def guard_advanced(sections=None, crypto=None):
    entry = dict(sections or {})
    doc = {"version": 1, "kind": "stinger.guard-check-advanced",
           "attribution": dict(GUARD_ATTRIBUTION), "limitations": list(GUARD_LIMITATIONS),
           "results": {"chat": entry} if entry else {}}
    if crypto is not None:
        doc["evidence"] = {"version": 1, "kind": "stinger.guard-advanced-evidence",
                           "attribution": dict(GUARD_ATTRIBUTION),
                           "limitations": list(GUARD_LIMITATIONS),
                           "sections": {"crypto": crypto}}
    return doc


def features(empty=False):
    supported = (0, 0, 0, 0, 0) if empty else (10, 5, 2, 2, 5)
    correct = (0, 0, 0, 0, 0) if empty else (0, 5, 0, 0, 5)
    return {"choice0": {"supported": supported[0], "attempts": 10, "correct": correct[0]},
            "math": {"supported": supported[1], "attempts": 5, "correct": correct[1]},
            "tool": {"supported": supported[2], "attempts": 2, "correct": correct[2]},
            "reasoning": {"supported": supported[3], "attempts": 3, "correct": correct[3]},
            "context_4096": {"supported": supported[4], "attempts": 5, "correct": correct[4]}}


def metrics(empty=False):
    if empty:
        return {}
    return {"choice0": {"latency_s": {"median": 0.62, "stddev": 0.05, "n": 10}},
            "math": {"latency_s": {"median": 1.24, "stddev": 0.11, "n": 5},
                     "ttft_s": {"median": 0.31, "stddev": 0.045, "n": 5},
                     "tokens_s": {"median": 46.7, "stddev": 2.4, "n": 5}},
            "tool": {"latency_s": {"median": 0.82, "stddev": 0.04, "n": 2}},
            "reasoning": {"latency_s": {"median": 2.1, "stddev": 0.12, "n": 2},
                          "ttft_s": {"median": 0.45, "stddev": 0.03, "n": 2},
                          "tokens_s": {"median": 18.5, "stddev": 1.1, "n": 2}},
            "context_4096": {"latency_s": {"median": 2.8, "stddev": None, "n": 5}}}


def ranking(alpha_first=False):
    if alpha_first:
        return [{"model": "demo-alpha / 2026-01", "distance": .14, "samples": 12,
                 "pro": ["Близкое распределение ответов", "Совпадение дельт usage"],
                 "con": ["Недостаточно измерений"], "source": "Сторонний эталон"},
                {"model": "demo-beta / 2026-01", "distance": .43, "samples": 10,
                 "pro": [], "con": ["Отличаются распределения"], "source": "Пользовательский эталон"}]
    return [{"model": "demo-beta / 2026-01", "distance": .14, "samples": 12,
             "pro": ["Близкое распределение ответов", "Совпадение дельт usage"],
             "con": ["Недостаточно измерений", "Сторонний источник"], "source": "Сторонний эталон"},
            {"model": "demo-alpha / 2026-01", "distance": .43, "samples": 10,
             "pro": ["Поддерживается JSON Schema"],
             "con": ["Отличаются распределения", "Отличаются входные дельты"],
             "source": "Пользовательский эталон"}]


def protocol(candidate="demo-beta / 2026-01", confidence=None, issues=(), routing=(),
             success=24, attempts=25, ranked=None, number_rank=None, feature_data=None,
             metric_data=None):
    family = "Demo" if candidate and candidate != "Не определено" else "Не определено"
    data = {"candidate": candidate, "candidate_family": family,
            "confidence": confidence or "Низкая · гипотеза стороннего банка, версия не подтверждена",
            "success": success, "attempts": attempts,
            "context_recalled_input_tokens": 4096 if success else None,
            "issues": list(issues), "routing": list(routing),
            "stability": "Лидер наблюдался в нескольких повторах. Независимая точность неизвестна.",
            "ranking": ranking() if ranked is None else ranked,
            "dubias": ["demo-beta", "demo-alpha"],
            "features": features() if feature_data is None else feature_data,
            "metrics": metrics() if metric_data is None else metric_data,
            "fingerprint": {"hist": [{"3": 3, "7": 2}], "samples": 5}, "rows": []}
    if number_rank:
        data["number_rank"] = number_rank
    return data


def document(**overrides):
    doc = {"version": 1, "synthetic": True, "provider": "Demo Router",
           "model": "demo-alpha / 2026-01", "mode": "forensic",
           "timestamp": "2026-01-01T12:00:00Z",
           "estimate_usd": "0.010", "usage_usd": "0.007", "usage_complete": True,
           "billing_usd": None, "difference_usd": None,
           "plan": {"requests": 25, "input_tokens": 8400, "output_tokens": 1240, "seconds": 1500},
           "limitations": LIMITATIONS,
           "results": {"chat": protocol()}}
    doc.update(overrides)
    return doc


def confirm():
    doc = document(model="demo-alpha / 2026-01", results={"chat": protocol(
        candidate="demo-alpha / 2026-01", issues=(), routing=[], ranked=ranking(alpha_first=True),
        confidence="Низкая · гипотеза стороннего банка, версия не подтверждена")})
    doc["guard_check_offline"] = guard_offline(
        tokenizer=guard_tokenizer_ok(), usage=guard_usage(),
        stream=guard_stream_ok())
    doc["guard_check_advanced"] = guard_advanced({
        "prompt_cache": guard_cache("observed"), "vision": guard_vision("task_completed"),
        "tool_calls": guard_tool_calls("valid"),
        "structured_output": guard_structured("valid"),
        "long_context": guard_long_context("all_found"),
        "logprobs": guard_logprobs("valid"),
    })
    return doc


def mismatch():
    doc = document(results={"chat": protocol(
        issues=["Заявленная модель отличается от ближайшего кандидата.",
                "Расход входных токенов отличается от эталона заявленной модели"],
        routing=["В отдельных повторах изменился идентификатор ответа. Возможен алиас."])})
    doc["guard_check_offline"] = guard_offline(
        tokenizer=guard_tokenizer_insufficient("Кандидаты токенизатора слишком близки"),
        usage=guard_usage("discrepant", abs_diff=180.0, ratio=0.15, tolerance=False),
        stream=guard_stream_ok(ttft_ms=520.0, tokens_per_sec=31.0, buffered=True))
    doc["guard_check_advanced"] = guard_advanced({
        "prompt_cache": guard_cache("inconsistent_usage"),
        "vision": guard_vision("not_recognized"),
        "tool_calls": guard_tool_calls("invalid"),
        "structured_output": guard_structured("unsupported"),
        "long_context": guard_long_context("partial"),
        "logprobs": guard_logprobs("invalid"),
    }, crypto=guard_crypto("invalid"))
    return doc


def insufficient():
    series_reason = "Кандидаты близки или ответ вне калибровочного диапазона"
    doc = document(results={"chat": protocol(
        candidate="Не определено",
        confidence="Не определено, недостаточно различимых эталонов или повторов",
        issues=(), routing=[], ranked=[], success=24, attempts=25,
        number_rank={"backend": "hellinger", "decision": None, "abstained": True,
                     "abstention_reason": "Только одна серия приняла гипотезу; требуется согласие минимум двух серий",
                     "series": [
                         {"decision": None, "reason": series_reason,
                          "ranking": [{"model": "demo-beta / 2026-01", "distance": 0.096, "samples": 84,
                                       "trust": "third-party"},
                                      {"model": "demo-alpha / 2026-01", "distance": 0.104, "samples": 29,
                                       "trust": "third-party"}]},
                         {"decision": None, "reason": series_reason,
                          "ranking": [{"model": "demo-alpha / 2026-01", "distance": 0.087, "samples": 83,
                                       "trust": "third-party"}]}]})})
    doc["guard_check_offline"] = guard_offline(
        tokenizer=guard_tokenizer_insufficient("Меньше четырёх общих проб с эталонами профиля"),
        usage=guard_usage("insufficient"),
        stream_rows=guard_rows_partial())
    doc["guard_check_offline"]["results"]["chat"]["measurements"]["sections"]["usage_parity"][
        "reason"] = "Нужны положительные счётчики входа для обоих режимов"
    doc["guard_check_advanced"] = guard_advanced({
        "prompt_cache": guard_cache("insufficient"),
        "vision": guard_vision("partial"),
        "tool_calls": guard_tool_calls("insufficient"),
        "long_context": guard_long_context("none_found"),
        "logprobs": guard_logprobs("insufficient"),
    })
    return doc


def error():
    reason = "Ошибка backend native при расчёте серии"
    doc = document(results={"chat": protocol(
        candidate="Не определено",
        success=0, attempts=25, issues=["Не все запросы завершились успешно"], routing=[], ranked=[],
        confidence="Не определено, недостаточно различимых эталонов или повторов",
        feature_data=features(empty=True), metric_data=metrics(empty=True),
        number_rank={"backend": "native", "decision": None, "abstained": True,
                     "abstention_reason": reason,
                     "series": [{"decision": None, "error": True, "abstention_reason": reason,
                                 "reason": reason, "ranking": []}]})})
    doc["guard_check_offline"] = guard_offline(
        tokenizer=guard_tokenizer_insufficient("Профиль токенизатора не передан"),
        stream_rows={"version": 1, "status": "insufficient", "total_rows_with_telemetry": 1,
                     "returned_samples": 1,
                     "samples": [{"probe": "math", "round": 1, "status": "invalid",
                                  "reason": "Повреждённые данные потоковой телеметрии"}]},
        measurement_error="Протокол измерений отсутствует в отчёте")
    doc["guard_check_advanced"] = guard_advanced({
        "prompt_cache": guard_cache("insufficient"),
        "vision": guard_vision("insufficient"),
        "tool_calls": guard_tool_calls("invalid"),
        "structured_output": guard_structured("invalid"),
        "logprobs": guard_logprobs("unsupported"),
    })
    return doc


def native():
    series = {
        "ranking": [{"model": "demo-alpha / 2026-01", "family": "Demo", "score": 0.93, "probability": 0.91},
                    {"model": "demo-beta / 2026-01", "family": "Demo", "score": 0.07, "probability": 0.09}],
        "candidate": "demo-alpha / 2026-01",
        "decision": "demo-alpha / 2026-01",
        "reason": "Гипотеза принята правилом backend Native по порогу closed-set вероятности",
        "probability": 0.91, "probability_scope": "reference-closed-set",
        "probability_status": "reference_calibrated", "threshold": 0.5,
        "calibration": {"method": "ranking-temperature", "tau": 4.3},
        "confidence": {"probability": 0.91, "scope": "reference-closed-set",
                       "status": "reference_calibrated",
                       "note": "Закрытая вероятность внутри банка Dubias не является вероятностью подлинности модели."},
        "probe_check": {"complete": True, "order_ok": True},
        "error": False,
    }
    data = protocol(
        candidate="demo-alpha / 2026-01", issues=(), routing=[], ranked=ranking(alpha_first=True),
        confidence="Гипотеза · Native выше порога закрытой вероятности банка; не подтверждает подлинность модели",
        number_rank={"backend": "native", "decision": "demo-alpha / 2026-01", "abstained": False,
                     "threshold": 0.5, "probability_scope": "reference-closed-set",
                     "probability_note": "Закрытая вероятность внутри закреплённого банка: это не вероятность подлинности модели.",
                     "holdout_metrics_applied": False,
                     "limitations": ["Closed-set вероятность над закреплённым банком не является вероятностью подлинности модели.",
                                     "Метрики holdout не переносятся на реальные API без независимой валидации."],
                     "series": [series, dict(series, ranking=list(series["ranking"]))]})
    doc = document(model="demo-alpha / 2026-01", results={"chat": data})
    doc["guard_check_advanced"] = guard_advanced({
        "prompt_cache": guard_cache("observed"),
        "structured_output": guard_structured("unsupported"),
    }, crypto=guard_crypto("unverified"))
    return doc


def scenarios():
    return {"confirm": confirm(), "mismatch": mismatch(), "insufficient": insufficient(),
            "error": error(), "native": native()}


def comparison_sets():
    """Синтетические наборы отчётов для офлайн-сравнения (только вымышленные данные)."""
    alpha = confirm()
    alpha.update(provider="Demo Router", model="demo-alpha / 2026-01",
                 timestamp="2026-01-01T12:00:00Z", rates_usd_m=["0.5", "1.5"], usage_usd="0.02",
                 usage_complete=True)
    alpha["results"]["chat"]["rows"] = (
        [{"probe": "choice0", "status": "ok", "input": 1000, "output": 200} for _ in range(24)] +
        [{"probe": "math", "status": "error", "input": 1000, "output": 200}])
    alpha["guard_check_offline"] = guard_offline(
        tokenizer=guard_tokenizer_ok("demo-tokenizer-alpha", 0.86),
        usage=guard_usage(), stream=guard_stream_ok(ttft_ms=310.0, tokens_per_sec=46.7))
    alpha["guard_check_advanced"] = guard_advanced({
        "prompt_cache": guard_cache("observed"), "vision": guard_vision("task_completed"),
        "tool_calls": guard_tool_calls("valid"),
        "structured_output": guard_structured("valid"),
        "long_context": guard_long_context("all_found"), "logprobs": guard_logprobs("valid"),
    })
    beta = mismatch()
    beta.update(provider="Demo Second", model="demo-gamma / 2026-01",
                timestamp="2026-01-02T12:10:00Z")
    beta["guard_check_offline"] = guard_offline(
        tokenizer=guard_tokenizer_ok("demo-tokenizer-beta", 0.78),
        usage=guard_usage("discrepant", abs_diff=180.0, ratio=0.15, tolerance=False),
        stream=guard_stream_ok(ttft_ms=290.0, tokens_per_sec=40.0))
    beta["guard_check_advanced"] = guard_advanced({
        "prompt_cache": guard_cache("not_observed"),
        "vision": guard_vision("partial"),
        "tool_calls": guard_tool_calls("valid"),
        "structured_output": guard_structured("unsupported"),
        "long_context": guard_long_context("partial"),
        "logprobs": guard_logprobs("invalid"),
    })

    forensic = confirm()
    forensic.update(provider="Demo Router", model="demo-alpha / 2026-01",
                    timestamp="2026-01-01T12:00:00Z")
    quick = confirm()
    quick.update(mode="quick", provider="Demo Router", model="demo-alpha / 2026-01",
                 timestamp="2026-01-03T09:00:00Z", stop="Проверка остановлена: исчерпан бюджет")
    quick["guard_check_offline"] = guard_offline(stream_rows=guard_rows_partial())
    quick.pop("guard_check_advanced", None)
    native_doc = native()
    native_doc.update(timestamp="2026-01-04T10:00:00Z")

    partial = confirm()
    partial.update(provider="Demo Partial", model="demo-alpha / 2026-01",
                   timestamp="2026-01-05T08:00:00Z")
    partial["results"]["chat"]["attempts"] = None
    partial["guard_check_offline"] = guard_offline(
        tokenizer=guard_tokenizer_ok("demo-tokenizer-alpha", 0.84),
        usage=guard_usage("insufficient"), stream_rows=guard_rows_partial())
    broken_feature = confirm()
    broken_feature.update(provider="Demo Partial", model="demo-alpha / 2026-01",
                          timestamp="2026-01-05T08:05:00Z", usage_complete=False, estimate_usd=None)
    broken_feature["results"]["chat"].update(success=None, attempts=None)
    broken_feature["results"]["chat"]["features"]["math"] = "повреждённое значение"
    broken_feature["guard_check_offline"] = guard_offline(
        tokenizer=guard_tokenizer_ok("demo-tokenizer-alpha", 0.82),
        usage=guard_usage(), stream=guard_stream_ok(ttft_ms=340.0, tokens_per_sec=44.0))
    broken_feature["guard_check_advanced"] = guard_advanced({
        "vision": guard_vision("partial"), "structured_output": guard_structured("unsupported"),
    })
    corrupt = mismatch()
    corrupt.update(provider="Demo Corrupt", model="demo-gamma / 2026-01",
                   timestamp="2026-01-05T08:10:00Z")
    corrupt["results"]["chat"] = "повреждённые данные протокола"

    return {
        "comparable": [("alpha-confirm", alpha), ("beta-mismatch", beta)],
        "incomparable": [("forensic-alpha", forensic), ("quick-alpha", quick),
                         ("native-alpha", native_doc)],
        "incomplete": [("partial-missing-counters", partial),
                       ("partial-broken-feature", broken_feature),
                       ("corrupt-protocol", corrupt)],
    }


def write_comparison():
    import compare
    for name, docs in comparison_sets().items():
        folder = COMPARE_OUTPUT / name
        folder.mkdir(parents=True, exist_ok=True)
        paths = []
        for filename, doc in docs:
            path = folder / f"{filename}.json"
            path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf8")
            paths.append(path)
        if name == "incomplete":
            broken = folder / "broken.json"
            broken.write_text("{broken json", encoding="utf8")
            paths.append(broken)
        target = compare.export(compare.load(paths), folder / "compare")
        print(target / "compare.html")


def main():
    for name, doc in scenarios().items():
        folder = OUTPUT / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "report.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf8")
        (folder / "report.html").write_text(report.render(doc), encoding="utf8")
        print(folder / "report.html")
    if "--compare" in sys.argv[1:]:
        write_comparison()


if __name__ == "__main__":
    main()
