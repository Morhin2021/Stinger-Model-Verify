import json
import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

import demo_report
import report
from report import render


def hero(page):
    match = re.search(r'<section class="hero[^>]*>.*?</section>', page, re.S)
    return match.group(0) if match else ""


def simple_part(page):
    marker = '<section class="panel expert-only"><div class="panel-top"><h2>Полная диагностика</h2>'
    return page.split(marker, 1)[0]


def sample_report():
    """Illustrative material for visually inspecting the report; no model measurements."""
    data = {
        "candidate": "demo-beta / 2026-01",
        "candidate_family": "Demo",
        "confidence": "Недостаточно независимых данных для подтверждения версии.",
        "success": 24, "attempts": 25, "context_recalled_input_tokens": 4096,
        "issues": ["Заявленная модель отличается от ближайшего кандидата."],
        "routing": ["В отдельных повторах изменился идентификатор ответа. Возможен алиас."],
        "stability": "Лидер наблюдался в нескольких повторах. Независимая точность неизвестна.",
        "ranking": [
            {"model": "demo-beta / 2026-01", "distance": .14, "samples": 12,
             "pro": ["Близкое распределение ответов", "Совпадение дельт usage"],
             "con": ["Недостаточно измерений", "Сторонний источник"],
             "source": "Сторонний эталон"},
            {"model": "demo-alpha / 2026-01", "distance": .43, "samples": 10,
             "pro": ["Поддерживается JSON Schema"],
             "con": ["Отличаются распределения", "Отличаются входные дельты"],
             "source": "Пользовательский эталон"},
        ],
        "dubias": ["demo-beta", "demo-alpha"],
        "features": {
            "choice0": {"supported": 5, "attempts": 5, "correct": 0},
            "math": {"supported": 5, "attempts": 5, "correct": 5},
            "tool": {"supported": 1, "attempts": 1, "correct": 0},
            "reasoning": {"supported": 0, "attempts": 1, "correct": 0},
            "context_4096": {"supported": 1, "attempts": 1, "correct": 1},
        },
        "metrics": {
            "choice0": {"latency_s": {"median": 0.62, "stddev": 0.05, "n": 5}},
            "math": {"latency_s": {"median": 1.24, "stddev": 0.11, "n": 5},
                     "ttft_s": {"median": .31, "stddev": .045, "n": 5},
                     "tokens_s": {"median": 46.7, "stddev": 2.4, "n": 5}},
            "context_4096": {"latency_s": {"median": 2.8, "stddev": None, "n": 1}},
        },
        "fingerprint": {"hist": [{"3": 3, "7": 2}], "samples": 5},
        "rows": []
    }
    return {
        "version": 1, "synthetic": True, "provider": "Demo Router",
        "model": "demo-alpha / 2026-01", "mode": "forensic",
        "timestamp": "2026-01-01T12:00:00Z",
        "estimate_usd": "0.010", "usage_usd": "0.007", "usage_complete": True,
        "billing_usd": None, "difference_usd": None,
        "plan": {"requests": 25, "input_tokens": 8400, "output_tokens": 1240, "seconds": 1500},
        "limitations": ["Данные синтетические и не описывают реальный API.",
                        "Статистическое совпадение не подтверждает происхождение модели."],
        "results": {"chat": data}
    }


class Inspector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.attrs = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.append(dict(attrs))


class ReportTests(unittest.TestCase):
    def test_self_contained_report(self):
        page = render(sample_report())
        inspector = Inspector()
        inspector.feed(page)
        self.assertIn("Синтетический пример", page)
        self.assertIn("Достаточность доказательств", page)
        self.assertIn("demo-beta / 2026-01", page)
        self.assertIn("Совпадение дельт usage", page)
        self.assertIn("Возможен алиас", page)
        self.assertIn('style="width:14.00%"', page)
        self.assertIn("0.31", page)
        self.assertIn("default-src 'none'", page)
        self.assertIn("name=\"viewport\"", page)
        self.assertIn("prefers-reduced-motion", page)
        self.assertIn("focus-visible", page)
        self.assertIn("table", inspector.tags)
        self.assertIn("summary", inspector.tags)
        self.assertIn({"class": "skip", "href": "#content"}, inspector.attrs)
        self.assertTrue(any(attrs.get("tabindex") == "0" and attrs.get("role") == "region"
                            for attrs in inspector.attrs))
        self.assertTrue(any(attrs.get("id") == "content" for attrs in inspector.attrs))
        self.assertFalse({"script", "iframe", "link", "object", "img"} & set(inspector.tags))
        self.assertTrue(all(not any(k.startswith("on") or k == "src" for k in attrs)
                            for attrs in inspector.attrs))

    def test_escape_transitive_content_and_invalid_distance(self):
        attack = '"><script>alert(1)</script><img src=x onerror=alert(2)>'
        doc = sample_report()
        doc.update(model=attack, provider=attack, limitations=[attack], stop=attack)
        data = doc["results"].pop("chat")
        doc["results"][attack] = data
        data.update(candidate=attack, confidence=attack, routing=[attack], issues=[attack],
                    stability=attack, dubias=[attack], fingerprint={attack: attack})
        data["ranking"][0].update(model=attack, source=attack, pro=[attack], con=[attack], distance=attack)
        page = render(doc)
        self.assertNotIn("<script>", page)
        self.assertNotIn("<img", page)
        self.assertNotIn('style="width:">&lt;', page)
        self.assertIn("&lt;script&gt;", page)

    def test_mvp_and_missing_results(self):
        legacy = {"version": 1, "model": "old", "provider": "test", "planned": 4,
                  "usage_complete": False, "limitations": "MVP limitations",
                  "results": {"chat": {"candidate": "Не определено", "references": [
                      {"model": "legacy", "provider": "official", "distance": 0.5,
                       "tokenizer_match": False, "samples": 5}], "rows": []}}}
        page = render(legacy)
        self.assertIn("Разности входного usage отличаются", page)
        self.assertIn("Счётчики получены частично", page)
        self.assertIn("MVP limitations", page)
        self.assertIn("Нет измерений для графика", page)
        self.assertIn("Нет результатов", render({"model": "empty", "results": {}}))


class ReportModeTests(unittest.TestCase):
    def test_expert_toggle_and_themes_offline(self):
        page = render(sample_report())
        inspector = Inspector()
        inspector.feed(page)
        ids = {attrs.get("id") for attrs in inspector.attrs}
        self.assertIn("expert", ids)
        self.assertIn("theme-light", ids)
        self.assertIn("theme-dark", ids)
        self.assertTrue(any(attrs.get("role") == "switch" for attrs in inspector.attrs))
        self.assertIn('name="theme"', page)
        self.assertIn("#expert:checked ~ main .expert-only", page)
        self.assertIn(".expert-only { display:none; }", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)
        self.assertNotIn("url(", page)
        self.assertFalse({"script", "iframe", "link", "object", "img"} & set(inspector.tags))

    def test_simple_verdict_and_metrics(self):
        page = render(sample_report())
        for text in ("Итог проверки", "Заявленная модель", "Наиболее вероятный кандидат",
                     "Достаточность доказательств", "Успешные ответы", "Стоимость и скорость",
                     "Признаки несоответствия", "Экспертный режим", "Первый токен, с",
                     "Скорость, токенов/с", "Задержка, с", "Как читать статусы"):
            self.assertIn(text, page)
        self.assertIn("не доказывает подмену модели", page)

    def test_confirm_insufficient_and_error_states(self):
        confirming = sample_report()
        confirming["model"] = "demo-beta / 2026-01"
        confirming["results"]["chat"].update(issues=[], routing=[])
        page = render(confirming)
        self.assertIn('class="hero tone-ok"', page)
        self.assertIn("Признаки согласуются с заявленной моделью.", hero(page))
        self.assertIn("не доказывают подлинность", hero(page))
        self.assertIn("Принят по записанным данным отчёта", hero(page))

        unknown = sample_report()
        data = unknown["results"]["chat"]
        data.update(candidate="Не определено", candidate_family="Не определено", issues=[], routing=[],
                    confidence="Не определено, недостаточно различимых эталонов или повторов")
        data.pop("ranking", None)
        page = render(unknown)
        self.assertIn('class="hero tone-neutral"', page)
        self.assertIn("Данных недостаточно для вывода.", hero(page))
        self.assertIn("Отсутствие решения не является признаком подмены", hero(page))
        self.assertNotIn("Принят", hero(page))

        broken = sample_report()
        broken["results"]["chat"].update(success=0, attempts=25,
                                         issues=["Не все запросы завершились успешно"])
        page = render(broken)
        self.assertIn('class="hero tone-bad"', page)
        self.assertIn("Проверка не завершена из-за технической ошибки.", hero(page))
        self.assertIn("не является признаком подмены", hero(page))
        self.assertNotIn("Принят", hero(page))
        self.assertIn("Не подтверждён: техническая ошибка", hero(page))

    def test_metric_grid_six_three_two_and_contrast(self):
        page = render(sample_report())
        simple = simple_part(page)
        self.assertIn('<div class="grid metric-grid metric-six">', simple)
        for css in ("repeat(6, minmax(0, 1fr))", "repeat(3, minmax(0, 1fr))",
                    "repeat(2, minmax(0, 1fr))", "@media (max-width:72rem)",
                    "@media (max-width:44rem)"):
            self.assertIn(css, page)
        self.assertIn("--muted:#b3bdcc", page)
        self.assertIn("--muted:#4b5565", page)
        no_estimate = sample_report()
        no_estimate["estimate_usd"] = None
        self.assertIn('<div class="grid metric-grid metric-five">', simple_part(render(no_estimate)))

    def test_success_counters_and_probe_signals_are_not_mixed(self):
        page = render(sample_report())
        simple = simple_part(page)
        self.assertIn("Успешные ответы", simple)
        self.assertIn("24 из 25", simple)
        self.assertIn("96% успешных запросов", simple)
        self.assertIn("Сигнал / попытки", simple)
        self.assertIn("это не счётчик успешных запросов", simple)
        self.assertNotIn("Успешно / попытки", page)

        partial = sample_report()
        partial["results"]["other"] = {"success": 999, "attempts": None, "issues": []}
        simple = simple_part(render(partial))
        self.assertIn("24 из 25", simple)
        self.assertIn("часть протоколов без счётчиков", simple)
        self.assertNotIn("1025", simple)

    def test_single_protocol_simple_view_has_no_repeated_summary(self):
        page = render(sample_report())
        simple, h = simple_part(page), hero(page)
        self.assertNotIn("Успешные ответы", h)
        self.assertEqual(simple.count('class="card-label">Заявленная модель<'), 1)
        self.assertEqual(simple.count('class="card-label">Наиболее вероятный кандидат<'), 1)
        self.assertEqual(simple.count('class="card-label">Достаточность доказательств<'), 1)
        self.assertEqual(simple.count('class="card-label">Успешные ответы<'), 1)
        self.assertEqual(simple.count("Принят по записанным данным отчёта"), 1)
        self.assertIn("Протокол chat", simple)
        self.assertIn("Что обнаружено", simple)
        self.assertIn("Заявленная модель отличается от ближайшего кандидата.", simple)

        multi = sample_report()
        multi["model"] = "demo-beta / 2026-01"
        second = json.loads(json.dumps(multi["results"]["chat"]))
        second.update(issues=[], routing=[])
        multi["results"]["responses"] = second
        simple = simple_part(render(multi))
        self.assertGreaterEqual(simple.count("Наиболее вероятный кандидат"), 3)
        self.assertIn("Семейство", simple)

    def test_series_error_and_zero_attempts_never_accept_candidate(self):
        doc = sample_report()
        doc["model"] = "demo-beta / 2026-01"
        doc["results"]["chat"].update(issues=[], routing=[])
        doc["results"]["chat"]["number_rank"] = {
            "series": [{"error": True, "reason": "Сбой серии"}],
            "decision": None, "abstained": True,
        }
        page = render(doc)
        h = hero(page)
        self.assertIn('class="hero tone-bad"', page)
        self.assertNotIn("Принят", h)
        self.assertIn("Не подтверждён: техническая ошибка", h)

        empty = sample_report()
        empty["model"] = "demo-beta / 2026-01"
        empty["results"]["chat"].update(issues=[], routing=[], success=0, attempts=0)
        page = render(empty)
        h = hero(page)
        self.assertIn('class="hero tone-neutral"', page)
        self.assertIn("Данных недостаточно для вывода.", h)
        self.assertNotIn("Принят", h)

    def test_native_probability_is_not_presented_as_authenticity(self):
        doc = sample_report()
        doc["results"]["chat"]["number_rank"] = {
            "backend": "native", "decision": "demo-beta / 2026-01", "abstained": False,
            "threshold": 0.5, "probability_scope": "reference-closed-set",
            "probability_note": "Закрытая вероятность банка не является вероятностью подлинности модели.",
            "holdout_metrics_applied": False,
            "series": [{
                "ranking": [{"model": "demo-beta / 2026-01", "score": 0.93, "probability": 0.91}],
                "decision": "demo-beta / 2026-01", "reason": "Гипотеза принята",
                "probability": 0.91, "threshold": 0.5,
                "calibration": {"method": "ranking-temperature", "tau": 4.3},
                "confidence": {"probability": 0.91, "scope": "reference-closed-set",
                               "status": "reference_calibrated",
                               "note": "Закрытая вероятность не является вероятностью подлинности модели."},
                "probe_check": {"complete": True}, "error": False,
            }],
            "limitations": ["Метрики holdout не переносятся на реальные API."],
        }
        page = render(doc)
        self.assertIn("backend native", page)
        self.assertIn("Closed-set probability", page)
        self.assertIn("0.91", page)
        self.assertIn("не является вероятностью подлинности", page)
        self.assertIn("Калибровка и проверка серий", page)

    def test_corrupted_and_missing_fields(self):
        doc = {
            "model": None,
            "synthetic": "нет",
            "plan": "план",
            "limitations": 7,
            "results": {"chat": {
                "issues": "строка", "routing": 5, "ranking": "нет",
                "number_rank": {"series": [None, {"ranking": "x"}], "decision": 0},
                "metrics": {"math": {"latency_s": {"median": "быстро"}}},
                "features": {"math": {"supported": True, "attempts": None}},
                "success": "?", "attempts": True,
            }},
        }
        page = render(doc)
        self.assertIn("Stinger Model Verify", page)
        self.assertIn("Недостаточно доказательств", page)
        self.assertIn("Недостаточно доказательств", render("строка"))

    def test_archived_offline_report_renders(self):
        path = Path("reports/20261221-032000-815323/report.json")
        if not path.exists():
            self.skipTest("Архивный отчёт отсутствует в рабочей копии")
        page = render(json.loads(path.read_text(encoding="utf-8-sig")))
        self.assertIn("Недостаточно доказательств", page)
        self.assertIn("Числовая гипотеза · сторонний банк Dubias", page)


class DemoReportTests(unittest.TestCase):
    def test_demo_scenarios_are_synthetic_and_render(self):
        expected = {"confirm": ("Подтверждающие признаки", "tone-ok"),
                    "mismatch": ("Признаки несоответствия", "tone-warn"),
                    "insufficient": ("Недостаточно доказательств", "tone-neutral"),
                    "error": ("Техническая ошибка", "tone-bad"),
                    "native": ("Подтверждающие признаки", "tone-ok")}
        scenarios = demo_report.scenarios()
        self.assertEqual(set(scenarios), set(expected))
        for name, doc in scenarios.items():
            title, tone = expected[name]
            self.assertIs(doc.get("synthetic"), True, name)
            self.assertIn("синтетические", " ".join(doc["limitations"]).lower(), name)
            page = render(doc)
            self.assertIn("Синтетический пример", page, name)
            self.assertIn(f'class="hero {tone}"', page, name)
            self.assertIn(title, hero(page), name)
            self.assertIn("Экспертный режим", page, name)
            self.assertNotIn("http://", page, name)
            self.assertNotIn("https://", page, name)
            if name in ("insufficient", "error"):
                self.assertNotIn("Принят", hero(page), name)
            inspector = Inspector()
            inspector.feed(page)
            self.assertFalse({"script", "iframe", "link", "object", "img"} & set(inspector.tags), name)

    def test_demo_counts_are_consistent_and_units_are_separate(self):
        for name, doc in demo_report.scenarios().items():
            for api, data in doc["results"].items():
                features, metrics = data["features"], data["metrics"]
                self.assertEqual(sum(f["attempts"] for f in features.values()),
                                 data["attempts"], (name, api))
                self.assertEqual(sum(f["supported"] for f in features.values()),
                                 data["success"], (name, api))
                latency = 0
                for probe, values in metrics.items():
                    self.assertLessEqual(values["latency_s"]["n"],
                                         features[probe]["attempts"], (name, api, probe))
                    latency += values["latency_s"]["n"]
                self.assertEqual(latency, data["success"], (name, api))
            simple = simple_part(render(doc))
            self.assertIn("Сигнал / попытки", simple, name)
            self.assertIn(f'{sum(d["success"] for d in doc["results"].values())} из '
                          f'{sum(d["attempts"] for d in doc["results"].values())}', simple, name)

    def test_fmt_avoids_scientific_notation_and_noise(self):
        self.assertEqual(report.fmt(1e-7), "0.0000001")
        self.assertEqual(report.fmt(1e-20), "0.00000000000000000001")
        self.assertEqual(report.fmt(1.23e-9), "0.00000000123")
        self.assertEqual(report.fmt(1e12), "1000000000000")
        self.assertEqual(report.fmt(220588.17), "220588")
        self.assertEqual(report.fmt(46.7), "46.7")
        self.assertEqual(report.fmt(0.31), "0.31")
        self.assertEqual(report.fmt(0.30000000000000004), "0.3")
        self.assertEqual(report.fmt(-0.0000001), "-0.0000001")
        self.assertEqual(report.fmt(-0.0), "0")
        self.assertEqual(report.fmt(None), report.UNKNOWN)
        self.assertEqual(report.display(1e-7), "0.0000001")
        bars = report.bars([("A", 0.00000123), ("B", 1e7)], "График")
        self.assertIn(">0.00000123<", bars)
        self.assertIn(">10000000<", bars)
        self.assertNotRegex(bars, r"\d+(?:\.\d+)?e[+-]?\d")

    def test_success_summary_counts_performed_successful_failed_remaining(self):
        page = render(sample_report())
        simple = simple_part(page)
        self.assertIn("24 из 25", simple)
        self.assertIn("выполнено 25 · успешно 24 · ошибок 1 · осталось 0", simple)

        doc = sample_report()
        doc["results"]["chat"].update(success=13, attempts=18)
        doc["plan"]["requests"] = 25
        simple = simple_part(render(doc))
        self.assertIn("13 из 18", simple)
        self.assertIn("выполнено 18 · успешно 13 · ошибок 5 · осталось 7", simple)

        doc = sample_report()
        doc["results"]["chat"].update(success=0, attempts=0)
        doc.pop("plan")
        doc["planned"] = 4
        simple = simple_part(render(doc))
        self.assertIn("0 из 0", simple)
        self.assertIn("Попыток не было · выполнено 0 · успешно 0 · ошибок 0 · осталось 4", simple)

    def test_error_diagnostics_render_safe_reasons_without_secrets(self):
        doc = sample_report()
        doc["results"]["chat"]["rows"] = [
            {"status": "invalid_response", "error_category": "invalid_response",
             "error_code": "length_limit", "error_detail": {"finish_reason": "length"}},
            {"status": "invalid_response", "error_category": "invalid_response",
             "error_code": "api_error", "error_detail": {"error_type": "server_error"}},
            {"status": "transport_error", "error_category": "transport_error",
             "error_code": "transport_error", "error_reason": "connection_refused"},
            {"status": "timeout", "error_category": "timeout",
             "error_code": "timeout", "error_reason": "timeout"},
            {"status": "ok", "response_code": "reasoning_only"},
            {"status": "ok", "response_code": "invalid_schema"},
            {"status": "invalid_response"},
            {"status": "invalid_response", "error_code": "invalid_schema",
             "error_detail": {"stage": "SECRET-STAGE", "secret_key": "sk-123",
                              "field": "SECRET-VALUE"}},
            {"status": "HTTP 400", "error_category": "unsupported"},
        ]
        simple = simple_part(render(doc))
        self.assertIn("Ошибки и потери ответов", simple)
        self.assertIn("invalid_response · length_limit — исчерпан лимит генерации; "
                      "finish_reason=length ×1", simple)
        self.assertIn("finish_reason=length", simple)
        self.assertIn("invalid_response · api_error — ошибка API в теле ответа; "
                      "error_type=server_error ×1", simple)
        self.assertIn("error_type=server_error", simple)
        self.assertIn("transport_error · connection_refused — соединение отклонено ×1", simple)
        self.assertIn("timeout · timeout — таймаут ×1", simple)
        self.assertIn("ответ без видимого текста · reasoning_only", simple)
        self.assertIn("ответ не соответствует проверяемой схеме · invalid_schema", simple)
        self.assertNotIn("ответ без видимого текста · invalid_schema", simple)
        self.assertIn("invalid_response · причина не записана ×1", simple)
        self.assertIn("HTTP 400 · unsupported ×1", simple)
        self.assertNotIn("SECRET", simple)
        self.assertNotIn("sk-123", simple)

    def test_historical_reports_hide_unreliable_speeds_and_render(self):
        legacy = Path("reports/20261228-001515-140564/report.json")
        partial = Path("reports/20261228-002412-480436/report.json")
        if not legacy.exists() or not partial.exists():
            self.skipTest("Исторические отчёты отсутствуют в рабочей копии")

        doc = json.loads(legacy.read_text(encoding="utf-8-sig"))
        page = render(doc)
        simple = simple_part(page)
        self.assertIn("Ошибки и потери ответов", simple)
        self.assertIn("Недостаточно данных об интервале генерации", simple)
        self.assertIn("исторические значения скрыты как недостоверные", simple)
        self.assertIn("выполнено 4 · успешно 2 · ошибок 2 · осталось 0", simple)
        self.assertNotIn("992.88", simple)
        self.assertIsNone(report.metric_medians(doc["results"], doc).get("tokens_s"))
        self.assertNotIn("992.88", report.performance(doc["results"]["chat"], doc, "chat"))

        doc = json.loads(partial.read_text(encoding="utf-8-sig"))
        page = render(doc)
        simple = simple_part(page)
        self.assertIn("13 из 18", simple)
        self.assertIn("выполнено 18 · успешно 13 · ошибок 5 · осталось 7", simple)
        for fake in ("1386.83", "12864.49", "1685.87", "220588.17", "7275.18"):
            self.assertNotIn(fake, simple)
        self.assertIsNone(report.metric_medians(doc["results"], doc).get("tokens_s"))
        performance = report.performance(doc["results"]["chat"], doc, "chat")
        for fake in ("1386.83", "12864.49", "1685.87", "220588.17", "7275.18"):
            self.assertNotIn(fake, performance)
        self.assertNotRegex(simple, r"\d+(?:\.\d+)?e[+-]\d")

    def test_demo_native_keeps_expert_diagnostics(self):
        page = render(demo_report.scenarios()["native"])
        for text in ("Closed-set probability", "Калибровка и проверка серий", "probe_check",
                     "ranking-temperature", "holdout_metrics_applied", "backend metadata"):
            self.assertIn(text, page)


class GuardReportTests(unittest.TestCase):
    def test_guard_results_render_in_simple_and_expert_modes(self):
        scenarios = demo_report.scenarios()
        page = render(scenarios["confirm"])
        simple = simple_part(page)
        for text in ('id="guard-simple"', "Токенизатор", "Согласованность usage",
                     "SSE, TTFT и скорость", "Проверки API", "demo-tokenizer-alpha",
                     "Prompt caching: Наблюдался", "Vision: Задание выполнено",
                     "Tool calling: Корректно", "Structured output: Корректно",
                     "Long context: Все метки найдены", "Logprobs: Корректно",
                     "не являются вероятностью подлинности"):
            self.assertIn(text, simple)
        self.assertNotIn("Важные предупреждения Guard Check", simple)
        self.assertIn("Guard Check · подробная диагностика", page)
        self.assertIn("Guard Check Offline · полные данные", page)
        self.assertIn("Guard Check Advanced · полные данные", page)

        mismatch = simple_part(render(scenarios["mismatch"]))
        self.assertIn("Важные предупреждения Guard Check", mismatch)
        self.assertIn("Расхождение", mismatch)
        self.assertIn("буферизованной выдачи", mismatch)
        self.assertIn("Structured output: Не поддерживается", mismatch)
        self.assertIn("обнаружены несоответствия", mismatch)
        self.assertIn("Криптографические наблюдения (офлайн)", render(scenarios["mismatch"]))

        partial = simple_part(render(scenarios["insufficient"]))
        self.assertIn("Частичный результат", partial)
        self.assertIn("Недостаточно данных", partial)
        self.assertIn("Vision: Частичный результат", partial)

        error = simple_part(render(scenarios["error"]))
        self.assertIn("Ошибка измерений Guard Check", error)
        self.assertIn("Протокол измерений отсутствует в отчёте", error)
        self.assertIn("Logprobs: Не поддерживается", error)
        self.assertIn("Есть ошибки", error)

        native = simple_part(render(scenarios["native"]))
        self.assertIn("Не подтверждено офлайн", native)
        self.assertIn("не аутентифицированы", native)

    def test_guard_placeholders_do_not_create_empty_sections(self):
        doc = sample_report()
        doc["guard_check_offline"] = {"results": {"chat": {
            "stream_rows": {
                "status": "insufficient",
                "reason": "В сохранённых строках отчёта нет потоковой телеметрии; "
                          "старые отчёты её не содержат."}}}}
        doc["guard_check_advanced"] = {"results": {"chat": {
            name: {"status": "insufficient",
                   "reason": "нет сохранённых результатов opt-in пробы"}
            for name in ("prompt_cache", "vision", "tool_calls", "structured_output",
                         "long_context", "logprobs")}}}
        page = render(doc)
        self.assertNotIn('id="guard-simple"', page)
        self.assertNotIn('id="guard-expert"', page)
        self.assertNotIn("Guard Check", simple_part(page))

    def test_guard_empty_crypto_and_malformed_fields_do_not_crash(self):
        doc = sample_report()
        doc["guard_check_advanced"] = {
            "results": {"chat": "повреждено"},
            "evidence": {"sections": {
                "crypto": {"status": "insufficient", "records": []}}}}
        page = render(doc)
        self.assertNotIn('id="guard-simple"', page)

        doc["guard_check_offline"] = {
            "results": {"chat": {"measurements": {"sections": {
                "tokenizer": "строка", "usage_parity": [], "stream": 3}},
                "stream_rows": "строка"}},
            "measurement_error": "Ошибка измерения"}
        doc["guard_check_advanced"] = {
            "results": {"chat": {"vision": {"status": "invalid", "samples": "нет"}}},
            "evidence": {"sections": {"crypto": {
                "status": "invalid", "records": ["строка", {"index": 1}]}}}}
        page = render(doc)
        self.assertIn('id="guard-simple"', page)
        self.assertIn("Ошибка измерения", page)
        self.assertNotIn("<script", page.lower())


if __name__ == "__main__":
    unittest.main()
