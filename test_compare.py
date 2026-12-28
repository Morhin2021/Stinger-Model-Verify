import contextlib
import io
import json
import re
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

import compare
import demo_report


def hero(page):
    match = re.search(r'<section class="hero[^>]*>.*?</section>', page, re.S)
    return match.group(0) if match else ""


EXPERT_MARKER = '<section class="panel expert-only"><div class="panel-top"><h2>Полная диагностика сравнения</h2>'


def simple_part(page):
    return page.split(EXPERT_MARKER, 1)[0]


def entry(name, doc):
    return {"path": name, "doc": doc, "error": None, "facts": compare.extract(doc, name)}


class Inspector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.attrs = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.append(dict(attrs))


class CompareTests(unittest.TestCase):
    def test_load_and_group_compatible_reports(self):
        with tempfile.TemporaryDirectory() as temp:
            alpha = demo_report.confirm()
            beta = demo_report.mismatch()
            beta.update(provider="Demo Second", model="demo-gamma / 2026-01")
            first, second = Path(temp) / "alpha.json", Path(temp) / "beta.json"
            first.write_text(json.dumps(alpha, ensure_ascii=False), encoding="utf8")
            second.write_text(json.dumps(beta, ensure_ascii=False), encoding="utf8")
            analysis = compare.analyze(compare.load([first, second]))

        self.assertEqual(analysis["errors"], [])
        self.assertEqual(len(analysis["valid"]), 2)
        self.assertEqual(len(analysis["groups"]), 1)
        group = analysis["groups"][0]
        self.assertIn("Режим · forensic", group["title"])
        self.assertIn("Протоколы · chat", group["title"])
        self.assertIn("Backend · Не определено", group["title"])
        self.assertEqual([e["facts"]["model"] for e in group["entries"]],
                         ["demo-alpha / 2026-01", "demo-gamma / 2026-01"])
        self.assertEqual(group["entries"][0]["facts"]["protocols"]["chat"]["state"], "confirm")
        self.assertEqual(group["entries"][1]["facts"]["protocols"]["chat"]["state"], "mismatch")
        text = "\n".join(group["limitations"])
        self.assertIn("Тарифы за миллион токенов не записаны", text)
        self.assertIn("Нет полных строк usage", text)
        self.assertTrue(all("группы совместимости" not in item
                            for item in analysis["limitations"] if "разделены" in item))

    def test_rendered_comparison_is_self_contained_and_separates_modes(self):
        docs = demo_report.comparison_sets()["comparable"]
        analysis = compare.analyze([entry(name, doc) for name, doc in docs])
        page = compare.render(analysis)
        inspector = Inspector()
        inspector.feed(page)
        self.assertIn('class="hero tone-neutral"', page)
        self.assertIn("Сравнение подготовлено", hero(page))
        self.assertIn("Синтетические данные", page)
        self.assertIn("default-src 'none'", page)
        self.assertIn("#expert:checked ~ main .expert-only", page)
        self.assertIn("Группа 1", page)
        self.assertIn("Идентификация и достаточность доказательств", simple_part(page))
        self.assertIn("Успешность, функции и стабильность", simple_part(page))
        self.assertIn("Demo Router", simple_part(page))
        self.assertIn("Demo Second", simple_part(page))
        self.assertIn("Принят по записанным данным отчёта", simple_part(page))
        self.assertIn("Интегральный рейтинг не строится", simple_part(page))
        self.assertIn("Полная диагностика сравнения", page)
        self.assertIn("Агрегированные факты сравнения", page)
        self.assertIn("Критерии совместимости", page)
        for text in ("http://", "https://", "url("):
            self.assertNotIn(text, page)
        self.assertFalse({"script", "iframe", "link", "object", "img"} & set(inspector.tags))
        self.assertTrue(all(not any(k.startswith("on") or k == "src" for k in attrs)
                            for attrs in inspector.attrs))
        self.assertIsNone(re.search(r'<th[^>]*>[^<]*(?:Рейтинг|Балл|Оценка качества)', page))

    def test_cost_split_uses_recorded_rates_and_complete_rows_only(self):
        doc = demo_report.confirm()
        rows = [{"probe": "choice0", "status": "ok", "input": 1000, "output": 200} for _ in range(3)]
        doc["results"]["chat"]["rows"] = rows
        doc.update(rates_usd_m=["0.5", "1.5"], usage_usd="0.02")
        facts = compare.extract(doc)
        self.assertEqual(facts["tokens"], {"input": 3000, "output": 600, "complete": True, "rows": 3})
        self.assertEqual(facts["rates"], {"input": 0.5, "output": 1.5})
        self.assertAlmostEqual(facts["cost_split"]["input"], 0.0015)
        self.assertAlmostEqual(facts["cost_split"]["output"], 0.0009)
        self.assertEqual(facts["cost"]["usage_usd"], "0.02")

        doc["results"]["chat"]["rows"] = rows + [{"probe": "math", "status": "error"}]
        facts = compare.extract(doc)
        self.assertFalse(facts["tokens"]["complete"])
        self.assertIsNone(facts["tokens"]["input"])
        self.assertEqual(facts["cost_split"], {"input": None, "output": None})

        doc["results"]["chat"]["rows"] = [{"probe": "x", "status": "ok", "input": True, "output": -1}]
        self.assertFalse(compare.extract(doc)["tokens"]["complete"])

    def test_missing_data_is_not_replaced_with_zero(self):
        doc = demo_report.confirm()
        data = doc["results"]["chat"]
        data.update(success=None, attempts=None, context_recalled_input_tokens=None, stability=None)
        data.pop("metrics")
        data.pop("features")
        doc.pop("estimate_usd")
        facts = compare.extract(doc)
        self.assertEqual(facts["success"], {"value": "Не определено", "note": None})
        self.assertEqual(facts["medians"], {"latency_s": None, "ttft_s": None, "tokens_s": None})
        self.assertFalse(facts["tokens"]["complete"])
        self.assertIsNone(facts["tokens"]["input"])
        self.assertEqual(facts["cost_split"], {"input": None, "output": None})
        self.assertEqual(facts["contexts"], [])
        row = compare._success_rows([{"facts": facts}])[0]
        self.assertEqual(row[3:10], ("—",) * 7)
        page = compare.render(compare.analyze([entry("missing.json", doc)]))
        self.assertNotIn("0 из 0", page)
        self.assertIn("—", page)
        self.assertIn("Сравнение ограничено", hero(page))

    def test_zero_recorded_attempts_stay_insufficient(self):
        doc = demo_report.confirm()
        doc["results"]["chat"].update(success=0, attempts=0, issues=[], routing=[])
        facts = compare.extract(doc)
        self.assertEqual(facts["protocols"]["chat"]["state"], "insufficient")
        self.assertEqual(facts["success"]["value"], "0 из 0")
        page = compare.render(compare.analyze([entry("zero.json", doc)]))
        self.assertIn("Недостаточно доказательств", simple_part(page))
        self.assertNotIn("Принят", simple_part(page))

    def test_incomparable_modes_protocols_and_backends_are_grouped_separately(self):
        docs = demo_report.comparison_sets()["incomparable"]
        analysis = compare.analyze([entry(name, doc) for name, doc in docs])
        self.assertEqual(len(analysis["groups"]), 3)
        titles = [group["title"] for group in analysis["groups"]]
        self.assertTrue(any("Режим · forensic" in title and "Backend · Не определено" in title
                            for title in titles))
        self.assertTrue(any("Режим · quick" in title for title in titles))
        self.assertTrue(any("Backend · native" in title for title in titles))
        self.assertTrue(any("3 группы совместимости" in item for item in analysis["limitations"]))
        page = compare.render(analysis)
        self.assertIn('class="hero tone-warn"', page)
        self.assertIn("Сравнение ограничено", hero(page))
        self.assertIn("Группа 3", simple_part(page))
        self.assertIn("Проверка остановлена до завершения", simple_part(page))

    def test_compat_key_splits_version_generation_probes_label_and_reports_volumes(self):
        base = demo_report.confirm()
        entries = [entry("base.json", base)]
        key = compare.compat_key(entries[0]["facts"])

        changed = demo_report.confirm()
        changed["version"] = 2
        self.assertNotEqual(compare.compat_key(compare.extract(changed)), key)

        changed = demo_report.confirm()
        changed["load_label"] = "night"
        self.assertNotEqual(compare.compat_key(compare.extract(changed)), key)

        changed = demo_report.confirm()
        changed["generation"] = {"temperature": 0.3}
        self.assertNotEqual(compare.compat_key(compare.extract(changed)), key)

        changed = demo_report.confirm()
        changed["results"]["chat"]["features"]["structured"] = {"supported": 1, "attempts": 1, "correct": 0}
        self.assertNotEqual(compare.compat_key(compare.extract(changed)), key)

        same = demo_report.confirm()
        same["results"]["chat"]["attempts"] = 10
        same["results"]["chat"]["success"] = 10
        analysis = compare.analyze([entry("base.json", base), entry("small.json", same)])
        self.assertEqual(len(analysis["groups"]), 1)
        self.assertIn("Объёмы выборок протокола «chat» различаются: 10 попыток",
                      "\n".join(analysis["groups"][0]["limitations"]))

    def test_load_errors_and_empty_comparison(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "valid.json").write_text(json.dumps(demo_report.confirm(), ensure_ascii=False),
                                               encoding="utf8")
            (folder / "broken.json").write_text("{not json", encoding="utf8")
            (folder / "array.json").write_text("[]", encoding="utf8")
            (folder / "other.json").write_text('{"provider": "x"}', encoding="utf8")
            entries = compare.load([folder / "valid.json", folder / "broken.json", folder / "array.json",
                                    folder / "other.json", folder / "missing.json"])
        self.assertEqual(len(entries[0]["facts"]["protocols"]), 1)
        self.assertEqual([entry["error"] for entry in entries[1:]], [
            "Некорректный JSON", "JSON не является объектом отчёта",
            "В файле нет объекта results", "Файл не найден"])
        analysis = compare.analyze(entries)
        self.assertEqual(len(analysis["valid"]), 1)
        self.assertEqual(len(analysis["errors"]), 4)
        page = compare.render(analysis)
        self.assertIn("Файлы, которые не удалось загрузить", page)
        self.assertIn("Файл не найден", page)
        self.assertIn("Загружен один отчёт", page)

        empty = compare.analyze(compare.load([Path(temp) / "broken.json"]))
        self.assertEqual(empty["valid"], [])
        page = compare.render(empty)
        self.assertIn('class="hero tone-bad"', page)
        self.assertIn("Нет данных для сравнения", hero(page))
        self.assertIn("Ни один отчёт не загружен", hero(page))

    def test_corrupt_protocol_and_fields_render_without_crashing(self):
        corrupt = demo_report.mismatch()
        corrupt["results"]["chat"] = "повреждённые данные"
        analysis = compare.analyze([entry("corrupt.json", corrupt)])
        facts = analysis["valid"][0]["facts"]
        self.assertTrue(facts["corrupt"])
        self.assertTrue(facts["protocols"]["chat"]["corrupt"])
        self.assertIn("Повреждённые поля протоколов",
                      "\n".join(analysis["groups"][0]["limitations"]))
        page = compare.render(analysis)
        self.assertIn("Данные протокола отсутствуют или повреждены.", page)
        self.assertIn("Недостаточно доказательств", simple_part(page))

        broken = demo_report.confirm()
        broken["results"]["chat"].update(
            features={"math": "строка", "tool": {"supported": True, "attempts": None}},
            metrics={"math": {"latency_s": {"median": "быстро"}}},
            confidence=["строка", None], stability=None)
        facts = compare.extract(broken)
        self.assertEqual(facts["protocols"]["chat"]["features"]["math"],
                         {"supported": None, "attempts": None, "correct": None})
        self.assertEqual(facts["protocols"]["chat"]["metrics"]["math"],
                         {"latency_s": None, "ttft_s": None, "tokens_s": None})
        page = compare.render(compare.analyze([entry("broken.json", broken)]))
        self.assertIn("Сравнительный отчёт", page)

    def test_demo_comparison_sets_and_expert_columns(self):
        for set_name, docs in demo_report.comparison_sets().items():
            entries = [entry(name, doc) for name, doc in docs]
            for _, doc in docs:
                self.assertIs(doc.get("synthetic"), True, set_name)
            analysis = compare.analyze(entries)
            page = compare.render(analysis)
            inspector = Inspector()
            inspector.feed(page)
            self.assertFalse({"script", "iframe", "link", "object", "img"} & set(inspector.tags),
                             set_name)
            self.assertNotIn("http://", page, set_name)
            self.assertNotIn("https://", page, set_name)
            self.assertNotIn("url(", page, set_name)
            self.assertIn("Синтетические данные", page, set_name)
        comparable = compare.analyze([entry(name, doc)
                                      for name, doc in demo_report.comparison_sets()["comparable"]])
        facts = comparable["valid"][0]["facts"]
        self.assertEqual(facts["tokens"]["input"], 25000)
        self.assertEqual(facts["tokens"]["output"], 5000)
        self.assertAlmostEqual(facts["cost_split"]["input"], 0.0125)
        self.assertAlmostEqual(facts["cost_split"]["output"], 0.0075)
        incomplete = compare.analyze([entry(name, doc)
                                      for name, doc in demo_report.comparison_sets()["incomplete"]])
        self.assertEqual(len(incomplete["groups"]), 2)
        self.assertIn("Счётчики usage получены частично",
                      "\n".join(incomplete["groups"][0]["limitations"]))

    def test_cli_export_writes_html_and_json(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.chdir(temp):
            paths = []
            for name, doc in demo_report.comparison_sets()["comparable"]:
                path = Path(name + ".json")
                path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf8")
                paths.append(str(path))
            with contextlib.redirect_stdout(io.StringIO()):
                compare.main(paths + ["--output", "out"])
            html = Path("out/compare.html").read_text(encoding="utf8")
            data = json.loads(Path("out/compare.json").read_text(encoding="utf8"))
            self.assertEqual(data["kind"], "stinger-comparison")
            self.assertEqual(data["version"], 1)
            self.assertEqual(data["errors"], [])
            self.assertEqual(len(data["groups"]), 1)
            self.assertEqual([r["model"] for r in data["groups"][0]["reports"]],
                             ["demo-alpha / 2026-01", "demo-gamma / 2026-01"])
            self.assertIn("Сравнение подготовлено", html)
            self.assertIn("Синтетические данные", html)

            with contextlib.redirect_stdout(io.StringIO()):
                compare.main(paths)
            target = next((Path("reports") / "compare").glob("*/compare.html"))
            self.assertTrue(target.exists())
            self.assertTrue(target.with_name("compare.json").exists())

            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                compare.main([])

    def test_multiple_protocols_stay_separate_rows_and_medians(self):
        doc = demo_report.confirm()
        second = json.loads(json.dumps(doc["results"]["chat"]))
        second.update(candidate="demo-beta / 2026-01", features={"tool": {"supported": 1, "attempts": 2}},
                      metrics={"math": {"latency_s": {"median": 9.0}}})
        doc["results"]["responses"] = second
        facts = compare.extract(doc)
        self.assertEqual(facts["protocols"]["chat"]["medians"]["latency_s"], 1.24)
        self.assertEqual(facts["protocols"]["responses"]["medians"]["latency_s"], 9.0)
        self.assertEqual(facts["protocols"]["responses"]["medians"]["ttft_s"], None)
        entries = [entry("multi.json", doc)]
        speed = compare._speed_rows(entries)
        self.assertEqual([row[2] for row in speed], ["chat", "responses"])
        self.assertEqual([row[3] for row in speed], ["1.24", "9"])
        self.assertEqual(len(compare._identification_rows(entries)), 2)
        self.assertEqual(len(compare._success_rows(entries)), 2)
        page = compare.render(compare.analyze(entries))
        simple = simple_part(page)
        self.assertIn("responses", simple)
        self.assertNotIn("1.67", simple)

    def test_archived_offline_report_extracts_with_missing_fields(self):
        path = Path("reports/20261221-032000-815323/report.json")
        if not path.exists():
            self.skipTest("Архивный отчёт отсутствует в рабочей копии")
        entry_value = compare.load([path])[0]
        self.assertIsNone(entry_value["error"])
        facts = entry_value["facts"]
        self.assertEqual(facts["mode"], "offline")
        self.assertEqual(facts["provider"], "Dubias public holdout")
        self.assertIsNone(facts["cost"]["usage_usd"])
        self.assertIsNone(facts["cost_split"]["input"])
        self.assertEqual(facts["medians"], {"latency_s": None, "ttft_s": None, "tokens_s": None})
        page = compare.render(compare.analyze([entry_value]))
        self.assertIn("Dubias public holdout", page)
        self.assertIn("Сравнительный отчёт", page)
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)


    def test_absolute_paths_are_not_exposed(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "private" / "nested"
            folder.mkdir(parents=True)
            good = folder / "alpha.json"
            bad = folder / "broken.json"
            good.write_text(json.dumps(demo_report.confirm(), ensure_ascii=False), encoding="utf8")
            bad.write_text("{not json", encoding="utf8")
            entries = compare.load([good, bad])
            analysis = compare.analyze(entries)
            page = compare.render(analysis)
            summary_text = json.dumps(compare.summary(analysis), ensure_ascii=False)
        for value in (str(folder), "private", "nested"):
            self.assertNotIn(value, page)
            self.assertNotIn(value, summary_text)
        self.assertIn("alpha.json", page)
        self.assertIn("broken.json", page)
        self.assertEqual(entries[0]["facts"]["path"], "alpha.json")
        self.assertEqual(analysis["errors"][0]["path"], "broken.json")

    def test_zero_or_missing_success_does_not_show_stability(self):
        doc = demo_report.confirm()
        doc["results"]["chat"].update(success=0, attempts=25)
        facts = compare.extract(doc)
        row = compare._success_rows([{"facts": facts}])[0]
        self.assertEqual(row[9], "—")
        self.assertNotIn("Лидер наблюдался", simple_part(compare.render(
            compare.analyze([entry("zero-success.json", doc)]))))

        doc["results"]["chat"].update(success=0, attempts=0)
        row = compare._success_rows([{"facts": compare.extract(doc)}])[0]
        self.assertEqual(row[9], "—")

        doc["results"]["chat"].update(success=None, attempts=None)
        row = compare._success_rows([{"facts": compare.extract(doc)}])[0]
        self.assertEqual(row[9], "—")

        doc["results"]["chat"].update(success=24, attempts=25)
        row = compare._success_rows([{"facts": compare.extract(doc)}])[0]
        self.assertEqual(row[9], "Лидер наблюдался в нескольких повторах. Независимая точность неизвестна.")

    def test_missing_values_are_distinct_from_zero(self):
        zero = demo_report.confirm()
        zero["results"]["chat"].update(success=0, attempts=0,
                                       context_recalled_input_tokens=0)
        missing = demo_report.confirm()
        missing["results"]["chat"].update(success=None, attempts=None,
                                          context_recalled_input_tokens=None)
        zero_row = compare._success_rows([{"facts": compare.extract(zero)}])[0]
        missing_row = compare._success_rows([{"facts": compare.extract(missing)}])[0]
        self.assertEqual(zero_row[3], "0 / 0")
        self.assertEqual(missing_row[3], "—")
        self.assertEqual(zero_row[8], "0")
        self.assertEqual(missing_row[8], "—")
        zero_speed = compare._speed_rows([{"facts": compare.extract(zero)}])[0]
        missing_speed = compare._speed_rows([{"facts": compare.extract(missing)}])[0]
        self.assertEqual(zero_speed[3], "1.24")
        self.assertEqual(missing_speed[3], "1.24")
        missing["results"]["chat"]["metrics"] = {}
        empty_speed = compare._speed_rows([{"facts": compare.extract(missing)}])[0]
        self.assertEqual(empty_speed[3:], ("—", "—", "—"))

    def test_error_state_does_not_show_candidate(self):
        doc = demo_report.mismatch()
        doc["results"]["chat"].update(success=0, attempts=25)
        facts = compare.extract(doc)
        self.assertEqual(facts["protocols"]["chat"]["state"], "error")
        self.assertIsNone(facts["protocols"]["chat"]["candidate"])
        self.assertIsNone(facts["candidate"]["value"])
        page = compare.render(compare.analyze([entry("error.json", doc)]))
        self.assertNotIn("demo-beta", page)
        self.assertIn("Техническая ошибка", simple_part(page))

    def test_single_member_groups_have_no_comparative_claims(self):
        docs = demo_report.comparison_sets()["incomparable"]
        analysis = compare.analyze([entry(name, doc) for name, doc in docs])
        self.assertEqual(len(analysis["groups"]), 3)
        self.assertTrue(all(len(group["entries"]) == 1 for group in analysis["groups"]))
        self.assertIn("В части групп совместимости только один отчёт", "\n".join(analysis["limitations"]))
        self.assertTrue(all("В группе один отчёт" in "\n".join(group["limitations"])
                            for group in analysis["groups"]))
        simple = simple_part(compare.render(analysis))
        self.assertIn("В этой группе только один отчёт", simple)
        self.assertIn("сравнительных выводов внутри группы нет", simple)
        self.assertNotIn("Показатели сравниваются только внутри этой группы", simple)

    def test_counts_and_limitations_are_not_duplicated(self):
        docs = demo_report.comparison_sets()["comparable"]
        analysis = compare.analyze([entry(name, doc) for name, doc in docs])
        page = compare.render(analysis)
        simple = simple_part(page)
        self.assertNotIn("Отчёты в сравнении ·", simple)
        self.assertNotIn("Группы совместимости ·", simple)
        self.assertEqual(simple.count('<div class="card-label">Отчёты в сравнении</div>'), 1)
        self.assertEqual(simple.count('<div class="card-label">Группы совместимости</div>'), 1)
        self.assertEqual(page.count(compare.DEFAULT_LIMITS[0]), 1)
        self.assertNotIn("Синтетическая", "\n".join(analysis["groups"][0]["limitations"]))

    def test_long_identifiers_wrap_in_tables(self):
        page = compare.render(compare.analyze([entry("long.json", demo_report.confirm())]))
        self.assertIn("overflow-wrap:anywhere", page)
        self.assertIn("word-break:break-word", page)
        self.assertRegex(page, r"td \{[^}]*overflow-wrap:anywhere")

    def test_incompatible_measurements_are_not_compared(self):
        first = demo_report.confirm()
        second = demo_report.confirm()
        del second["results"]["chat"]["metrics"]["math"]["tokens_s"]
        analysis = compare.analyze([entry("first.json", first), entry("second.json", second)])
        self.assertEqual(len(analysis["groups"]), 1)
        self.assertIn("Набор проб с измеренными метриками (скорость)",
                      "\n".join(analysis["groups"][0]["limitations"]))
        speed = compare._speed_rows(analysis["valid"])
        self.assertTrue(all(row[5] == "—" for row in speed))
        simple = simple_part(compare.render(analysis))
        speed_section = simple.split("<h3>Скорость</h3>", 1)[1].split("<h3>", 1)[0]
        self.assertNotIn("46.7", speed_section)
        self.assertNotIn("48", speed_section)

        guarded = demo_report.confirm()
        guarded_two = demo_report.confirm()
        guarded["guard_check_offline"]["profile"]["digest"] = "profile-a"
        guarded["guard_check_offline"]["results"]["chat"]["measurements"]["sections"][
            "tokenizer"]["best"]["tokenizer"] = "tokenizer-a"
        guarded_two["guard_check_offline"]["profile"]["digest"] = "profile-b"
        guarded_two["guard_check_offline"]["results"]["chat"]["measurements"]["sections"][
            "tokenizer"]["best"]["tokenizer"] = "tokenizer-b"
        sections = guarded_two["guard_check_offline"]["results"]["chat"]["measurements"]["sections"]
        sections.pop("stream")
        guarded_two["guard_check_offline"]["results"]["chat"]["stream_rows"] = \
            demo_report.guard_rows_partial()
        guard_analysis = compare.analyze([entry("ga.json", guarded), entry("gb.json", guarded_two)])
        self.assertEqual(len(guard_analysis["groups"]), 1)
        limitations = "\n".join(guard_analysis["groups"][0]["limitations"])
        self.assertIn("Профиль эталонов токенизатора Guard Check различается", limitations)
        self.assertIn("Источники потоковых измерений Guard Check различаются", limitations)
        guard_simple = simple_part(compare.render(guard_analysis))
        self.assertNotIn("tokenizer-a", guard_simple)
        self.assertNotIn("tokenizer-b", guard_simple)
        self.assertNotIn("TTFT 310 мс", guard_simple)

    def test_guard_metrics_are_compact_and_old_reports_still_render(self):
        docs = demo_report.comparison_sets()["comparable"]
        simple = simple_part(compare.render(compare.analyze(
            [entry(name, doc) for name, doc in docs])))
        for text in ("Guard Check · записанные диагностические сигналы", "Токенизатор",
                     "Согласованность usage", "SSE / TTFT", "Проверки API",
                     "Криптонаблюдения", "demo-tokenizer-alpha", "Δ 180",
                     "Prompt caching: Наблюдался", "Vision: Задание выполнено",
                     "Vision: Частичный результат", "TTFT 310 мс",
                     "не являются вероятностью подлинности модели"):
            self.assertIn(text, simple)
        legacy = json.loads(json.dumps(docs[0][1]))
        legacy.pop("guard_check_offline", None)
        legacy.pop("guard_check_advanced", None)
        legacy_page = compare.render(compare.analyze([entry("legacy.json", legacy)]))
        self.assertNotIn("Guard Check · записанные диагностические сигналы", legacy_page)

    def test_guard_stream_shows_end_to_end_and_hides_unreliable_generation_rate(self):
        doc = demo_report.confirm()
        rows = {
            "version": 1, "status": "ok", "total_rows_with_telemetry": 1,
            "returned_samples": 1,
            "samples": [{"probe": "math", "round": 1, "status": "ok",
                         "analysis": {
                             "status": "ok", "ttft_ms": 310.0, "total_ms": 1500.0,
                             "tokens_per_sec": None,
                             "end_to_end_visible_tokens_per_sec": 0.5,
                             "reported_api_tokens_per_sec": 7.6}}],
        }
        doc["guard_check_offline"] = demo_report.guard_offline(stream_rows=rows)
        facts = compare.extract(doc, "hist.json")
        stream = facts["guard"]["offline"]["chat"]["stream"]
        self.assertNotIn("tokens_per_sec", stream)
        self.assertEqual(stream["end_to_end_visible_tokens_per_sec"], 0.5)
        self.assertEqual(stream["reported_api_tokens_per_sec"], 7.6)
        self.assertIsNone(facts["protocols"]["chat"]["metrics"]["math"]["tokens_s"])
        self.assertEqual(facts["medians"]["tokens_s"], 18.5)
        speed = compare._speed_rows([{"facts": facts}])
        self.assertEqual(speed[0][5], "18.5")
        page = simple_part(compare.render(compare.analyze([entry("hist.json", doc)])))
        self.assertIn("скорость генерации не рассчитана", page)
        self.assertIn("0.5 видимых ток/с end-to-end", page)
        self.assertIn("7.6 ток/с API", page)
        self.assertNotIn("46.7", page)

    def test_historical_reports_hide_fake_speed_and_show_counts(self):
        legacy = Path("reports/20261228-001515-140564/report.json")
        partial = Path("reports/20261228-002412-480436/report.json")
        if not legacy.exists() or not partial.exists():
            self.skipTest("Исторические отчёты отсутствуют в рабочей копии")
        cases = (
            (legacy, "2 из 4",
             "выполнено 4 · успешно 2 · ошибок 2 · осталось 0",
             ("992.88",)),
            (partial, "13 из 18",
             "выполнено 18 · успешно 13 · ошибок 5 · осталось 7",
             ("1386.83", "12864.49", "1685.87", "220588.17", "7275.18")),
        )
        for path, value, note, fake in cases:
            doc = json.loads(path.read_text(encoding="utf-8-sig"))
            facts = compare.extract(doc, path.name)
            self.assertEqual(facts["success"]["value"], value)
            self.assertIn(note, facts["success"]["note"])
            self.assertIsNone(facts["medians"]["tokens_s"])
            self.assertIsNone(facts["protocols"]["chat"]["metrics"]["math"]["tokens_s"])
            serialized = json.dumps(facts, ensure_ascii=False)
            for text in fake:
                self.assertNotIn(text, serialized)
            speed = compare._speed_rows([{"facts": facts}])
            self.assertEqual(speed[0][5], "—")

    def test_money_and_usd_avoid_scientific_notation(self):
        self.assertEqual(compare._money(1e-7), "0.0000001")
        self.assertEqual(compare._money(220588.17), "220588")
        self.assertEqual(compare._money("0.02"), "0.02")
        self.assertEqual(compare._usd(1e-7), "0.0000001")
        self.assertEqual(compare._usd(0.30000000000000004), "0.3")
        self.assertEqual(compare._usd(None), "—")


if __name__ == "__main__":
    unittest.main()
