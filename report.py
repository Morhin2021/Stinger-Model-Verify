"""Render a self-contained, read-only report from local Stinger JSON.

Отчёт автономен: нет скриптов, внешних ресурсов, телеметрии и сетевых запросов.
По умолчанию открыт простой режим с итоговым вердиктом; экспертный режим
(полная диагностика) включается переключателем. Переключение режима и темы
выполнено только средствами CSS, без JavaScript.
"""

import html
import json
import math
import re

import fusion
import probes


UNKNOWN = "Не определено"

# Вердикт: (заголовок статуса, тон оформления).
VERDICTS = {
    "confirm": ("Подтверждающие признаки", "ok"),
    "strong": ("Сильное поведенческое совпадение — подлинность не подтверждена", "neutral"),
    "mismatch": ("Признаки несоответствия", "warn"),
    "insufficient": ("Недостаточно доказательств", "neutral"),
    "error": ("Техническая ошибка", "bad"),
}

# Короткий вывод простого режима; подробности — в explanation().
LEADS = {
    "confirm": "Признаки согласуются с заявленной моделью.",
    "strong": "Native устойчиво выбирает заявленную модель, но Hybrid не принял решение.",
    "mismatch": "Есть расхождения с ожидаемым поведением модели.",
    "insufficient": "Данных недостаточно для вывода.",
    "error": "Проверка не завершена из-за технической ошибки.",
}

# Текстовые маркеры уже записанных в отчёт замечаний. Решение принимается только
# по сохранённым данным, без новых вычислений и без утверждений о подмене.
MISMATCH_MARKERS = (
    "возможна подмена",
    "отличается от ближайшего кандидата",
    "расход входных токенов отличается",
    "смена маршрута",
    "методы расходятся",
    "разные лидеры",
    "другой id модели",
    "различаются id посредника",
)

STYLE = """
:root {
  color-scheme: dark;
  --bg:#0b0d11; --surface:#12161d; --surface-2:#181d26; --line:#303846;
  --text:#eef2f7; --muted:#b3bdcc; --accent:#9aa2ff; --alt:#79bbff;
  --ok:#64d4ae; --warn:#e9ba68; --bad:#f18d8d; --bar:#354052; --focus:#b8bdff;
}
@media (prefers-color-scheme: light) {
  :root { color-scheme:light; --bg:#f5f6f8; --surface:#ffffff; --surface-2:#eef1f5;
    --line:#cfd6e0; --text:#10151d; --muted:#4b5565; --accent:#3f4bc0; --alt:#175fc4;
    --ok:#0c6b4e; --warn:#7a4a00; --bad:#a31922; --bar:#d7dde7; --focus:#3f4bc0; }
}
html:has(#theme-light:checked) { color-scheme:light; --bg:#f5f6f8; --surface:#ffffff;
  --surface-2:#eef1f5; --line:#cfd6e0; --text:#10151d; --muted:#4b5565; --accent:#3f4bc0;
  --alt:#175fc4; --ok:#0c6b4e; --warn:#7a4a00; --bad:#a31922; --bar:#d7dde7; --focus:#3f4bc0; }
html:has(#theme-dark:checked) { color-scheme:dark; --bg:#0b0d11; --surface:#12161d;
  --surface-2:#181d26; --line:#303846; --text:#eef2f7; --muted:#b3bdcc; --accent:#9aa2ff;
  --alt:#79bbff; --ok:#64d4ae; --warn:#e9ba68; --bad:#f18d8d; --bar:#354052; --focus:#b8bdff; }
* { box-sizing:border-box; }
html { scroll-padding-top:1rem; background:var(--bg); }
body { margin:0; background:var(--bg); color:var(--text);
  font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  overflow-wrap:anywhere; -webkit-text-size-adjust:100%; }
main { max-width:80rem; margin:0 auto; padding:clamp(1rem, 2.5vw, 2.5rem); }
:focus-visible { outline:2px solid var(--focus); outline-offset:2px; }
.toggle { position:absolute; width:1px; height:1px; margin:-1px; padding:0; overflow:hidden;
  clip:rect(0 0 0 0); clip-path:inset(50%); border:0; opacity:0; }
.skip { position:absolute; top:0; left:0; transform:translateY(-150%); background:var(--surface);
  color:var(--text); padding:.7rem 1rem; border-radius:0 0 .6rem 0; z-index:3; }
.skip:focus { transform:none; }
header.top { display:flex; flex-wrap:wrap; align-items:flex-start; justify-content:space-between;
  gap:1rem; padding-bottom:1.1rem; border-bottom:1px solid var(--line); }
.brand { display:flex; align-items:center; gap:.55rem; color:var(--accent); font-size:.78rem;
  font-weight:700; letter-spacing:.1em; }
.mark { width:.6rem; height:.6rem; background:var(--accent); transform:rotate(45deg); border-radius:2px; }
.eyebrow { color:var(--muted); font-size:.74rem; letter-spacing:.08em; text-transform:uppercase; }
h1,h2,h3,h4 { margin:0; font-weight:650; line-height:1.3; }
h1 { margin:.5rem 0 .3rem; font-size:clamp(1.45rem, 3.4vw, 2.05rem); }
h2 { font-size:1.08rem; }
h3 { font-size:.96rem; margin:1.15rem 0 .45rem; }
h4 { font-size:.88rem; margin:.6rem 0 .25rem; }
p { margin:.45rem 0 .8rem; }
.muted,small { color:var(--muted); }
.small { font-size:.82rem; }
.meta { display:flex; flex-wrap:wrap; gap:.2rem .95rem; margin:0; color:var(--muted); font-size:.84rem; }
.controls { display:flex; flex-wrap:wrap; align-items:center; gap:.55rem 1rem; }
.segmented { display:inline-flex; align-items:center; gap:2px; padding:2px; border:1px solid var(--line);
  border-radius:999px; background:var(--surface-2); }
.segmented label { padding:.25rem .65rem; border-radius:999px; font-size:.78rem; color:var(--muted);
  cursor:pointer; white-space:nowrap; }
.segmented label:hover { color:var(--text); }
#theme-auto:checked ~ main label[for="theme-auto"],
#theme-light:checked ~ main label[for="theme-light"],
#theme-dark:checked ~ main label[for="theme-dark"] { background:var(--surface); color:var(--text);
  box-shadow:0 0 0 1px var(--line); }
.mode { display:inline-flex; align-items:center; gap:.5rem; font-size:.82rem; color:var(--muted);
  cursor:pointer; user-select:none; }
.mode-track { position:relative; width:2.1rem; height:1.15rem; border-radius:999px; background:var(--surface-2);
  border:1px solid var(--line); transition:border-color .15s; }
.mode-knob { position:absolute; top:1px; left:1px; width:.85rem; height:.85rem; border-radius:50%;
  background:var(--muted); transition:transform .15s, background .15s; }
.mode-state { font-size:.76rem; color:var(--muted); }
.mode-state::after { content:"выкл"; }
#expert:checked ~ main .mode-knob { transform:translateX(.9rem); background:var(--accent); }
#expert:checked ~ main .mode { color:var(--text); }
#expert:checked ~ main .mode-state::after { content:"вкл"; }
#expert:checked ~ main .hint { display:none; }
.toggle:focus-visible ~ main .mode,
.toggle:focus-visible ~ main .segmented { outline:2px solid var(--focus); outline-offset:3px; border-radius:999px; }
.hero { margin:1rem 0; padding:clamp(1rem, 2.4vw, 1.5rem); border:1px solid var(--line);
  border-left:3px solid var(--line); border-radius:12px; background:var(--surface); }
.hero.tone-ok { border-left-color:var(--ok); }
.hero.tone-warn { border-left-color:var(--warn); }
.hero.tone-neutral { border-left-color:var(--muted); }
.hero.tone-bad { border-left-color:var(--bad); }
.hero-top { display:flex; flex-wrap:wrap; align-items:center; gap:.5rem 1rem; }
.hero h2 { margin:.6rem 0 .2rem; font-size:clamp(1.22rem, 2.6vw, 1.52rem); }
.hero .explain { margin:.95rem 0 0; font-size:.92rem; color:var(--muted); max-width:72ch; }
.badge { display:inline-block; padding:.2rem .58rem; border:1px solid currentColor; border-radius:999px;
  font-size:.72rem; font-weight:700; letter-spacing:.06em; text-transform:uppercase; }
.tone-ok .badge { color:var(--ok); }
.tone-warn .badge { color:var(--warn); }
.tone-neutral .badge { color:var(--muted); }
.tone-bad .badge { color:var(--bad); }
.grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(min(100%, 11rem), 1fr));
  gap:.7rem; margin:.85rem 0; }
.metric-grid { align-items:stretch; margin:.9rem 0; }
.metric-six { grid-template-columns:repeat(6, minmax(0, 1fr)); }
.metric-five { grid-template-columns:repeat(5, minmax(0, 1fr)); }
.card { min-width:0; padding:.8rem .9rem; border:1px solid var(--line); border-radius:10px;
  background:var(--surface-2); }
.card-label { color:var(--muted); font-size:.78rem; letter-spacing:.02em; }
.card-value { margin:.25rem 0 0; font-size:1.04rem; font-weight:650; line-height:1.35;
  font-variant-numeric:tabular-nums; }
.card-value.compact { font-size:.9rem; font-weight:560; line-height:1.45; }
.card-note { margin-top:.3rem; color:var(--muted); font-size:.78rem; line-height:1.45; }
.panel { margin:1rem 0; padding:clamp(.95rem, 2.2vw, 1.45rem); border:1px solid var(--line);
  border-radius:12px; background:var(--surface); min-width:0; }
.panel.tone-ok { border-left:3px solid var(--ok); }
.panel.tone-warn { border-left:3px solid var(--warn); }
.panel.tone-neutral { border-left:3px solid var(--muted); }
.panel.tone-bad { border-left:3px solid var(--bad); }
.panel-top { display:flex; flex-wrap:wrap; align-items:baseline; justify-content:space-between;
  gap:.4rem 1rem; }
.panel-note { margin:.4rem 0 .65rem; color:var(--muted); font-size:.86rem; }
.callout { margin:.75rem 0; padding:.75rem .95rem; border:1px solid var(--line); border-left:3px solid var(--warn);
  border-radius:8px; background:var(--surface-2); }
.callout h4 { margin:0 0 .25rem; color:var(--warn); }
.callout p { margin:.2rem 0; }
.split { display:grid; grid-template-columns:repeat(2, minmax(0, 1fr)); gap:.9rem; }
.candidate { margin:.6rem 0; padding:.75rem .85rem; border:1px solid var(--line); border-radius:10px;
  background:var(--surface-2); }
.candidate h4 { margin-bottom:.3rem; }
.candidate-meta { display:flex; flex-wrap:wrap; gap:.2rem .85rem; color:var(--muted); font-size:.78rem; }
.argument { margin:.45rem 0; font-size:.84rem; }
.argument b { display:block; color:var(--muted); font-size:.74rem; letter-spacing:.04em; text-transform:uppercase; }
ul,ol { margin:.35rem 0; padding-left:1.15rem; }
li { margin:.18rem 0; }
.scroll-table { overflow-x:auto; min-width:0; margin:.55rem 0 .95rem; border:1px solid var(--line);
  border-radius:8px; }
table { width:100%; min-width:34rem; border-collapse:collapse; font-size:.86rem; }
th,td { padding:.55rem .65rem; text-align:left; vertical-align:top; border-bottom:1px solid var(--line); }
th { color:var(--muted); background:var(--surface-2); font-weight:600;
  overflow-wrap:anywhere; word-break:break-word; }
td { font-variant-numeric:tabular-nums; overflow-wrap:anywhere; word-break:break-word; }
tr:last-child td { border-bottom:0; }
.chart { display:grid; gap:.5rem; padding:.75rem; border:1px solid var(--line); border-radius:8px;
  background:var(--surface-2); }
.chart-row { display:grid; grid-template-columns:minmax(5rem, 1.1fr) minmax(3rem, 1.6fr) auto;
  gap:.5rem; align-items:center; font-size:.82rem; }
.chart-label { color:var(--text); }
.chart-value { text-align:right; color:var(--muted); font-variant-numeric:tabular-nums; }
.track { height:.5rem; background:var(--bar); border-radius:999px; overflow:hidden; }
.bar { height:100%; background:var(--accent); border-radius:999px; }
.track.blue .bar { background:var(--alt); }
details { margin:.55rem 0; border:1px solid var(--line); border-radius:8px; background:var(--surface-2); }
summary { padding:.65rem .85rem; cursor:pointer; font-weight:600; font-size:.88rem; }
details[open] summary { border-bottom:1px solid var(--line); }
pre { margin:0; padding:.85rem; color:var(--muted); font:.76rem/1.55 ui-monospace,Consolas,monospace;
  white-space:pre-wrap; overflow-wrap:anywhere; }
.legend b { font-weight:650; }
.expert-only { display:none; }
#expert:checked ~ main .expert-only { display:block; }
footer { margin-top:1.5rem; padding-top:1rem; border-top:1px solid var(--line); color:var(--muted);
  font-size:.86rem; }
footer h2 { color:var(--text); font-size:.96rem; margin-bottom:.35rem; }
@media (max-width:72rem) {
  .metric-six, .metric-five { grid-template-columns:repeat(3, minmax(0, 1fr)); }
}
@media (max-width:44rem) {
  .split { grid-template-columns:1fr; }
  .chart-row { grid-template-columns:minmax(4rem, 1fr) minmax(3rem, 1.2fr) auto; }
  .metric-six, .metric-five { grid-template-columns:repeat(2, minmax(0, 1fr)); }
}
@media (max-width:26rem) {
  .metric-six, .metric-five { grid-template-columns:1fr; }
}
@media (prefers-reduced-motion:reduce) { * { transition:none !important; animation:none !important;
  scroll-behavior:auto !important; } }
@media print {
  :root { color-scheme:light; --bg:#ffffff; --surface:#ffffff; --surface-2:#f4f6fa; --line:#c9d0da;
    --text:#101418; --muted:#3c4654; --accent:#1f2a9c; --alt:#1f6feb; --ok:#0d6b4f; --warn:#6f4700;
    --bad:#9c1c22; --bar:#dfe4ec; }
  .panel, .hero, .candidate { break-inside:avoid; }
  .scroll-table { overflow:visible; }
  table { min-width:0; }
}
"""

PROBES = {"choice0": "Цифра · короткий суффикс", "choice1": "Цифра · Unicode",
          "choice2": "Цифра · код", "math": "Потоковая арифметика",
          "tool": "Вызов инструмента", "structured": "JSON Schema",
          "reasoning": "Reasoning"}
PROBES.update({f"dubias_{count}": f"Числовая серия · {count} чисел" for count in (300, 311, 323)})


def fmt(value, digits=6):
    """Число без научной нотации и без избыточной точности."""
    if value is None:
        return UNKNOWN
    if isinstance(value, bool):
        return "Да" if value else "Нет"
    if isinstance(value, int):
        return str(value)
    if not isinstance(value, float):
        return str(value)
    if not math.isfinite(value):
        return str(value)
    if value == 0:
        return "0"
    magnitude = abs(value)
    try:
        exponent = math.floor(math.log10(magnitude))
        decimals = max(0, digits - 1 - exponent)
        text = f"{value:.{decimals}f}"
    except (ValueError, OverflowError):
        text = f"{value:f}"
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    if text in ("", "-0"):
        return "0"
    return text


def display(value):
    if value is None or value == "":
        return UNKNOWN
    if isinstance(value, bool):
        return "Да" if value else "Нет"
    if type(value) in (int, float):
        return fmt(value)
    return str(value)


def escape(value):
    return html.escape(display(value), quote=True)


def cell(value):
    return "—" if value is None or value == "" else display(value)


def mapping(value):
    return value if isinstance(value, dict) else {}


def items(value):
    if value is None:
        return []
    return value if isinstance(value, (tuple, list)) else [value]


def number(value):
    if type(value) not in (int, float):
        return None
    try:
        return float(value) if math.isfinite(value) and value >= 0 else None
    except OverflowError:
        return None


def known(value):
    return isinstance(value, str) and bool(value.strip()) and value.strip() != UNKNOWN


def integer(value):
    return value if type(value) is int and value >= 0 else None


def probe_label(name):
    if name.startswith("context_"):
        return f"Контекст · {name.removeprefix('context_')} слов"
    return PROBES.get(name, name)


def card(label, value, note=None, compact=False):
    detail = f'<div class="card-note">{escape(note)}</div>' if note else ""
    kind = "card-value compact" if compact else "card-value"
    return (f'<div class="card"><div class="card-label">{escape(label)}</div>'
            f'<div class="{kind}">{escape(value)}</div>{detail}</div>')


def listing(values, empty="Нет данных"):
    values = items(values)
    if not values:
        return f'<p class="muted">{escape(empty)}</p>'
    return "<ul>" + "".join(f"<li>{escape(v)}</li>" for v in values) + "</ul>"


def table(label, columns, rows):
    if not rows:
        return '<p class="muted">Нет данных для сравнения.</p>'
    headers = "".join(f'<th scope="col">{escape(v)}</th>' for v in columns)
    body = "".join("<tr>" + "".join(f"<td>{escape(v)}</td>" for v in row) + "</tr>" for row in rows)
    return (f'<div class="scroll-table" tabindex="0" role="region" aria-label="{escape(label)}">'
            f'<table aria-label="{escape(label)}"><thead><tr>{headers}</tr></thead>'
            f'<tbody>{body}</tbody></table></div>')


def bars(values, title, *, maximum=None, color=""):
    valid = [(name, number(value)) for name, value in values]
    valid = [(name, value) for name, value in valid if value is not None]
    if not valid:
        return '<p class="muted">Нет измерений для графика.</p>'
    maximum = maximum or max(value for _, value in valid) or 1
    result = [f'<div class="chart" role="group" aria-label="{escape(title)}">']
    for label, value in valid:
        width = min(100, max(0, value / maximum * 100))
        result.append(f'<div class="chart-row"><span class="chart-label">{escape(label)}</span>'
                      f'<div class="track {color}" aria-hidden="true">'
                      f'<div class="bar" style="width:{width:.2f}%"></div></div>'
                      f'<span class="chart-value">{fmt(value)}</span></div>')
    result.append("</div>")
    return "".join(result)


def details(label, data):
    try:
        raw = json.dumps(data, ensure_ascii=False, indent=2)
    except (TypeError, ValueError):
        raw = str(data)
    return f"<details><summary>{escape(label)}</summary><pre>{escape(raw)}</pre></details>"


def notes(data, key):
    return [str(value) for value in items(mapping(data).get(key)) if value not in (None, "")]


def first_known(values):
    for value in items(values):
        if known(value):
            return value
    return None


# --- Guard Check: отображение существующих диагностических результатов -------

GUARD_STATUS_TEXT = {
    "ok": "Выполнено",
    "consistent": "Согласованы",
    "discrepant": "Расхождение",
    "observed": "Наблюдался",
    "not_observed": "Не наблюдался",
    "inconsistent_usage": "Несогласованный usage",
    "task_completed": "Задание выполнено",
    "partial": "Частичный результат",
    "not_recognized": "Не распознано",
    "all_found": "Все метки найдены",
    "none_found": "Метки не найдены",
    "valid": "Корректно",
    "invalid": "Есть ошибки",
    "unsupported": "Не поддерживается",
    "unverified": "Не подтверждено",
    "insufficient": "Недостаточно данных",
    "mixed": "Смешанные результаты",
}

GUARD_SECTION_NAMES = ("prompt_cache", "vision", "tool_calls", "structured_output",
                       "long_context", "logprobs")
GUARD_SECTION_TITLES = {
    "prompt_cache": "Prompt caching",
    "vision": "Vision",
    "tool_calls": "Tool calling",
    "structured_output": "Structured output",
    "long_context": "Long context",
    "logprobs": "Logprobs",
}
GUARD_NO_DATA_REASONS = {
    "нет сохранённых результатов opt-in пробы",
    "В сохранённых строках отчёта нет потоковой телеметрии; старые отчёты её не содержат.",
}


def guard_status(value, kind=None):
    if value is None or value == "":
        return UNKNOWN
    status = str(value)
    if kind == "crypto":
        if status == "valid":
            return "Корректно (диагностически)"
        if status == "invalid":
            return "Обнаружены несоответствия"
        if status == "unverified":
            return "Не подтверждено офлайн"
    if kind == "stream_rows" and status == "ok":
        return "Есть данные"
    return GUARD_STATUS_TEXT.get(status, display(value))


def guard_section_present(section, kind=None):
    if not isinstance(section, dict) or not section:
        return False
    status = section.get("status")
    reason = section.get("reason")
    if status == "insufficient" and isinstance(reason, str) and reason in GUARD_NO_DATA_REASONS:
        return False
    if kind == "crypto" and status == "insufficient" and not section.get("records") \
            and not known(reason):
        return False
    if kind == "stream_rows" and status == "insufficient" and not section.get("samples"):
        return False
    return True


def guard_data(doc):
    """Извлекает только записанные результаты Guard Check, без новых вычислений."""
    doc = mapping(doc)
    offline = mapping(doc.get("guard_check_offline"))
    advanced = mapping(doc.get("guard_check_advanced"))
    offline_results = {}
    for api, raw in mapping(offline.get("results")).items():
        entry = mapping(raw)
        sections = mapping(mapping(entry.get("measurements")).get("sections"))
        item = {}
        for name in ("tokenizer", "usage_parity", "stream"):
            value = mapping(sections.get(name))
            if guard_section_present(value, name):
                item[name] = value
        rows = mapping(entry.get("stream_rows"))
        if guard_section_present(rows, "stream_rows"):
            item["stream_rows"] = rows
        if item:
            offline_results[str(api)] = item
    advanced_results = {}
    for api, raw in mapping(advanced.get("results")).items():
        entry = mapping(raw)
        item = {}
        for name in GUARD_SECTION_NAMES:
            value = mapping(entry.get(name))
            if guard_section_present(value, name):
                item[name] = value
        if item:
            advanced_results[str(api)] = item
    evidence_sections = mapping(mapping(advanced.get("evidence")).get("sections"))
    crypto = mapping(evidence_sections.get("crypto"))
    if not guard_section_present(crypto, "crypto"):
        crypto = {}
    evidence_extra = {}
    for name in GUARD_SECTION_NAMES:
        value = mapping(evidence_sections.get(name))
        if not guard_section_present(value, name):
            continue
        if any(name in item for item in advanced_results.values()):
            continue
        evidence_extra[name] = value
    if evidence_extra:
        advanced_results["Доказательства"] = evidence_extra
    limitations = []
    for source in (offline, advanced):
        for note in items(source.get("limitations")):
            if isinstance(note, str) and note and note not in limitations:
                limitations.append(note)
    return {
        "offline": offline_results,
        "advanced": advanced_results,
        "crypto": crypto,
        "profile": mapping(offline.get("profile")),
        "measurement_error": offline.get("measurement_error"),
        "limitations": limitations,
    }


def guard_signature(doc):
    data = guard_data(doc)
    profile_digest = mapping(data["profile"]).get("digest")
    has_tokenizer = any("tokenizer" in item for item in data["offline"].values())
    return {
        "offline": {api: sorted(item) for api, item in data["offline"].items()},
        "advanced": {api: sorted(item) for api, item in data["advanced"].items()},
        "crypto": bool(data["crypto"]),
        "profile_digest": profile_digest if has_tokenizer and known(profile_digest) else None,
    }


def stream_source(stream, rows):
    """Возвращает записанный анализ SSE и его источник: measurement или rows."""
    stream, rows = mapping(stream), mapping(rows)
    if guard_section_present(stream, "stream"):
        return stream, "measurement"
    for sample in items(rows.get("samples")):
        sample = mapping(sample)
        analysis = mapping(sample.get("analysis"))
        if sample.get("status") == "ok" and analysis:
            return analysis, "rows"
    if guard_section_present(rows, "stream_rows"):
        return {"status": rows.get("status"), "reason": rows.get("reason")}, "rows"
    return {}, None


def effective_stream_status(stream, rows, source=None):
    stream, rows = mapping(stream), mapping(rows)
    if source is None:
        stream, source = stream_source(stream, rows)
    if source == "rows":
        rows_status = rows.get("status")
        if rows_status and rows_status != "ok":
            return rows_status
    return stream.get("status") or rows.get("status")


def _tokenizer_summary(tok):
    status = tok.get("status")
    if status == "ok":
        best = mapping(tok.get("best"))
        if known(best.get("tokenizer")):
            details = []
            similarity = number(best.get("similarity"))
            if similarity is not None:
                details.append(f"эвристическая близость {fmt(similarity)}")
            compared = best.get("probes_compared")
            if compared is not None:
                details.append(f"проб: {display(compared)}")
            details.append("не вероятность подлинности")
            return str(best["tokenizer"]), " · ".join(details)
        return "Ранжирование выполнено", "Некалиброванная эвристика; не вероятность подлинности."
    return guard_status(status, "tokenizer"), str(tok.get("reason") or "Ранжирование невозможно.")


def _usage_summary(usage):
    status = usage.get("status")
    text = guard_status(status, "usage_parity")
    details = []
    if status in ("consistent", "discrepant"):
        difference = number(usage.get("abs_diff"))
        if difference is not None:
            details.append(f"Δ {fmt(difference)}")
    if details:
        return text, " · ".join(details)
    return text, str(usage.get("reason") or "Согласованность счётчиков не проверена.")


def _stream_summary(stream, rows):
    analysis, source = stream_source(stream, rows)
    if not analysis:
        return "", ""
    status = effective_stream_status(analysis, rows, source)
    text = guard_status(status, "stream" if source == "measurement" else "stream_rows")
    details = []
    ttft = number(analysis.get("ttft_ms"))
    if ttft is not None:
        details.append(f"TTFT {fmt(ttft)} мс")
    total = number(analysis.get("total_ms"))
    if total is not None:
        details.append(f"всего {fmt(total)} мс")
    speed = number(analysis.get("tokens_per_sec"))
    if speed is not None:
        details.append(f"{fmt(speed)} видимых ток/с (оценка генерации)")
    elif analysis.get("status") == "ok":
        details.append("скорость генерации видимого текста не рассчитана (нет интервала)")
    e2e = number(analysis.get("end_to_end_visible_tokens_per_sec"))
    if e2e is not None:
        details.append(f"{fmt(e2e)} видимых ток/с end-to-end")
    reported = number(analysis.get("reported_api_tokens_per_sec"))
    if reported is not None:
        details.append(f"{fmt(reported)} ток/с API")
    if analysis.get("buffered_suspected") is True:
        details.append("признаки буферизации SSE")
    if status not in ("ok", None):
        reason = analysis.get("reason") or rows.get("reason")
        if known(reason):
            details.append(str(reason))
    return text, " · ".join(details)


def _crypto_summary(crypto):
    status = crypto.get("status")
    text = guard_status(status, "crypto")
    details = []
    records = items(crypto.get("records"))
    if records:
        details.append(f"записей: {len(records)}")
    summary = mapping(crypto.get("summary"))
    for key in ("invalid", "unsupported", "unverified", "insufficient", "mixed"):
        value = integer(summary.get(key))
        if value:
            details.append(f"{key}: {value}")
    if status == "unverified":
        details.append("офлайн-данные не аутентифицированы")
    return text, " · ".join(details)


def _combined_card(label, values, note=None):
    if not values:
        return ""
    if len(values) == 1:
        _, value, detail = values[0]
        return card(label, value, detail or note, compact=True)
    combined = "; ".join(f"{api}: {value}" for api, value, _ in values)
    details = []
    for _, _, detail in values:
        if detail and detail not in details:
            details.append(detail)
    return card(label, combined, " · ".join(details) if details else note, compact=True)


def _first_sample(section):
    for sample in items(section.get("samples")):
        sample = mapping(sample)
        if sample:
            return sample
    return {}


def _error_codes(section):
    codes = []
    for error in items(section.get("errors")):
        code = mapping(error).get("code") if isinstance(error, dict) else error
        if known(code) and str(code) not in codes:
            codes.append(str(code))
    return ", ".join(codes) if codes else "—"


def guard_warnings(data):
    warnings = []

    def add(text):
        if text and text not in warnings:
            warnings.append(text)

    for api, item in data["offline"].items():
        tokenizer = item.get("tokenizer")
        if tokenizer and tokenizer.get("status") != "ok":
            reason = tokenizer.get("reason") or "ранжирование невозможно"
            add(f"{api}: токенизатор — {guard_status(tokenizer.get('status'), 'tokenizer')} ({reason})")
        usage = item.get("usage_parity")
        if usage and usage.get("status") != "consistent":
            reason = usage.get("reason")
            if not known(reason):
                difference = number(usage.get("abs_diff"))
                reason = f"Δ {fmt(difference)}" if difference is not None else "счётчики не согласованы"
            add(f"{api}: согласованность usage — {guard_status(usage.get('status'), 'usage_parity')} ({reason})")
        analysis, source = stream_source(item.get("stream"), item.get("stream_rows"))
        if analysis:
            status = effective_stream_status(analysis, item.get("stream_rows", {}), source)
            if status != "ok" or analysis.get("buffered_suspected") is True:
                label = guard_status(status, "stream" if source == "measurement" else "stream_rows")
                reason = analysis.get("reason") or item.get("stream_rows", {}).get("reason")
                if status == "ok" and analysis.get("buffered_suspected") is True:
                    reason = "признаки буферизованной выдачи SSE"
                add(f"{api}: SSE — {label}" + (f" ({reason})" if known(reason) else ""))
            elif number(analysis.get("tokens_per_sec")) is None:
                add(f"{api}: SSE — скорость генерации видимого текста не рассчитана "
                    "(недостаточно интервала чанков); end-to-end и API показаны отдельно")
    for api, item in data["advanced"].items():
        for name, section in item.items():
            status = section.get("status")
            warning = status in ("invalid", "discrepant", "inconsistent_usage", "partial",
                                 "not_recognized", "none_found", "mixed", "unverified",
                                 "insufficient")
            if not warning:
                continue
            reason = section.get("reason")
            if not known(reason) and name in ("tool_calls", "structured_output"):
                reason = _error_codes(_first_sample(section) or section)
                if reason == "—":
                    reason = None
            add(f"{api}: {GUARD_SECTION_TITLES.get(name, name)} — {guard_status(status, name)}" +
                (f" ({reason})" if known(reason) else ""))
    crypto = data["crypto"]
    if crypto:
        status = crypto.get("status")
        if status == "unverified":
            add("Криптонаблюдения: импортированные офлайн-данные не аутентифицированы; "
                "подлинность модели они не подтверждают.")
        elif status == "invalid":
            add("Криптонаблюдения: обнаружены несоответствия (invalid); проверьте записи "
                "в экспертном режиме. Это не доказывает подмену.")
        elif status in ("mixed", "insufficient"):
            add(f"Криптонаблюдения — {guard_status(status, 'crypto')}: записанных наблюдений "
                "недостаточно для вывода.")
    return warnings


def simple_guard(doc):
    data = guard_data(doc)
    offline, advanced, crypto = data["offline"], data["advanced"], data["crypto"]
    measurement_error = data.get("measurement_error")
    if not offline and not advanced and not crypto and not known(measurement_error):
        return ""
    cards = []
    tokenizer_parts = [(api, *_tokenizer_summary(item["tokenizer"]))
                       for api, item in offline.items() if "tokenizer" in item]
    usage_parts = [(api, *_usage_summary(item["usage_parity"]))
                   for api, item in offline.items() if "usage_parity" in item]
    stream_parts = []
    for api, item in offline.items():
        if "stream" not in item and "stream_rows" not in item:
            continue
        value, detail = _stream_summary(item.get("stream"), item.get("stream_rows"))
        if value:
            stream_parts.append((api, value, detail))
    for label, values in (("Токенизатор", tokenizer_parts),
                          ("Согласованность usage", usage_parts),
                          ("SSE, TTFT и скорость", stream_parts)):
        rendered = _combined_card(label, values, "Диагностический сигнал, не вероятность подлинности.")
        if rendered:
            cards.append(rendered)
    if crypto:
        value, detail = _crypto_summary(crypto)
        cards.append(card("Криптонаблюдения", value, detail, compact=True))
    capability_parts = []
    multi = len(advanced) > 1
    for api, item in advanced.items():
        for name in GUARD_SECTION_NAMES:
            if name not in item:
                continue
            section = item[name]
            prefix = f"{api} · " if multi else ""
            capability_parts.append(
                f"{prefix}{GUARD_SECTION_TITLES.get(name, name)}: "
                f"{guard_status(section.get('status'), name)}")
    if capability_parts:
        cards.append(card("Проверки API", "; ".join(capability_parts),
                          "Отсутствие поддержки — свойство API или шлюза, не признак подмены.",
                          compact=True))
    parts = ['<section class="panel" aria-labelledby="guard-simple">'
             '<div class="panel-top"><h2 id="guard-simple">Guard Check</h2>'
             '<span class="eyebrow">Дополнительные сигналы</span></div>',
             '<p class="panel-note">Диагностические и некалиброванные сигналы Guard Check. '
             'Они не являются вероятностью подлинности модели и не доказывают подмену; '
             'подробные технические результаты — в экспертном режиме.</p>',
             '<div class="grid">' + "".join(cards) + "</div>"]
    if known(measurement_error):
        parts.append('<div class="callout"><h4>Ошибка измерений Guard Check</h4>'
                     f'<p>{escape(measurement_error)}</p></div>')
    warnings = guard_warnings(data)
    if warnings:
        parts.append('<div class="callout"><h4>Важные предупреждения Guard Check</h4>' +
                     listing(warnings) + "</div>")
    parts.append("</section>")
    return "".join(parts)


def _tokenizer_detail(tok):
    best = mapping(tok.get("best"))
    values = []
    if known(best.get("tokenizer")):
        values.append("лучший: " + str(best["tokenizer"]))
    similarity = number(best.get("similarity"))
    if similarity is not None:
        values.append("similarity: " + fmt(similarity))
    if best.get("probes_compared") is not None:
        values.append("проб сравнено: " + display(best.get("probes_compared")))
    coverage = mapping(tok.get("coverage"))
    for key, label in (("compared_probes", "сопоставлено"), ("measured_probes", "измерено"),
                       ("upstream_probes", "в upstream")):
        if coverage.get(key) is not None:
            values.append(f"{label}: {display(coverage.get(key))}")
    if known(tok.get("evidence_status")):
        values.append("evidence: " + str(tok["evidence_status"]))
    if not values:
        values.append("—")
    note = tok.get("reason") or ("Эвристическая оценка близости; не вероятность подлинности "
                                 "и не подтверждение токенизатора.")
    return guard_status(tok.get("status"), "tokenizer"), "; ".join(values), note


def _usage_detail(usage):
    values = [
        f"non-stream: {cell(usage.get('non_stream_input'))}",
        f"stream: {cell(usage.get('stream_input'))}",
        f"Δ: {cell(usage.get('abs_diff'))}",
        f"ratio: {cell(usage.get('diff_ratio'))}",
        f"в допуске: {cell(usage.get('within_upstream_tolerance'))}",
    ]
    note = usage.get("reason") or "Диагностическая эвристика; не аудит биллинга."
    return guard_status(usage.get("status"), "usage_parity"), "; ".join(values), note


def _stream_detail(stream, rows):
    analysis, source = stream_source(stream, rows)
    if not analysis:
        return UNKNOWN, "—", "Данные SSE отсутствуют."
    status = effective_stream_status(analysis, rows, source)
    values = []
    if source == "rows" and not analysis.get("ttft_ms") and not analysis.get("tokens_per_sec"):
        if rows:
            values.append(f"строк с телеметрией: {cell(rows.get('total_rows_with_telemetry'))}")
            values.append(f"образцов: {cell(rows.get('returned_samples'))}")
    for key, label in (("ttft_ms", "TTFT, мс"), ("total_ms", "всего, мс"),
                       ("tokens_per_sec", "видимых ток/с (оценка генерации)"),
                       ("end_to_end_visible_tokens_per_sec",
                        "видимых ток/с end-to-end (оценка)"),
                       ("reported_api_tokens_per_sec", "API ток/с")):
        value = number(analysis.get(key))
        if value is not None:
            values.append(f"{label}: {fmt(value)}")
    if source == "rows" and status == "ok" and number(analysis.get("tokens_per_sec")) is None:
        values.append("скорость генерации видимого текста не рассчитана (нет интервала)")
    if "buffered_suspected" in analysis:
        values.append(f"буферизация: {cell(analysis.get('buffered_suspected'))}")
    if not values:
        values.append("—")
    note = analysis.get("reason") or ("Скорость видимого текста приблизительна (символы / 4); "
                                      "метрики диагностические.")
    if source == "rows":
        note = "Источник: сохранённые строки. " + str(note)
    return guard_status(status, "stream" if source == "measurement" else "stream_rows"), \
        "; ".join(values), note


def _advanced_detail(name, section):
    sample = _first_sample(section)
    detail = sample or section
    values = []
    note = (section.get("reason") or sample.get("reason")
            or section.get("note") or "")
    if name == "prompt_cache":
        for key in ("cold_read", "warm_read", "delta_read", "usage_consistent"):
            values.append(f"{key}: {cell(section.get(key))}")
    elif name == "vision":
        values.append(f"code_hit: {cell(detail.get('code_hit'))}")
        values.append(f"shape_hit: {cell(detail.get('shape_hit'))}")
        if known(detail.get("expected_code")):
            values.append("ожидалось: " + str(detail.get("expected_code")))
    elif name == "long_context":
        values.append(f"hits: {cell(detail.get('hits'))} / {cell(detail.get('expected_count'))}")
        found = items(detail.get("found_positions"))
        missing = items(detail.get("missing_positions"))
        if found:
            values.append("найдено: " + ", ".join(str(v) for v in found))
        if missing:
            values.append("пропущено: " + ", ".join(str(v) for v in missing))
    elif name == "logprobs":
        values.append(f"has_logprobs: {cell(detail.get('has_logprobs'))}")
        summary = mapping(detail.get("diagnostic_summary"))
        if summary.get("entries_count") is not None:
            values.append(f"записей: {display(summary.get('entries_count'))}")
        if number(summary.get("mean_top_probability_mass")) is not None:
            values.append("средняя масса top: " + fmt(number(summary.get("mean_top_probability_mass"))))
        if detail.get("errors"):
            values.append("ошибки: " + _error_codes(detail))
    elif name == "tool_calls":
        values.append(f"вызовов: {cell(detail.get('call_count'))}")
        values.append(f"корректных: {cell(detail.get('valid_call_count'))}")
        if detail.get("errors"):
            values.append("ошибки: " + _error_codes(detail))
    elif name == "structured_output":
        if detail.get("errors"):
            values.append("ошибки: " + _error_codes(detail))
        unsupported = items(detail.get("unsupported"))
        if unsupported:
            values.append(f"неподдерживаемых ключей: {len(unsupported)}")
    if not values:
        values.append("—")
    if sample and section.get("samples"):
        note = (str(note) + " " if note else "") + f"Агрегировано по сохранённым образцам: {len(items(section.get('samples')))}."
    return guard_status(section.get("status"), name), "; ".join(values), note or "—"


def _crypto_detail(crypto):
    records = [mapping(record) for record in items(crypto.get("records"))
               if isinstance(record, dict)]
    rows = []
    for record in records:
        replay = mapping(record.get("replay_checks"))
        replay_text = (f"valid: {cell(replay.get('valid_status'))}; "
                       f"tamper: {cell(replay.get('tamper_status'))}; "
                       f"forged: {cell(replay.get('forged_status'))}")
        verifier = mapping(record.get("verifier"))
        cross = mapping(record.get("cross_verifier"))
        details_text = [
            f"replay_detected: {cell(record.get('replay_detected'))}",
            replay_text,
            f"verifier: {display(verifier.get('kind'))} (trusted: {cell(verifier.get('trusted'))})",
            f"cross_verifier: status {cell(cross.get('status'))}, prefix_mismatch "
            f"{cell(cross.get('prefix_mismatch'))}",
            f"prefix: {cell(record.get('prefix_binding_status'))}",
            f"local_integrity: {cell(record.get('local_integrity'))}",
        ]
        reasons = ", ".join(str(reason) for reason in items(record.get("reasons"))
                            if reason not in (None, ""))
        rows.append((cell(record.get("index")),
                     f"{display(record.get('protocol'))} / {display(record.get('family'))}",
                     cell(record.get("artifact_type")),
                     guard_status(record.get("status"), "crypto"),
                     "; ".join(details_text), reasons or "—"))
    value, detail = _crypto_summary(crypto)
    parts = ['<h3>Криптографические наблюдения (офлайн)</h3>',
             '<p class="muted">' + escape(value + (": " + detail if detail else "")) + "</p>"]
    for key in ("proof_scope", "note"):
        if known(crypto.get(key)):
            parts.append('<p class="muted">' + escape(crypto[key]) + "</p>")
    if rows:
        parts.append(table("Криптографические наблюдения", (
            "№", "Протокол / семейство", "Артефакт", "Статус", "Детали", "Причины"), rows))
    return "".join(parts)


def guard_expert_body(doc):
    doc = mapping(doc)
    data = guard_data(doc)
    offline, advanced, crypto = data["offline"], data["advanced"], data["crypto"]
    if not offline and not advanced and not crypto:
        return ""
    parts = []
    if offline:
        rows = []
        for api, item in offline.items():
            if "tokenizer" in item:
                status, values, note = _tokenizer_detail(item["tokenizer"])
                rows.append((api, "Токенизатор", status, values, note))
            if "usage_parity" in item:
                status, values, note = _usage_detail(item["usage_parity"])
                rows.append((api, "Согласованность usage", status, values, note))
            if "stream" in item or "stream_rows" in item:
                status, values, note = _stream_detail(item.get("stream"), item.get("stream_rows"))
                rows.append((api, "SSE / TTFT / скорость", status, values, note))
        parts.append("<h3>Guard Check Offline</h3>"
                     "<p class=\"muted\">Токенизатор, согласованность usage, SSE, TTFT и скорость "
                     "по записанным данным. Эвристики некалиброваны и не являются вероятностью "
                     "подлинности модели.</p>" +
                     table("Guard Check Offline", (
                         "Протокол", "Проверка", "Статус", "Значения", "Пояснение"), rows))
    if advanced:
        rows = []
        for api, item in advanced.items():
            for name in GUARD_SECTION_NAMES:
                if name not in item:
                    continue
                status, values, note = _advanced_detail(name, item[name])
                rows.append((api, GUARD_SECTION_TITLES.get(name, name), status, values, note))
        parts.append("<h3>Возможности API и структура ответов</h3>"
                     "<p class=\"muted\">Prompt caching, Vision, tool calling, structured output, "
                     "long context и logprobs — диагностические проверки API; отсутствие поддержки "
                     "не является доказательством подмены.</p>" +
                     table("Guard Check Advanced", (
                         "Протокол", "Проверка", "Статус", "Значения", "Пояснение"), rows))
    if crypto:
        parts.append(_crypto_detail(crypto))
    if known(data.get("measurement_error")):
        parts.append('<div class="callout"><h4>Ошибка измерений Guard Check</h4><p>' +
                     escape(data["measurement_error"]) + "</p></div>")
    if data["limitations"]:
        parts.append("<h3>Ограничения Guard Check</h3>" + listing(data["limitations"]))
    if doc.get("guard_check_offline"):
        parts.append(details("Guard Check Offline · полные данные", doc["guard_check_offline"]))
    if doc.get("guard_check_advanced"):
        parts.append(details("Guard Check Advanced · полные данные", doc["guard_check_advanced"]))
    return "".join(parts)


def expert_guard(doc):
    body = guard_expert_body(doc)
    if not body:
        return ""
    return ('<section class="panel expert-only" aria-labelledby="guard-expert">'
            '<div class="panel-top"><h2 id="guard-expert">Guard Check · подробная диагностика</h2>'
            '<span class="eyebrow">Экспертный режим</span></div>'
            '<p class="muted">Записанные результаты Guard Check без новых вычислений. '
            'Некалиброванные оценки близости и сигналы не являются вероятностью подлинности '
            'модели и не доказывают подмену.</p>' + body + "</section>")


# --- Классификация записанных результатов -----------------------------------

def likely_candidate(data, state=None):
    """Кандидат по записанным данным; при ошибке или отказе он не «принят»."""
    data = mapping(data)
    channel = mapping(data.get("number_rank"))
    candidate = note = None
    if known(data.get("candidate")):
        candidate, note = data["candidate"], "Принят по записанным данным отчёта"
    elif known(channel.get("decision")):
        candidate, note = channel["decision"], "Принят по решению backend"
    else:
        for series in items(channel.get("series")):
            ranking = [row for row in items(mapping(series).get("ranking")) if isinstance(row, dict)]
            if ranking and known(ranking[0].get("model")):
                candidate, note = ranking[0]["model"], "Не подтверждён: решение не принято"
                break
        if candidate is None:
            ranked = [row for row in items(data.get("ranking")) if isinstance(row, dict)]
            if ranked and known(ranked[0].get("model")):
                candidate, note = ranked[0]["model"], "Не подтверждён: ближайший эталон"
    if candidate is None:
        return None, None
    if state == "error":
        return candidate, "Не подтверждён: техническая ошибка"
    if state not in (None, "confirm", "mismatch"):
        return candidate, "Не подтверждён: решение не принято"
    return candidate, note


def _matches_claim(data, claimed, candidate):
    # Нормализация только для нового подтверждённого консенсуса Fusion.
    if candidate.strip().casefold() == claimed.strip().casefold():
        return True
    rank = mapping(data.get("number_rank"))
    if rank.get("backend") != "hybrid" or rank.get("decision") != candidate:
        return False
    decisions = [mapping(mapping(s).get("fusion")) for s in items(rank.get("series"))]
    return (probes.same_model_identity(candidate, claimed)
            and sum(f.get("classification") == "identified" and f.get("decision") == candidate
                    and f.get("claimed") == claimed.strip() for f in decisions) >= 2)


def protocol_state(data, claimed):
    """Ошибки и противоречия имеют приоритет над поведенческим совпадением."""
    data = mapping(data)
    channel = mapping(data.get("number_rank"))
    if any(mapping(series).get("error") is True for series in items(channel.get("series"))):
        return "error"
    attempts, success = integer(data.get("attempts")), integer(data.get("success"))
    if attempts is not None:
        if attempts > 0 and success == 0:
            return "error"
        if attempts == 0 and success in (0, None):
            return "insufficient"
    lowered = [value.lower() for value in notes(data, "issues") + notes(data, "routing")]
    if any(marker in value for value in lowered for marker in MISMATCH_MARKERS):
        return "mismatch"
    accepted = known(data.get("candidate")) or known(channel.get("decision"))
    if not accepted:
        diagnostic = mapping(channel.get("fusion"))
        leader = diagnostic.get("behavioral_candidate")
        series = items(channel.get("series"))
        if (channel.get("backend") == "hybrid" and diagnostic.get("behavioral_status") == "strong"
                and known(leader) and known(claimed) and not lowered
                and fusion.consistent_behavior(series, data.get("rows"), leader, claimed)):
            return "strong"
        return "insufficient"
    candidate, _ = likely_candidate(data)
    if not known(candidate) or not known(claimed):
        return "insufficient"
    if _matches_claim(data, claimed, candidate):
        return "confirm"
    return "mismatch"


def overall_state(doc, states):
    if "error" in states:
        return "error"
    if "mismatch" in states:
        return "mismatch"
    if not states or "insufficient" in states or doc.get("stop"):
        return "insufficient"
    if "strong" in states:
        return "strong"
    return "confirm"


def overall_candidate(results, states=None):
    states = mapping(states)
    found, error, provisional = [], False, False
    for api, data in mapping(results).items():
        state = states.get(api)
        if state == "error":
            error = True
        elif state not in (None, "confirm", "mismatch"):
            provisional = True
        candidate, note = likely_candidate(data, state)
        if not known(candidate):
            continue
        if candidate not in found:
            found.append(candidate)
        if isinstance(note, str) and note.startswith("Не подтверждён"):
            provisional = True
    if not found:
        return UNKNOWN, "Проверка не завершена" if error else "Решение не принято"
    if len(found) > 1:
        return ", ".join(found[:3]), "Протоколы дали разных кандидатов"
    if error:
        return found[0], "Не подтверждён: техническая ошибка"
    if provisional:
        return found[0], "Не подтверждён: решение не принято"
    return found[0], "Принят по записанным данным отчёта"


def sufficiency(results):
    texts = []
    for data in mapping(results).values():
        for value in items(mapping(data).get("confidence")):
            if known(value) and value not in texts:
                texts.append(value)
    return "; ".join(texts) if texts else "Не указана в отчёте"


def success_summary(results, doc=None):
    success = attempts = counted = total = 0
    for data in mapping(results).values():
        total += 1
        data = mapping(data)
        value, limit = integer(data.get("success")), integer(data.get("attempts"))
        if value is None or limit is None or value > limit:
            continue
        success += value
        attempts += limit
        counted += 1
    if not counted:
        return UNKNOWN, None
    planned = None
    if doc is not None:
        planned = integer(mapping(doc).get("planned"))
        if planned is None:
            planned = integer(mapping(mapping(doc).get("plan")).get("requests"))
    remaining = None
    if planned is not None:
        remaining = max(planned - attempts, 0)
    if attempts == 0:
        note = "Попыток не было"
        note += f" · выполнено 0 · успешно 0 · ошибок 0 · осталось {remaining if remaining is not None else 'нет данных'}"
        return "0 из 0", note
    note = (f"{success / attempts:.0%} успешных запросов · выполнено {attempts} · "
            f"успешно {success} · ошибок {attempts - success} · "
            f"осталось {remaining if remaining is not None else 'нет данных'}")
    if counted < total:
        note += " · часть протоколов без счётчиков"
    return f"{success} из {attempts}", note


def explanation(kind, doc, results, states):
    claimed = doc.get("model")
    if kind == "strong":
        return ("Сходство повторяется в разных сериях, но для строгой гипотезы нужно согласие "
                "Native и Hellinger минимум в двух сериях. Неизвестная модель тоже может быть "
                "похожа на лидера банка. Отказ не доказывает подмену.")
    if kind == "confirm":
        return ("Признаки согласуются с заявленной моделью, но не доказывают подлинность: "
                "не исключены алиас, обёртка или другая версия за тем же идентификатором.")
    if kind == "mismatch":
        found = []
        for api, data in results.items():
            if states.get(api) != "mismatch":
                continue
            for note in notes(data, "issues") + notes(data, "routing"):
                if any(marker in note.lower() for marker in MISMATCH_MARKERS) and note not in found:
                    found.append(note)
            candidate, _ = likely_candidate(data, states.get(api))
            if known(candidate) and known(claimed) and not _matches_claim(data, claimed, candidate):
                text = f"«{api}»: кандидат — {candidate}, заявлена {claimed}."
                if text not in found:
                    found.append(text)
        detail = (" " + " ".join(found[:3])) if found else ""
        return ("Есть расхождения с ожидаемым поведением." + detail +
                " Это не доказывает подмену модели: возможны версия, алиас или маршрутизация.")
    if kind == "error":
        detail = None
        for api, data in results.items():
            if states.get(api) != "error":
                continue
            channel = mapping(data.get("number_rank"))
            reason = first_known([mapping(series).get("abstention_reason")
                                  for series in items(channel.get("series"))])
            reason = reason or first_known([mapping(series).get("reason")
                                            for series in items(channel.get("series"))])
            if reason is None and data.get("success") == 0:
                reason = (f"нет успешных ответов ({display(data.get('success'))} из "
                          f"{display(data.get('attempts'))})")
            detail = f"«{api}»: {reason or 'ошибка обработки данных'}"
            break
        return ("Проверка не завершена. " + (detail or "Техническая ошибка в данных отчёта.") +
                " Результат не характеризует модель и не является признаком подмены.")
    reasons = []
    for api, data in results.items():
        if states.get(api) != "insufficient":
            continue
        channel = mapping(data.get("number_rank"))
        text = (first_known([mapping(series).get("abstention_reason")
                             for series in items(channel.get("series"))])
                or first_known(data.get("confidence"))
                or "решение не принято")
        if text not in reasons:
            reasons.append(text)
    reason = "проверка остановлена до завершения" if doc.get("stop") else (
        reasons[0] if reasons else "недостаточно данных для решения")
    return ("Вывод невозможен: " + reason + ". Отсутствие решения не является признаком подмены.")


# --- Общие блоки ------------------------------------------------------------

def median(values):
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


ERROR_CODE_TEXT = {
    "empty_content": "пустой видимый content",
    "reasoning_only": "только reasoning без видимого текста",
    "length_limit": "исчерпан лимит генерации",
    "incomplete_response": "незавершённый ответ",
    "invalid_schema": "некорректная схема или структура ответа",
    "parse_error": "ошибка разбора JSON или SSE",
    "api_error": "ошибка API в теле ответа",
    "stream_error": "ошибка SSE-потока",
    "stream_incomplete": "поток SSE не завершён",
    "invalid_response": "некорректный ответ",
}
TRANSPORT_REASON_TEXT = {
    "timeout": "таймаут",
    "connection_refused": "соединение отклонено",
    "connection_reset": "соединение сброшено",
    "broken_pipe": "соединение разорвано",
    "dns_error": "ошибка DNS",
    "remote_disconnected": "удалённый узел закрыл соединение",
    "incomplete_read": "неполное чтение ответа",
    "bad_status_line": "некорректная строка статуса HTTP",
    "SSLError": "ошибка TLS",
}
_SAFE_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,31}", re.ASCII)
_SAFE_DETAIL_KEYS = frozenset({
    "stage", "field", "detail", "error_type", "finish_reason", "stop_reason",
    "status", "reason", "item_status", "event",
})
_SAFE_DETAIL_VALUES = frozenset({
    "json", "sse", "response", "chat", "responses", "anthropic", "stream",
    "advanced", "plain", "tool", "structured", "reasoning",
    "root", "choices", "message", "content", "tool_calls", "output", "output_item",
    "message_content", "output_text", "function_call", "text", "event",
    "choice_index", "delta", "delta_text", "usage", "content_block_start",
    "content_block_delta", "content_block_stop",
    "duplicate_field", "incomplete_record", "event_after_end", "unexpected_sentinel",
    "text_mismatch", "repeated_message_start",
    "max_output_tokens", "max_tokens", "content_filter",
    "error", "response.failed", "other",
    "stop", "length", "tool_calls", "function_call", "tool_use", "end_turn", "stop_sequence",
    "refusal", "pause_turn", "completed", "incomplete", "in_progress", "failed",
    "cancelled", "queued",
    "invalid_request_error", "authentication_error", "permission_error",
    "not_found_error", "rate_limit_error", "insufficient_quota",
    "server_error", "overloaded_error", "api_error", "invalid_api_key",
})


def _safe_code(value):
    return value if isinstance(value, str) and _SAFE_CODE.fullmatch(value) else None


def _code_text(code, status=None):
    if not code:
        return None
    table = TRANSPORT_REASON_TEXT if status == "transport_error" else ERROR_CODE_TEXT
    text = table.get(code) or ERROR_CODE_TEXT.get(code) or TRANSPORT_REASON_TEXT.get(code)
    return f"{code} — {text}" if text else code


def _detail_text(detail):
    if not isinstance(detail, dict):
        return None
    parts = []
    for key, value in sorted(detail.items()):
        if not isinstance(key, str) or key not in _SAFE_DETAIL_KEYS:
            continue
        if type(value) is bool:
            parts.append(f"{key}={'да' if value else 'нет'}")
        elif type(value) is int:
            parts.append(f"{key}={value}")
        elif isinstance(value, str) and value in _SAFE_DETAIL_VALUES:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else None


def response_diagnostics(results):
    """Сводка ошибок и потерь видимых ответов по записанным строкам."""
    summaries = []
    for api, data in mapping(results).items():
        counts = {}
        for row in items(mapping(data).get("rows")):
            row = mapping(row)
            status = row.get("status")
            if not isinstance(status, str) or not status:
                continue
            if status != "ok":
                if status in ("transport_error", "timeout"):
                    code = (_safe_code(row.get("error_reason"))
                            or _safe_code(row.get("error_code"))
                            or _safe_code(row.get("error_category")))
                else:
                    code = (_safe_code(row.get("error_code"))
                            or _safe_code(row.get("error_reason"))
                            or _safe_code(row.get("error_category")))
                detail = _detail_text(row.get("error_detail"))
                label = _code_text(code, status)
                if detail:
                    label = f"{label}; {detail}" if label else detail
                if not label and status in ("invalid_response", "transport_error", "timeout"):
                    label = "причина не записана"
                key = (status, label or "")
                counts[key] = counts.get(key, 0) + 1
            else:
                code = _safe_code(row.get("response_code"))
                if code:
                    group = ("ответ без видимого текста" if code in ("empty_content", "reasoning_only")
                             else "ответ не соответствует проверяемой схеме")
                    key = (group, _code_text(code) or code)
                    counts[key] = counts.get(key, 0) + 1
        if counts:
            entries = []
            for (status, label), count in counts.items():
                text = status + (f" · {label}" if label else "")
                entries.append(f"{text} ×{count}")
            summaries.append(f"{str(api)}: " + "; ".join(entries))
    return summaries


def _telemetry_analyses(doc):
    """Записанные анализы Guard Check по (протокол, проба); без новых утверждений."""
    result = {}
    offline = mapping(mapping(doc).get("guard_check_offline")).get("results")
    for api, raw in mapping(offline).items():
        entry = mapping(raw)
        for sample in items(mapping(entry.get("stream_rows")).get("samples")):
            sample = mapping(sample)
            if sample.get("status") != "ok":
                continue
            analysis = mapping(sample.get("analysis"))
            probe = sample.get("probe")
            if not isinstance(probe, str) or not probe or not analysis:
                continue
            result.setdefault((str(api), probe), []).append(analysis)
    covered = set(result)
    try:
        import guard_check_offline
    except Exception:
        guard_check_offline = None
    if guard_check_offline is None:
        return result
    for api, raw in mapping(mapping(doc).get("results")).items():
        for row in items(mapping(raw).get("rows")):
            row = mapping(row)
            probe = row.get("probe")
            telemetry = row.get("stream_telemetry")
            if (not isinstance(probe, str) or not probe
                    or (str(api), probe) in covered or not isinstance(telemetry, dict)):
                continue
            try:
                analysis = guard_check_offline.analyze_stream(telemetry)
            except (ValueError, TypeError, OverflowError, RecursionError):
                continue
            if isinstance(analysis, dict):
                result.setdefault((str(api), probe), []).append(analysis)
    return result


def _speed_info(analyses):
    if not analyses:
        return None

    def med(key):
        values = [number(item.get(key)) for item in analyses]
        values = [value for value in values if value is not None]
        return median(values) if values else None

    return {"samples": len(analyses), "visible": med("tokens_per_sec"),
            "end_to_end": med("end_to_end_visible_tokens_per_sec"),
            "api": med("reported_api_tokens_per_sec")}


def safe_speed(doc, api, probe, stored, maps=None):
    """Скорость видимого текста: предпочтительно из Guard Check; фиктивные старые значения скрываются."""
    maps = _telemetry_analyses(doc) if maps is None else maps
    info = _speed_info(maps.get((str(api), str(probe))))
    if info is None:
        return number(stored)
    return info["visible"]


def metric_medians(results, doc=None):
    """Медиана медиан проб по записанным значениям; ничего не достраивается."""
    collected = {"latency_s": [], "ttft_s": [], "tokens_s": []}
    maps = _telemetry_analyses(doc) if doc is not None else {}
    for api, data in mapping(results).items():
        for probe_name, probe in mapping(mapping(data).get("metrics")).items():
            probe = mapping(probe)
            for key in collected:
                stored = number(mapping(probe.get(key)).get("median"))
                if key == "tokens_s" and doc is not None:
                    value = safe_speed(doc, api, probe_name, stored, maps)
                else:
                    value = stored
                if value is not None:
                    collected[key].append(value)
    return {key: median(values) for key, values in collected.items() if values}


def success_ratio(supported, attempts):
    if supported is None and attempts is None:
        return "—"
    return f"{cell(supported)} / {cell(attempts)}"


def simple_metrics(doc, results):
    parts = ['<section class="panel" aria-labelledby="cost"><div class="panel-top">'
             '<h2 id="cost">Стоимость и скорость</h2><span class="eyebrow">Простые метрики</span></div>']
    usage_note = "Счётчики получены частично" if doc.get("usage_complete") is False else "По usage провайдера"
    if doc.get("usage_usd") is None:
        usage_note = "Нет данных о стоимости"
    cards = []
    medians = metric_medians(results, doc)
    maps = _telemetry_analyses(doc)
    visible_speeds, api_speeds, e2e_speeds = [], [], []
    telemetry_present = suppressed_speed = False
    for api, data in results.items():
        data = mapping(data)
        if not isinstance(data, dict):
            continue
        names = dict.fromkeys([*mapping(data.get("features")), *mapping(data.get("metrics"))])
        for name in names:
            stored = number(mapping(mapping(mapping(data.get("metrics")).get(name)).get("tokens_s")).get("median"))
            info = _speed_info(maps.get((str(api), str(name))))
            if info is None:
                if stored is not None:
                    visible_speeds.append(stored)
                continue
            telemetry_present = True
            if info["visible"] is not None:
                visible_speeds.append(info["visible"])
            elif stored is not None:
                suppressed_speed = True
            if info["api"] is not None:
                api_speeds.append(info["api"])
            if info["end_to_end"] is not None:
                e2e_speeds.append(info["end_to_end"])
    visible_median = median(visible_speeds) if visible_speeds else None
    if visible_median is not None:
        speed_note = "Оценка генерации видимого текста по потоку"
        if e2e_speeds:
            speed_note += f" · видимый end-to-end: {fmt(median(e2e_speeds))} ток/с"
        if api_speeds:
            speed_note += f" · API end-to-end: {fmt(median(api_speeds))} ток/с"
    elif telemetry_present:
        speed_note = "Недостаточно данных об интервале генерации"
        if e2e_speeds:
            speed_note += f" · видимый end-to-end: {fmt(median(e2e_speeds))} ток/с"
        if api_speeds:
            speed_note += f" · API end-to-end: {fmt(median(api_speeds))} ток/с"
        if suppressed_speed:
            speed_note += " · исторические значения скрыты как недостоверные"
    else:
        speed_note = "Только потоковые ответы" if medians.get("tokens_s") is not None else "Нет измерений"
    cards = [card("Стоимость, USD", doc.get("usage_usd"), usage_note)]
    if doc.get("estimate_usd") is not None:
        cards.append(card("Оценка, USD", doc.get("estimate_usd"), "Предварительная оценка плана"))
    cards.append(card("Задержка, с", fmt(medians.get("latency_s")),
                      "Медиана по пробам" if medians.get("latency_s") is not None
                      else "Нет измерений"))
    cards.append(card("Первый токен, с", fmt(medians.get("ttft_s")),
                      "TTFT, медиана по пробам" if medians.get("ttft_s") is not None
                      else "TTFT не измерялся"))
    cards.append(card("Скорость, токенов/с", fmt(visible_median), speed_note))
    success, success_note = success_summary(results, doc)
    cards.append(card("Успешные ответы", success, success_note))
    grid = "metric-six" if len(cards) == 6 else "metric-five"
    parts.append(f'<div class="grid metric-grid {grid}">' + "".join(cards) + "</div>")
    rows = []
    for api, data in results.items():
        data = mapping(data)
        features, metrics = mapping(data.get("features")), mapping(data.get("metrics"))
        for name in dict.fromkeys([*features, *metrics]):
            feature, values = mapping(features.get(name)), mapping(metrics.get(name))
            stored_speed = mapping(values.get("tokens_s")).get("median")
            rows.append((f"{api} · {probe_label(name)}",
                         success_ratio(feature.get("supported"), feature.get("attempts")),
                         cell(mapping(values.get("latency_s")).get("median")),
                         cell(mapping(values.get("ttft_s")).get("median")),
                         cell(safe_speed(doc, api, name, stored_speed, maps))))
    if rows:
        parts.append('<h3>Пробы</h3>')
        parts.append(table("Метрики проб", ("Проба", "Сигнал / попытки", "Время, с", "TTFT, с",
                                            "Токенов/с"), rows))
    else:
        parts.append('<p class="muted">Метрики проб отсутствуют в отчёте.</p>')
    diagnostics = response_diagnostics(results)
    if diagnostics:
        parts.append('<p class="small muted">Ошибки и потери ответов: ' +
                     escape("; ".join(diagnostics)) + "</p>")
    parts.append('<p class="small muted">Медианы — по успешным запросам. «Сигнал» означает, что проба '
                 'дала измеримый признак; это не счётчик успешных запросов. TTFT доступен только '
                 'при потоковой генерации; стоимость по usage может быть частичной. Скорость в '
                 'таблице — оценка генерации видимого текста (символы/4 по интервалу чанков); '
                 'API end-to-end throughput показывается отдельно в потоковых измерениях.</p></section>')
    return "".join(parts)


def _top_three(record, native):
    entries = []
    for row in items(record.get("ranking"))[:3]:
        row = mapping(row)
        if not known(row.get("model")):
            continue
        if native:
            metric = "score " + cell(row.get("score"))
            p = number(row.get("probability"))
            if record.get("probability_scope") == "reference-closed-set" and p is not None and p <= 1:
                metric += ", " + fmt(p * 100) + "%"
        else:
            metric = "d " + cell(row.get("distance"))
        entries.append(f"{len(entries) + 1}. {row['model']} ({metric})")
    return "; ".join(entries) or "—"


def simple_numeric(data):
    rank = mapping(data.get("number_rank"))
    series = [s for s in items(rank.get("series")) if isinstance(s, dict)]
    if not series:
        return ""
    backend = rank.get("backend", "hellinger")
    rows, leaders = [], {}
    for i, s in enumerate(series, 1):
        index = s.get("round", i)
        components = mapping(s.get("components"))
        h = s if backend == "hellinger" else mapping(components.get("hellinger"))
        if backend in ("native", "hybrid"):
            n = s if backend == "native" else mapping(components.get("native"))
            reason = n.get("decision") or n.get("reason") or s.get("native_decision")
            rows.append((index, "Native", _top_three(s, True), cell(reason)))
        if h:
            detail = cell(h.get("decision") or h.get("reason"))
            if "margin" in h:
                detail += (f" · порог d ≤ {cell(h.get('distance_threshold'))}"
                           f" · отрыв {cell(h.get('margin'))} (минимум {cell(h.get('minimum_margin'))})")
            rows.append((index, "Hellinger", _top_three(h, False), detail))
        for name, record in (("Native", s if backend in ("native", "hybrid") else {}), ("Hellinger", h)):
            ranking = items(record.get("ranking"))
            model = mapping(ranking[0]).get("model") if ranking else None
            if known(model):
                leaders.setdefault(name, []).append(model)
        if backend == "hybrid":
            rows.append((index, "Hybrid", "Согласие решений", cell(s.get("decision") or s.get("reason"))))
        f = mapping(s.get("fusion"))
        if f:
            rows.append((index, "Fusion · диагностика", cell(f.get("classification")),
                         cell(f.get("decision") or f.get("refusal_reason"))))
    parts = ["<h3>Top-3 кандидатов по раундам</h3>"]
    for name, models in leaders.items():
        summary = ", ".join(f"{m} — {models.count(m)}/{len(series)}" for m in dict.fromkeys(models))
        parts.append('<p class="panel-note">' + escape(f"Лидер {name}: {summary}") + "</p>")
    if backend in ("native", "hybrid"):
        parts.append('<p class="muted">Native: выше score — ближе. Проценты — только внутри банка '
                     '(closed-set), это не вероятность подлинности. Hellinger: меньше d — ближе.</p>')
    parts.append(table("Числовые методы", ("Раунд", "Метод", "Рейтинг или правило", "Решение или причина отказа"), rows))
    if rank.get("abstention_reason"):
        parts.append('<p class="panel-note">' + escape(rank["abstention_reason"]) + "</p>")
    return "".join(parts)


def simple_protocol(api, data, index, state, detailed=False):
    data = mapping(data)
    title, tone = VERDICTS[state]
    candidate, note = likely_candidate(data, state)
    confidence = "; ".join(value for value in (str(v) for v in items(data.get("confidence")))
                           if known(value)) or UNKNOWN
    found = list(dict.fromkeys(notes(data, "issues") + notes(data, "routing")))
    meta = []
    if known(data.get("candidate_family")):
        meta.append("Семейство · " + str(data.get("candidate_family")))
    if data.get("context_recalled_input_tokens") is not None:
        meta.append("Проверенный контекст · " +
                    str(data.get("context_recalled_input_tokens")) + " входных токенов")
    if not detailed:
        parts = [f'<section class="panel" aria-labelledby="simple-{index}">',
                 f'<div class="panel-top"><h2 id="simple-{index}">Протокол {escape(api)}</h2>'
                 '<span class="eyebrow">Отдельный протокол</span></div>']
        if meta:
            parts.append('<p class="panel-note">' + escape(" · ".join(meta)) + "</p>")
        parts.append(simple_numeric(data))
        if found:
            parts.append("<h3>Что обнаружено</h3>" + listing(found[:6], "Замечаний нет."))
        else:
            parts.append('<p class="muted">Замечаний и признаков маршрутизации нет.</p>')
        parts.append("</section>")
        return "".join(parts)
    facts = [card("Наиболее вероятный кандидат", candidate or UNKNOWN, note),
             card("Успешные ответы", success_ratio(data.get("success"), data.get("attempts")))]
    if known(data.get("candidate_family")):
        facts.append(card("Семейство", data.get("candidate_family")))
    if data.get("context_recalled_input_tokens") is not None:
        facts.append(card("Проверенный контекст", data.get("context_recalled_input_tokens"),
                          "Входных токенов по usage"))
    parts = [f'<section class="panel tone-{tone}" aria-labelledby="simple-{index}">',
             f'<div class="panel-top"><h2 id="simple-{index}">{escape(api)}</h2>'
             f'<span class="badge">{escape(title)}</span></div>',
             '<p class="panel-note">' + escape(confidence) + "</p>",
             '<div class="grid">' + "".join(facts) + "</div>"]
    parts.append(simple_numeric(data))
    if found:
        parts.append('<h3>Что обнаружено</h3>' + listing(found[:6], "Замечаний нет."))
    parts.append("</section>")
    return "".join(parts)


def legend():
    rows = [
        ("Сильное поведенческое совпадение", "устойчивый лидер Native без строгого решения Hybrid."),
        ("Подтверждающие признаки", "признаки согласуются с моделью; подлинность не доказана — "
         "алиас или обёртка не исключены."),
        ("Признаки несоответствия", "есть расхождения; подмена не доказана — возможны версия, "
         "алиас или маршрутизация."),
        ("Недостаточно доказательств", "данных или согласия методов не хватает для решения; "
         "отказ не является признаком подмены."),
        ("Техническая ошибка", "проверка не выполнена из-за ошибки или отсутствия успешных ответов."),
    ]
    body = "".join(f"<li><b>{escape(name)}</b> — {escape(text)}</li>" for name, text in rows)
    return ('<details class="legend"><summary>Как читать статусы</summary>'
            '<p class="small muted">Статус строится только по записанным в отчёт данным.</p>'
            "<ul>" + body + "</ul></details>")


# --- Экспертные разделы (сохранены прежние диагностические данные) ----------

def candidates(data):
    ranked = [r for r in items(data.get("ranking")) if isinstance(r, dict)]
    if not ranked:
        ranked = [r for r in items(data.get("references")) if isinstance(r, dict)]
        ranked.sort(key=lambda r: number(r.get("distance")) if number(r.get("distance")) is not None else math.inf)
    result = ["<h3>Кандидаты и доказательства</h3>",
              '<p class="muted">Наблюдаемое расстояние отпечатков. Меньшее значение означает большую близость; '
              'калиброванная вероятность не вычисляется.</p>']
    if not ranked:
        result.append('<p class="muted">Нет сопоставимых кандидатов.</p>')
    else:
        result.append(bars([(r.get("model"), r.get("distance")) for r in ranked], "Расстояние отпечатков",
                           maximum=1))
    for index, row in enumerate(ranked, 1):
        pro = items(row.get("pro"))
        con = items(row.get("con"))
        if row.get("tokenizer_match") is True and not pro:
            pro = ["Совпали разности входного usage."]
        if row.get("tokenizer_match") is False and not con:
            con = ["Разности входного usage отличаются."]
        result.append(f'<article class="candidate"><h4>{index}. {escape(row.get("model"))}</h4>'
                      f'<div class="candidate-meta"><span>Источник · {escape(row.get("source") or row.get("provider"))}</span>'
                      f'<span>Расстояние · {escape(row.get("distance"))}</span>'
                      f'<span>Измерения · {escape(row.get("samples"))}</span></div>'
                      f'<div class="split"><div class="argument"><b>За</b>{listing(pro)}</div>'
                      f'<div class="argument"><b>Против</b>{listing(con)}</div></div></article>')
    channel = mapping(data.get("number_rank"))
    if channel:
        backend = channel.get("backend", "hellinger")
        if backend == "hellinger":
            result.append("<h3>Числовая гипотеза · сторонний банк Dubias</h3><p>" +
                          escape(channel.get("decision") or "Не определено") + "</p>")
            for i, series in enumerate(items(channel.get("series")), 1):
                series = mapping(series)
                result.append("<h4>Серия " + str(i) + " · " + escape(series.get("decision") or "Отказ") +
                              "</h4><p>" + escape(series.get("reason")) + "</p>")
                ranking = [r for r in items(series.get("ranking")) if isinstance(r, dict)]
                result.append(bars([(r.get("model"), r.get("distance")) for r in ranking],
                                   "Расстояние по числам и переходам", maximum=1))
                result.append(details(f"Серия {i} · служебные поля",
                                      {key: value for key, value in series.items() if key != "ranking"}))
        else:
            result.append("<h3>Числовая гипотеза · backend " + escape(backend) +
                          " · сторонний банк Dubias</h3><p>" +
                          escape(channel.get("decision") or "Отказ (abstention)") + "</p>")
            if channel.get("abstention_reason"):
                result.append('<p class="muted">' + escape(channel["abstention_reason"]) + "</p>")
            for i, series in enumerate(items(channel.get("series")), 1):
                series = mapping(series)
                result.append("<h4>Серия " + str(i) + " · " +
                              escape(series.get("decision") or "Отказ (abstention)") + "</h4>")
                result.append("<p>" + escape(series.get("reason")) + "</p>")
                if series.get("abstention_reason"):
                    result.append('<p class="muted">Причина отказа · ' +
                                  escape(series["abstention_reason"]) + "</p>")
                rows = [(r.get("model"), r.get("score"), r.get("probability"))
                        for r in items(series.get("ranking")) if isinstance(r, dict)]
                if rows:
                    result.append(table(f"Ранжирование backend {backend} · серия {i}",
                                        ("Модель", "Score", "Closed-set probability"), rows))
                confidence = mapping(series.get("confidence"))
                if confidence:
                    result.append('<p class="muted">Уверенность · closed-set probability ' +
                                  escape(confidence.get("probability")) + '; scope ' +
                                  escape(confidence.get("scope")) + '; ' +
                                  escape(confidence.get("note")) + "</p>")
                result.append(details(f"Серия {i} · служебные поля",
                                      {key: value for key, value in series.items() if key != "ranking"}))
            result.append(details("Калибровка и проверка серий", {
                "calibration": [mapping(s).get("calibration") for s in items(channel.get("series"))],
                "probe_check": [mapping(s).get("probe_check") for s in items(channel.get("series"))],
                "components": [mapping(s).get("components") for s in items(channel.get("series"))],
            }))
            result.append(details("backend metadata", {key: value for key, value in channel.items()
                                                       if key != "series"}))
    dubias = items(data.get("dubias"))
    if dubias:
        result.append("<h3>Кандидаты Dubias</h3><p class='muted'>Ранжирование по стороннему банку.</p><ol>" +
                      "".join(f"<li>{escape(v)}</li>" for v in dubias) + "</ol>")
    return "".join(result)


def performance(data, doc=None, api=None):
    features, metrics = mapping(data.get("features")), mapping(data.get("metrics"))
    maps = _telemetry_analyses(doc) if doc is not None else {}
    rows = []
    for name in dict.fromkeys([*features, *metrics]):
        feature, values = mapping(features.get(name)), mapping(metrics.get(name))
        latency, ttft, speed = [mapping(values.get(k)) for k in ("latency_s", "ttft_s", "tokens_s")]
        correctness = feature.get("correct") if name in ("math", "reasoning") or name.startswith("context_") else "—"
        supported = feature.get("supported")
        attempts = feature.get("attempts")
        speed_value = (safe_speed(doc, api, name, speed.get("median"), maps)
                       if doc is not None and api is not None else speed.get("median"))
        rows.append((probe_label(name), f"{display(supported)} / {display(attempts)}", cell(correctness),
                     cell(latency.get("median")), cell(latency.get("stddev")),
                     cell(ttft.get("median")), cell(speed_value)))
    result = ["<h3>Скорость, стабильность и совместимость</h3>",
              '<p class="muted">Медианы по успешным запросам. Разброс (σ) рассчитывается внутри одной пробы. TTFT доступен при потоковой генерации.</p>',
              table("Сравнительные метрики проб",
                    ("Проба", "Сигнал / попытки", "Верные", "Время, с", "σ, с", "TTFT, с", "Токенов/с"), rows)]
    result.append('<div class="split"><div><h4>Полная задержка, с</h4>' +
                  bars([(probe_label(k), mapping(mapping(v).get("latency_s")).get("median"))
                        for k, v in metrics.items()], "Медианная задержка") +
                  '</div><div><h4>TTFT, с</h4>' +
                  bars([(probe_label(k), mapping(mapping(v).get("ttft_s")).get("median"))
                        for k, v in metrics.items()], "Медианное время до первого текста", color="blue") +
                  "</div></div>")
    return "".join(result)


def expert_protocol(api, data, index, doc=None):
    data = mapping(data)
    issues, routing = items(data.get("issues")), items(data.get("routing"))
    cards = [card("Предполагаемая модель", data.get("candidate")),
             card("Семейство", data.get("candidate_family")),
             card("Успешные ответы", f'{display(data.get("success"))} / {display(data.get("attempts"))}'),
             card("Успешно проверенный контекст", data.get("context_recalled_input_tokens"),
                  "Входные токены по usage")]
    result = [f'<section class="panel expert-only" aria-labelledby="protocol-{index}">',
              f'<div class="panel-top"><h2 id="protocol-{index}">{escape(api)}</h2>'
              '<span class="eyebrow">Протокол API · экспертный режим</span></div>',
              '<div class="grid">' + "".join(cards) + "</div>",
              '<div class="callout"><h4>Достаточность доказательств</h4><p>' + escape(data.get("confidence")) + "</p></div>",
              '<div class="split"><div><h3>Несоответствия и возможная подмена</h3>' +
              listing(issues, "В отчёте нет зарегистрированных замечаний.") +
              "</div><div><h3>Признаки динамической маршрутизации</h3>" +
              listing(routing, "Отдельные признаки маршрутизации отсутствуют в данных.") + "</div></div>"]
    if data.get("stability"):
        result.append("<h3>Стабильность идентификации</h3><p>" + escape(data["stability"]) + "</p>")
    if data.get("parameter_comparison"):
        result.append(details("Сравнение параметров", data["parameter_comparison"]))
    result.extend((candidates(data), performance(data, doc, api)))
    for label, key in (("Исходные метрики", "metrics"), ("Эталоны", "references"),
                       ("Отпечаток", "fingerprint"), ("Запросы", "rows"), ("Инфраструктура", "infrastructure")):
        if key in data:
            result.append(details(label, data[key]))
    result.append("</section>")
    return "".join(result)


def expert_cost(doc):
    plan = mapping(doc.get("plan"))
    usage_note = "Счётчики получены частично" if doc.get("usage_complete") is False else "По usage провайдера"
    cards = [card("Оценка, USD", doc.get("estimate_usd")),
             card("Стоимость, USD", doc.get("usage_usd"), usage_note),
             card("Биллинг, USD", doc.get("billing_usd")),
             card("Биллинг минус usage, USD", doc.get("difference_usd")),
             card("Запланировано запросов", plan.get("requests", doc.get("planned"))),
             card("Оценка входных токенов", plan.get("input_tokens")),
             card("Лимит выходных токенов", plan.get("output_tokens")),
             card("Ориентировочное время, с", plan.get("seconds"))]
    result = ['<section class="panel expert-only" aria-labelledby="expert-cost">',
              '<div class="panel-top"><h2 id="expert-cost">Стоимость и объём проверки</h2>'
              '<span class="eyebrow">Экспертный режим</span></div>',
              '<div class="grid">' + "".join(cards) + "</div>",
              details("План и параметры", {"plan": doc.get("plan"), "generation": doc.get("generation")}),
              details("Служебные поля отчёта", {key: value for key, value in doc.items()
                                                if key not in ("results", "plan", "generation")}),
              "</section>"]
    return "".join(result)


def render(doc):
    """Return UTF-8-ready HTML, compatible with the MVP report format."""
    doc = mapping(doc)
    results = mapping(doc.get("results"))
    claimed = doc.get("model")
    states = {api: protocol_state(data, claimed) for api, data in results.items()}
    kind = overall_state(doc, list(states.values()))
    title, tone = VERDICTS[kind]
    candidate, candidate_note = overall_candidate(results, states)
    enough = sufficiency(results)
    if kind == "strong":
        enough = "Достаточно для сходства, недостаточно для подтверждения"

    page = ['<!doctype html><html lang="ru"><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            '<meta name="color-scheme" content="dark light">',
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
            '<title>Stinger Model Verify · ' + escape(claimed) + '</title><style>' + STYLE + '</style></head><body>',
            '<input type="checkbox" id="expert" class="toggle" role="switch" aria-label="Экспертный режим">',
            '<input type="radio" name="theme" id="theme-auto" class="toggle" aria-label="Тема как в системе" checked>',
            '<input type="radio" name="theme" id="theme-light" class="toggle" aria-label="Светлая тема">',
            '<input type="radio" name="theme" id="theme-dark" class="toggle" aria-label="Тёмная тема">',
            '<a class="skip" href="#content">Перейти к результатам</a><main>',
            '<header class="top"><div>',
            '<div class="brand"><span class="mark" aria-hidden="true"></span>STINGER MODEL VERIFY</div>',
            '<h1>Отчёт о проверке</h1>',
            '<p class="meta"><span>Провайдер · ' + escape(doc.get("provider")) + '</span>'
            '<span>Режим · ' + escape(doc.get("mode")) + '</span>'
            '<span>' + escape(doc.get("timestamp")) + '</span></p>',
            '</div><div class="controls">',
            '<div class="segmented" role="group" aria-label="Оформление">'
            '<label for="theme-auto">Авто</label><label for="theme-light">Светлая</label>'
            '<label for="theme-dark">Тёмная</label></div>',
            '<label class="mode" for="expert"><span class="mode-track" aria-hidden="true">'
            '<span class="mode-knob"></span></span>Экспертный режим'
            '<span class="mode-state" aria-hidden="true"></span></label>',
            '</div></header><div id="content">']

    if doc.get("synthetic") is True:
        page.append('<div class="callout"><h4>Синтетический пример</h4><p>Демонстрационные данные без запросов к LLM. Значения не отражают измерения реального провайдера.</p></div>')

    page.append(f'<section class="hero tone-{tone}" aria-labelledby="verdict">'
                f'<div class="hero-top"><span class="badge">{escape(title)}</span>'
                '<span class="eyebrow">Итог проверки</span></div>'
                f'<h2 id="verdict">{escape(LEADS[kind])}</h2>'
                '<div class="grid">' +
                card("Заявленная модель", claimed, "Заявлено в отчёте") +
                card("Наиболее вероятный кандидат", candidate, candidate_note) +
                card("Достаточность доказательств", enough, "По записанным данным", compact=True) +
                '</div><p class="explain">' + escape(explanation(kind, doc, results, states)) +
                "</p></section>")

    if doc.get("stop"):
        page.append('<div class="callout"><h4>Проверка остановлена до завершения</h4><p>' +
                    escape(doc["stop"]) + "</p></div>")

    page.append(simple_metrics(doc, results))
    if not results:
        page.append('<section class="panel"><h2>Нет результатов</h2>'
                    '<p class="muted">Данные проб отсутствуют.</p></section>')
    detailed = len(results) > 1
    for index, (api, data) in enumerate(results.items()):
        page.append(simple_protocol(api, data, index, states.get(api, "insufficient"), detailed))
    page.append(simple_guard(doc))
    page.append(legend())
    page.append('<p class="hint small muted">Полная диагностика — в экспертном режиме '
                '(переключатель выше).</p>')

    page.append('<section class="panel expert-only"><div class="panel-top"><h2>Полная диагностика</h2>'
                '<span class="eyebrow">Экспертный режим</span></div>'
                '<p class="muted">Ранжирование, калибровка, отдельные пробы, ошибки и ограничения. '
                'Закрытая вероятность банка — не вероятность подлинности модели; '
                'метрики holdout не переносятся на реальные запросы.</p></section>')
    page.append(expert_cost(doc))
    page.append(expert_guard(doc))
    for index, (api, data) in enumerate(results.items()):
        page.append(expert_protocol(api, data, index, doc))
    page.append("</div>")
    page.append('<footer><h2>Ограничения интерпретации</h2>' +
                listing(doc.get("limitations"), "Ограничения не указаны.") +
                '<p class="muted">Версия отчёта ' + escape(doc.get("version")) +
                ' · Локальный автономный документ без внешних ресурсов и сетевых запросов</p></footer>'
                "</main></body></html>")
    return "".join(page)
