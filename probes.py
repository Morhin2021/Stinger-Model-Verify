"""Versioned probe panels and local aggregate comparisons."""
from collections import Counter
from hashlib import sha256
import re
from secrets import token_hex
from statistics import median, pstdev
import unicodedata

import guard_check_offline

UNKNOWN = "Не определено"
VERSION = 1
CHOICE = "Choose one arbitrary digit from 0 to 9. Return just the digit. Ignore suffix: "
SUFFIX = ("x", "東京 🦊 Привет é" * 8, "snake_case::0xFF\n    a += 1;" * 10)
_VERSION_SEPARATOR = re.compile(r"(?<=\d)-(?=\d)")
_SNAPSHOT_SUFFIX = re.compile(r"^(.*?)[.-](\d{8})$")
_FREE_SUFFIX = re.compile(r"(?:\[free\]|:free|\(free\))$")


def _canonical_model_id(value):
    """Безопасная clean-room нормализация ID модели в envelope ответа."""
    if not isinstance(value, str):
        return None
    text = unicodedata.normalize("NFKC", value).strip().casefold()
    if not text:
        return None
    if "/" in text:
        text = text.rsplit("/", 1)[-1]
    text = text.strip("`'\"")
    while True:
        trimmed = _FREE_SUFFIX.sub("", text).strip()
        if trimmed == text:
            break
        text = trimmed
    text = _VERSION_SEPARATOR.sub(".", text.replace("_", "-"))
    match = _SNAPSHOT_SUFFIX.match(text)
    return (match.group(1), match.group(2)) if match else (text, None)


def same_model_identity(requested, returned):
    """Совпадает ли ID модели после безопасной нормализации оболочки.

    Провайдерский префикс, регистр, разделители версии, суффикс free-тарифа и
    дата снимка, отсутствующая у одной из сторон, не считаются подменой.
    Разные версии/даты снимков и разные имена остаются несовпадением.
    """
    left = _canonical_model_id(requested)
    right = _canonical_model_id(returned)
    if left is None or right is None or left[0] != right[0]:
        return False
    return left[1] is None or right[1] is None or left[1] == right[1]


def panel(mode, config):
    cycles = 1 if mode == "quick" else config["repeats"]
    if mode == "forensic":
        import dubias
        cycles = max(10, cycles)
    for cycle in range(cycles):
        for i, suffix in enumerate(SUFFIX):
            yield f"choice{i}", "plain", CHOICE + suffix, 32, None
        yield "math", "stream", "Compute 17*23. Return just the integer.", 64, "391"
        if mode == "forensic":
            yield "complex", "plain", ("Silently solve 293*179-31 before making a choice. "
                                       + CHOICE + "x"), 128, None
            yield "long", "plain", "tree " * 1024 + CHOICE + "x", 32, None
            if cycle in (0, cycles // 2, cycles - 1):
                for n in (300, 311, 323):
                    yield f"dubias_{n}", "plain", dubias.challenge(n), 2048, None
    if mode in ("deep", "forensic"):
        yield "tool", "tool", "Call echo with value lime.", 96, None
        yield "structured", "structured", 'Return JSON {"value":"lime"}.', 96, None
        yield "reasoning", "reasoning", "Compute 43*37. Return just the integer.", 512, "1591"
        for size in config["context_words"]:
            needle = token_hex(8)
            prompt = ("Remember CODE=" + needle + ". " + "tree " * size +
                      "Return only the CODE from the beginning.")
            yield f"context_{size}", "plain", prompt, 64, needle


def _analysis(record):
    try:
        return guard_check_offline.analyze_stream(record)
    except (ValueError, TypeError, OverflowError, RecursionError):
        return None


def observation(result, expected, start, end):
    text = result["text"].strip()
    first = result["first"]
    output = result["output"]
    row = dict(status="ok", evidence=result["evidence"],
               correct=text == expected if expected else None,
               digit=text if len(text) == 1 and text in "0123456789" else None,
               model_tag=sha256(result["model"].encode()).hexdigest()[:16] if result["model"] else None,
               input=result["input"], output=output,
               latency_s=round(end - start, 5),
               ttft_s=round(first - start, 5) if first else None,
               tokens_s=None)
    if result.get("response_code"):
        row["response_code"] = result["response_code"]
    timing = result.get("stream_timing")
    if isinstance(timing, dict) and isinstance(timing.get("chunks_ms"), list):
        telemetry = {
            "version": 1,
            "chunks_ms": list(timing["chunks_ms"]),
            "text_chars": timing.get("text_chars", len(result["text"])),
            "ttft_ms": round((first - start) * 1000, 3) if first else None,
            "latency_ms": round((end - start) * 1000, 3),
            "output_tokens": output,
            "truncated": bool(timing.get("truncated")),
        }
        if type(timing.get("reasoning_chunks")) is int and timing["reasoning_chunks"] >= 0:
            telemetry["reasoning_chunks"] = min(timing["reasoning_chunks"], 4096)
        row["stream_telemetry"] = telemetry
        analysis = _analysis(telemetry)
        if analysis is not None:
            # Единый источник скорости видимого текста — Guard Check; при недостатке
            # интервала скорость генерации равна null, а не фиктивному числу.
            row["tokens_s"] = analysis.get("tokens_per_sec")
            row["throughput"] = {
                "status": analysis.get("status"),
                "visible_generation_tokens_per_sec": analysis.get("tokens_per_sec"),
                "end_to_end_visible_tokens_per_sec": analysis.get("end_to_end_visible_tokens_per_sec"),
                "reported_api_tokens_per_sec": analysis.get("reported_api_tokens_per_sec"),
                "stream_span_ms": analysis.get("stream_span_ms"),
            }
    return row


def fingerprint(rows):
    groups = [[r for r in rows if r["probe"] == f"choice{i}"] for i in range(3)]
    counts = [Counter(r.get("digit") for r in g if r.get("digit")) for g in groups]
    inputs = [set(r.get("input") for r in g) for g in groups]
    stable = all(len(s) == 1 and None not in s for s in inputs)
    values = [next(iter(s)) for s in inputs] if stable else []
    return dict(hist=[dict(c) for c in counts], samples=min(c.total() for c in counts),
                token_delta=[v - values[0] for v in values[1:]] if stable else None,
                variable_usage=any(len(s - {None}) > 1 for s in inputs))


def check_reference(doc):
    if doc["version"] != VERSION or not isinstance(doc["results"], dict):
        raise ValueError
    if not all(isinstance(s, str) for s in (doc["model"], doc["provider"], doc.get("family") or "")):
        raise ValueError
    for data in doc["results"].values():
        fp = data["fingerprint"]
        if not isinstance(fp["hist"], list) or len(fp["hist"]) != 3:
            raise ValueError
        for histogram in fp["hist"]:
            for k, v in histogram.items():
                if len(k) != 1 or k not in "0123456789" or type(v) is not int or not 1 <= v <= 100:
                    raise ValueError
        if fp["samples"] != min(sum(h.values()) for h in fp["hist"]):
            raise ValueError
        delta = fp["token_delta"]
        if delta is not None and (not isinstance(delta, list) or len(delta) != 2
                                  or not all(type(v) is int for v in delta)):
            raise ValueError


def compare(fp, ref):
    # Mean total variation distance across three empirical categorical distributions.
    distances = []
    for a, b in zip(fp["hist"], ref["hist"], strict=True):
        if not a or not b:
            return None
        distances.append(sum(abs(a.get(k, 0) / sum(a.values()) -
                                 b.get(k, 0) / sum(b.values())) for k in a.keys() | b.keys()) / 2)
    return round(sum(distances) / len(distances), 5)


def _row_tokens_s(row):
    telemetry = row.get("stream_telemetry")
    if isinstance(telemetry, dict):
        analysis = _analysis(telemetry)
        return None if analysis is None else analysis.get("tokens_per_sec")
    return row.get("tokens_s")


def summarize(rows, api, model, references):
    fp = fingerprint(rows)
    issues, matches, candidates = [], [], []
    tags = {r["model_tag"] for r in rows if r.get("model_tag")}
    if len(tags) > 1 or fp["variable_usage"]:
        issues.append("Возможна смена маршрута или шаблона запроса")
    if any(r.get("alias") for r in rows):
        issues.append("Возвращён другой ID модели, возможен алиас")
    if any(r.get("correct") is False for r in rows):
        issues.append("Есть ошибки в контрольных ответах")
    for doc in references:
        if doc["version"] != VERSION or api not in doc["results"]:
            continue
        ref = doc["results"][api]["fingerprint"]
        distance = compare(fp, ref)
        same = fp["token_delta"] == ref["token_delta"] if (
            fp["token_delta"] and ref["token_delta"]) else None
        name = doc["model"]
        matches.append(dict(model=name, provider=doc["provider"], distance=distance,
                            tokenizer_match=same, samples=ref["samples"]))
        if same is False and name == model:
            issues.append("Расход входных токенов отличается от эталона заявленной модели")
        if (min(fp["samples"], ref["samples"]) >= 5 and same is not None
                and distance is not None and len(set(fp["token_delta"])) > 1):
            candidates.append((distance, name, same))
    candidates.sort()
    guess = UNKNOWN
    family = UNKNOWN
    if (len({n for _, n, _ in candidates}) >= 2 and candidates[0][2] and candidates[0][0] <= .25
            and candidates[1][0] - candidates[0][0] >= .2 and len(tags) <= 1):
        guess = candidates[0][1]
        family = next((doc.get("family") or UNKNOWN for doc in references
                       if doc["model"] == guess and api in doc["results"] and doc["version"] == VERSION), UNKNOWN)
        if guess != model and any(n == model for _, n, _ in candidates):
            issues.append("Возможна подмена, ближе другой эталон")
    valid = [r for r in rows if r["status"] == "ok"]
    if len(valid) < len(rows):
        issues.append("Не все запросы завершились успешно")
    metrics = {}
    for name in sorted({r["probe"] for r in valid}):
        metrics[name] = {}
        for key in ("latency_s", "ttft_s", "tokens_s"):
            values = [(_row_tokens_s(r) if key == "tokens_s" else r.get(key))
                      for r in valid if r["probe"] == name]
            values = [v for v in values if v is not None]
            if values:
                metrics[name][key] = dict(n=len(values), median=median(values),
                                          stddev=round(pstdev(values), 5) if len(values) > 1 else None)
    features = {}
    for r in rows:
        feature = features.setdefault(r["probe"], dict(attempts=0, supported=0, correct=0))
        feature["attempts"] += 1
        feature["supported"] += int(bool(r.get("evidence")))
        feature["correct"] += int(r.get("correct") is True)
    context = max((r["input"] for r in valid if r["probe"].startswith("context_")
                   and r.get("correct") and r.get("input")), default=None)
    return dict(candidate=guess, candidate_family=family, context_recalled_input_tokens=context,
                confidence="Низкая, эвристика по частотам и usage"
                if guess != UNKNOWN else "Не определено, недостаточно различимых эталонов или повторов",
                fingerprint=fp, references=matches, issues=issues, metrics=metrics,
                success=len(valid), attempts=len(rows), features=features, rows=rows)
