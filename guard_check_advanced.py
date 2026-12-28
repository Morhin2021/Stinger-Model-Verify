"""Расширенная диагностика Guard Check (Stage 4.4B), stdlib-only.

Происхождение и лицензия:
- Источник: https://github.com/guardrelay/guard-check
- Коммит: b149c5626882e2cb5f8ba157651c10d4d6f5e15f
- Лицензия: MIT, Copyright (c) 2026 Guard Check Contributors (LICENSE.guard-check)

Перенесены и адаптированы только проверяемые механизмы без новых зависимостей:
- разбор записанных криптографических наблюдений (подпись/шифрованный блок,
  replay/tamper/prefix-привязка) с разделением invalid/unsupported/unverified/
  insufficient; импортированный JSON с заявленным отпечатком верификатора и
  HTTP-статусами не является аутентифицированным доказательством, поэтому
  valid не выставляется, а наблюдения сохраняются как диагностические;
- анализ prompt caching (cold/warm, cache read/write, согласованность usage);
- проверка tool calls и последовательности сообщений;
- строгая проверка JSON Schema (подмножество) для structured output;
- синтетическая PNG-задача Vision, генерируемая в памяти стандартной библиотекой;
- задание long context с тремя метками на позициях 10/50/90%;
- проверка структуры и числовой корректности logprobs.

Живые криптографические replay-последовательности, требующие нескольких
зависимых платных запросов и доверенного верификатора, не выполняются
автоматически: модуль анализирует записанные наблюдения. Сеть не используется.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import secrets
import struct
import sys
import zlib
from pathlib import Path

import guard_check_offline as offline

EVIDENCE_KIND = "stinger.guard-advanced-evidence"
ANALYSIS_KIND = "stinger.guard-advanced-analysis"
VERSION = 1

MAX_EVIDENCE_BYTES = 2 * 1024 * 1024
MAX_ITEMS = 256
MAX_TEXT_CHARS = 500_000
MAX_JSON_TEXT_CHARS = 200_000
MAX_ARTIFACT_CHARS = 500_000
MAX_SCHEMA_DEPTH = 32
MAX_SCHEMA_ERRORS = 50
MAX_PNG_CHARS = 2_000_000

# opt-in сетевые пробы (не меняют поведение конфигурации без guard_probes)
ADVANCED_PROBES = ("cache", "vision", "logprobs", "long_context")
JOB_KINDS = ("guard_cache", "guard_vision", "guard_logprobs", "guard_context")

CRYPTO_STATUSES = ("valid", "invalid", "unsupported", "unverified", "insufficient")
DOCUMENTED_CRYPTO = {
    ("anthropic_messages", "claude"): {"thinking_signature", "redacted_thinking"},
    ("openai_responses", "openai"): {"responses_encrypted_content"},
    ("openai_responses", "xai"): {"responses_encrypted_content"},
    ("openai_chat", "openai"): {"responses_encrypted_content"},
    ("openai_chat", "xai"): {"responses_encrypted_content"},
    ("gemini_native", "gemini"): {"thought_signature"},
}

ADVANCED_LIMITATIONS = (
    "Расширенные механизмы — диагностические сигналы, а не вероятность подлинности и не доказательство подмены модели.",
    "Импортированный JSON с заявленным отпечатком доверенного верификатора и HTTP-статусами replay/tamper не является криптографически аутентифицированным доказательством: статус valid не выставляется, такие наблюдения получают unverified и сохраняются как диагностические данные. Проверенные свойства протокола не подтверждают идентичность модели или происхождение ответа.",
    "Opaque-подписи Anthropic/OpenAI/xAI/Gemini не проверяются локальным ключом: upstream использует replay/tamper через API провайдера; локальный SHA-256 подтверждает только целостность данных и не является подписью.",
    "Отсутствие поддержки API-функции (cache/vision/tool/structured/long context/logprobs) может быть особенностью шлюза и не является доказательством подмены модели.",
    "Prompt cache: рост cache_read зависит от шлюза и асинхронного прогрева; пороги upstream не применяются как вердикт, отсутствующие поля usage равны null.",
    "Проверка JSON Schema поддерживает документированное подмножество; неподдерживаемая схема получает статус unsupported, а не ложный valid.",
    "Vision-задача использует синтетический PNG в памяти; успех/провал относится к связке шлюз+модель и не идентифицирует модель.",
    "Long context проверяет только указанные позиции 10/50/90%; обрезка контекста шлюзом не доказывает подмену.",
    "Logprobs отсутствуют у ряда reasoning-моделей и API; их наличие/структура — ограниченный диагностический сигнал, не отпечаток модели.",
    "Живые replay/tamper-последовательности криптопроверок, требующие зависимых платных запросов и доверенного ключа, в автоматические пробы не включены; анализируются локально записанные наблюдения.",
)


def _fail_constant(value):
    raise ValueError("Недопустимое числовое значение JSON")


def _pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Повторяющееся поле JSON")
        obj[key] = value
    return obj


def _parse_json_text(text, limit=MAX_JSON_TEXT_CHARS):
    if not isinstance(text, str):
        raise ValueError("Ожидается строка JSON")
    raw = text.encode("utf-8")
    if len(raw) > limit:
        raise ValueError("Превышен допустимый размер JSON")
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=_fail_constant,
                      parse_float=offline._parse_float, parse_int=offline._parse_int)


def _sha_text(value):
    if not isinstance(value, str):
        raise ValueError("Ожидается строка")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical_sha(value):
    return offline._canonical_sha(value)


def _hex64(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-fA-F]{64}", value))


def _bounded_int(value, low=0, high=offline.MAX_TOKEN_COUNT):
    return value if type(value) is int and low <= value <= high else None


def _text(value, limit=1000, allow_empty=True):
    if not isinstance(value, str) or len(value) > limit or (not allow_empty and not value):
        raise ValueError("Недопустимая строка")
    return value


def _dict(value, allowed=None):
    if not isinstance(value, dict) or (allowed is not None and set(value) - allowed):
        raise ValueError("Несовместимая схема раздела")
    return value


def normalize_trusted_fingerprints(values):
    if values is None:
        return set()
    if isinstance(values, str) or not isinstance(values, (list, tuple, set)):
        raise ValueError("Доверенные отпечатки ключей должны быть списком")
    result = set()
    for value in values:
        if not _hex64(value):
            raise ValueError("Отпечаток доверенного ключа должен быть SHA-256 hex")
        result.add(value.lower())
    return result


# --- Строгая проверка JSON Schema -----------------------------------------

_SCHEMA_KEYS = {
    "type", "properties", "required", "additionalProperties", "enum", "const",
    "items", "minLength", "maxLength", "minimum", "maximum", "minItems",
    "maxItems", "pattern", "uniqueItems",
}
_TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}


def _json_equal(left, right):
    if type(left) is not type(right):
        if isinstance(left, (int, float)) and isinstance(right, (int, float)) \
                and not isinstance(left, bool) and not isinstance(right, bool):
            return left == right
        return False
    if isinstance(left, dict):
        return set(left) == set(right) and all(_json_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(_json_equal(a, b) for a, b in zip(left, right))
    return left == right


def _type_matches(value, kind):
    if kind == "object":
        return isinstance(value, dict)
    if kind == "array":
        return isinstance(value, list)
    if kind == "string":
        return isinstance(value, str)
    if kind == "integer":
        return type(value) is int
    if kind == "number":
        return (type(value) in (int, float)) and math.isfinite(float(value))
    if kind == "boolean":
        return type(value) is bool
    if kind == "null":
        return value is None
    return False


def _schema_check(value, schema, path, depth, errors, unsupported):
    if len(errors) >= MAX_SCHEMA_ERRORS:
        return
    if depth > MAX_SCHEMA_DEPTH:
        unsupported.append({"path": path, "code": "schema_too_deep"})
        return
    if not isinstance(schema, dict):
        unsupported.append({"path": path, "code": "schema_not_object"})
        return
    unknown = sorted(set(schema) - _SCHEMA_KEYS)
    if unknown:
        unsupported.append({"path": path, "code": "unsupported_keyword",
                            "keywords": unknown[:10]})
        return
    if "type" in schema:
        types = schema["type"]
        if isinstance(types, str):
            types = [types]
        if not isinstance(types, list) or not types or any(t not in _TYPES for t in types):
            unsupported.append({"path": path, "code": "invalid_type_schema"})
            return
        if not any(_type_matches(value, t) for t in types):
            errors.append({"path": path, "code": "type_mismatch", "expected": types})
            return
    if "enum" in schema:
        if not isinstance(schema["enum"], list) or not schema["enum"]:
            unsupported.append({"path": path, "code": "invalid_enum_schema"})
            return
        if not any(_json_equal(value, item) for item in schema["enum"]):
            errors.append({"path": path, "code": "enum_mismatch"})
    if "const" in schema and not _json_equal(value, schema["const"]):
        errors.append({"path": path, "code": "const_mismatch"})
    if isinstance(value, dict):
        required = schema.get("required", [])
        if not isinstance(required, list) or any(not isinstance(k, str) for k in required):
            unsupported.append({"path": path, "code": "invalid_required_schema"})
            return
        for key in required:
            if key not in value:
                errors.append({"path": path, "code": "required_missing", "property": key})
        properties = schema.get("properties", {})
        if not isinstance(properties, dict):
            unsupported.append({"path": path, "code": "invalid_properties_schema"})
            return
        for key in required:
            if key not in properties and schema.get("additionalProperties") is False:
                errors.append({"path": path, "code": "required_not_defined", "property": key})
        for key, item in value.items():
            child = f"{path}.{key}"
            if key in properties:
                _schema_check(item, properties[key], child, depth + 1, errors, unsupported)
            else:
                extra = schema.get("additionalProperties", True)
                if extra is False:
                    errors.append({"path": child, "code": "additional_property"})
                elif isinstance(extra, dict):
                    _schema_check(item, extra, child, depth + 1, errors, unsupported)
                elif extra is not True:
                    unsupported.append({"path": path, "code": "invalid_additional_properties"})
                    return
    if isinstance(value, list):
        for key in ("minItems", "maxItems"):
            if key in schema:
                limit = schema[key]
                if type(limit) is not int or limit < 0:
                    unsupported.append({"path": path, "code": "invalid_array_limit"})
                elif key == "minItems" and len(value) < limit:
                    errors.append({"path": path, "code": "too_few_items"})
                elif key == "maxItems" and len(value) > limit:
                    errors.append({"path": path, "code": "too_many_items"})
        if schema.get("uniqueItems") is True:
            for i in range(len(value)):
                if any(_json_equal(value[i], value[j]) for j in range(i)):
                    errors.append({"path": f"{path}[{i}]", "code": "duplicate_item"})
                    break
        elif "uniqueItems" in schema and not isinstance(schema["uniqueItems"], bool):
            unsupported.append({"path": path, "code": "invalid_unique_items"})
        if "items" in schema:
            if not isinstance(schema["items"], dict):
                unsupported.append({"path": path, "code": "tuple_items_unsupported"})
            else:
                for index, item in enumerate(value):
                    _schema_check(item, schema["items"], f"{path}[{index}]",
                                  depth + 1, errors, unsupported)
    if isinstance(value, str):
        for key in ("minLength", "maxLength"):
            if key in schema:
                limit = schema[key]
                if type(limit) is not int or limit < 0:
                    unsupported.append({"path": path, "code": "invalid_string_limit"})
                elif key == "minLength" and len(value) < limit:
                    errors.append({"path": path, "code": "too_short"})
                elif key == "maxLength" and len(value) > limit:
                    errors.append({"path": path, "code": "too_long"})
        if "pattern" in schema:
            pattern = schema["pattern"]
            if not isinstance(pattern, str) or len(pattern) > 200:
                unsupported.append({"path": path, "code": "invalid_pattern_schema"})
            else:
                try:
                    matched = re.search(pattern, value) is not None
                except re.error:
                    unsupported.append({"path": path, "code": "invalid_pattern_schema"})
                else:
                    if not matched:
                        errors.append({"path": path, "code": "pattern_mismatch"})
    if type(value) in (int, float) and not isinstance(value, bool):
        for key in ("minimum", "maximum"):
            if key in schema:
                limit = schema[key]
                if type(limit) not in (int, float) or isinstance(limit, bool) \
                        or not math.isfinite(float(limit)):
                    unsupported.append({"path": path, "code": "invalid_number_limit"})
                elif key == "minimum" and value < limit:
                    errors.append({"path": path, "code": "below_minimum"})
                elif key == "maximum" and value > limit:
                    errors.append({"path": path, "code": "above_maximum"})


def validate_schema_value(value, schema):
    errors, unsupported = [], []
    _schema_check(value, schema, "$", 0, errors, unsupported)
    if unsupported:
        status = "unsupported"
    elif errors:
        status = "invalid"
    else:
        status = "valid"
    return {"status": status, "errors": errors,
            "unsupported": unsupported, "diagnostic_only": True}


def analyze_structured_text(text, schema):
    try:
        value = _parse_json_text(text, MAX_JSON_TEXT_CHARS)
    except (ValueError, OverflowError, RecursionError) as exc:
        code = "duplicate_field" if "Повторяющееся поле" in str(exc) else "invalid_json"
        return {"kind": "structured_output", "status": "invalid",
                "errors": [{"path": "$", "code": code}], "unsupported": [],
                "diagnostic_only": True}
    result = validate_schema_value(value, schema)
    result["kind"] = "structured_output"
    result["note"] = "Соответствие схеме — ограничение API-вывода, не доказательство подмены."
    return result


def analyze_structured_section(section):
    _dict(section, {"schema", "text", "value", "note"})
    if not isinstance(section.get("schema"), dict):
        raise ValueError("Схема structured_output должна быть объектом")
    if ("text" in section) == ("value" in section):
        raise ValueError("Укажите ровно одно из text/value в structured_output")
    if "text" in section:
        _text(section["text"], MAX_JSON_TEXT_CHARS)
        return analyze_structured_text(section["text"], section["schema"])
    result = validate_schema_value(section["value"], section["schema"])
    result.update({"kind": "structured_output",
                   "note": "Соответствие схеме — ограничение API-вывода, не доказательство подмены."})
    return result


# --- Tool calls и последовательность сообщений -----------------------------

def _normalize_tool_call(call):
    if not isinstance(call, dict):
        return None
    if isinstance(call.get("function"), dict):
        function = call["function"]
        name = function.get("name")
        arguments = function.get("arguments")
    else:
        name = call.get("name")
        arguments = call.get("arguments")
    call_id = call.get("id")
    id_present = isinstance(call_id, str) and bool(call_id) and len(call_id) <= 512
    args_valid = False
    parsed = None
    duplicate = False
    if isinstance(arguments, dict):
        args_valid, parsed = True, arguments
    elif isinstance(arguments, str) and len(arguments) <= MAX_JSON_TEXT_CHARS:
        try:
            parsed = _parse_json_text(arguments, MAX_JSON_TEXT_CHARS)
        except (ValueError, OverflowError, RecursionError) as exc:
            duplicate = "Повторяющееся поле" in str(exc)
        else:
            args_valid = isinstance(parsed, dict)
    return {
        "id": call_id if id_present else None,
        "id_present": id_present,
        "name_present": isinstance(name, str) and bool(name) and len(name) <= 256,
        "name": name if isinstance(name, str) and len(name) <= 256 else None,
        "arguments_valid": args_valid,
        "arguments": parsed if args_valid else None,
        "duplicate_arguments": duplicate,
    }


def analyze_tool_calls(calls, expected_name="echo", expected_arguments=None):
    if not isinstance(calls, list) or not calls or len(calls) > MAX_ITEMS:
        return {"kind": "tool_calls", "status": "insufficient",
                "errors": [{"code": "calls_missing_or_invalid"}], "call_count": 0,
                "diagnostic_only": True}
    errors, seen_ids = [], set()
    valid_calls = 0
    expected_matched = expected_arguments is None
    for index, raw in enumerate(calls):
        call = _normalize_tool_call(raw)
        if call is None:
            errors.append({"index": index, "code": "call_not_object"})
            continue
        if not call["id_present"]:
            errors.append({"index": index, "code": "missing_call_id"})
        elif call["id"] in seen_ids:
            errors.append({"index": index, "code": "duplicate_call_id"})
        else:
            seen_ids.add(call["id"])
        if not call["name_present"]:
            errors.append({"index": index, "code": "missing_tool_name"})
        elif expected_name is not None and call["name"] != expected_name:
            errors.append({"index": index, "code": "tool_name_mismatch"})
        if call["duplicate_arguments"]:
            errors.append({"index": index, "code": "duplicate_argument_field"})
        if not call["arguments_valid"]:
            errors.append({"index": index, "code": "invalid_argument_json"})
        elif expected_arguments is not None:
            if _json_equal(call["arguments"], expected_arguments):
                expected_matched = True
            else:
                errors.append({"index": index, "code": "arguments_mismatch"})
        if not any(item.get("index") == index for item in errors):
            valid_calls += 1
    if not expected_matched:
        errors.append({"code": "expected_call_not_matched"})
    return {
        "kind": "tool_calls",
        "status": "valid" if not errors else "invalid",
        "errors": errors[:MAX_SCHEMA_ERRORS],
        "call_count": len(calls),
        "valid_call_count": valid_calls,
        "diagnostic_only": True,
        "note": "Проверяются вызов, аргументы и идентификаторы; это не доказательство подмены модели.",
    }


def validate_tool_transcript(messages, expected_call=None):
    if not isinstance(messages, list) or not messages or len(messages) > MAX_ITEMS:
        return {"kind": "tool_transcript", "status": "insufficient",
                "errors": [{"code": "messages_missing_or_invalid"}],
                "sequence_valid": None, "diagnostic_only": True}
    errors = []
    pending = {}
    seen_ids = set()
    answered = set()
    calls_count = results_count = 0
    expected_matched = expected_call is None

    def handle_tool_result(call_id, index, block_index=None):
        nonlocal results_count
        location = {"index": index}
        if block_index is not None:
            location["block_index"] = block_index
        if not isinstance(call_id, str) or not call_id:
            errors.append({**location, "code": "missing_tool_call_id"})
            return
        if call_id not in pending:
            code = "duplicate_tool_result" if call_id in answered else "orphan_tool_result"
            errors.append({**location, "code": code})
            return
        pending.pop(call_id)
        answered.add(call_id)
        results_count += 1

    for index, message in enumerate(messages):
        if not isinstance(message, dict):
            errors.append({"index": index, "code": "message_not_object"})
            continue
        role = message.get("role")
        if role in ("system", "user"):
            content = message.get("content")
            if role == "user" and isinstance(content, list):
                # Anthropic-формат: tool_result вложен в content пользователя.
                for block_index, block in enumerate(content[:MAX_ITEMS]):
                    if isinstance(block, dict) and block.get("type") == "tool_result":
                        call_id = block.get("tool_use_id")
                        handle_tool_result(call_id, index, block_index)
            if pending:
                errors.append({"index": index, "code": "missing_tool_result",
                               "pending_count": len(pending)})
                pending.clear()
            continue
        if role == "assistant":
            tool_calls = message.get("tool_calls")
            if tool_calls is None:
                if pending:
                    errors.append({"index": index, "code": "missing_tool_result"})
                    pending.clear()
                continue
            if not isinstance(tool_calls, list) or not tool_calls or len(tool_calls) > MAX_ITEMS:
                errors.append({"index": index, "code": "invalid_tool_calls_collection"})
                continue
            if pending:
                errors.append({"index": index, "code": "missing_tool_result_before_next_turn"})
                pending.clear()
            for call_index, raw in enumerate(tool_calls):
                call = _normalize_tool_call(raw)
                if call is None or not call["id_present"]:
                    errors.append({"index": index, "call_index": call_index,
                                   "code": "missing_call_id"})
                    continue
                if call["id"] in seen_ids:
                    errors.append({"index": index, "call_index": call_index,
                                   "code": "duplicate_call_id"})
                    continue
                seen_ids.add(call["id"])
                pending[call["id"]] = call
                calls_count += 1
                if not call["name_present"]:
                    errors.append({"index": index, "call_index": call_index,
                                   "code": "missing_tool_name"})
                if call["duplicate_arguments"]:
                    errors.append({"index": index, "call_index": call_index,
                                   "code": "duplicate_argument_field"})
                if not call["arguments_valid"]:
                    errors.append({"index": index, "call_index": call_index,
                                   "code": "invalid_argument_json"})
                if expected_call is not None:
                    exp_name = expected_call.get("name") if isinstance(expected_call, dict) else None
                    exp_args = expected_call.get("arguments") if isinstance(expected_call, dict) else None
                    if exp_name is not None and call["name"] == exp_name \
                            and call["arguments_valid"] \
                            and (exp_args is None or _json_equal(call["arguments"], exp_args)):
                        expected_matched = True
            continue
        if role in ("tool", "tool_result") or message.get("type") == "tool_result":
            call_id = message.get("tool_call_id")
            if call_id is None:
                call_id = message.get("tool_use_id")
            handle_tool_result(call_id, index)
            continue
        if role == "assistant" or role is None:
            errors.append({"index": index, "code": "invalid_message_role"})
        else:
            errors.append({"index": index, "code": "unexpected_role"})
    if pending:
        errors.append({"code": "missing_tool_result_at_end", "pending_count": len(pending)})
    if expected_call is not None and not expected_matched:
        errors.append({"code": "expected_call_not_matched"})
    return {
        "kind": "tool_transcript",
        "status": "valid" if not errors else "invalid",
        "errors": errors[:MAX_SCHEMA_ERRORS],
        "sequence_valid": not errors,
        "calls_count": calls_count,
        "results_count": results_count,
        "diagnostic_only": True,
        "note": "Нарушение последовательности сообщений — дефект протокола/шлюза, не доказательство подмены.",
    }


def analyze_tool_section(section):
    _dict(section, {"messages", "expected_call", "note"})
    if not isinstance(section.get("messages"), list):
        raise ValueError("tool_calls.messages должен быть списком")
    expected = section.get("expected_call")
    if expected is not None and not isinstance(expected, dict):
        raise ValueError("expected_call должен быть объектом")
    result = validate_tool_transcript(section["messages"], expected)
    result["kind"] = "tool_calls"
    return result


# --- Prompt caching ---------------------------------------------------------

def _usage_count(value):
    return _bounded_int(value)


def extract_cache_usage(api, usage):
    if not isinstance(usage, dict):
        return {"read": None, "write": None, "input_total": None,
                "cache_fields_present": False}
    read = write = total = None
    if api == "anthropic":
        if "cache_read_input_tokens" in usage:
            read = _usage_count(usage.get("cache_read_input_tokens"))
        if "cache_creation_input_tokens" in usage:
            write = _usage_count(usage.get("cache_creation_input_tokens"))
        total = offline.extract_input_tokens(usage)
    else:
        details = usage.get("prompt_tokens_details")
        if not isinstance(details, dict):
            details = usage.get("input_tokens_details")
        if isinstance(details, dict) and "cached_tokens" in details:
            read = _usage_count(details.get("cached_tokens"))
        base = usage.get("prompt_tokens", usage.get("input_tokens"))
        total = _usage_count(base)
    return {"read": read, "write": write, "input_total": total,
            "cache_fields_present": read is not None or write is not None}


def _cache_analysis(protocol, cold, warm):
    calls = []
    for label, call in (("cold", cold), ("warm", warm)):
        status = call.get("status")
        if status is not None and (type(status) is not int or not 100 <= status <= 599):
            raise ValueError("Недопустимый HTTP-статус cache-вызова")
        calls.append((label, call))
    for _, call in calls:
        if call.get("supported") is False:
            return {"kind": "prompt_cache", "status": "unsupported",
                    "reason": "API-функция кеширования не поддерживается шлюзом/протоколом.",
                    "diagnostic_only": True, "note": _cache_note()}
        status = call.get("status")
        if status is None and call.get("error_category"):
            category = call.get("error_category")
            if category == "unsupported":
                return {"kind": "prompt_cache", "status": "unsupported",
                        "reason": "cache_probe_not_supported", "http_status": None,
                        "diagnostic_only": True, "note": _cache_note()}
            return {"kind": "prompt_cache", "status": "insufficient",
                    "reason": f"request_failed:{category}", "http_status": None,
                    "diagnostic_only": True, "note": _cache_note()}
        if status is not None and status != 200:
            category = call.get("error_category")
            if status == 429 or category == "rate_limit":
                return {"kind": "prompt_cache", "status": "insufficient",
                        "reason": "rate_limited", "http_status": status,
                        "diagnostic_only": True, "note": _cache_note()}
            if category == "unsupported" or status in (404, 405, 422):
                return {"kind": "prompt_cache", "status": "unsupported",
                        "reason": "cache_probe_not_supported", "http_status": status,
                        "diagnostic_only": True, "note": _cache_note()}
            return {"kind": "prompt_cache", "status": "insufficient",
                    "reason": "request_failed", "http_status": status,
                    "diagnostic_only": True, "note": _cache_note()}
    cold_usage = cold.get("cache_usage") if isinstance(cold.get("cache_usage"), dict) else None
    warm_usage = warm.get("cache_usage") if isinstance(warm.get("cache_usage"), dict) else None
    if cold_usage is None or warm_usage is None:
        return {"kind": "prompt_cache", "status": "insufficient",
                "reason": "cold_warm_measurements_missing", "diagnostic_only": True,
                "note": _cache_note()}
    cold_read, warm_read = cold_usage.get("read"), warm_usage.get("read")
    if type(cold_read) is not int or cold_read < 0 or type(warm_read) is not int or warm_read < 0:
        return {"kind": "prompt_cache", "status": "insufficient",
                "reason": "cache_read_fields_missing_null", "cold_read": cold_read,
                "warm_read": warm_read, "diagnostic_only": True, "note": _cache_note()}
    consistent = True
    for usage in (cold_usage, warm_usage):
        total = usage.get("input_total")
        write = usage.get("write")
        if total is None:
            consistent = None if consistent is not False else False
            continue
        if type(total) is not int or total < 0 or total < usage["read"]:
            consistent = False
        if write is not None and (type(write) is not int or write < 0 or write + usage["read"] > total):
            consistent = False
    delta = warm_read - cold_read
    result = {
        "kind": "prompt_cache",
        "status": "inconsistent_usage" if consistent is False else (
            "observed" if delta > 0 else "not_observed"),
        "cache_read_observed": delta > 0,
        "cold_read": cold_read,
        "warm_read": warm_read,
        "delta_read": delta,
        "cold_write": cold_usage.get("write"),
        "warm_write": warm_usage.get("write"),
        "cold_input_total": cold_usage.get("input_total"),
        "warm_input_total": warm_usage.get("input_total"),
        "usage_consistent": consistent,
        "protocol": protocol,
        "diagnostic_only": True,
        "note": _cache_note(),
    }
    return result


def _cache_note():
    return ("Кеш — свойство API/шлюза; рост cache_read не является вероятностью модели "
            "и не доказывает подмену. Пороги upstream не применяются без калибровки.")


def analyze_prompt_cache(section):
    _dict(section, {"protocol", "cold", "warm", "note"})
    protocol = section.get("protocol")
    if not isinstance(protocol, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", protocol):
        raise ValueError("Недопустимый protocol в prompt_cache")
    if not isinstance(section.get("cold"), dict) or not isinstance(section.get("warm"), dict):
        raise ValueError("prompt_cache требует объекты cold и warm")
    normalized = {}
    for label in ("cold", "warm"):
        call = _dict(section[label], {"status", "usage", "error_category", "supported", "note"})
        if "status" not in call:
            raise ValueError("status cache-вызова обязателен (integer или null)")
        if "status" in call and call["status"] is not None and type(call["status"]) is not int:
            raise ValueError("status cache-вызова должен быть integer или null")
        if "error_category" in call and call["error_category"] is not None:
            _text(call["error_category"], 100)
        if "supported" in call and type(call["supported"]) is not bool:
            raise ValueError("supported должен быть логическим")
        if "usage" in call and not isinstance(call["usage"], dict):
            raise ValueError("usage cache-вызова должен быть объектом")
        usage = extract_cache_usage(protocol, call.get("usage"))
        normalized[label] = {
            "status": call.get("status"),
            "error_category": call.get("error_category"),
            "supported": call.get("supported"),
            "cache_usage": usage,
        }
    return _cache_analysis(protocol, normalized["cold"], normalized["warm"])


# --- Vision: синтетический PNG без внешних библиотек -----------------------

_FONT = {
    "V": ("10001", "10001", "10001", "10001", "10001", "01010", "00100"),
    "R": ("11110", "10001", "10001", "11110", "10100", "10010", "10001"),
    "F": ("11111", "10000", "10000", "11110", "10000", "10000", "10000"),
    "-": ("00000", "00000", "00000", "11111", "00000", "00000", "00000"),
    "0": ("01110", "10001", "10011", "10101", "11001", "10001", "01110"),
    "1": ("00100", "01100", "00100", "00100", "00100", "00100", "01110"),
    "2": ("01110", "10001", "00001", "00010", "00100", "01000", "11111"),
    "3": ("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    "6": ("00110", "01000", "10000", "11110", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00010", "01100"),
}
_SHAPES = (
    ("red", (210, 48, 48), "circle"),
    ("blue", (42, 112, 220), "square"),
    ("green", (36, 168, 92), "triangle"),
)


def _png_chunk(kind, data):
    return (struct.pack(">I", len(data)) + kind + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))


def _set_pixel(pixels, width, height, x, y, rgb):
    if 0 <= x < width and 0 <= y < height:
        offset = (y * width + x) * 3
        pixels[offset:offset + 3] = bytes(rgb)


def generate_vision_png(code="VRF-1234", color="red", shape="circle",
                        width=480, height=180):
    if not isinstance(code, str) or not re.fullmatch(r"VRF-[0-9]{4}", code):
        raise ValueError("Код Vision должен иметь вид VRF-XXXX")
    color_rgb = next((rgb for name, rgb, _ in _SHAPES if name == color), None)
    shape_names = {item[2] for item in _SHAPES}
    if color_rgb is None or shape not in shape_names:
        raise ValueError("Недопустимая фигура Vision")
    if type(width) is not int or not 460 <= width <= 480 or type(height) is not int or not 150 <= height <= 220:
        raise ValueError("Недопустимый размер PNG")
    background = (248, 250, 252)
    pixels = bytearray(background * (width * height))
    dark = (20, 24, 28)
    draw = (16, 20, 24)
    for y in range(height):
        for x in range(width):
            if 26 <= x < 132 and 26 <= y < 122:
                _set_pixel(pixels, width, height, x, y, draw)
    left, top, right, bottom = 36, 34, 122, 114
    for y in range(top, bottom + 1):
        for x in range(left, right + 1):
            if shape == "circle":
                cx, cy = (left + right) / 2, (top + bottom) / 2
                inside = (x - cx) ** 2 + (y - cy) ** 2 <= ((right - left) / 2) ** 2
            elif shape == "square":
                inside = True
            else:
                # треугольник: вершина сверху по центру
                cx = (left + right) / 2
                t = (y - top) / max(1, bottom - top)
                half = (right - left) / 2 * t
                inside = abs(x - cx) <= half
            if inside:
                _set_pixel(pixels, width, height, x, y, color_rgb)
    badge_left, badge_top, badge_right, badge_bottom = 154, 30, width - 24, 126
    for y in range(badge_top, badge_bottom):
        for x in range(badge_left, badge_right):
            _set_pixel(pixels, width, height, x, y, dark)
    scale = 6
    glyph_w = len(code) * (5 * scale + scale) - scale
    start_x = badge_left + max(0, (badge_right - badge_left - glyph_w) // 2)
    start_y = badge_top + (badge_bottom - badge_top - 7 * scale) // 2
    for char_index, char in enumerate(code):
        glyph = _FONT[char]
        base_x = start_x + char_index * 6 * scale
        for row, bits in enumerate(glyph):
            for col, bit in enumerate(bits):
                if bit == "1":
                    for dy in range(scale):
                        for dx in range(scale):
                            _set_pixel(pixels, width, height, base_x + col * scale + dx,
                                       start_y + row * scale + dy, (246, 249, 252))
    scanlines = bytearray()
    for y in range(height):
        scanlines.append(0)
        scanlines.extend(pixels[y * width * 3:(y + 1) * width * 3])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png = (b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
           + _png_chunk(b"IDAT", zlib.compress(bytes(scanlines), 9))
           + _png_chunk(b"IEND", b""))
    return png


def make_vision_challenge(code=None, color=None, shape=None):
    if code is None:
        code = f"VRF-{secrets.randbelow(9000) + 1000}"
    if color is None or shape is None:
        color, _, shape = _SHAPES[secrets.randbelow(len(_SHAPES))]
    png = generate_vision_png(code, color, shape)
    b64 = base64.b64encode(png).decode("ascii")
    return {"png": png, "png_base64": b64, "code": code,
            "color": color, "shape": shape, "mime": "image/png"}


def analyze_vision_result(section):
    _dict(section, {"expected", "status", "text", "error_category", "note"})
    expected = section.get("expected")
    if not isinstance(expected, dict):
        raise ValueError("vision.expected должен быть объектом")
    code = _text(expected.get("code"), 32, allow_empty=False)
    color = _text(expected.get("color"), 32, allow_empty=False)
    shape = _text(expected.get("shape"), 32, allow_empty=False)
    if not re.fullmatch(r"VRF-[0-9]{4}", code):
        raise ValueError("Некорректный ожидаемый код Vision")
    status = section.get("status")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError("Недопустимый HTTP-статус Vision")
    category = section.get("error_category")
    if category is not None:
        _text(category, 100)
    if status is not None and status != 200:
        if category == "unsupported" or status in (404, 405, 422):
            result_status = "unsupported"
            reason = "vision_not_supported"
        elif status == 429 or category == "rate_limit":
            result_status, reason = "insufficient", "rate_limited"
        else:
            result_status, reason = "insufficient", "request_failed"
        return {"kind": "vision", "status": result_status, "reason": reason,
                "http_status": status, "code_hit": None, "shape_hit": None,
                "diagnostic_only": True, "note": _vision_note()}
    text = section.get("text")
    if text is None:
        return {"kind": "vision", "status": "insufficient",
                "reason": "response_missing", "code_hit": None, "shape_hit": None,
                "diagnostic_only": True, "note": _vision_note()}
    if not isinstance(text, str):
        raise ValueError("vision.text должен быть строкой")
    if not text.strip():
        return {"kind": "vision", "status": "insufficient",
                "reason": "empty_response", "code_hit": None, "shape_hit": None,
                "diagnostic_only": True, "note": _vision_note()}
    low = text.lower()
    code_hit = code.lower() in low or code.split("-")[1] in low
    shape_hit = color.lower() in low or shape.lower() in low
    if code_hit and shape_hit:
        result_status = "task_completed"
    elif code_hit or shape_hit:
        result_status = "partial"
    else:
        result_status = "not_recognized"
    return {"kind": "vision", "status": result_status,
            "code_hit": code_hit, "shape_hit": shape_hit,
            "expected_code": code, "expected_color": color, "expected_shape": shape,
            "diagnostic_only": True, "note": _vision_note()}


def _vision_note():
    return ("Vision проверяет API-канал и способность модели; провал/отсутствие "
            "поддержки не является доказательством подмены.")


# --- Long context: три метки 10/50/90% -------------------------------------

def make_long_context_prompt(needles=None, target_chars=115000):
    if type(target_chars) is not int or not 1000 <= target_chars <= 500000:
        raise ValueError("Недопустимый размер long context")
    if needles is None:
        needles = [f"ALPHA-{secrets.randbelow(9000) + 1000}",
                   f"BETA-{secrets.randbelow(9000) + 1000}",
                   f"GAMMA-{secrets.randbelow(9000) + 1000}"]
    if not isinstance(needles, list) or len(needles) != 3 or any(
            not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", item)
            for item in needles):
        raise ValueError("Нужны три допустимые метки long context")
    base = offline.make_neutral_base(target_chars)
    i10, i50, i90 = (int(len(base) * fraction) for fraction in (0.10, 0.50, 0.90))
    prompt = (
        base[:i10] + f"\n[RECORD-10: {needles[0]}]\n"
        + base[i10:i50] + f"\n[RECORD-50: {needles[1]}]\n"
        + base[i50:i90] + f"\n[RECORD-90: {needles[2]}]\n"
        + base[i90:] + "\nExtract the exact values of RECORD-10, RECORD-50, "
        "and RECORD-90 separated by commas."
    )
    return {"prompt": prompt, "needles": needles,
            "positions": ["RECORD-10", "RECORD-50", "RECORD-90"]}


def analyze_long_context(section):
    _dict(section, {"needles", "response", "status", "error_category", "note"})
    needles = section.get("needles")
    if not isinstance(needles, list) or len(needles) != 3 or any(
            not isinstance(item, str) or not 1 <= len(item) <= 100 for item in needles):
        raise ValueError("long_context.needles должен содержать три строки")
    status = section.get("status")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError("Недопустимый HTTP-статус long_context")
    category = section.get("error_category")
    if category is not None:
        _text(category, 100)
    if status is not None and status != 200:
        if category == "unsupported" or status in (404, 405, 422):
            result_status, reason = "unsupported", "context_not_supported"
        elif status == 429 or category == "rate_limit":
            result_status, reason = "insufficient", "rate_limited"
        else:
            result_status, reason = "insufficient", "request_failed"
        return {"kind": "long_context", "status": result_status, "reason": reason,
                "http_status": status, "hits": None, "expected_count": 3,
                "diagnostic_only": True, "note": _context_note()}
    response = section.get("response")
    if response is None:
        return {"kind": "long_context", "status": "insufficient",
                "reason": "response_missing", "hits": None, "expected_count": 3,
                "diagnostic_only": True, "note": _context_note()}
    if not isinstance(response, str):
        raise ValueError("long_context.response должен быть строкой")
    if not response.strip():
        return {"kind": "long_context", "status": "insufficient",
                "reason": "empty_response", "hits": None, "expected_count": 3,
                "diagnostic_only": True, "note": _context_note()}
    positions = ["RECORD-10", "RECORD-50", "RECORD-90"]
    found = [bool(item in response) for item in needles]
    hits = sum(found)
    result_status = ("all_found" if hits == 3 else "partial" if hits else "none_found")
    return {"kind": "long_context", "status": result_status,
            "hits": hits, "expected_count": 3,
            "found_positions": [positions[i] for i, ok in enumerate(found) if ok],
            "missing_positions": [positions[i] for i, ok in enumerate(found) if not ok],
            "diagnostic_only": True, "note": _context_note()}


def _context_note():
    return ("Long context проверяет только указанные позиции; обрезка контекста "
            "шлюзом не доказывает подмену модели.")


# --- Logprobs ---------------------------------------------------------------

def validate_logprobs(logprobs):
    if logprobs is None:
        return {"kind": "logprobs", "status": "insufficient", "has_logprobs": False,
                "reason": "logprobs_missing", "errors": [],
                "diagnostic_only": True, "note": _logprobs_note()}
    if isinstance(logprobs, dict):
        content = logprobs.get("content")
    else:
        content = logprobs
    if not isinstance(content, list):
        return {"kind": "logprobs", "status": "invalid", "has_logprobs": True,
                "errors": [{"index": None, "code": "content_not_list"}],
                "diagnostic_only": True, "note": _logprobs_note()}
    if not content:
        return {"kind": "logprobs", "status": "insufficient", "has_logprobs": True,
                "reason": "logprobs_empty", "errors": [],
                "diagnostic_only": True, "note": _logprobs_note()}
    errors = []
    top_counts, ranks, masses = [], [], []
    for index, item in enumerate(content[:MAX_ITEMS]):
        if not isinstance(item, dict):
            errors.append({"index": index, "code": "entry_not_object"})
            continue
        token = item.get("token")
        if not isinstance(token, str) or not token or len(token) > 512:
            errors.append({"index": index, "code": "invalid_token"})
        logprob = item.get("logprob")
        if type(logprob) not in (int, float) or isinstance(logprob, bool) \
                or not math.isfinite(float(logprob)):
            errors.append({"index": index, "code": "invalid_logprob"})
        elif float(logprob) > 1e-9:
            errors.append({"index": index, "code": "positive_logprob"})
        chosen = float(logprob) if type(logprob) in (int, float) \
            and not isinstance(logprob, bool) and math.isfinite(float(logprob)) else None
        if "probability" in item:
            prob = item["probability"]
            if type(prob) not in (int, float) or isinstance(prob, bool) \
                    or not math.isfinite(float(prob)) or not 0.0 <= float(prob) <= 1.0 + 1e-9:
                errors.append({"index": index, "code": "invalid_probability"})
            elif chosen is not None:
                try:
                    expected_prob = math.exp(chosen)
                except (OverflowError, ValueError):
                    expected_prob = None
                if expected_prob is not None and abs(float(prob) - expected_prob) > 1e-6:
                    errors.append({"index": index, "code": "probability_logprob_mismatch"})
        top = item.get("top_logprobs")
        if top is None:
            top_counts.append(0)
            continue
        if not isinstance(top, list) or len(top) > 20:
            errors.append({"index": index, "code": "invalid_top_logprobs"})
            continue
        top_counts.append(len(top))
        previous = None
        mass = 0.0
        chosen_in_top = None
        for top_index, entry in enumerate(top):
            if not isinstance(entry, dict):
                errors.append({"index": index, "top_index": top_index,
                               "code": "top_entry_not_object"})
                continue
            top_token = entry.get("token")
            if not isinstance(top_token, str) or not top_token or len(top_token) > 512:
                errors.append({"index": index, "top_index": top_index,
                               "code": "invalid_top_token"})
            tl = entry.get("logprob")
            if type(tl) not in (int, float) or isinstance(tl, bool) \
                    or not math.isfinite(float(tl)) or float(tl) > 1e-9:
                errors.append({"index": index, "top_index": top_index,
                               "code": "invalid_top_logprob"})
                continue
            tl = float(tl)
            if previous is not None and tl > previous + 1e-9:
                errors.append({"index": index, "top_index": top_index,
                               "code": "top_logprobs_not_sorted"})
            previous = tl
            try:
                mass += math.exp(tl)
            except OverflowError:
                errors.append({"index": index, "top_index": top_index,
                               "code": "invalid_top_logprob"})
            if chosen is not None and top_token == token:
                chosen_in_top = tl
                if abs(tl - chosen) > 1e-6:
                    errors.append({"index": index, "top_index": top_index,
                                   "code": "chosen_top_logprob_mismatch"})
        if mass > 1.0 + 1e-6:
            errors.append({"index": index, "code": "top_probability_mass_exceeds_one"})
        masses.append(round(mass, 6))
        if chosen_in_top is not None:
            ranks.append(1 + sum(1 for entry in top if isinstance(entry, dict)
                                 and type(entry.get("logprob")) in (int, float)
                                 and entry.get("logprob") > chosen_in_top + 1e-9))
    if len(content) > MAX_ITEMS:
        errors.append({"index": None, "code": "too_many_logprob_entries"})
    status = "valid" if not errors else "invalid"
    summary = {
        "entries_count": min(len(content), MAX_ITEMS),
        "top_logprobs_counts": top_counts[:32],
        "mean_top_probability_mass": round(sum(masses) / len(masses), 6) if masses else None,
        "chosen_ranks_in_top": ranks[:32],
    }
    return {"kind": "logprobs", "status": status, "has_logprobs": True,
            "errors": errors[:MAX_SCHEMA_ERRORS], "diagnostic_summary": summary,
            "diagnostic_only": True, "note": _logprobs_note()}


def _logprobs_note():
    return ("Logprobs — диагностическое свойство API/модели; отсутствие не является "
            "доказательством подмены, а распределение не калибровано как отпечаток модели.")


def analyze_logprobs_section(section):
    _dict(section, {"status", "logprobs", "error_category", "note"})
    status = section.get("status")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError("Недопустимый HTTP-статус logprobs")
    category = section.get("error_category")
    if category is not None:
        _text(category, 100)
    if status is not None and status != 200:
        if category == "unsupported" or status in (404, 405, 422):
            return {"kind": "logprobs", "status": "unsupported", "has_logprobs": None,
                    "reason": "logprobs_not_supported", "http_status": status,
                    "diagnostic_only": True, "note": _logprobs_note()}
        if status == 429 or category == "rate_limit":
            return {"kind": "logprobs", "status": "insufficient", "has_logprobs": None,
                    "reason": "rate_limited", "http_status": status,
                    "diagnostic_only": True, "note": _logprobs_note()}
        return {"kind": "logprobs", "status": "insufficient", "has_logprobs": None,
                "reason": "request_failed", "http_status": status,
                "diagnostic_only": True, "note": _logprobs_note()}
    return validate_logprobs(section.get("logprobs"))


# --- Криптографические наблюдения (офлайн) ---------------------------------

def analyze_crypto_records(records, trusted_fingerprints=None):
    trusted = normalize_trusted_fingerprints(trusted_fingerprints)
    if not isinstance(records, list) or len(records) > MAX_ITEMS:
        raise ValueError("crypto должен быть списком наблюдений")
    seen_artifacts = {}
    outputs = []
    for index, record in enumerate(records):
        outputs.append(_analyze_crypto_record(index, record, trusted, seen_artifacts))
    counts = {status: sum(1 for item in outputs if item["status"] == status)
              for status in CRYPTO_STATUSES}
    statuses = {item["status"] for item in outputs}
    if not outputs:
        overall = "insufficient"
    elif len(statuses) == 1:
        overall = next(iter(statuses))
    else:
        overall = "mixed"
    return {
        "kind": "crypto",
        "status": overall,
        "summary": counts,
        "records": outputs,
        "all_valid": bool(outputs) and all(item["status"] == "valid" for item in outputs),
        "any_invalid": any(item["status"] == "invalid" for item in outputs),
        "proof_scope": ("Проверенные свойства протокола (целостность/привязка подписанных "
                        "данных) не подтверждают идентичность модели и происхождение ответа."),
        "diagnostic_only": True,
        "note": ("Импортированный JSON не является криптографически аутентифицированным "
                 "доказательством; локальный SHA-256 подтверждает только целостность данных "
                 "и не является доказательством происхождения или подписью."),
    }


def _optional_status(value, label):
    if value is None:
        return None
    if type(value) is not int or not 100 <= value <= 599:
        raise ValueError(f"{label} должен быть HTTP-статусом или null")
    return value


def _analyze_crypto_record(index, record, trusted, seen_artifacts):
    allowed = {
        "protocol", "family", "artifact_type", "artifact", "challenge",
        "bound_challenge", "verifier", "replay", "cross_verifier",
        "system_prompt_sha256", "verifier_system_prompt_sha256",
        "signed_payload", "signed_payload_sha256", "note",
    }
    _dict(record, allowed)
    for key in ("protocol", "family", "artifact_type"):
        if key in record and not isinstance(record[key], str):
            raise ValueError(f"crypto.{key} должен быть строкой")
    for key in ("artifact", "challenge", "bound_challenge", "note"):
        if key in record and record[key] is not None:
            _text(record[key], MAX_ARTIFACT_CHARS if key == "artifact" else 1000)
    for key in ("system_prompt_sha256", "verifier_system_prompt_sha256", "signed_payload_sha256"):
        if key in record and record[key] is not None and not _hex64(record[key]):
            raise ValueError(f"crypto.{key} должен быть SHA-256 hex")
    protocol = record.get("protocol") or ""
    family = record.get("family") or ""
    artifact_type = record.get("artifact_type") or ""
    artifact = record.get("artifact") or ""
    challenge = record.get("challenge") or ""
    bound = record.get("bound_challenge") or ""
    reasons = []
    supported = artifact_type in DOCUMENTED_CRYPTO.get((protocol, family), set())
    status = None
    invalid_flags = []
    unverified_flags = []
    insufficient_flags = []
    local_integrity = "not_checked"
    payload_reason = None
    if "signed_payload" in record or "signed_payload_sha256" in record:
        if "signed_payload_sha256" in record and "signed_payload" not in record:
            local_integrity = "not_verifiable"
            unverified_flags.append("signed_payload_missing")
        elif "signed_payload" in record:
            try:
                computed = _canonical_sha(record["signed_payload"])
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError("Недопустимые подписанные данные") from exc
            declared = record.get("signed_payload_sha256")
            if declared is None:
                local_integrity = "computed_without_declared_hash"
            elif declared.lower() == computed:
                local_integrity = "verified_local_integrity_only"
            else:
                local_integrity = "mismatch"
                invalid_flags.append("local_signed_payload_hash_mismatch")
    artifact_sha = _sha_text(artifact) if artifact else None
    replay_detected = False
    challenge_matches = True
    if artifact and challenge and bound:
        if bound != challenge:
            replay_detected = True
            challenge_matches = False
            invalid_flags.append("signed_artifact_bound_to_different_challenge")
        if artifact_sha in seen_artifacts:
            prior = seen_artifacts[artifact_sha]
            if prior["challenge"] != challenge or prior["bound_challenge"] != bound:
                replay_detected = True
                invalid_flags.append("signed_artifact_reused_across_challenges")
        else:
            seen_artifacts[artifact_sha] = {"challenge": challenge, "bound_challenge": bound,
                                            "index": index}
    replay = record.get("replay")
    replay_checks = {"valid_status": None, "tamper_status": None, "forged_status": None}
    if isinstance(replay, dict):
        _dict(replay, {"valid_status", "tamper_status", "forged_status", "tamper_field", "note"})
        for key in ("valid_status", "tamper_status", "forged_status"):
            replay_checks[key] = _optional_status(replay.get(key), f"replay.{key}")
        if replay.get("tamper_field") is not None:
            _text(replay["tamper_field"], 100)
    elif replay is not None:
        raise ValueError("crypto.replay должен быть объектом")
    verifier = record.get("verifier")
    verifier_info = {"kind": None, "key_fingerprint": None, "trusted": False}
    if isinstance(verifier, dict):
        _dict(verifier, {"kind", "key_fingerprint"})
        kind = verifier.get("kind")
        fingerprint = verifier.get("key_fingerprint")
        if kind is not None and not isinstance(kind, str):
            raise ValueError("crypto.verifier.kind должен быть строкой")
        if fingerprint is not None and not _hex64(fingerprint):
            raise ValueError("crypto.verifier.key_fingerprint должен быть SHA-256 hex")
        verifier_info = {"kind": kind, "key_fingerprint": fingerprint.lower() if fingerprint else None,
                         "trusted": bool(kind == "provider_replay" and fingerprint
                                         and fingerprint.lower() in trusted)}
    elif verifier is not None:
        raise ValueError("crypto.verifier должен быть объектом")
    cross = record.get("cross_verifier")
    cross_info = {"provided": False, "status": None, "prefix_mismatch": None, "accepted": None}
    if cross is not None:
        _dict(cross, {"status", "prefix_mismatch", "note"})
        cross_info = {"provided": True, "status": _optional_status(cross.get("status"), "cross_verifier.status"),
                      "prefix_mismatch": cross.get("prefix_mismatch"), "accepted": None}
        if cross_info["prefix_mismatch"] is not None and type(cross_info["prefix_mismatch"]) is not bool:
            raise ValueError("cross_verifier.prefix_mismatch должен быть логическим")
        if cross_info["prefix_mismatch"] is True:
            unverified_flags.append("signed_prefix_context_mismatch")
        elif cross_info["status"] == 200:
            cross_info["accepted"] = True
        elif cross_info["status"] == 400:
            cross_info["accepted"] = False
            invalid_flags.append("cross_verifier_rejected_signature")
        elif cross_info["status"] is None:
            unverified_flags.append("cross_verifier_inconclusive")
        else:
            cross_info["accepted"] = None
            unverified_flags.append("cross_verifier_inconclusive")
    prefix_supported = supported and (protocol, family, artifact_type) in {
        ("anthropic_messages", "claude", "thinking_signature"),
        ("anthropic_messages", "claude", "redacted_thinking"),
    }
    prefix_hashes = (record.get("system_prompt_sha256"),
                     record.get("verifier_system_prompt_sha256"))
    if prefix_supported:
        if prefix_hashes[0] and prefix_hashes[1]:
            if prefix_hashes[0].lower() == prefix_hashes[1].lower():
                prefix_status = "consistent"
            else:
                prefix_status = "different_system_prefix"
                unverified_flags.append("signed_prefix_hashes_differ")
        else:
            prefix_status = "not_checked"
    else:
        prefix_status = "not_supported"
    if not supported:
        status = "unsupported"
        reasons.append("protocol_or_artifact_not_documented")
    else:
        if not artifact:
            insufficient_flags.append("artifact_missing")
        if not challenge or not bound:
            insufficient_flags.append("challenge_binding_missing")
        if not isinstance(replay, dict):
            insufficient_flags.append("replay_observations_missing")
        else:
            valid_status = replay_checks["valid_status"]
            tamper_status = replay_checks["tamper_status"]
            forged_status = replay_checks["forged_status"]
            if valid_status is None:
                insufficient_flags.append("valid_replay_missing")
            elif valid_status == 200:
                pass
            elif valid_status == 400:
                unverified_flags.append("valid_replay_rejected_inconclusive")
            else:
                unverified_flags.append("valid_replay_inconclusive")
            if tamper_status is None:
                insufficient_flags.append("tamper_replay_missing")
            elif tamper_status == 200:
                invalid_flags.append("tamper_accepted")
            elif tamper_status == 400:
                pass
            else:
                unverified_flags.append("tamper_replay_inconclusive")
            if forged_status is not None:
                if forged_status == 200:
                    invalid_flags.append("forged_signature_accepted")
                elif forged_status == 400:
                    pass
                else:
                    unverified_flags.append("forged_replay_inconclusive")
        if verifier is None:
            unverified_flags.append("verifier_not_provided")
        elif not verifier_info["trusted"]:
            if verifier_info["kind"] != "provider_replay":
                unverified_flags.append("verifier_mode_not_supported_by_this_analyzer")
            else:
                unverified_flags.append("trusted_verifier_key_not_matched")
        # Импортированные поля — заявленные, а не криптографически аутентифицированные
        # доказательства: даже при совпавшем отпечатке и статусах replay/tamper
        # нельзя выдать valid. Записанные наблюдения остаются диагностическими.
        unverified_flags.append("offline_evidence_not_authenticated")
        if invalid_flags:
            status = "invalid"
        elif insufficient_flags:
            status = "insufficient"
        else:
            status = "unverified"
        reasons.extend(invalid_flags + insufficient_flags + unverified_flags)
    return {
        "index": index,
        "protocol": protocol,
        "family": family,
        "artifact_type": artifact_type,
        "status": status,
        "reasons": reasons,
        "supported_protocol": supported,
        "artifact_present": bool(artifact),
        "artifact_sha256": artifact_sha,
        "challenge_binding": {"challenge_present": bool(challenge),
                              "bound_present": bool(bound),
                              "matches": challenge_matches if challenge and bound else None,
                              "replay_detected": replay_detected},
        "replay_detected": replay_detected,
        "replay_checks": replay_checks,
        "verifier": verifier_info,
        "cross_verifier": cross_info,
        "prefix_binding_status": prefix_status,
        "local_integrity": local_integrity,
        "tamper_accepted": "tamper_accepted" in invalid_flags,
        "forged_accepted": "forged_signature_accepted" in invalid_flags,
        "verifier_rejected": "cross_verifier_rejected_signature" in invalid_flags,
        "proof_scope": ("Импортированные офлайн-наблюдения не аутентифицированы: valid "
                        "недоступен, записанные replay/tamper/prefix-данные носят "
                        "диагностический характер и не подтверждают идентичность модели."),
        "diagnostic_only": True,
    }


# --- Документ расширенных доказательств -----------------------------------

_EVIDENCE_KEYS = {"version", "kind", "note", "crypto", "prompt_cache", "tool_calls",
                  "structured_output", "vision", "long_context", "logprobs"}
_SECTION_ANALYZERS = {
    "prompt_cache": analyze_prompt_cache,
    "tool_calls": analyze_tool_section,
    "structured_output": analyze_structured_section,
    "vision": analyze_vision_result,
    "long_context": analyze_long_context,
    "logprobs": analyze_logprobs_section,
}


def analyze_evidence(doc, trusted_fingerprints=None):
    if not isinstance(doc, dict) or set(doc) - _EVIDENCE_KEYS:
        raise ValueError("Несовместимая схема расширенных доказательств")
    if not offline._version_matches(doc.get("version")) or doc.get("kind") != EVIDENCE_KIND:
        raise ValueError("Несовместимая версия или тип расширенных доказательств")
    if "note" in doc:
        _text(doc["note"], 1000)
    sections = {}
    if "crypto" in doc:
        if not isinstance(doc["crypto"], list):
            raise ValueError("crypto должен быть списком")
        sections["crypto"] = analyze_crypto_records(doc["crypto"], trusted_fingerprints)
    for name, analyzer in _SECTION_ANALYZERS.items():
        if name in doc:
            sections[name] = analyzer(doc[name])
    if not sections:
        raise ValueError("Доказательства не содержат ни одного раздела")
    return {
        "version": VERSION,
        "kind": ANALYSIS_KIND,
        "attribution": offline.attribution(),
        "limitations": list(ADVANCED_LIMITATIONS),
        "sections": sections,
    }


def load_evidence(path):
    doc, _ = offline._read_json(path, MAX_EVIDENCE_BYTES, "Расширенные доказательства")
    # Полная валидация выполняется при анализе; здесь проверяем схему и размеры.
    if not isinstance(doc, dict) or set(doc) - _EVIDENCE_KEYS:
        raise ValueError("Несовместимая схема расширенных доказательств")
    if not offline._version_matches(doc.get("version")) or doc.get("kind") != EVIDENCE_KIND:
        raise ValueError("Несовместимая версия или тип расширенных доказательств")
    return doc


# --- Интеграция с сохранёнными строками отчёта -----------------------------

def _row_status_code(row):
    status = row.get("status")
    if status == "ok":
        return 200
    if isinstance(status, str) and status.startswith("HTTP "):
        try:
            return int(status[5:])
        except ValueError:
            return None
    return None


def _normalize_cache_row(row):
    advanced = row.get("advanced") if isinstance(row.get("advanced"), dict) else {}
    usage = advanced.get("cache_usage") if isinstance(advanced.get("cache_usage"), dict) else {}
    clean = {}
    for key in ("read", "write", "input_total"):
        value = usage.get(key)
        clean[key] = _bounded_int(value)
    clean["cache_fields_present"] = clean["read"] is not None or clean["write"] is not None
    return {"status": _row_status_code(row), "error_category": row.get("error_category"),
            "cache_usage": clean}


def _aggregate_samples(samples):
    if not samples:
        return {"status": "insufficient", "reason": "no_samples", "samples": []}
    statuses = {sample.get("status") for sample in samples}
    status = next(iter(statuses)) if len(statuses) == 1 else "mixed"
    return {"status": status, "samples": samples}


def _document_row_section(api, rows):
    if not isinstance(rows, list):
        return {}
    entry = {}
    cache = {"cold": None, "warm": None}
    vision_samples, context_samples, logprob_samples = [], [], []
    tool_samples, structured_samples = [], []
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = row.get("probe")
        kind = row.get("kind")
        advanced = row.get("advanced") if isinstance(row.get("advanced"), dict) else None
        if name in ("guard_cache_cold", "guard_cache_warm") or kind == "guard_cache":
            phase = "cold" if name == "guard_cache_cold" else (
                "warm" if name == "guard_cache_warm" else None)
            if phase:
                cache[phase] = _normalize_cache_row(row)
        elif name == "guard_vision" or kind == "guard_vision":
            if advanced and isinstance(advanced.get("vision"), dict):
                vision_samples.append(advanced["vision"])
            else:
                vision_samples.append({"status": "insufficient", "reason": "no_parsed_details"})
        elif name == "guard_long_context" or kind == "guard_context":
            if advanced and isinstance(advanced.get("long_context"), dict):
                context_samples.append(advanced["long_context"])
            else:
                context_samples.append({"status": "insufficient", "reason": "no_parsed_details"})
        elif name == "guard_logprobs" or kind == "guard_logprobs":
            if advanced and isinstance(advanced.get("logprobs"), dict):
                sample = advanced["logprobs"]
                # В строках отчёта обычно сохранён уже готовый анализ; для
                # совместимости нормализуем и сырой объект logprobs.
                if "status" not in sample:
                    sample = validate_logprobs(sample)
                logprob_samples.append(sample)
            else:
                logprob_samples.append({"status": "insufficient",
                                         "reason": "no_parsed_details", "has_logprobs": None})
        details = row.get("guard_details")
        if isinstance(details, dict):
            if details.get("kind") == "tool_calls":
                tool_samples.append(details)
            elif details.get("kind") == "structured_output":
                structured_samples.append(details)
    if cache["cold"] is not None or cache["warm"] is not None:
        if cache["cold"] is None or cache["warm"] is None:
            missing = "cold" if cache["cold"] is None else "warm"
            entry["prompt_cache"] = {"kind": "prompt_cache", "status": "insufficient",
                                     "reason": f"missing_{missing}_measurement",
                                     "protocol": api, "diagnostic_only": True,
                                     "note": _cache_note()}
        else:
            entry["prompt_cache"] = _cache_analysis(api, cache["cold"], cache["warm"])
    if vision_samples:
        entry["vision"] = {**_aggregate_samples(vision_samples), "kind": "vision",
                           "diagnostic_only": True, "note": _vision_note()}
    if context_samples:
        entry["long_context"] = {**_aggregate_samples(context_samples),
                                 "kind": "long_context", "diagnostic_only": True,
                                 "note": _context_note()}
    if logprob_samples:
        entry["logprobs"] = {**_aggregate_samples(logprob_samples), "kind": "logprobs",
                             "diagnostic_only": True, "note": _logprobs_note()}
    if tool_samples:
        entry["tool_calls"] = {**_aggregate_samples(tool_samples), "kind": "tool_calls",
                               "diagnostic_only": True}
    if structured_samples:
        entry["structured_output"] = {**_aggregate_samples(structured_samples),
                                      "kind": "structured_output", "diagnostic_only": True}
    return entry


def analyze_document(doc, evidence=None, trusted_fingerprints=None):
    if not isinstance(doc, dict) or not isinstance(doc.get("results"), dict):
        raise ValueError("Отчёт Stinger должен содержать объект results")
    requested = doc.get("guard_probes")
    if requested is not None and (not isinstance(requested, list) or any(
            item not in ADVANCED_PROBES for item in requested)):
        raise ValueError("Недопустимый список guard_probes в отчёте")
    out = {
        "version": VERSION,
        "kind": ANALYSIS_KIND,
        "attribution": offline.attribution(),
        "limitations": list(ADVANCED_LIMITATIONS),
        "results": {},
    }
    mapping = {"cache": "prompt_cache", "vision": "vision",
               "logprobs": "logprobs", "long_context": "long_context"}
    for api, group in doc["results"].items():
        if not isinstance(group, dict):
            continue
        entry = _document_row_section(api, group.get("rows"))
        if requested:
            for probe in requested:
                section = mapping[probe]
                if section not in entry:
                    if probe == "logprobs" and api != "chat":
                        entry[section] = {
                            "kind": "logprobs", "status": "unsupported", "has_logprobs": None,
                            "reason": ("В Stinger проба logprobs выполняется только через chat; "
                                       "отсутствие в другом API — ограничение шлюза, не "
                                       "доказательство подмены."),
                            "diagnostic_only": True, "note": _logprobs_note(),
                        }
                    else:
                        entry[section] = {
                            "kind": section,
                            "status": "insufficient",
                            "reason": "нет сохранённых результатов opt-in пробы",
                            "diagnostic_only": True,
                        }
        if entry:
            out["results"][api] = entry
    if evidence is not None:
        out["evidence"] = analyze_evidence(evidence, trusted_fingerprints)
    if not out["results"] and "evidence" not in out and not requested:
        return None
    return out


# --- Opt-in сетевые пробы (одиночные запросы через scheduler) --------------

def _prefix_common(c):
    result = {key: c[key] for key in ("temperature", "top_p") if key in c}
    return result


def _cache_prefix(nonce):
    # Нейтральная база из уже перенесённого офлайн-модуля; заголовок содержит nonce,
    # чтобы холодный/тёплый запросы относились к одному прогону.
    vol = int(nonce[:4], 16) % 800 + 100
    iss = int(nonce[4:8], 16) % 80 + 10
    title = f"Diagnostic Reading Almanac — Volume {vol}, Issue {iss}."
    return title + "\n\n" + offline.make_neutral_base(26500)


def _build_cache_body(c, api, prefix, question):
    body = {"model": c["model"], "stream": False}
    body.update(_prefix_common(c))
    limit = 32
    if api == "chat":
        body.update(messages=[{"role": "system", "content": prefix},
                              {"role": "user", "content": question}],
                    max_completion_tokens=limit)
    elif api == "responses":
        body.update(input=[{"role": "system", "content": prefix},
                           {"role": "user", "content": question}],
                    max_output_tokens=limit, store=False)
    else:
        body.update(system="You are a helpful reading comprehension assistant.",
                    max_tokens=limit,
                    messages=[{"role": "user", "content": [
                        {"type": "text", "text": prefix, "cache_control": {"type": "ephemeral"}},
                        {"type": "text", "text": question}]}])
    return body


def _vision_body(c, api, challenge):
    prompt = "Read the exact VRF-XXXX code shown in the image and name the colored shape on the left. Reply concisely."
    limit = 128
    body = {"model": c["model"], "stream": False}
    body.update(_prefix_common(c))
    data_url = "data:image/png;base64," + challenge["png_base64"]
    if api == "chat":
        body.update(max_completion_tokens=limit, messages=[{"role": "user", "content": [
            {"type": "image_url", "image_url": {"url": data_url}},
            {"type": "text", "text": prompt}]}])
    elif api == "responses":
        body.update(max_output_tokens=limit, store=False, input=[{"role": "user", "content": [
            {"type": "input_image", "image_url": data_url},
            {"type": "input_text", "text": prompt}]}])
    else:
        body.update(max_tokens=limit, messages=[{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                         "data": challenge["png_base64"]}},
            {"type": "text", "text": prompt}]}])
    return body


def _context_body(c, api, prompt):
    limit = 256
    body = {"model": c["model"], "stream": False}
    body.update(_prefix_common(c))
    if api == "chat":
        body.update(max_completion_tokens=limit, messages=[{"role": "user", "content": prompt}])
    elif api == "responses":
        body.update(max_output_tokens=limit, store=False,
                    input=[{"role": "user", "content": prompt}])
    else:
        body.update(max_tokens=limit, messages=[{"role": "user", "content": prompt}])
    return body


def _logprobs_body(c):
    body = {"model": c["model"], "stream": False, "max_tokens": 8,
            "logprobs": True, "top_logprobs": 5,
            "messages": [{"role": "user", "content": "Complete with one word: The capital of France is"}]}
    body.update(_prefix_common(c))
    return body


def build_jobs(c):
    requested = c.get("guard_probes") or []
    if not requested:
        return {}
    endpoints = {"chat": "/chat/completions", "responses": "/responses",
                 "anthropic": "/messages"}
    result = {api: [] for api in c.get("apis", []) if api in endpoints}
    nonce = secrets.token_hex(6) if "cache" in requested else None
    prefix = _cache_prefix(nonce) if nonce else None
    challenge = make_vision_challenge() if "vision" in requested else None
    context = make_long_context_prompt() if "long_context" in requested else None
    for api in result:
        if "cache" in requested:
            for index, phase in enumerate(("cold", "warm")):
                question = f"In 2 to 5 words, what is the main topic of Entry {index + 1}?"
                body = _build_cache_body(c, api, prefix, question)
                raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
                result[api].append((api, f"guard_cache_{phase}", "guard_cache",
                                    endpoints[api], raw, {"nonce": nonce, "phase": phase},
                                    len(raw) + 256, 32))
        if "vision" in requested:
            body = _vision_body(c, api, challenge)
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            result[api].append((api, "guard_vision", "guard_vision", endpoints[api], raw,
                                {"code": challenge["code"], "color": challenge["color"],
                                 "shape": challenge["shape"]},
                                len(raw) + 256, 128))
        if "logprobs" in requested and api == "chat":
            body = _logprobs_body(c)
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            result[api].append((api, "guard_logprobs", "guard_logprobs", endpoints[api],
                                raw, None, len(raw) + 256, 8))
        if "long_context" in requested:
            body = _context_body(c, api, context["prompt"])
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            result[api].append((api, "guard_long_context", "guard_context", endpoints[api],
                                raw, {"needles": context["needles"]},
                                len(raw) + 256, 256))
    return result


def error_category_from_body(raw, kind):
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > 65536:
        return "other"
    try:
        text = bytes(raw).decode("utf-8", "replace").lower()
    except Exception:
        return "other"
    if any(token in text for token in ("rate limit", "too many requests", "429")):
        return "rate_limit"
    if any(token in text for token in ("cyber_refusal", "usage policy", "content_policy",
                                       "safety", "policy_refusal")):
        return "safety"
    unsupported = (
        "unsupported_media", "image_input_unavailable", "does not support image",
        "images are not supported", "image input is not supported", "vision is not supported",
        "vision not supported", "logprobs", "unsupported", "not supported",
        "передача изображений", "изображения не поддерживаются", "картинки не поддерживаются",
        "не поддерживает изображен", "только текст",
    )
    if any(token in text for token in unsupported):
        return "unsupported"
    return "other"


# --- Разбор ответов и наблюдения opt-in проб ------------------------------

def parse_advanced(api, kind, lines):
    import wire
    if kind not in JOB_KINDS:
        raise ValueError("Неизвестный тип расширенной пробы")
    if kind == "guard_logprobs" and api != "chat":
        raise ValueError("logprobs поддерживается только chat-протоколом")
    try:
        obj = wire._decode(b"".join(lines))
        base = wire._response(api, "plain", obj)
        if kind == "guard_cache":
            usage = extract_cache_usage(api, obj.get("usage"))
            base["guard_advanced"] = {"probe_family": "cache", "cache_usage": usage}
        elif kind == "guard_vision":
            base["guard_advanced"] = {"probe_family": "vision"}
            base["evidence"] = bool(base.get("text", "").strip())
        elif kind == "guard_logprobs":
            choices = obj.get("choices")
            logprobs = None
            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                logprobs = choices[0].get("logprobs")
            analysis = validate_logprobs(logprobs)
            base["guard_advanced"] = {"probe_family": "logprobs", "logprobs": analysis}
            base["evidence"] = analysis["status"] == "valid"
        else:
            base["guard_advanced"] = {"probe_family": "long_context"}
            base["evidence"] = bool(base.get("text", "").strip())
        return base
    except wire.ResponseError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, UnicodeError,
            OverflowError, RecursionError):
        raise wire.ResponseError("invalid_schema", {"stage": "advanced"}) from None


def observation(name, result, expected, start, end):
    text = result["text"].strip()
    first = result["first"]
    output = result["output"]
    row = dict(status="ok", evidence=result["evidence"],
               correct=None,
               digit=text if len(text) == 1 and text in "0123456789" else None,
               model_tag=hashlib.sha256(result["model"].encode()).hexdigest()[:16]
               if result["model"] else None,
               input=result["input"], output=output,
               latency_s=round(end - start, 5),
               ttft_s=round(first - start, 5) if first else None,
               tokens_s=None)
    if result.get("response_code"):
        row["response_code"] = result["response_code"]
    advanced = result.get("guard_advanced") if isinstance(result.get("guard_advanced"), dict) else {}
    family = advanced.get("probe_family")
    if family == "cache":
        phase = expected.get("phase") if isinstance(expected, dict) else None
        if phase is None:
            phase = "cold" if name.endswith("_cold") else "warm"
        row["advanced"] = {"probe_family": "cache", "phase": phase,
                           "cache_usage": advanced.get("cache_usage")}
    elif family == "vision":
        if not isinstance(expected, dict):
            raise ValueError("Отсутствуют ожидаемые параметры Vision")
        code_hit = False
        shape_hit = False
        if text:
            low = text.lower()
            code_hit = expected["code"].lower() in low or expected["code"].split("-")[1] in low
            shape_hit = expected["color"].lower() in low or expected["shape"].lower() in low
            if code_hit and shape_hit:
                status = "task_completed"
            elif code_hit or shape_hit:
                status = "partial"
            else:
                status = "not_recognized"
        else:
            status = "insufficient"
        row["evidence"] = code_hit
        row["advanced"] = {"probe_family": "vision", "vision": {
            "kind": "vision", "status": status, "code_hit": code_hit,
            "shape_hit": shape_hit, "expected_code": expected["code"],
            "expected_color": expected["color"], "expected_shape": expected["shape"],
            "diagnostic_only": True, "note": _vision_note()}}
    elif family == "logprobs":
        analysis = advanced.get("logprobs")
        row["advanced"] = {"probe_family": "logprobs", "logprobs": analysis}
        row["evidence"] = bool(isinstance(analysis, dict) and analysis.get("status") == "valid")
    elif family == "long_context":
        needles = expected.get("needles") if isinstance(expected, dict) else None
        if not isinstance(needles, list) or len(needles) != 3:
            raise ValueError("Отсутствуют ожидаемые метки long context")
        found = [bool(item in result["text"]) for item in needles]
        hits = sum(found)
        positions = ["RECORD-10", "RECORD-50", "RECORD-90"]
        status = "all_found" if hits == 3 else "partial" if hits else "none_found"
        row["evidence"] = hits == 3
        row["advanced"] = {"probe_family": "long_context", "long_context": {
            "kind": "long_context", "status": status, "hits": hits,
            "expected_count": 3,
            "found_positions": [positions[i] for i, ok in enumerate(found) if ok],
            "missing_positions": [positions[i] for i, ok in enumerate(found) if not ok],
            "diagnostic_only": True, "note": _context_note()}}
    return row


_ERROR_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,31}", re.ASCII)
_ERROR_REASON = re.compile(r"[A-Za-z0-9_]{1,64}", re.ASCII)
_ERROR_DETAIL_KEYS = frozenset({
    "stage", "field", "detail", "error_type", "finish_reason", "stop_reason",
    "status", "reason", "item_status", "event",
})
_ERROR_DETAIL_VALUES = frozenset({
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


def _safe_error_detail(detail):
    if not isinstance(detail, dict):
        return None
    clean = {}
    for key, value in detail.items():
        if not isinstance(key, str) or key not in _ERROR_DETAIL_KEYS:
            continue
        if type(value) is bool or type(value) is int:
            clean[key] = value
        elif isinstance(value, str) and value in _ERROR_DETAIL_VALUES:
            clean[key] = value
    return clean or None


def error_observation(kind, expected, status, error_category=None,
                      error_code=None, error_reason=None, error_detail=None):
    """Наблюдение неуспешной opt-in пробы без тела ответа и без утечки секретов."""
    families = {"guard_cache": "cache", "guard_vision": "vision",
                "guard_logprobs": "logprobs", "guard_context": "long_context"}
    family = families[kind]
    code = _status_code(status)
    if error_category is None:
        error_category = status if status in ("timeout", "transport_error", "invalid_response") else None
    row = {"status": status, "error_category": error_category,
           "advanced": {"probe_family": family}}
    if isinstance(error_code, str) and _ERROR_CODE.fullmatch(error_code):
        row["error_code"] = error_code
    if isinstance(error_reason, str) and _ERROR_REASON.fullmatch(error_reason):
        row["error_reason"] = error_reason
    detail = _safe_error_detail(error_detail)
    if detail:
        row["error_detail"] = detail
    try:
        if family == "cache":
            phase = expected.get("phase") if isinstance(expected, dict) else None
            row["advanced"].update(phase=phase, cache_usage=None)
        elif family == "vision":
            if isinstance(expected, dict):
                row["advanced"]["vision"] = analyze_vision_result(
                    {"expected": expected, "status": code, "error_category": error_category})
        elif family == "long_context":
            needles = expected.get("needles") if isinstance(expected, dict) else None
            if isinstance(needles, list):
                row["advanced"]["long_context"] = analyze_long_context(
                    {"needles": needles, "status": code, "error_category": error_category})
        elif family == "logprobs":
            row["advanced"]["logprobs"] = analyze_logprobs_section(
                {"status": code, "error_category": error_category})
    except (ValueError, TypeError):
        # Неполные ожидаемые параметры не должны ломать обработку ошибки запроса.
        pass
    return row


def _status_code(status):
    if type(status) is int and 100 <= status <= 599:
        return status
    if isinstance(status, str) and status.startswith("HTTP "):
        try:
            code = int(status[5:])
        except ValueError:
            return None
        return code if 100 <= code <= 599 else None
    return None


# --- CLI -------------------------------------------------------------------

def _build_parser():
    parser = argparse.ArgumentParser(
        description="Офлайн-анализ расширенных диагностических доказательств Guard Check.",
        allow_abbrev=False,
    )
    sub = parser.add_subparsers(dest="command", required=True)
    ana = sub.add_parser("analyze", help="Проверить и проанализировать JSON доказательств")
    ana.add_argument("evidence")
    ana.add_argument("--trusted-fingerprint", action="append", default=[],
                     help="SHA-256 отпечаток доверенного ключа верификатора")
    ana.add_argument("--output", help="Новый путь для JSON-результата")
    return parser


def main(argv=None):
    args = _build_parser().parse_args(argv)
    try:
        doc = load_evidence(args.evidence)
        trusted = normalize_trusted_fingerprints(args.trusted_fingerprint)
        analysis = analyze_evidence(doc, trusted)
        if args.output:
            offline._write_new_json(args.output, analysis)
            print(args.output)
        else:
            print(json.dumps(analysis, ensure_ascii=False, indent=2, allow_nan=False))
        return 0
    except ValueError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
