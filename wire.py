"""Local request/response adapters. No network access or logging."""

import json
import time

from usage import reasoning_tokens, usage_of


APIS = ("chat", "responses", "anthropic")
KINDS = ("plain", "stream", "tool", "structured", "reasoning")
ECHO_SCHEMA = {
    "type": "object",
    "properties": {"value": {"type": "string", "enum": ["lime"]}},
    "required": ["value"],
    "additionalProperties": False,
}
GENERIC_ERROR = "Malformed or incomplete API response"


class ResponseError(ValueError):
    """Safe classification of an invalid API response.

    The exception message stays generic because provider payloads can echo
    secrets. Diagnostics are limited to fixed codes and whitelisted scalar
    facts (no response text or reasoning content).
    """

    def __init__(self, code="invalid_schema", detail=None):
        super().__init__(GENERIC_ERROR)
        self.code = code if isinstance(code, str) else "invalid_schema"
        self.detail = dict(detail) if isinstance(detail, dict) else {}


def _safe_enum(value, allowed):
    return value if isinstance(value, str) and value in allowed else "other"


def _content_flags(text, reasoning, has_tools=False):
    visible = isinstance(text, str) and bool(text.strip())
    return {
        "content_empty": not (visible or has_tools),
        "reasoning_present": bool(reasoning),
    }


_SAFE_ERROR_TYPES = frozenset({
    "invalid_request_error", "authentication_error", "permission_error",
    "not_found_error", "rate_limit_error", "insufficient_quota",
    "server_error", "overloaded_error", "api_error", "invalid_api_key",
})
_SAFE_FINISH = ("stop", "tool_calls", "length", "content_filter", "function_call",
                "tool_use", "end_turn", "stop_sequence", "max_tokens", "refusal",
                "pause_turn", "completed", "incomplete", "in_progress", "failed",
                "cancelled", "queued")


def _error_type(error):
    if isinstance(error, dict):
        for key in ("type", "code"):
            value = error.get(key)
            if isinstance(value, str) and value in _SAFE_ERROR_TYPES:
                return value
    return "other"


def _response_error(code, **detail):
    return ResponseError(code, detail)


def _response_code(kind, text, tools, reasoning, evidence):
    """Безопасный код потери видимого ответа при валидной схеме (без текста)."""
    visible = isinstance(text, str) and bool(text.strip())
    if kind == "tool":
        if not tools and not visible:
            return "reasoning_only" if reasoning else "empty_content"
        return None
    if kind == "structured":
        if not visible:
            return "reasoning_only" if reasoning else "empty_content"
        return None if evidence else "invalid_schema"
    if kind == "reasoning":
        return "empty_content" if not visible and not reasoning else None
    if not visible:
        return "reasoning_only" if reasoning else "empty_content"
    return None


def _finish_detail(field, value, allowed, text="", reasoning=False, has_tools=False):
    detail = {field: _safe_enum(value, allowed)}
    detail.update(_content_flags(text, reasoning, has_tools))
    return detail


def build(api, model, kind, prompt, limit):
    if api not in APIS or kind not in KINDS or type(limit) is not int or limit <= 0:
        raise ValueError("Invalid protocol, probe kind or output limit")
    schema = ECHO_SCHEMA
    description = "Echo the supplied value."
    body = {"model": model, "stream": kind == "stream"}
    messages = [{"role": "user", "content": prompt}]
    if api == "chat":
        suffix = "/chat/completions"
        body.update(messages=messages, max_completion_tokens=limit)
        if kind == "stream":
            body["stream_options"] = {"include_usage": True}
        elif kind == "tool":
            function = {"name": "echo", "description": description, "parameters": schema}
            body["tools"] = [{"type": "function", "function": function}]
            body["tool_choice"] = {"type": "function", "function": {"name": "echo"}}
        elif kind == "structured":
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "echo_value", "schema": schema, "strict": True},
            }
        elif kind == "reasoning":
            body["reasoning_effort"] = "low"
    elif api == "responses":
        suffix = "/responses"
        body.update(input=messages, max_output_tokens=limit, store=False)
        if kind == "tool":
            body["tools"] = [
                {"type": "function", "name": "echo", "description": description,
                 "parameters": schema, "strict": True}
            ]
            body["tool_choice"] = {"type": "function", "name": "echo"}
        elif kind == "structured":
            body["text"] = {"format": {
                "type": "json_schema", "name": "echo_value", "schema": schema, "strict": True,
            }}
        elif kind == "reasoning":
            body["reasoning"] = {"effort": "low"}
    else:
        suffix = "/messages"
        body.update(messages=messages, max_tokens=limit)
        if kind == "tool":
            body["tools"] = [{"name": "echo", "description": description, "input_schema": schema}]
            body["tool_choice"] = {"type": "tool", "name": "echo"}
        elif kind == "structured":
            body["output_config"] = {"format": {"type": "json_schema", "schema": schema}}
        elif kind == "reasoning":
            body["thinking"] = {"type": "adaptive"}
            body["output_config"] = {"effort": "low"}
    return suffix, body


def _object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ResponseError("parse_error", {"stage": "json", "detail": "duplicate_field"})
        obj[key] = value
    return obj


def _decode(raw):
    try:
        return json.loads(raw, object_pairs_hook=_object)
    except ResponseError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        raise ResponseError("parse_error", {"stage": "json"}) from None


def _exact_value(value):
    if isinstance(value, str):
        try:
            value = _decode(value)
        except ValueError:
            return False
    return value == {"value": "lime"}


def _count(value):
    return value if type(value) is int and value >= 0 else None


def _result(api, kind, response, text="", tools=(), reasoning=False, first=None):
    usage = response.get("usage") or {}
    input_tokens = _count(usage_of({"json": response}))
    output_tokens = _count(usage.get("completion_tokens", usage.get("output_tokens")))
    if api == "anthropic" and input_tokens is not None:
        cache_counts = [_count(usage.get(key, 0)) for key in
                        ("cache_creation_input_tokens", "cache_read_input_tokens")]
        input_tokens = (input_tokens + sum(cache_counts)
                        if all(count is not None for count in cache_counts) else None)
    if kind == "tool":
        evidence = len(tools) == 1 and tools[0][0] == "echo" and _exact_value(tools[0][1])
    elif kind == "structured":
        evidence = _exact_value(text)
    elif kind == "reasoning":
        count = _count(reasoning_tokens({"json": response}))
        evidence = reasoning or bool(count)
    else:
        evidence = bool(text.strip())
    model = response.get("model")
    return {"text": text, "input": input_tokens, "output": output_tokens,
            "first": first, "model": model if isinstance(model, str) else "",
            "evidence": evidence}


def _response(api, kind, obj, first=None):
    if not isinstance(obj, dict):
        raise ResponseError("invalid_schema", {"stage": "response", "field": "root"})
    if obj.get("error"):
        raise ResponseError("api_error", {"error_type": _error_type(obj.get("error"))})
    reasoning = False
    tools = []
    raw_calls = []
    if api == "chat":
        choices = obj.get("choices")
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            raise ResponseError("invalid_schema", {"stage": "chat", "field": "choices"})
        choice = choices[0]
        reason = choice.get("finish_reason")
        if reason not in ("stop", "tool_calls"):
            if reason == "length":
                raise ResponseError("length_limit", {"finish_reason": "length"})
            raise ResponseError("incomplete_response",
                                {"finish_reason": _safe_enum(reason, _SAFE_FINISH)})
        message = choice.get("message")
        if not isinstance(message, dict):
            raise ResponseError("invalid_schema", {"stage": "chat", "field": "message"})
        content = message.get("content")
        if content is None:
            text = ""
        elif isinstance(content, str):
            text = content
        else:
            raise ResponseError("invalid_schema", {"stage": "chat", "field": "content"})
        raw_list = message.get("tool_calls") or []
        if not isinstance(raw_list, list):
            raise ResponseError("invalid_schema", {"stage": "chat", "field": "tool_calls"})
        raw_calls = raw_list
        try:
            tools = [(t["function"]["name"], t["function"]["arguments"])
                     for t in raw_list if t.get("type") == "function"]
        except (KeyError, TypeError, AttributeError):
            raise ResponseError("invalid_schema", {"stage": "chat", "field": "tool_calls"}) from None
        reasoning = bool(message.get("reasoning_content") or message.get("reasoning"))
    elif api == "responses":
        status = obj.get("status")
        if status != "completed" or obj.get("incomplete_details"):
            detail = {"status": _safe_enum(status, _SAFE_FINISH)}
            incomplete = obj.get("incomplete_details")
            reason = incomplete.get("reason") if isinstance(incomplete, dict) else None
            if reason == "max_output_tokens":
                raise ResponseError("length_limit", {**detail, "reason": "max_output_tokens"})
            if isinstance(reason, str) and reason in ("content_filter", "max_tokens"):
                detail["reason"] = reason
            elif reason is not None:
                detail["reason"] = "other"
            raise ResponseError("incomplete_response", detail)
        output = obj.get("output")
        if not isinstance(output, list):
            raise ResponseError("invalid_schema", {"stage": "responses", "field": "output"})
        parts = []
        for item in output:
            if not isinstance(item, dict):
                raise ResponseError("invalid_schema", {"stage": "responses", "field": "output_item"})
            if item.get("status", "completed") != "completed":
                raise ResponseError("incomplete_response",
                                    {"item_status": _safe_enum(item.get("status"), _SAFE_FINISH)})
            item_type = item.get("type")
            if item_type == "message":
                content = item.get("content")
                if not isinstance(content, list):
                    raise ResponseError("invalid_schema",
                                        {"stage": "responses", "field": "message_content"})
                for part in content:
                    if not isinstance(part, dict):
                        raise ResponseError("invalid_schema",
                                            {"stage": "responses", "field": "message_content"})
                    if part.get("type") == "output_text":
                        value = part.get("text")
                        if not isinstance(value, str):
                            raise ResponseError("invalid_schema",
                                                {"stage": "responses", "field": "output_text"})
                        parts.append(value)
            elif item_type == "function_call":
                name, arguments = item.get("name"), item.get("arguments")
                if not isinstance(name, str) or not isinstance(arguments, (str, dict)):
                    raise ResponseError("invalid_schema",
                                        {"stage": "responses", "field": "function_call"})
                tools.append((name, arguments))
                raw_calls.append({"id": item.get("call_id") or item.get("id"),
                                  "name": name, "arguments": arguments})
            elif item_type == "reasoning":
                reasoning = True
        text = "".join(parts)
    else:
        reason = obj.get("stop_reason")
        if reason not in ("end_turn", "stop_sequence", "tool_use"):
            if reason == "max_tokens":
                raise ResponseError("length_limit", {"stop_reason": "max_tokens"})
            raise ResponseError("incomplete_response",
                                {"stop_reason": _safe_enum(reason, _SAFE_FINISH)})
        blocks = obj.get("content")
        if not isinstance(blocks, list):
            raise ResponseError("invalid_schema", {"stage": "anthropic", "field": "content"})
        parts = []
        for block in blocks:
            if not isinstance(block, dict):
                raise ResponseError("invalid_schema", {"stage": "anthropic", "field": "content_block"})
            block_type = block.get("type")
            if block_type == "text":
                value = block.get("text")
                if not isinstance(value, str):
                    raise ResponseError("invalid_schema",
                                        {"stage": "anthropic", "field": "text"})
                parts.append(value)
            elif block_type == "tool_use":
                tools.append((block.get("name"), block.get("input")))
                raw_calls.append({"id": block.get("id"), "name": block.get("name"),
                                  "arguments": block.get("input")})
            elif block_type in ("thinking", "redacted_thinking"):
                reasoning = True
        text = "".join(parts)
    if not isinstance(text, str):
        raise ResponseError("invalid_schema", {"stage": api, "field": "text"})
    result = _result(api, kind, obj, text, tools, reasoning, first)
    if kind == "tool":
        result["tool_calls"] = raw_calls
    code = _response_code(kind, text, tools, reasoning, result.get("evidence"))
    if code:
        result["response_code"] = code
    return result


def _events(lines):
    """Decode SSE records, including comments and multi-line data."""
    data = []
    for line in lines:
        line = line.rstrip(b"\r\n")
        if line.startswith(b"data:"):
            data.append(line[5:].removeprefix(b" "))
        elif line == b"" and data:
            payload = b"\n".join(data)
            data.clear()
            yield None if payload == b"[DONE]" else _decode(payload)
    if data:
        raise ResponseError("parse_error", {"stage": "sse", "detail": "incomplete_record"})


MAX_STREAM_TIMESTAMPS = 4096


def _stream(api, lines):
    text = []
    first = None
    chunk_times = []
    truncated = False
    response = {}
    ended = False
    finished = False
    active_blocks = set()
    message_started = False
    reasoning_seen = False
    reasoning_chunks = 0
    terminal_code = None
    for event in _events(lines):
        if ended:
            raise ResponseError("invalid_schema", {"stage": "stream", "detail": "event_after_end"})
        if event is None:
            if api != "chat":
                raise ResponseError("invalid_schema", {"stage": "stream", "detail": "unexpected_sentinel"})
            ended = True
            continue
        if not isinstance(event, dict):
            raise ResponseError("invalid_schema", {"stage": "stream", "field": "event"})
        event_type = event.get("type")
        if event_type == "response.incomplete":
            detail = {}
            incomplete = event.get("response")
            incomplete = incomplete.get("incomplete_details") if isinstance(incomplete, dict) else None
            reason = incomplete.get("reason") if isinstance(incomplete, dict) else None
            if reason == "max_output_tokens":
                raise ResponseError("length_limit", {"reason": "max_output_tokens"})
            if isinstance(reason, str) and reason in ("content_filter", "max_tokens"):
                detail["reason"] = reason
            raise ResponseError("incomplete_response", detail)
        if event.get("error") or event_type in ("error", "response.failed"):
            detail = {"event": _safe_enum(event_type, ("error", "response.failed"))}
            raise ResponseError("stream_error", detail)
        delta = ""
        if api == "chat":
            if event.get("model"):
                response["model"] = event["model"]
            if event.get("usage") is not None:
                response["usage"] = event["usage"]
            choices = event.get("choices")
            if not isinstance(choices, list):
                raise ResponseError("invalid_schema", {"stage": "stream", "field": "choices"})
            for choice in choices:
                if not isinstance(choice, dict) or choice.get("index", 0) != 0:
                    raise ResponseError("invalid_schema", {"stage": "stream", "field": "choice_index"})
                delta_value = choice.get("delta", {})
                if not isinstance(delta_value, dict):
                    raise ResponseError("invalid_schema", {"stage": "stream", "field": "delta"})
                delta = delta_value.get("content") or ""
                reasoning_delta = (delta_value.get("reasoning_content")
                                   or delta_value.get("reasoning") or "")
                if isinstance(reasoning_delta, str) and reasoning_delta:
                    reasoning_seen = True
                    reasoning_chunks += 1
                reason = choice.get("finish_reason")
                if reason is not None:
                    if reason != "stop":
                        if reason == "length":
                            raise ResponseError("length_limit", {"finish_reason": "length"})
                        raise ResponseError("incomplete_response",
                                            {"finish_reason": _safe_enum(reason, _SAFE_FINISH)})
                    finished = True
        elif api == "responses":
            if event_type == "response.output_text.delta":
                delta = event.get("delta")
            elif event_type in ("response.reasoning_text.delta",
                                "response.reasoning_summary_text.delta"):
                reasoning_seen = True
                reasoning_chunks += 1
            elif event_type == "response.completed":
                response = event.get("response")
                result = _response(api, "stream", response)
                terminal_code = result.get("response_code")
                if result.get("text") != "".join(text):
                    raise ResponseError("invalid_schema",
                                        {"stage": "stream", "detail": "text_mismatch"})
                if terminal_code == "reasoning_only" and reasoning_chunks == 0:
                    reasoning_seen = True
                    reasoning_chunks = 1
                ended = finished = True
        else:
            if event_type == "message_start":
                if message_started:
                    raise ResponseError("invalid_schema", {"stage": "stream",
                                                           "detail": "repeated_message_start"})
                message_started = True
                response = event.get("message")
                if not isinstance(response, dict):
                    raise ResponseError("invalid_schema", {"stage": "stream", "field": "message"})
            elif event_type == "content_block_start":
                index = event.get("index")
                block = event.get("content_block")
                if (not message_started or finished or not isinstance(block, dict)
                        or index in active_blocks):
                    raise ResponseError("invalid_schema", {"stage": "stream",
                                                           "field": "content_block_start"})
                active_blocks.add(index)
                if block.get("type") == "text":
                    delta = block.get("text") or ""
                elif block.get("type") in ("thinking", "redacted_thinking"):
                    reasoning_seen = True
            elif event_type == "content_block_delta":
                if event.get("index") not in active_blocks:
                    raise ResponseError("invalid_schema", {"stage": "stream",
                                                           "field": "content_block_delta"})
                delta_block = event.get("delta")
                if not isinstance(delta_block, dict):
                    raise ResponseError("invalid_schema", {"stage": "stream", "field": "delta"})
                if delta_block.get("type") == "text_delta":
                    delta = delta_block.get("text")
                elif delta_block.get("type") in ("thinking_delta", "signature_delta"):
                    if delta_block.get("type") == "thinking_delta":
                        reasoning_seen = True
                        reasoning_chunks += 1
            elif event_type == "content_block_stop":
                index = event.get("index")
                if index not in active_blocks:
                    raise ResponseError("invalid_schema", {"stage": "stream",
                                                           "field": "content_block_stop"})
                active_blocks.remove(index)
            elif event_type == "message_delta":
                if not message_started or active_blocks:
                    raise ResponseError("invalid_schema", {"stage": "stream",
                                                           "field": "message_delta"})
                if not isinstance(event.get("usage") or {}, dict):
                    raise ResponseError("invalid_schema", {"stage": "stream", "field": "usage"})
                response.setdefault("usage", {}).update(event.get("usage") or {})
                delta_block = event.get("delta")
                reason = delta_block.get("stop_reason") if isinstance(delta_block, dict) else None
                if reason is not None:
                    if reason not in ("end_turn", "stop_sequence"):
                        if reason == "max_tokens":
                            raise ResponseError("length_limit", {"stop_reason": "max_tokens"})
                        raise ResponseError("incomplete_response",
                                            {"stop_reason": _safe_enum(reason, _SAFE_FINISH)})
                    finished = True
            elif event_type == "message_stop":
                ended = True
        if delta:
            if not isinstance(delta, str):
                raise ResponseError("invalid_schema", {"stage": "stream", "field": "delta_text"})
            now = time.perf_counter()
            if first is None:
                first = now
            if len(chunk_times) < MAX_STREAM_TIMESTAMPS:
                chunk_times.append(now)
            else:
                truncated = True
            text.append(delta)
    if not (ended and finished):
        raise ResponseError("stream_incomplete", {"stage": "stream"})
    result = _result(api, "stream", response, "".join(text), first=first)
    if reasoning_chunks > MAX_STREAM_TIMESTAMPS:
        reasoning_chunks = MAX_STREAM_TIMESTAMPS
    result["stream_timing"] = {
        "version": 1,
        "chunks_ms": [round((stamp - first) * 1000, 3) for stamp in chunk_times]
        if first is not None else [],
        "text_chars": len(result["text"]),
        "truncated": truncated,
        "reasoning_chunks": reasoning_chunks,
    }
    if not result["text"].strip():
        code = terminal_code or _response_code(
            "stream", result["text"], (), reasoning_seen, result["evidence"])
        if code:
            result["response_code"] = code
    return result


def parse(api, kind, lines):
    if api not in APIS or kind not in KINDS:
        raise ValueError("Invalid protocol or probe kind")
    try:
        if kind == "stream":
            return _stream(api, lines)
        return _response(api, kind, _decode(b"".join(lines)))
    except ResponseError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, UnicodeError,
            OverflowError, RecursionError):
        # Remote payload fields can contain echoed secrets. Never propagate their content.
        raise ResponseError("invalid_schema", {"stage": kind}) from None
