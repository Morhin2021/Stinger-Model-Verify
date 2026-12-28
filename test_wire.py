import json
import unittest

from wire import APIS, GENERIC_ERROR, KINDS, ResponseError, build, parse


def json_lines(value):
    return [json.dumps(value).encode("utf-8")]


def events(*values):
    for value in values:
        payload = b"[DONE]" if value is None else json.dumps(value).encode("utf-8")
        yield b"data: " + payload + b"\n"
        yield b"\n"


def chat(text="lime", finish="stop"):
    return {"model": "m", "choices": [{"message": {"content": text}, "finish_reason": finish}],
            "usage": {"prompt_tokens": 7, "completion_tokens": 3}}


def responses(text="lime", status="completed"):
    return {"model": "m", "status": status,
            "output": [{"type": "message", "content": [{"type": "output_text", "text": text}]}],
            "usage": {"input_tokens": 7, "output_tokens": 3}}


def anthropic(text="lime", stop="end_turn"):
    return {"model": "m", "stop_reason": stop, "content": [{"type": "text", "text": text}],
            "usage": {"input_tokens": 7, "output_tokens": 3}}


class WireTests(unittest.TestCase):
    def test_build(self):
        for api in APIS:
            for kind in KINDS:
                with self.subTest(api=api, kind=kind):
                    suffix, payload = build(api, "abc", kind, "query", 64)
                    self.assertTrue(suffix.startswith("/"))
                    self.assertEqual(payload["model"], "abc")
                    self.assertEqual(payload["stream"], kind == "stream")
                    self.assertIn(64, payload.values())
        self.assertFalse(build("responses", "abc", "plain", "query", 64)[1]["store"])

    def test_plain_usage(self):
        for api, make in zip(APIS, (chat, responses, anthropic)):
            self.assertEqual(parse(api, "plain", json_lines(make())),
                             {"text": "lime", "input": 7, "output": 3, "first": None,
                              "model": "m", "evidence": True})

    def test_structured(self):
        for api, make in zip(APIS, (chat, responses, anthropic)):
            for text in ('{"value":"lime"}', '{"value":"lime","extra":0}',
                         '{"value":"x","value":"lime"}', '{"value":"LIME"}'):
                actual = parse(api, "structured", json_lines(make(text)))
                self.assertEqual(actual["evidence"], text == '{"value":"lime"}')

    def test_tool_calls(self):
        a = chat(None, "tool_calls")
        a["choices"][0]["message"]["tool_calls"] = [
            {"type": "function", "function": {"name": "echo", "arguments": '{"value":"lime"}'}}
        ]
        b = responses()
        b["output"] = [{"type": "function_call", "name": "echo", "arguments": '{"value":"lime"}'}]
        c = anthropic(stop="tool_use")
        c["content"] = [{"type": "tool_use", "name": "echo", "input": {"value": "lime"}}]
        for api, response, make in zip(APIS, (a, b, c), (chat, responses, anthropic)):
            self.assertTrue(parse(api, "tool", json_lines(response))["evidence"])
            self.assertFalse(parse(api, "tool", json_lines(make('{"value":"lime"}')))["evidence"])

    def test_reasoning(self):
        a, b, c = chat(), responses(), anthropic()
        a["usage"]["completion_tokens_details"] = {"reasoning_tokens": 2}
        b["output"].insert(0, {"type": "reasoning"})
        c["content"].insert(0, {"type": "thinking", "thinking": "test"})
        for api, response in zip(APIS, (a, b, c)):
            self.assertTrue(parse(api, "reasoning", json_lines(response))["evidence"])
        self.assertFalse(parse("chat", "reasoning", json_lines(chat()))["evidence"])

    def test_anthropic_cached_usage(self):
        obj = anthropic()
        obj["usage"].update(cache_creation_input_tokens=11, cache_read_input_tokens=13)
        self.assertEqual(parse("anthropic", "plain", json_lines(obj))["input"], 31)

    def test_reject_incomplete_and_error(self):
        for api, response in zip(APIS, (chat(finish="length"), responses(status="incomplete"),
                                        anthropic(stop="max_tokens"))):
            with self.assertRaises(ValueError):
                parse(api, "plain", json_lines(response))
            with self.assertRaisesRegex(ValueError, "Malformed or incomplete API response"):
                parse(api, "plain", json_lines({"error": "potential secret"}))

    def test_chat_stream(self):
        a = {"model": "m", "choices": [{"delta": {"content": "li"}, "finish_reason": None}]}
        b = {"choices": [{"delta": {"content": "me"}, "finish_reason": "stop"}]}
        c = {"choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 3}}
        actual = parse("chat", "stream", events(a, b, c, None))
        self.assertEqual(actual["text"], "lime")
        self.assertEqual(actual["input"], 7)
        self.assertTrue(actual["evidence"])
        self.assertIsNotNone(actual["first"])
        with self.assertRaises(ValueError):
            parse("chat", "stream", events(a, b, c))

    def test_responses_stream(self):
        a = {"type": "response.output_text.delta", "delta": "lime"}
        b = {"type": "response.completed", "response": responses()}
        actual = parse("responses", "stream", events(a, b))
        self.assertEqual(actual["text"], "lime")
        self.assertIsNotNone(actual["first"])
        with self.assertRaises(ValueError):
            parse("responses", "stream", events(a))
        b["response"] = responses("unseen")
        with self.assertRaises(ValueError):
            parse("responses", "stream", events(a, b))

    def test_anthropic_stream(self):
        a = {"type": "message_start", "message": {"model": "m", "usage": {"input_tokens": 7}}}
        start = {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}
        b = {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "lime"}}
        stop = {"type": "content_block_stop", "index": 0}
        c = {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
             "usage": {"output_tokens": 3}}
        d = {"type": "message_stop"}
        actual = parse("anthropic", "stream", events(a, start, b, stop, c, d))
        self.assertEqual(actual["text"], "lime")
        self.assertEqual(actual["output"], 3)
        self.assertIsNotNone(actual["first"])
        with self.assertRaises(ValueError):
            parse("anthropic", "stream", events(a, start, b, stop, c))
        with self.assertRaises(ValueError):
            parse("anthropic", "stream", events(a, start, b, c, d))

    def assert_response_error(self, api, kind, lines, code, detail=None):
        with self.assertRaises(ResponseError) as caught:
            parse(api, kind, lines)
        error = caught.exception
        self.assertEqual(error.code, code)
        self.assertEqual(str(error), GENERIC_ERROR)
        self.assertEqual(error.args, (GENERIC_ERROR,))
        if detail is not None:
            for key, value in detail.items():
                self.assertEqual(error.detail.get(key), value)
        return error

    def test_invalid_response_reasons_are_classified_and_safe(self):
        secret = "SECRET-TOKEN-9f3a"
        error = self.assert_response_error(
            "chat", "plain", json_lines({"error": {"type": "rate_limit_error",
                                                   "message": secret}}),
            "api_error", {"error_type": "rate_limit_error"})
        self.assertNotIn(secret, repr(error.detail))
        error = self.assert_response_error(
            "chat", "plain", json_lines({"error": secret}), "api_error",
            {"error_type": "other"})
        self.assertNotIn(secret, repr(error.detail))

        self.assert_response_error("chat", "plain", json_lines(chat(finish="length")),
                                   "length_limit", {"finish_reason": "length"})
        self.assert_response_error(
            "responses", "plain",
            json_lines({"status": "incomplete",
                        "incomplete_details": {"reason": "max_output_tokens"}}),
            "length_limit", {"reason": "max_output_tokens"})
        self.assert_response_error(
            "responses", "plain",
            json_lines({"status": "incomplete",
                        "incomplete_details": {"reason": "content_filter"}}),
            "incomplete_response", {"reason": "content_filter"})
        self.assert_response_error("responses", "plain", json_lines(responses(status="incomplete")),
                                   "incomplete_response", {"status": "incomplete"})
        self.assert_response_error("anthropic", "plain", json_lines(anthropic(stop="max_tokens")),
                                   "length_limit", {"stop_reason": "max_tokens"})
        self.assert_response_error("anthropic", "plain", json_lines(anthropic(stop="refusal")),
                                   "incomplete_response", {"stop_reason": "refusal"})

        self.assert_response_error("chat", "plain", json_lines([]), "invalid_schema",
                                   {"stage": "response", "field": "root"})
        self.assert_response_error("chat", "plain", json_lines({"choices": []}),
                                   "invalid_schema", {"stage": "chat", "field": "choices"})
        self.assert_response_error("anthropic", "plain", json_lines({"stop_reason": "end_turn"}),
                                   "invalid_schema", {"stage": "anthropic", "field": "content"})

        self.assert_response_error("chat", "plain", [b'{"secret": ' + secret.encode()],
                                   "parse_error", {"stage": "json"})
        self.assert_response_error("chat", "plain", [b'{"a": 1, "a": 2}'], "parse_error",
                                   {"stage": "json", "detail": "duplicate_field"})
        self.assert_response_error("chat", "stream", [b'data: {"secret": 1}\n'], "parse_error",
                                   {"stage": "sse", "detail": "incomplete_record"})

    def test_valid_schema_without_visible_text_gets_response_code(self):
        a = chat("", "stop")
        a["choices"][0]["message"]["content"] = "   "
        self.assertEqual(parse("chat", "plain", json_lines(a))["response_code"], "empty_content")

        a = chat(None, "stop")
        a["choices"][0]["message"]["reasoning_content"] = "SECRET-REASONING"
        result = parse("chat", "plain", json_lines(a))
        self.assertEqual(result["response_code"], "reasoning_only")
        self.assertNotIn("SECRET-REASONING", json.dumps(result, ensure_ascii=False))

        b = responses()
        b["output"] = []
        self.assertEqual(parse("responses", "plain", json_lines(b))["response_code"], "empty_content")
        b["output"] = [{"type": "reasoning"}]
        result = parse("responses", "plain", json_lines(b))
        self.assertEqual(result["response_code"], "reasoning_only")
        self.assertFalse(result["evidence"])

        c = anthropic()
        c["content"] = []
        self.assertEqual(parse("anthropic", "plain", json_lines(c))["response_code"], "empty_content")
        c["content"] = [{"type": "thinking", "thinking": "SECRET-REASONING"}]
        result = parse("anthropic", "plain", json_lines(c))
        self.assertEqual(result["response_code"], "reasoning_only")
        self.assertNotIn("SECRET-REASONING", json.dumps(result, ensure_ascii=False))

        self.assertEqual(parse("chat", "structured", json_lines(chat("not json")))["response_code"],
                         "invalid_schema")
        self.assertNotIn("response_code", parse("chat", "reasoning", json_lines(chat())) )
        a = chat(None, "tool_calls")
        self.assertEqual(parse("chat", "tool", json_lines(a))["response_code"], "empty_content")
        a["choices"][0]["message"]["reasoning_content"] = "SECRET-REASONING"
        result = parse("chat", "tool", json_lines(a))
        self.assertEqual(result["response_code"], "reasoning_only")
        self.assertNotIn("SECRET-REASONING", json.dumps(result, ensure_ascii=False))

    def test_stream_reasoning_length_and_errors(self):
        secret = "SECRET-THOUGHT-1"
        reasoning = {"model": "m", "choices": [
            {"delta": {"reasoning_content": secret}, "finish_reason": None}]}
        finish = {"choices": [{"delta": {}, "finish_reason": "stop"}],
                  "usage": {"prompt_tokens": 7, "completion_tokens": 3}}
        result = parse("chat", "stream", events(reasoning, finish, None))
        self.assertEqual(result["text"], "")
        self.assertEqual(result["response_code"], "reasoning_only")
        self.assertEqual(result["stream_timing"]["reasoning_chunks"], 1)
        self.assertNotIn(secret, json.dumps(result, ensure_ascii=False))

        empty = parse("chat", "stream", events(finish, None))
        self.assertEqual(empty["response_code"], "empty_content")
        self.assertEqual(empty["stream_timing"]["reasoning_chunks"], 0)

        self.assert_response_error(
            "chat", "stream",
            events({"choices": [{"delta": {"content": "li"}, "finish_reason": "length"}]}),
            "length_limit", {"finish_reason": "length"})
        self.assert_response_error("chat", "stream",
                                   events({"choices": [{"delta": {"content": "li"}}]}),
                                   "stream_incomplete", {"stage": "stream"})
        self.assert_response_error("chat", "stream",
                                   events(finish, None,
                                          {"choices": [{"delta": {"content": "x"}}]}),
                                   "invalid_schema", {"stage": "stream", "detail": "event_after_end"})
        self.assert_response_error(
            "chat", "stream",
            events({"choices": [{"delta": None}]}), "invalid_schema",
            {"stage": "stream", "field": "delta"})

        error = self.assert_response_error(
            "responses", "stream",
            events({"type": "error", "error": {"message": secret}}), "stream_error",
            {"event": "error"})
        self.assertNotIn(secret, repr(error.detail))
        self.assert_response_error(
            "responses", "stream",
            events({"type": "response.incomplete",
                    "response": {"incomplete_details": {"reason": "max_output_tokens"}}}),
            "length_limit", {"reason": "max_output_tokens"})
        self.assert_response_error(
            "responses", "stream",
            events({"type": "response.incomplete",
                    "response": {"incomplete_details": {"reason": "content_filter"}}}),
            "incomplete_response", {"reason": "content_filter"})

        reasoning_event = {"type": "response.reasoning_text.delta", "delta": secret}
        done = {"type": "response.completed", "response": {
            "model": "m", "status": "completed", "output": [{"type": "reasoning"}],
            "usage": {"input_tokens": 7, "output_tokens": 3}}}
        result = parse("responses", "stream", events(reasoning_event, done))
        self.assertEqual(result["text"], "")
        self.assertEqual(result["response_code"], "reasoning_only")
        self.assertEqual(result["stream_timing"]["reasoning_chunks"], 1)
        self.assertNotIn(secret, json.dumps(result, ensure_ascii=False))

        start = {"type": "message_start", "message": {"model": "m", "usage": {"input_tokens": 7}}}
        block = {"type": "content_block_start", "index": 0,
                 "content_block": {"type": "thinking", "thinking": ""}}
        thought = {"type": "content_block_delta", "index": 0,
                   "delta": {"type": "thinking_delta", "thinking": secret}}
        stop_block = {"type": "content_block_stop", "index": 0}
        done_event = {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                      "usage": {"output_tokens": 3}}
        result = parse("anthropic", "stream",
                       events(start, block, thought, stop_block, done_event,
                              {"type": "message_stop"}))
        self.assertEqual(result["text"], "")
        self.assertEqual(result["response_code"], "reasoning_only")
        self.assertEqual(result["stream_timing"]["reasoning_chunks"], 1)
        self.assertNotIn(secret, json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
