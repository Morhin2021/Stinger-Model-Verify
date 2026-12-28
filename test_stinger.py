import asyncio
import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest.mock import patch, MagicMock

import stinger as s
import probes
from test_wire import chat, events


class LocalTests(unittest.TestCase):
    def test_release_cli_information_without_profile(self):
        for flag, expected in (("--version", "Stinger Model Verify 1.0.0"),
                               ("--help", "--mode {quick,deep,forensic,offline}")):
            with self.subTest(flag=flag), patch('sys.argv', ['stinger', flag]), \
                    patch.object(s, 'read') as read, patch.object(s, 'request') as request, \
                    contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as stop:
                s.main()
            self.assertEqual(stop.exception.code, 0)
            self.assertIn(expected, output.getvalue())
            read.assert_not_called()
            request.assert_not_called()

    def setUp(self):
        self.c = json.loads(s.read("example.json"))
        self.c.update(input_usd_m="0.1", output_usd_m="1", rpm=600)
        self.jobs = s.plan(self.c, "quick")

    def test_endpoint(self):
        for url in ["https://a@b", "http://host", "https://a?q=x", "https://a\\@b", "https://a/#z"]:
            with self.assertRaises(ValueError):
                s.validate(dict(self.c, base=url))

    def test_envelope_alias_normalization_conformance(self):
        no_alias = [
            ("claude-opus-4-6", "anthropic/claude-opus-4.6"),
            ("claude-haiku-4-5", "claude-haiku-4-5-20251001"),
            ("gpt-4o", "gpt-4o[free]"),
            ("claude-sonnet-4-6", "anthropic/claude-sonnet-4.6:free"),
            ("claude-opus-4.6", "ANTHROPIC/CLAUDE-OPUS-4.6"),
            ("openai/gpt-4o", "gpt-4o"),
        ]
        true_alias = [
            ("claude-opus-4.6", "claude-sonnet-4.6"),
            ("claude-opus-4.6", "claude-opus-4.5"),
            ("claude-opus-4-6-20251001", "claude-opus-4-6-20241022"),
            ("gpt-6.1-sol", "gpt-6.1-terra"),
            ("gpt-4o", "gpt-4.1"),
            ("openpangu-2.0-pro", "openpangu-2.0-flash"),
        ]
        old_false = sum(bool(raw and raw != requested) for requested, raw in no_alias)
        new_false = sum(not probes.same_model_identity(requested, raw)
                        for requested, raw in no_alias)
        self.assertEqual(old_false, 6)
        self.assertEqual(new_false, 0)
        self.assertLessEqual(new_false, old_false * .5)
        self.assertEqual(sum(not probes.same_model_identity(requested, raw)
                             for requested, raw in true_alias), len(true_alias))
        self.assertFalse(probes.same_model_identity("gpt-4o", None))
        self.assertFalse(probes.same_model_identity("", "gpt-4o"))
        self.assertFalse(probes.same_model_identity("gpt-4o", "   "))

    def test_request_alias_uses_normalized_identity(self):
        class Reply:
            def __init__(self, data):
                self.data = io.BytesIO(data)
                self.status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def readline(self, limit=-1):
                return self.data.readline(limit)

        def row_for(returned_model, requested_model="claude-opus-4-6"):
            config = dict(self.c, model=requested_model)
            jobs = s.plan(config, "quick")
            reply = chat("0")
            reply["model"] = returned_model
            with patch("http.client.HTTPSConnection") as client:
                client.return_value.getresponse.return_value = Reply(json.dumps(reply).encode())
                return s.request(config, jobs[0], "secret")

        self.assertEqual(row_for("claude-opus-4-6")["alias"], False)
        self.assertEqual(row_for("anthropic/claude-opus-4.6[free]")["alias"], False)
        self.assertEqual(row_for("claude-opus-4-6-20251001")["alias"], False)
        self.assertEqual(row_for("claude-sonnet-4.6")["alias"], True)
        self.assertEqual(row_for("claude-opus-4-6-20241022", "claude-opus-4-6-20251001")["alias"], True)

    def test_local_http_endpoints(self):
        allowed = [
            "http://localhost", "http://localhost:1234", "http://localhost/v1",
            "http://LOCALHOST:1234/v1", "http://127.0.0.1:1234/v1",
            "http://127.10.20.30/v1", "http://10.0.0.1/v1", "http://10.255.255.255/v1",
            "http://172.16.0.1/v1", "http://172.31.255.254:8080/v1",
            "http://192.168.0.1/v1", "http://192.168.1.10:1234/v1",
            "http://192.168.1.10:1234/v1/",
        ]
        for url in allowed:
            self.assertEqual(s.validate(dict(self.c, base=url)).scheme, "http", url)
        self.assertEqual(s.validate(dict(self.c, base="https://api.example.com/v1")).scheme, "https")

    def test_forbidden_http_endpoints(self):
        forbidden = [
            "http://example.com/v1", "http://api.openai.com/v1",
            "http://localhost.example.com/v1", "http://my-router.local/v1",
            "http://8.8.8.8/v1", "http://11.0.0.1/v1", "http://0.0.0.0/v1",
            "http://172.15.255.255/v1", "http://172.32.0.1/v1",
            "http://192.169.0.1/v1", "http://169.254.1.1/v1", "http://100.64.0.1/v1",
            "http://[::1]/v1", "http://192.168.001.001/v1",
            "http://user:pass@192.168.1.10:1234/v1",
            "http://192.168.1.10:1234/v1?x=1",
            "http://192.168.1.10:1234/v1#x",
            "http://192.168.1.10:1234/v1/../secret",
            "http://192.168.1.10:0/v1", "http://192.168.1.10:99999/v1",
            "http://192.168.1.10:1234/v1\\@evil", "HTTP://192.168.1.10/v1",
            "ftp://192.168.1.10/v1",
        ]
        for url in forbidden:
            with self.assertRaises(ValueError, msg=url):
                s.validate(dict(self.c, base=url))

    def test_url_error_message_does_not_leak_secrets(self):
        for base in ("http://example.com/secret-token",
                     "http://user:secret@192.168.1.10/v1",
                     "http://192.168.1.10:1234/v1?token=secret"):
            with self.assertRaises(s.InvalidBaseUrl) as caught:
                s.validate(dict(self.c, base=base))
            message = str(caught.exception)
            self.assertIn("https://", message)
            self.assertIn("http://", message)
            self.assertNotIn("secret", message)
            self.assertNotIn(base, message)

    def test_local_http_transport_and_no_credentials(self):
        local = dict(self.c, base="http://192.168.1.10:1234/v1",
                     apis=["chat", "anthropic"], input_usd_m="0", output_usd_m="0")
        jobs = s.plan(local, "quick")
        with patch("http.client.HTTPConnection") as http_client, \
                patch("http.client.HTTPSConnection") as https_client:
            http_client.return_value.getresponse.return_value.__enter__.return_value.status = 400
            for api in ("chat", "anthropic"):
                job = next(item for item in jobs if item[0] == api)
                row = s.request(local, job, "cloud-secret")
                self.assertEqual(row["status"], "HTTP 400")
            https_client.assert_not_called()
            self.assertEqual(http_client.call_count, 2)
            for call in http_client.call_args_list:
                self.assertEqual(call.args, ("192.168.1.10", 1234))
                self.assertEqual(call.kwargs, {"timeout": local["timeout"]})
            for call in http_client.return_value.request.call_args_list:
                headers = call.args[3]
                self.assertNotIn("Authorization", headers)
                self.assertNotIn("x-api-key", headers)
                self.assertNotIn("cloud-secret", json.dumps(headers))

    def test_https_transport_keeps_auth(self):
        with patch("http.client.HTTPConnection") as http_client, \
                patch("http.client.HTTPSConnection") as https_client:
            https_client.return_value.getresponse.return_value.__enter__.return_value.status = 307
            row = s.request(self.c, self.jobs[0], "secret")
            self.assertEqual(row["status"], "HTTP 307")
            http_client.assert_not_called()
            https_client.assert_called_once()
            headers = https_client.return_value.request.call_args.args[3]
            self.assertEqual(headers["Authorization"], "Bearer secret")

    def test_local_qwen_zero_tariffs(self):
        config = {
            "provider": "LM Studio",
            "base": "http://192.168.1.10:1234/v1",
            "model": "qwen4-35b-a3b-uncensored-heretic-v3",
            "apis": ["chat"],
            "input_usd_m": "0", "output_usd_m": "0", "budget_usd": "0.05",
            "timeout": 120, "rpm": 12, "repeats": 5, "context_words": [1024, 4096],
        }
        endpoint = s.validate(config)
        self.assertEqual((endpoint.scheme, endpoint.hostname, endpoint.port),
                         ("http", "192.168.1.10", 1234))
        jobs = s.plan(config, "quick")
        estimate = sum((s.charge(config, job[6], job[7]) for job in jobs), s.money("0"))
        self.assertEqual(estimate, s.money("0"))
        self.assertLessEqual(estimate, s.money(config["budget_usd"]))

    def test_local_http_cli_does_not_read_or_send_env_key(self):
        local = dict(self.c, base="http://192.168.1.10:1234/v1",
                     input_usd_m="0", output_usd_m="0", budget_usd="0.05")
        calls = []

        class FakeEnv(dict):
            def get(self, name, default=None):
                calls.append(name)
                return super().get(name, default)

        captured = {}

        async def fake_run(c, jobs, key, *args, **kwargs):
            captured["key"] = key
            return {"ok": True}

        with tempfile.TemporaryDirectory() as temp, contextlib.chdir(temp), \
                patch("stinger.run", fake_run), patch("stinger.export"), \
                patch.object(os, "environ", FakeEnv(STINGER_API_KEY="secretkey")), \
                patch("sys.argv", ["stinger", "config", "--execute"]), \
                patch("builtins.input",
                      side_effect=lambda x: x.split("введите ")[1].split(" >")[0]), \
                contextlib.redirect_stdout(io.StringIO()) as log:
            Path("config").write_text(json.dumps(local))
            s.main()
        self.assertNotIn("STINGER_API_KEY", calls)
        self.assertIsNone(captured["key"])
        self.assertNotIn("secretkey", log.getvalue())

    def test_local_http_cli_end_to_end_without_key(self):
        local = dict(self.c, base="http://192.168.1.10:1234/v1",
                     input_usd_m="0", output_usd_m="0", budget_usd="0.05")
        with patch("http.client.HTTPConnection") as http_client, \
                patch("http.client.HTTPSConnection") as https_client:
            def answer(method, path, raw, headers):
                self.assertNotIn("Authorization", headers)
                self.assertNotIn("x-api-key", headers)
                self.assertNotIn("secretkey", json.dumps(headers))
                body = json.loads(raw)
                reply = chat("391")
                data = json.dumps(reply).encode()
                if body["stream"]:
                    data = b"".join(events({
                        "choices": [{"delta": {"content": "391"}, "finish_reason": "stop"}],
                        "usage": reply["usage"]}, None))
                response = io.BytesIO(data)
                response.status = 200
                http_client.return_value.getresponse.return_value = response
            http_client.return_value.request.side_effect = answer
            with tempfile.TemporaryDirectory() as temp, contextlib.chdir(temp), \
                    patch.dict(os.environ, {"STINGER_API_KEY": "secretkey"}), \
                    patch("sys.argv", ["stinger", "config", "--execute"]), \
                    patch("builtins.input",
                          side_effect=lambda x: x.split("введите ")[1].split(" >")[0]), \
                    contextlib.redirect_stdout(io.StringIO()) as log:
                Path("config").write_text(json.dumps(local))
                s.main()
                file = next(Path("reports").glob("*/report.json"))
                doc = json.loads(s.read(file))
                page = s.read(file.with_suffix(".html"))
            https_client.assert_not_called()
            self.assertEqual(http_client.call_count, 4)
            self.assertEqual(doc["endpoint"], "192.168.1.10:1234")
            self.assertEqual(doc["results"]["chat"]["success"], 4)
            self.assertEqual(s.money(doc["usage_usd"]), 0)
            self.assertEqual(s.money(doc["estimate_usd"]), 0)
            self.assertNotIn("secretkey", log.getvalue() + page)

    def test_https_still_requires_api_key(self):
        config = dict(self.c, input_usd_m="0", output_usd_m="0", budget_usd="0.05")
        captured = []

        async def fake_run(*args, **kwargs):
            captured.append(True)

        with tempfile.TemporaryDirectory() as temp, contextlib.chdir(temp), \
                patch("stinger.run", fake_run), patch("stinger.export"), \
                patch.dict(os.environ, {"STINGER_API_KEY": ""}), \
                patch("sys.argv", ["stinger", "config", "--execute"]), \
                patch("builtins.input",
                      side_effect=lambda x: x.split("введите ")[1].split(" >")[0]), \
                contextlib.redirect_stdout(io.StringIO()):
            Path("config").write_text(json.dumps(config))
            with self.assertRaises(ValueError):
                s.main()
        self.assertEqual(captured, [])

    def test_panels(self):
        self.assertEqual(len(self.jobs), 4)
        self.assertEqual(len(s.plan(dict(self.c, apis=list(s.wire.APIS)), "deep")), 75)

    def test_guard(self):
        with patch("stinger.request") as request, patch("builtins.input", return_value="no"), \
                patch("sys.argv", ["stinger", "config", "--execute"]), \
                contextlib.redirect_stdout(io.StringIO()) as log, patch.dict(os.environ, STINGER_API_KEY="secretkey"):
            for change in ({"budget_usd": "0"}, {"input_usd_m": None}, {}):
                with patch("stinger.read", return_value=json.dumps(dict(self.c, **change))):
                    with self.assertRaises(SystemExit):
                        s.main()
            with patch("stinger.read", return_value=json.dumps(dict(self.c, base="https://a/secretkey"))):
                with self.assertRaises(ValueError):
                    s.main()
            request.assert_not_called()
            self.assertNotIn("secretkey", log.getvalue())

    @patch("http.client.HTTPSConnection")
    def test_no_redirect(self, client):
        client.return_value.getresponse.return_value.__enter__.return_value.status = 307
        self.assertEqual(s.request(self.c, self.jobs[0], "xyz")["status"], "HTTP 307")
        client.return_value.request.assert_called_once()

    @patch("http.client.HTTPSConnection")
    def test_local_cli(self, client):
        def answer(method, path, raw, headers):
            self.assertEqual(headers["Authorization"], "Bearer secretkey")
            body = json.loads(raw)
            reply = chat("secretkey")
            reply["model"] = "secretkey"
            data = json.dumps(reply).encode()
            if body["stream"]:
                data = b"".join(events({"choices": [{"delta": {"content": "391"}, "finish_reason": "stop"}],
                                        "usage": reply["usage"]}, None))
            response = io.BytesIO(data)
            response.status = 200
            client.return_value.getresponse.return_value = response
        client.return_value.request.side_effect = answer
        with tempfile.TemporaryDirectory() as temp, contextlib.chdir(temp), \
                patch.dict(os.environ, STINGER_API_KEY="secretkey"), \
                patch("sys.argv", ["stinger", "config", "--execute"]), \
                patch("builtins.input", side_effect=lambda x: x.split("введите ")[1].split(" >")[0]), \
                contextlib.redirect_stdout(io.StringIO()) as log:
            Path("config").write_text(json.dumps(self.c))
            s.main()
            file = next(Path("reports").glob("*/report.json"))
            doc = json.loads(s.read(file))
            self.assertEqual(doc["results"]["chat"]["features"]["math"]["correct"], 1)
            self.assertEqual(doc["results"]["chat"]["success"], 4)
            self.assertNotIn("secretkey", log.getvalue() + s.read(file) + s.read(file.with_suffix(".html")))
            doc.update(usage_usd="1E-7", provider="<script>alert(1)</script>")
            file.write_text(json.dumps(doc))
            with patch("sys.argv", ["stinger", str(file), "--bill", "0.01"]):
                s.main()
            other, = set(Path("reports").glob("*/report.json")) - {file}
            self.assertEqual(json.loads(s.read(other))["difference_usd"], "0.0099999")
            self.assertNotIn("<script>", s.read(other.with_suffix(".html")))
            self.assertEqual(client.call_count, 4)

    def test_budget_stop(self):
        with patch("stinger.request", return_value=dict(status="ok", input=1000000, output=1,
                   ttft_s=None, tokens_s=None, latency_s=1)) as request:
            doc = asyncio.run(s.run(self.c, self.jobs, "", s.money("0.01"), [], "quick"))
            self.assertTrue(doc["stop"])
            request.assert_called_once()

    def test_limits(self):
        with self.assertRaises(ValueError):
            list(s.bounded_lines(io.BytesIO(b"x" * 1048577), float("inf")))
        with self.assertRaises(TimeoutError):
            list(s.bounded_lines(io.BytesIO(b"abc"), 0))

    def test_transport_errors_keep_safe_specific_reason(self):
        cases = [
            (ConnectionRefusedError("secret-refused-body"), "transport_error",
             "connection_refused"),
            (ConnectionResetError("secret-reset-body"), "transport_error", "connection_reset"),
            (http.client.RemoteDisconnected("secret-remote-body"), "transport_error",
             "remote_disconnected"),
            (BrokenPipeError("secret-pipe-body"), "transport_error", "broken_pipe"),
            (socket.gaierror("secret-dns-body"), "transport_error", "dns_error"),
            (http.client.IncompleteRead(b"secret-incomplete-body"), "transport_error",
             "incomplete_read"),
            (http.client.BadStatusLine("secret-status-body"), "transport_error",
             "bad_status_line"),
            (TimeoutError("secret-timeout-body"), "timeout", "timeout"),
            (ssl.SSLError("secret-tls-body"), "transport_error", "SSLError"),
            (ssl.SSLCertVerificationError(1, "secret-cert-body"),
             "transport_error", "SSLError"),
        ]
        for error, status, reason in cases:
            with self.subTest(reason=reason), patch("http.client.HTTPSConnection") as client:
                client.return_value.connect.side_effect = error
                row = s.request(self.c, self.jobs[0], "secretkey")
                self.assertEqual(row["status"], status)
                self.assertEqual(row["error_category"], status if status != "timeout" else "timeout")
                self.assertEqual(row["error_code"], status)
                self.assertEqual(row["error_reason"], reason)
                serialized = json.dumps(row, ensure_ascii=False)
                self.assertNotIn("secret", serialized)
                self.assertNotIn(self.c["base"], serialized)

    def test_invalid_response_diagnostics_are_classified_and_safe(self):
        class Reply:
            def __init__(self, data):
                self.data = io.BytesIO(data)
                self.status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def readline(self, limit=-1):
                return self.data.readline(limit)

        def response(data):
            reply = Reply(data)
            with patch("http.client.HTTPSConnection") as client:
                client.return_value.getresponse.return_value = reply
                return s.request(self.c, self.jobs[0], "secretkey")

        row = response(json.dumps(chat("", "stop")).encode())
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["response_code"], "empty_content")
        self.assertIsNone(row["tokens_s"])

        reply = chat(None, "stop")
        reply["choices"][0]["message"]["reasoning_content"] = "SECRET-REASONING"
        row = response(json.dumps(reply).encode())
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["response_code"], "reasoning_only")
        self.assertNotIn("SECRET-REASONING", json.dumps(row, ensure_ascii=False))

        row = response(json.dumps(chat("SECRET-CONTENT", "length")).encode())
        self.assertEqual(row["status"], "invalid_response")
        self.assertEqual(row["error_category"], "invalid_response")
        self.assertEqual(row["error_code"], "length_limit")
        self.assertEqual(row["error_detail"], {"finish_reason": "length"})
        self.assertNotIn("SECRET", json.dumps(row, ensure_ascii=False))

        row = response(json.dumps({"error": {"type": "server_error",
                                             "message": "SECRET-API"}}).encode())
        self.assertEqual(row["error_code"], "api_error")
        self.assertEqual(row["error_detail"], {"error_type": "server_error"})
        self.assertNotIn("SECRET", json.dumps(row, ensure_ascii=False))

        row = response(b"not json SECRET-MESSAGE")
        self.assertEqual(row["error_code"], "parse_error")
        self.assertEqual(row["error_detail"], {"stage": "json"})
        self.assertNotIn("SECRET", json.dumps(row, ensure_ascii=False))

    def test_stream_throughput_comes_from_guard_check_and_is_never_fake(self):
        job = next(item for item in self.jobs if item[2] == "stream")
        data = b"".join(events(
            {"model": "m", "choices": [{"delta": {"reasoning_content": "SECRET-THOUGHT"},
                                        "finish_reason": None}]},
            {"model": "m", "choices": [{"delta": {"content": "391"},
                                        "finish_reason": "stop"}],
             "usage": {"prompt_tokens": 7, "completion_tokens": 3}},
            None))
        response = io.BytesIO(data)
        response.status = 200
        clock = [100.0]

        def tick():
            clock[0] += 0.01
            return clock[0]

        with patch("http.client.HTTPSConnection") as client, \
                patch("time.perf_counter", side_effect=tick):
            client.return_value.getresponse.return_value = response
            row = s.request(self.c, job, "secretkey")
        self.assertEqual(row["status"], "ok")
        self.assertIsNone(row["tokens_s"])
        telemetry = row["stream_telemetry"]
        self.assertEqual(telemetry["reasoning_chunks"], 1)
        self.assertEqual(telemetry["chunks_ms"], [0.0])
        throughput = row["throughput"]
        self.assertIsNone(throughput["visible_generation_tokens_per_sec"])
        self.assertIsNotNone(throughput["end_to_end_visible_tokens_per_sec"])
        self.assertIsNotNone(throughput["reported_api_tokens_per_sec"])
        self.assertIsNone(throughput["stream_span_ms"])
        self.assertNotIn("SECRET-THOUGHT", json.dumps(row, ensure_ascii=False))
        summary = probes.summarize([dict(row, probe="math")], "chat", "m", [])
        self.assertNotIn("tokens_s", summary["metrics"]["math"])

    def test_transport_error_stops_checkpoint_and_keeps_partial_report(self):
        calls = []

        def fake(cfg, job, key):
            calls.append(job[1])
            if len(calls) == 1:
                return dict(status="ok", evidence=True, digit="3", correct=None,
                            model_tag=None, input=10, output=2, latency_s=0.1,
                            ttft_s=None, tokens_s=None)
            return dict(status="transport_error", error_category="transport_error",
                        error_code="transport_error", error_reason="connection_refused")

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "progress.json"
            with patch("stinger.request", side_effect=fake):
                doc = asyncio.run(s.run(self.c, self.jobs, "", s.money("10"), [],
                                        "quick", checkpoint=path))
            state = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(calls, ["choice0", "choice1"])
        self.assertEqual(doc["stop"], "transport_error")
        self.assertEqual(doc["planned"], 4)
        self.assertEqual(len(doc["results"]["chat"]["rows"]), 2)
        self.assertEqual(doc["results"]["chat"]["rows"][1]["status"], "transport_error")
        self.assertEqual(doc["results"]["chat"]["rows"][1]["error_reason"], "connection_refused")
        self.assertEqual(len(state["entries"]), 2)
        self.assertEqual(state["entries"][0]["row"]["status"], "ok")
        self.assertEqual(state["entries"][1]["row"]["error_reason"], "connection_refused")
        page = s.report.render(doc)
        self.assertIn("connection_refused — соединение отклонено", page)
        self.assertIn("осталось 2", page)

    def test_fingerprints(self):
        rows = [dict(probe=f"choice{i}", digit="3", input=i+2, status="ok", latency_s=i+1,
                     ttft_s=None, tokens_s=None, model_tag="a") for i in range(3)] * 5
        def ref(name, digit):
            fp = probes.fingerprint([dict(r, digit=digit) for r in rows])
            return dict(version=1, model=name, provider="fixture", family="test",
                        results={"chat": {"fingerprint": fp}})
        refs = [ref("a", "1"), ref("b", "3")]
        for doc in refs:
            probes.check_reference(doc)
        result = probes.summarize(rows, "chat", "a", refs)
        self.assertEqual(result["candidate"], "b")
        self.assertTrue(result["issues"])
        self.assertEqual(result["metrics"]["choice0"]["latency_s"]["stddev"], 0)
        for group in (rows[:3], rows + [dict(rows[0], model_tag="z")]):
            self.assertEqual(probes.summarize(group, "chat", "a", refs)["candidate"], probes.UNKNOWN)
        refs[0]["results"]["chat"]["fingerprint"]["hist"][0]["1"] = 0
        with self.assertRaises(ValueError):
            probes.check_reference(refs[0])
