"""Stinger Model Verify: по умолчанию только план. Запросы — после --execute и подтверждения."""
import argparse
import asyncio
from datetime import datetime, timezone
from decimal import Decimal
import dubias
import dubias_backends
import engine
import guard_check_advanced
import guard_check_offline
from progress import Progress
import registry
import report
import scheduler
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

import probes
import wire

__version__ = "1.0.0"


def money(value):
    if not re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,12})?", str(value)):
        raise ValueError
    return Decimal(str(value))


class InvalidBaseUrl(ValueError):
    pass


_LOCAL_HTTP_NETWORKS = tuple(ipaddress.IPv4Network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"))
_BASE_URL_ERROR = (
    "Недопустимый base URL. Для внешних провайдеров обязателен https://; "
    "http:// разрешён только для localhost, loopback или IPv4 RFC 1918 "
    "(10/8, 172.16/12, 192.168/16). Credentials, query, fragment и '..' запрещены.")


def _local_http_host(host):
    host = host.lower()
    if host == "localhost":
        return True
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host, re.ASCII):
        return False
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    if str(ip) != host:
        return False
    return any(ip in network for network in _LOCAL_HTTP_NETWORKS)


def validate_base(base):
    if not isinstance(base, str):
        raise InvalidBaseUrl(_BASE_URL_ERROR)
    if base.startswith("https://"):
        scheme = "https"
    elif base.startswith("http://"):
        scheme = "http"
    else:
        raise InvalidBaseUrl(_BASE_URL_ERROR)
    pattern = rf"{scheme}://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[\w./~-]*)?"
    if not re.fullmatch(pattern, base, re.ASCII):
        raise InvalidBaseUrl(_BASE_URL_ERROR)
    try:
        u = urlsplit(base)
        port = u.port
    except ValueError:
        raise InvalidBaseUrl(_BASE_URL_ERROR) from None
    if (not u.hostname or port == 0 or ".." in u.path or
            u.username is not None or u.password is not None or
            u.query or u.fragment):
        raise InvalidBaseUrl(_BASE_URL_ERROR)
    if scheme == "http" and not _local_http_host(u.hostname):
        raise InvalidBaseUrl(_BASE_URL_ERROR)
    return u


def validate(c):
    u = validate_base(c["base"])
    for field in ("provider", "model", "family", "load_label"):
        if field in ("family", "load_label") and field not in c:
            continue
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/@+ -]{0,150}", c[field]):
            raise ValueError
    apis = c["apis"]
    if not isinstance(apis, list) or not apis or len(set(apis)) != len(apis) or set(apis) - set(wire.APIS):
        raise ValueError
    for key, low, high in (("rpm", 1, 600), ("timeout", 1, 600), ("repeats", 1, 100)):
        if type(c[key]) is not int or not low <= c[key] <= high:
            raise ValueError
    sizes = c["context_words"]
    if (not isinstance(sizes, list) or len(sizes) > 10 or
            any(type(n) is not int or not 1 <= n <= 200000 for n in sizes)):
        raise ValueError
    for field, maximum in (("temperature", 2), ("top_p", 1)):
        if field in c and (type(c[field]) not in (int, float) or not 0 <= c[field] <= maximum):
            raise ValueError
    if "guard_probes" in c:
        requested = c["guard_probes"]
        if (not isinstance(requested, list) or len(set(requested)) != len(requested)
                or any(not isinstance(item, str) or
                       item not in guard_check_advanced.ADVANCED_PROBES for item in requested)):
            raise ValueError
    return u


def generation(c):
    return {k: c[k] for k in ("temperature", "top_p") if k in c}


def plan(c, mode):
    jobs = []
    for api in c["apis"]:
        for name, kind, prompt, limit, answer in probes.panel(mode, c):
            suffix, body = wire.build(api, c["model"], kind, prompt, limit)
            if kind != "reasoning":
                body.update(generation(c))
            raw = json.dumps(body, ensure_ascii=False).encode()
            jobs.append((api, name, kind, suffix, raw, answer, len(raw) + 256, limit))
    advanced = guard_check_advanced.build_jobs(c)
    for api in c["apis"]:
        jobs.extend(advanced.get(api, []))
    return jobs


def charge(c, inputs, outputs):
    return (money(c["input_usd_m"]) * inputs + money(c["output_usd_m"]) * outputs) / 1000000


def bounded_lines(response, deadline):
    remaining = 2 ** 20
    while True:
        line = response.readline(remaining + 1)
        if time.perf_counter() > deadline:
            raise TimeoutError
        if not line:
            return
        remaining -= len(line)
        if remaining < 0:
            raise ValueError
        yield line


def interrupt(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


_SAFE_DETAIL_KEY = re.compile(r"[a-z][a-z0-9_]{0,31}", re.ASCII)
_SAFE_DETAIL_VALUE = re.compile(r"[A-Za-z0-9_.:-]{1,64}", re.ASCII)
_SAFE_TOKEN = re.compile(r"[A-Za-z0-9_]{1,64}", re.ASCII)


def _safe_detail(detail):
    clean = {}
    if not isinstance(detail, dict):
        return clean
    for key, value in detail.items():
        if not isinstance(key, str) or not _SAFE_DETAIL_KEY.fullmatch(key):
            continue
        if type(value) is bool or type(value) is int:
            clean[key] = value
        elif isinstance(value, str) and _SAFE_DETAIL_VALUE.fullmatch(value):
            clean[key] = value
    return clean


def _transport_reason(error):
    if isinstance(error, ConnectionRefusedError):
        return "connection_refused"
    # RemoteDisconnected наследует ConnectionResetError, поэтому проверяется раньше.
    if isinstance(error, http.client.RemoteDisconnected):
        return "remote_disconnected"
    if isinstance(error, ConnectionResetError):
        return "connection_reset"
    if isinstance(error, BrokenPipeError):
        return "broken_pipe"
    if isinstance(error, socket.gaierror):
        return "dns_error"
    if isinstance(error, http.client.IncompleteRead):
        return "incomplete_read"
    if isinstance(error, http.client.BadStatusLine):
        return "bad_status_line"
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, ssl.SSLError):
        return "SSLError"
    name = type(error).__name__
    if _SAFE_TOKEN.fullmatch(name):
        return name
    return "transport_error"


def request(c, job, key):
    api, name, kind, suffix, raw, answer, _, _ = job
    advanced = kind in guard_check_advanced.JOB_KINDS
    u = validate_base(c["base"])
    headers = {"Content-Type": "application/json"}
    if api == "anthropic":
        headers["anthropic-version"] = "2023-06-01"
        if u.scheme == "https":
            headers["x-api-key"] = key
    elif u.scheme == "https":
        headers["Authorization"] = "Bearer " + key
    connection = http.client.HTTPConnection if u.scheme == "http" else http.client.HTTPSConnection
    conn = connection(u.hostname, u.port, timeout=c["timeout"])
    start = time.perf_counter()
    timer = None
    expired = threading.Event()

    def expire(sock):
        # На Windows shutdown во время чтения может дать BrokenPipeError вместо timeout.
        expired.set()
        interrupt(sock)

    try:
        conn.connect()
        remaining = start + c["timeout"] - time.perf_counter()
        if remaining <= 0:
            raise TimeoutError
        timer = threading.Timer(remaining, expire, (conn.sock,))
        timer.start()
        conn.request("POST", u.path.rstrip("/") + suffix, raw, headers)
        with conn.getresponse() as resp:
            if resp.status != 200:
                if advanced:
                    try:
                        body = resp.read(8193)
                    except Exception:
                        body = b""
                    category = guard_check_advanced.error_category_from_body(body, kind)
                    return guard_check_advanced.error_observation(
                        kind, answer, f"HTTP {resp.status}", category)
                return dict(status=f"HTTP {resp.status}")
            lines = bounded_lines(resp, start + c["timeout"])
            if advanced:
                result = guard_check_advanced.parse_advanced(api, kind, lines)
                row = guard_check_advanced.observation(name, result, answer, start,
                                                      time.perf_counter())
            else:
                result = wire.parse(api, kind, lines)
                row = probes.observation(result, answer, start, time.perf_counter())
                if kind == "structured":
                    row["guard_details"] = guard_check_advanced.analyze_structured_text(
                        result["text"], wire.ECHO_SCHEMA)
                elif kind == "tool":
                    row["guard_details"] = guard_check_advanced.analyze_tool_calls(
                        result.get("tool_calls"), "echo", {"value": "lime"})
            if name.startswith("dubias_"):
                # Не извлекать числа из неотделённого рассуждения вместо ответа.
                text = result["text"]
                inline = c.get("_collection_local_inference") and re.search(r"</?think>", text, re.I)
                row["sequence"] = (None if inline else
                                   dubias.parse_sequence(text, int(name.split("_")[1])))
                row["evidence"] = bool(row["sequence"])
            row["alias"] = bool(result["model"] and not probes.same_model_identity(
                c["model"], result["model"]))
            return row
    except (OSError, http.client.HTTPException) as error:
        fired = expired.is_set()
        status = "timeout" if fired or isinstance(error, TimeoutError) else "transport_error"
        reason = "timeout" if status == "timeout" else _transport_reason(error)
        if advanced:
            return guard_check_advanced.error_observation(
                kind, answer, status, status, error_code=status, error_reason=reason)
        return dict(status=status, error_category=status, error_code=status, error_reason=reason,
                    elapsed_ms=round((time.perf_counter() - start) * 1000),
                    deadline_fired=fired)
    except wire.ResponseError as error:
        code = error.code if isinstance(error.code, str) and _SAFE_TOKEN.fullmatch(error.code) \
            else "invalid_schema"
        detail = _safe_detail(error.detail)
        if advanced:
            return guard_check_advanced.error_observation(
                kind, answer, "invalid_response", "invalid_response",
                error_code=code, error_detail=detail)
        row = dict(status="invalid_response", error_category="invalid_response",
                   error_code=code)
        if detail:
            row["error_detail"] = detail
        return row
    except (ValueError, TypeError, RecursionError, OverflowError):
        if advanced:
            return guard_check_advanced.error_observation(
                kind, answer, "invalid_response", "invalid_response",
                error_code="invalid_response")
        return dict(status="invalid_response", error_category="invalid_response",
                    error_code="invalid_response")
    finally:
        if timer:
            timer.cancel()
        conn.close()


async def run(c, jobs, key, estimate, refs, mode, checkpoint=None, resume=False, history=(), bank=None,
              backend=None, guard_profile=None, guard_measurements=None,
              guard_evidence=None, trusted_fingerprints=None, *, progress=None):
    rows, spent, complete, stop = await scheduler.execute(
        c, jobs, key, estimate, request, charge, checkpoint, resume, progress=progress)
    doc = dict(generation=generation(c), plan=scheduler.plan(c, jobs), load_label=c.get("load_label"),
                version=probes.VERSION, timestamp=datetime.now(timezone.utc).isoformat(),
                provider=c["provider"], model=c["model"], family=c.get("family"), mode=mode, planned=len(jobs),
                endpoint=urlsplit(c["base"]).netloc, stop=stop, estimate_usd=format(estimate, "f"),
                rates_usd_m=[c["input_usd_m"], c["output_usd_m"]],
                usage_usd=format(spent, "f"), usage_complete=complete, billing_usd=None,
                limitations="ID и usage сообщает провайдер. Совпадения не доказывают версию. "
                "Контекст проверен только на указанных размерах. TTFT измерен по тексту SSE. "
                "Стоимость по usage может быть частичной и не учитывает скидки.",
                results={api: {"rows": group} for api, group in rows.items()})
    if c.get("guard_probes"):
        doc["guard_probes"] = list(c["guard_probes"])
    return engine.analyze(doc, refs, history, bank, backend=backend,
                          guard_profile=guard_profile, guard_measurements=guard_measurements,
                          guard_evidence=guard_evidence, trusted_fingerprints=trusted_fingerprints)


def export(doc):
    folder = Path("reports") / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    folder.mkdir(parents=True)
    (folder / "report.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf8")
    (folder / "report.html").write_text(report.render(doc), encoding="utf8")
    print(folder)


def read(path):
    return Path(path).read_text(encoding="utf-8-sig")


def parse_guard_probes(value):
    if not isinstance(value, str):
        raise ValueError
    items = [part.strip() for part in value.split(",")]
    if (not items or any(not item for item in items)
            or len(set(items)) != len(items)
            or any(item not in guard_check_advanced.ADVANCED_PROBES for item in items)):
        raise ValueError
    return [item for item in guard_check_advanced.ADVANCED_PROBES if item in items]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"Stinger Model Verify {__version__}")
    parser.add_argument("file")
    parser.add_argument("--mode", choices=["quick", "deep", "forensic", "offline"], default="quick")
    parser.add_argument("--reference", action="append", default=[])
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--bill", help="Offline: actual USD for a saved JSON report")
    parser.add_argument("--history", action="append", default=[])
    parser.add_argument("--bank", help="Local verified Dubias bank")
    parser.add_argument("--backend", choices=dubias_backends.BACKENDS,
                        default=dubias_backends.DEFAULT_BACKEND,
                        help="Числовой метод (по умолчанию hellinger); hybrid также выводит диагностику Fusion")
    parser.add_argument("--repo", default="ref/dubias",
                        help="Local pinned Dubias repository for native/hybrid")
    parser.add_argument("--dubias-revision", default=None,
                        help="Pinned Dubias revision/prefix for bank and native/hybrid (default: active; "
                             "legacy e.g. 9db0f21)")
    parser.add_argument("--guard-profile",
                        help="Локальный проверяемый профиль эталонов Guard Check (JSON)")
    parser.add_argument("--guard-measurements",
                        help="Локальный JSON офлайн-измерений Guard Check (без сети)")
    parser.add_argument("--guard-evidence",
                        help="Локальный JSON расширенных доказательств Guard Check (офлайн, без сети)")
    parser.add_argument("--trusted-fingerprint", action="append", default=[],
                        help="SHA-256 отпечаток ключа (сверка с заявленным; не аутентифицирует JSON)")
    parser.add_argument("--guard-probes",
                        help="Opt-in сетевые пробы через запятую: cache,vision,logprobs,long_context")
    parser.add_argument("--registry", help="Local Stinger reference directory")
    parser.add_argument("--register", choices=registry.CATEGORIES)
    parser.add_argument("--revision")
    parser.add_argument("--source")
    parser.add_argument("--license")
    parser.add_argument("--checkpoint")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--no-progress", action="store_true", help="Отключить прогресс в stderr")
    args = parser.parse_args()
    offline = args.mode == "offline" or args.bill is not None or args.register
    if (offline and args.execute) or (args.resume and not args.checkpoint) or (
            args.bill is not None and args.register) or (
            (args.bill is not None or args.register)
            and (args.guard_profile or args.guard_measurements or args.guard_evidence
                 or args.trusted_fingerprint)) or (
            offline and args.guard_probes is not None) or (
            args.trusted_fingerprint and not args.guard_evidence):
        parser.error("Incompatible options")
    profile = read(args.file)
    c = json.loads(profile)
    local_http_base = (isinstance(c, dict) and isinstance(c.get("base"), str)
                       and c["base"].lower().startswith("http://"))
    key = os.environ.get("STINGER_API_KEY") if args.execute and not local_http_base else None
    if key and (key in profile or key in json.dumps(c, ensure_ascii=False)):
        raise ValueError
    if args.guard_probes is not None:
        try:
            c["guard_probes"] = parse_guard_probes(args.guard_probes)
        except ValueError:
            parser.error("Invalid --guard-probes")
    if args.register:
        if not args.registry:
            parser.error("--register requires --registry")
        print(registry.store(args.registry, registry.record(
            c, args.register, args.revision, args.source, args.license)))
        return
    if args.bill is not None:
        actual = money(args.bill)
        c.update(billing_usd=str(actual), difference_usd=str(actual - Decimal(c["usage_usd"]))
                 if c["usage_complete"] else None)
        export(c)
        return
    refs = list(registry.load(args.registry)) if args.registry else []
    history = [json.loads(read(path)) for path in args.history]
    for path in args.reference:
        ref = json.loads(read(path))
        probes.check_reference(ref)
        refs.append(ref)
    for item in refs + history:
        if key and key in json.dumps(item, ensure_ascii=False):
            raise ValueError
        registry.validate_input(item, history=item in history)
    bank = dubias.load_bank(args.bank, args.dubias_revision) if args.bank else None
    backend = dubias_backends.select(args.backend, bank=bank, repo=args.repo,
                                     revision=args.dubias_revision)
    guard_profile = (guard_check_offline.load_profile(args.guard_profile)
                     if args.guard_profile else None)
    guard_measurements = (guard_check_offline.load_measurements(args.guard_measurements)
                          if args.guard_measurements else None)
    guard_evidence = (guard_check_advanced.load_evidence(args.guard_evidence)
                      if args.guard_evidence else None)
    trusted_fingerprints = (guard_check_advanced.normalize_trusted_fingerprints(
        args.trusted_fingerprint) if args.trusted_fingerprint else set())
    if offline:
        export(engine.analyze(c, refs, history, bank=bank, backend=backend,
                              repository=args.repo, revision=args.dubias_revision,
                              guard_profile=guard_profile, guard_measurements=guard_measurements,
                              guard_evidence=guard_evidence,
                              trusted_fingerprints=trusted_fingerprints))
        return
    endpoint = validate(c)
    local_http = endpoint.scheme == "http"
    jobs = plan(c, args.mode)
    print(json.dumps(scheduler.plan(c, jobs)))
    print(endpoint.netloc, c["provider"], c["model"], c["apis"], args.mode, "requests", len(jobs))
    if None in (c["input_usd_m"], c["output_usd_m"]):
        raise SystemExit("Укажите обе цены за миллион токенов. Сеть не использована.")
    estimate = sum(charge(c, j[-2], j[-1]) for j in jobs)
    budget = money(c["budget_usd"])
    print(f"Оценка USD {estimate:f}, бюджет USD {budget:f}. Провайдер может списать больше.")
    if estimate > budget:
        raise SystemExit("Бюджет превышен")
    if not args.execute:
        return
    if input(f"Для запуска введите YES {estimate:f} > ") != f"YES {estimate:f}":
        raise SystemExit("Отменено")
    if not local_http and (not key or not re.fullmatch(r"[!-~]{1,4096}", key)):
        raise ValueError
    checkpoint = args.checkpoint or str(Path("reports") / datetime.now().strftime("progress-%Y%m%d-%H%M%S-%f.json"))
    print("Checkpoint", checkpoint, flush=True)
    export(asyncio.run(run(c, jobs, key, estimate, refs, args.mode,
                           checkpoint, args.resume, history, bank, backend=backend,
                           guard_profile=guard_profile, guard_measurements=guard_measurements,
                           guard_evidence=guard_evidence,
                           trusted_fingerprints=trusted_fingerprints,
                           progress=None if args.no_progress else Progress(args.mode))))


if __name__ == "__main__":
    try:
        main()
    except InvalidBaseUrl as error:
        raise SystemExit(f"Ошибка: {error}") from None
    except KeyboardInterrupt:
        raise SystemExit("Проверка прервана пользователем.") from None
    except Exception:
        raise SystemExit("Ошибка. Проверьте профиль, эталоны, STINGER_API_KEY и доступ к файлам.") from None
