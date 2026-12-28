"""Прогресс одной очереди запросов. Выводим только известные метки и числа."""
import asyncio
from decimal import Decimal
import math
import os
import sys
import time


def _duration(seconds):
    minutes, seconds = divmod(max(0, int(seconds)), 60)
    hours, minutes = divmod(minutes, 60)
    return (f"{hours}:" if hours else "") + f"{minutes:02}:{seconds:02}"


def _stage(name):
    if name in ("math", "tool", "structured", "reasoning", "complex", "long"):
        return name
    for prefix in ("choice", "context", "dubias", "guard"):
        if name.startswith(prefix):
            return prefix
    return "request"


class Progress:
    """Один таймер цикла событий; при выходе из очереди всегда снимается."""

    def __init__(self, mode, *, stream=None, clock=time.monotonic, retry_prefix=0):
        self.mode = mode if mode in ("quick", "deep", "forensic", "collection") else "run"
        self.stream = stream if stream is not None else sys.stderr
        self.clock = clock
        self.retry_prefix = retry_prefix
        self.done = self.ok = self.errors = self.unknown = self.retries = 0
        self.inputs = self.outputs = 0
        self.partial = self.first_error = False
        self.spent = Decimal(0)
        self.latency = self.started = self.sent = self.wait_until = None
        self.timer = None
        self.last = -math.inf
        self.width = 0
        try:
            self.tty = bool(self.stream and self.stream.isatty())
        except (AttributeError, OSError, ValueError):
            self.tty = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.timer is not None:
            self.timer.cancel()
        if self.started is not None and exc_type is not None:
            cancelled = issubclass(exc_type, (KeyboardInterrupt, asyncio.CancelledError))
            self._render("cancelled" if cancelled else "failed", final=True)

    def start(self, total, rpm, timeout, resume):
        self.total, self.pace, self.timeout = total, 60 / rpm, timeout
        self.started = self.clock()
        self.stage = "resume" if resume else "start"
        if self.retry_prefix != 0:
            self.mode += ":retry"
        self._render(self.stage)
        self._schedule()

    def _schedule(self):
        if self.stream is not None:
            self.timer = asyncio.get_running_loop().call_later(1 if self.tty else 10, self._tick)

    def _tick(self):
        self._render(self.stage)
        self._schedule()

    def waiting(self, seconds, name):
        # Цикл событий Windows может проснуться чуть раньше той же границы.
        already_waiting = self.wait_until is not None
        self.wait_until = self.clock() + seconds
        if already_waiting:
            return
        self.stage = "rate-limit:" + _stage(name)
        self._render(self.stage, force=seconds >= 5 or self.done == 1 or self.first_error)
        self.first_error = False

    def sending(self, name):
        self.wait_until = None
        self.sent = self.clock()
        if self.retry_prefix is not None and self.done < self.retry_prefix:
            self.retries += 1
        self.stage = _stage(name)
        self._render(self.stage, force=self.latency is None or self.first_error)
        self.first_error = False

    def account(self, status, inputs, outputs, spent):
        # При восстановлении сессии учитываем строки, но не время простоя.
        if self.sent is not None:
            sample = max(0, self.clock() - self.sent)
            self.latency = sample if self.latency is None else 0.7 * self.latency + 0.3 * sample
            self.sent = None
        self.done += 1
        if status == "ok":
            self.ok += 1
        elif status == "interrupted_unknown":
            self.unknown += 1
        else:
            self.errors += 1
            self.first_error = self.started is not None and self.errors == 1
        if type(inputs) is int and inputs >= 0:
            self.inputs += inputs
        else:
            self.partial = True
        if type(outputs) is int and outputs >= 0:
            self.outputs += outputs
        else:
            self.partial = True
        self.spent = spent

    def finish(self, stop):
        stage = "done"
        if stop:
            stage = {"HTTP 401": "stop:401", "HTTP 403": "stop:403", "HTTP 429": "stop:429",
                     "timeout": "stop:timeout", "transport_error": "stop:transport"}.get(stop, "stop:budget")
        self._render(stage, final=True)

    def _eta(self, now, waiting):
        remaining = self.total - self.done
        if not remaining:
            return "00:00"
        if self.latency is None:
            return "?"
        # Интервал между стартами включает сетевую задержку. Текущее ожидание
        # RPM/TPM уже рассчитано планировщиком и добавляется ровно один раз.
        estimate = waiting + (remaining - 1) * max(self.pace, self.latency) + self.latency
        if self.sent is not None:
            estimate -= min(self.latency, max(0, now - self.sent))
        return _duration(max(1, math.ceil(estimate)))

    def _render(self, stage, *, force=False, final=False):
        now = self.clock()
        if self.stream is None or (not final and not force and not self.tty and now - self.last < 5):
            return
        self.last = now
        waiting = max(0, self.wait_until - now) if self.wait_until is not None else 0
        compact_stage = stage
        if not final and self.wait_until is not None:
            delay = f"{math.ceil(waiting)}s" if waiting >= 1 else "<1s"
            stage += " " + delay
            compact_stage = "rate-limit " + delay
        elif not final and self.sent is not None and self.timeout:
            left = max(0, math.ceil(self.sent + self.timeout - now))
            stage += f" timeout={left}s"
            compact_stage += f" t-{left}s"
        eta = "-" if final and stage != "done" else self._eta(now, waiting)
        elapsed = _duration(now - self.started)
        percent = 100 * self.done // self.total if self.total else 100
        position = f"{self.done}/{self.total} {percent}%"
        retries = "?" if self.retry_prefix is None else self.retries
        counts = f"ok={self.ok} err={self.errors} retry={retries}"
        if self.unknown:
            counts += f" unknown={self.unknown}"
        usage = f"tok={self.inputs}/{self.outputs} USD={self.spent:f}"
        if self.partial:
            usage += " partial"
        line = f"{self.mode} {position} {stage} elapsed={elapsed} ETA={eta} {counts} {usage}"
        try:
            if self.tty:
                try:
                    columns = os.get_terminal_size(self.stream.fileno()).columns
                except (AttributeError, OSError, ValueError):
                    columns = 80
                if not final and len(line) >= columns:
                    compact_counts = f"+{self.ok} !{self.errors} r{retries}"
                    if self.unknown:
                        compact_counts += f" ?{self.unknown}"
                    mark = "*" if self.partial else ""
                    line = (f"{position} {compact_stage} {elapsed} ETA={eta} {compact_counts} "
                            f"{self.inputs}/{self.outputs}t{mark} ${self.spent:f}{mark}")
                    # Убираем поля целиком: обрезанная цена выглядит достоверной.
                    if len(line) >= columns:
                        line = line[:max(0, columns - 1)].rpartition(" ")[0] or "..."[:max(0, columns - 1)]
                text = "\r" + line.ljust(min(self.width, max(0, columns - 1)))
                self.width = len(line)
                if final:
                    text += "\n"
            else:
                text = line + "\n"
            self.stream.write(text)
            self.stream.flush()
        except (OSError, ValueError):
            # Закрытый канал вывода не должен прерывать платную очередь.
            self.stream = None
