"""Sequential execution, rolling rate limits and conservative resumable accounting."""
import asyncio
from collections import Counter, deque
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
import math
import os
from pathlib import Path
import tempfile
import time


VERSION = 1
STOP_STATUSES = {"HTTP 401", "HTTP 403", "HTTP 429", "timeout", "transport_error"}


def _limits(c, jobs):
    rpm, tpm = c["rpm"], c.get("tpm")
    if type(rpm) is not int or rpm < 1:
        raise ValueError("Invalid RPM")
    if tpm is not None and (type(tpm) is not int or tpm < 1):
        raise ValueError("Invalid TPM")
    if tpm is not None and any(job[6] + job[7] > tpm for job in jobs):
        raise ValueError("One request exceeds the configured TPM")
    return rpm, tpm


class RollingWindow:
    def __init__(self, rpm, tpm):
        self.rpm = rpm
        self.tpm = tpm
        self.starts = deque()

    def earliest(self, now, tokens):
        while self.starts and self.starts[0][0] <= now - 60:
            self.starts.popleft()
        if not self.starts:
            return now
        # Preserve pacing used by MVP while also enforcing a rolling window.
        eligible = max(now, self.starts[-1][0] + 60 / self.rpm)
        if len(self.starts) >= self.rpm:
            eligible = max(eligible, self.starts[-self.rpm][0] + 60)
        if self.tpm is not None:
            remaining = sum(n for _, n in self.starts)
            for start, n in self.starts:
                if remaining + tokens <= self.tpm:
                    break
                eligible = max(eligible, start + 60)
                remaining -= n
        return eligible

    def record(self, start, tokens):
        self.starts.append((start, tokens))

    def account_last(self, tokens):
        start, reserved = self.starts.pop()
        self.starts.append((start, max(reserved, tokens)))


def plan(c, jobs):
    rpm, tpm = _limits(c, jobs)
    window = RollingWindow(rpm, tpm)
    seconds = 0.0
    for job in jobs:
        cost = job[6] + job[7]
        seconds = window.earliest(seconds, cost)
        window.record(seconds, cost)
    return dict(requests=len(jobs), input_tokens=sum(j[6] for j in jobs),
                output_tokens=sum(j[7] for j in jobs), seconds=math.ceil(seconds))


def _signature(c, jobs):
    # Hash only. The random context challenge may change on resume, but its
    # position, length, format and other request parameters must remain equal.
    h = hashlib.sha256(json.dumps(c, sort_keys=True, ensure_ascii=False).encode())
    for api, name, kind, suffix, raw, expected, inputs, outputs in jobs:
        if name.startswith("context_") and isinstance(expected, str):
            raw = raw.replace(expected.encode(), b"<context-challenge>")
            expected = "<context-challenge>"
        meta = [api, name, kind, suffix, expected, inputs, outputs, hashlib.sha256(raw).hexdigest()]
        h.update(json.dumps(meta, ensure_ascii=False).encode())
    return h.hexdigest()


@contextmanager
def _lock(path):
    # OS releases the lock on process exit, including a crash. Keep the lock
    # file in place: deleting it would allow another process to lock a new inode.
    with path.with_name(path.name + ".lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            try:
                yield
            finally:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)


def _save(path, state):
    if path is None:
        return
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         delete=False) as file:
            tmp = Path(file.name)
            json.dump(state, file, ensure_ascii=False, allow_nan=False)
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def _counts(row):
    values = row.get("input"), row.get("output")
    return values if all(type(n) is int and n >= 0 for n in values) else None


def _load(path, signature, jobs, resume):
    if not resume:
        if path is not None and path.exists():
            raise ValueError("Checkpoint exists; use resume or another file")
        return dict(version=VERSION, plan=signature, entries=[])
    if path is None:
        raise ValueError("Resume requires a checkpoint")
    state = json.loads(path.read_text(encoding="utf-8"))
    if state["version"] != VERSION or state["plan"] != signature:
        raise ValueError("Checkpoint is incompatible with the current plan/configuration")
    entries = state["entries"]
    if not isinstance(entries, list) or len(entries) > len(jobs):
        raise ValueError("Invalid checkpoint")
    for entry in entries:
        start = entry["start"]
        row = entry["row"]
        if not isinstance(start, (int, float)) or not math.isfinite(start) or start <= 0:
            raise ValueError("Invalid checkpoint timestamp")
        if row is not None and (not isinstance(row, dict) or not isinstance(row.get("status"), str)):
            raise ValueError("Invalid checkpoint row")
    return state


def _timestamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


async def execute(c, jobs, key, estimate, request, charge, checkpoint=None, resume=False,
                  *, progress=None):
    """Spend conservatively. Every attempted job is committed before transmission."""
    rpm, tpm = _limits(c, jobs)
    path = Path(checkpoint) if checkpoint is not None else None
    signature = _signature(c, jobs)
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
    with (_lock(path) if path is not None else nullcontext()), \
            (progress if progress is not None else nullcontext()):
        state = _load(path, signature, jobs, resume)
        entries = state["entries"]
        rows = {api: [] for api in c["apis"]}
        rounds = Counter()
        spent = reserved = Decimal(0)
        complete = True
        window = RollingWindow(rpm, tpm)

        def annotate(job, row, start):
            api, name, kind = job[:3]
            rounds[(api, name)] += 1
            row.update(probe=name, kind=kind, round=rounds[(api, name)], timestamp=_timestamp(start))
            rows[api].append(row)

        def account(job, row):
            nonlocal spent, reserved, complete
            cap = charge(c, job[6], job[7])
            counts = _counts(row)
            if counts is None:
                complete = False
                reserved += cap
                return job[6] + job[7]
            actual = charge(c, *counts)
            spent += actual
            reserved += max(actual, cap)
            return max(sum(counts), job[6] + job[7])

        def observe(row):
            if progress is not None:
                progress.account(row["status"], row.get("input"), row.get("output"), spent)

        wall_now, clock_now = time.time(), time.monotonic()
        for job, entry in zip(jobs, entries):
            if entry["row"] is None:
                entry["row"] = dict(status="interrupted_unknown")
            row = entry["row"]
            annotate(job, row, entry["start"])
            tokens = account(job, row)
            observe(row)
            # A wall-clock rollback conservatively keeps entries in the window.
            age = max(0, wall_now - entry["start"])
            if age < 60:
                window.record(clock_now - age, tokens)
        # Restore ordering if the wall clock moved backwards between attempts.
        window.starts = deque(sorted(window.starts))
        _save(path, state)
        if progress is not None:
            progress.start(len(jobs), rpm, c.get("timeout"), resume)

        stop = None
        for job in jobs[len(entries):]:
            cap = charge(c, job[6], job[7])
            if reserved + cap > estimate:
                stop = "Следующий запрос превышает согласованную оценку"
                break
            tokens = job[6] + job[7]
            while True:
                now = time.monotonic()
                earliest = window.earliest(now, tokens)
                if earliest <= now:
                    break
                if progress is not None:
                    progress.waiting(earliest - now, job[1])
                await asyncio.sleep(max(0, earliest - time.monotonic()))
            entry = dict(start=time.time(), row=None)
            entries.append(entry)
            _save(path, state)  # A crash beyond this point may already be billable.
            if progress is not None:
                progress.sending(job[1])
            window.record(time.monotonic(), tokens)
            row = await asyncio.to_thread(request, c, job, key)
            annotate(job, row, entry["start"])
            entry["row"] = row
            window.account_last(account(job, row))
            _save(path, state)
            observe(row)
            if row["status"] in STOP_STATUSES:
                stop = row["status"]
                break
            if reserved > estimate:
                stop = "Расход превысил оценку"
                break
        if progress is not None:
            progress.finish(stop)
        return rows, spent, complete, stop
