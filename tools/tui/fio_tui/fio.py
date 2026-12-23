# SPDX-License-Identifier: GPL-2.0-only
# Copyright 2026 Nutanix Inc
# Author: Thanos Makatos <thanos.makatos@nutanix.com>

"""Running fio and turning its periodic JSON status reports into rates."""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import signal
from dataclasses import dataclass, field
from typing import Callable

DIRS = ("read", "write", "trim")


@dataclass
class DirTotals:
    """Cumulative counters for one data direction, summed over all jobs."""

    ios: int = 0
    bytes: int = 0
    # mean * N, so per-interval means follow from the difference of two reports
    lat_sum_ns: float = 0.0
    lat_n: int = 0


ETA_UNKNOWN = 2**31 - 1  # what fio reports while it cannot estimate, e.g. during ramp_time


@dataclass
class Totals:
    timestamp_ms: int
    dirs: list[DirTotals] = field(default_factory=lambda: [DirTotals() for _ in DIRS])
    elapsed_s: int = 0
    # seconds until fio finishes, None while unknown
    eta_s: int | None = None


def parse_report(obj: dict) -> Totals | None:
    try:
        totals = Totals(int(obj["timestamp_ms"]))
        jobs = obj["jobs"]
    except (KeyError, TypeError, ValueError):
        return None
    etas = []
    for job in jobs:
        totals.elapsed_s = max(totals.elapsed_s, job.get("elapsed", 0))
        if "eta" in job:
            etas.append(job["eta"])
        for i, d in enumerate(DIRS):
            stats = job.get(d)
            if not stats:
                continue
            acc = totals.dirs[i]
            acc.ios += stats.get("total_ios", 0)
            acc.bytes += stats.get("io_bytes", 0)
            lat = stats.get("lat_ns") or {}
            n = lat.get("N", 0)
            acc.lat_n += n
            acc.lat_sum_ns += lat.get("mean", 0.0) * n
    if etas and max(etas) < ETA_UNKNOWN:
        totals.eta_s = max(etas)
    return totals


class ReportSplitter:
    """Splits fio's stdout into JSON reports.

    fio pretty-prints each report with the opening and closing braces alone
    on a line; anything outside such objects (e.g. messages printed while
    terminating) is skipped.
    """

    def __init__(self) -> None:
        self._buf: list[str] = []

    def feed(self, line: str) -> Totals | None:
        line = line.rstrip("\n")
        if not self._buf and line != "{":
            return None
        self._buf.append(line)
        if line != "}":
            return None
        text = "\n".join(self._buf)
        self._buf.clear()
        try:
            return parse_report(json.loads(text))
        except json.JSONDecodeError:
            return None


@dataclass
class Rates:
    """Per-interval rates derived from two consecutive reports of one run."""

    iops: list[float]
    bw: list[float]
    # mean total latency in microseconds, None if no I/O completed
    lat_us: list[float | None]

    @classmethod
    def between(cls, prev: Totals, cur: Totals) -> Rates | None:
        dt = (cur.timestamp_ms - prev.timestamp_ms) / 1000
        if dt <= 0:
            return None
        iops, bw, lat = [], [], []
        for p, c in zip(prev.dirs, cur.dirs):
            iops.append(max(0, c.ios - p.ios) / dt)
            bw.append(max(0, c.bytes - p.bytes) / dt)
            dn = c.lat_n - p.lat_n
            lat.append((c.lat_sum_ns - p.lat_sum_ns) / dn / 1000 if dn > 0 else None)
        return cls(iops, bw, lat)


def _descendants(pid: int) -> list[int]:
    children: dict[int, list[int]] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat") as f:
                ppid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            continue
        children.setdefault(ppid, []).append(int(entry))
    out, todo = [], [pid]
    while todo:
        for child in children.get(todo.pop(), []):
            out.append(child)
            todo.append(child)
    return out


def _die_with_parent() -> None:
    PR_SET_PDEATHSIG = 1
    try:
        ctypes.CDLL(None, use_errno=True).prctl(PR_SET_PDEATHSIG, signal.SIGTERM)
    except (OSError, AttributeError):
        pass


class FioRun:
    """A running fio process.

    fio runs in its own session so that its job processes and any wrapper
    (sudo, ssh) can be signalled together. It also gets SIGTERM if fio-tui
    dies, e.g. when a web session is closed abruptly.
    """

    def __init__(self, run_id: int, proc: asyncio.subprocess.Process) -> None:
        self.id = run_id
        self.proc = proc
        self.pid = proc.pid

    @classmethod
    async def start(cls, run_id: int, argv: list[str], job: str) -> FioRun:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
            preexec_fn=_die_with_parent,
        )
        try:
            proc.stdin.write(job.encode())
            await proc.stdin.drain()
            proc.stdin.close()
        except (BrokenPipeError, ConnectionResetError):
            pass
        return cls(run_id, proc)

    def signal(self, sig: int) -> None:
        try:
            os.killpg(self.pid, sig)
        except ProcessLookupError:
            pass

    def kill_tree(self) -> None:
        """SIGKILLs fio and all its descendants.

        fio's job processes call setsid(), so they are not in fio's process
        group and would be orphaned, still doing I/O, if only the group were
        killed.
        """
        pids = _descendants(self.pid)
        self.signal(signal.SIGKILL)
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    async def communicate(
        self,
        on_report: Callable[[Totals], None],
        on_stderr: Callable[[str], None],
    ) -> int:
        """Forwards reports and stderr lines until fio exits; returns its exit code."""

        async def read_stdout() -> None:
            splitter = ReportSplitter()
            async for raw in self.proc.stdout:
                totals = splitter.feed(raw.decode(errors="replace"))
                if totals:
                    on_report(totals)

        async def read_stderr() -> None:
            async for raw in self.proc.stderr:
                line = raw.decode(errors="replace").strip()
                if line:
                    on_stderr(line)

        await asyncio.gather(read_stdout(), read_stderr())
        return await self.proc.wait()


async def parse_check(fio: str, wrap: list[str], job: str) -> tuple[int, str]:
    """Runs ``fio --parse-only`` on a job; returns fio's exit code and output.

    This catches unknown options and malformed values, but not problems that
    only show when the job runs (e.g. a missing device)."""
    proc = await asyncio.create_subprocess_exec(
        *wrap, fio, "--parse-only", "-",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    out, _ = await proc.communicate(job.encode())
    return proc.returncode, out.decode(errors="replace").strip()


def fio_argv(fio: str, wrap: list[str], interval_ms: int) -> list[str]:
    return [*wrap, fio, "--output-format=json", "--eta=never",
            f"--status-interval={interval_ms}ms", "-"]
