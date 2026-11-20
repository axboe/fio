# SPDX-License-Identifier: GPL-2.0-only
# Copyright 2026 Nutanix Inc
# Author: Thanos Makatos <thanos.makatos@nutanix.com>

"""fio job options: parsing, job file generation and value stepping."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Param:
    """A single fio job option. Flags such as ``time_based`` have no value."""

    key: str
    value: str | None = None

    @classmethod
    def parse(cls, s: str) -> Param | None:
        s = s.strip().removeprefix("--")
        key, sep, value = s.partition("=")
        key = key.strip()
        if not key or re.search(r"\s", key):
            return None
        return cls(key, value.strip() if sep else None)

    def __str__(self) -> str:
        return self.key if self.value is None else f"{self.key}={self.value}"


DEFAULTS = [
    "ioengine=libaio",
    "direct=1",
    "rw=randread",
    "bs=4k",
    "iodepth=32",
    "numjobs=1",
    "size=1G",
]


@dataclass
class Params:
    items: list[Param] = field(default_factory=list)

    @classmethod
    def defaults(cls) -> Params:
        return cls([Param.parse(kv) for kv in DEFAULTS])

    def copy(self) -> Params:
        return Params([Param(p.key, p.value) for p in self.items])

    def push(self, param: Param) -> None:
        """Sets ``param.key``, replacing an existing entry or appending."""
        for p in self.items:
            if p.key == param.key:
                p.value = param.value
                return
        self.items.append(param)

    def get(self, key: str) -> Param | None:
        return next((p for p in self.items if p.key == key), None)

    def has_target(self) -> bool:
        for key in ("filename", "directory"):
            p = self.get(key)
            if p and p.value:
                return True
        engine = self.get("ioengine")
        return bool(engine and engine.value == "null")

    @classmethod
    def load_job_file(cls, path: Path) -> tuple[Params, str | None]:
        """Loads ``[global]`` merged with the first job section.

        Returns the parameters and a warning if other job sections were
        ignored.
        """
        params = cls()
        section = job = None
        ignored = []
        for n, line in enumerate(path.read_text().splitlines(), 1):
            line = line.strip()
            if not line or line[0] in "#;":
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip()
                if section != "global":
                    if job is None:
                        job = section
                    else:
                        ignored.append(section)
                continue
            if section is None:
                raise ValueError(f"{path}:{n}: option outside of a section")
            if section not in ("global", job):
                continue
            p = Param.parse(line)
            if p is None:
                raise ValueError(f"{path}:{n}: cannot parse '{line}'")
            params.push(p)
        warning = None
        if ignored:
            warning = "only the first job section is used, ignored: " + ", ".join(ignored)
        return params, warning

    @classmethod
    def from_text(cls, text: str) -> Params:
        """Parses one option per line as typed in the job editor; blank lines
        and ``#``/``;`` comments are skipped. Raises ValueError naming the
        offending line."""
        params = cls()
        for n, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line or line[0] in "#;":
                continue
            if line.startswith("["):
                raise ValueError(f"line {n}: sections are not supported, list options only")
            p = Param.parse(line)
            err = check(p) if p else f"cannot parse '{line}', expected key=value or a flag"
            if err:
                raise ValueError(f"line {n}: {err}")
            params.push(p)
        return params

    def to_text(self) -> str:
        return "".join(f"{p}\n" for p in self.items)

    def to_job_file(self) -> str:
        """Renders a job file that runs until stopped, unless the user
        overrides ``runtime``/``time_based``."""
        lines = ["[global]", "time_based=1", "runtime=86400", "", "[fio-tui]"]
        lines += [str(p) for p in self.items]
        return "\n".join(lines) + "\n"

    def changes(self, prev: Params) -> str:
        """Describes the change from ``prev`` for plot annotations, e.g.
        ``rw randread → read``."""
        out = []
        for p in self.items:
            old = prev.get(p.key)
            if old is None:
                out.append(f"+{p}")
            elif old != p:
                out.append(f"{p.key} {old.value or '(flag)'} → {p.value or '(flag)'}")
        out += [f"-{p.key}" for p in prev.items if self.get(p.key) is None]
        return ", ".join(out) or "restart"

    def diff(self, prev: Params) -> str:
        """Describes how ``self`` differs from ``prev``, e.g. ``iodepth=64 -numjobs``."""
        out = [str(p) for p in self.items if prev.get(p.key) != p]
        out += [f"-{p.key}" for p in prev.items if self.get(p.key) is None]
        return " ".join(out) or "(same)"


KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*")
MAX_VALUE_LEN = 4096


def check(p: Param) -> str | None:
    """Rejects options that cannot be written safely to a job file; returns
    the reason. Whether fio accepts the option is checked separately."""
    if not KEY_RE.fullmatch(p.key):
        return f"invalid option name '{p.key}': use letters, digits, '_' and '-'"
    if p.value is None:
        return None
    if len(p.value) > MAX_VALUE_LEN:
        return f"value of '{p.key}' is too long"
    if any(ord(c) < 32 or ord(c) == 127 for c in p.value):
        return f"value of '{p.key}' contains control characters"
    if p.value.startswith("["):
        return f"value of '{p.key}' must not start with '['"
    return None


RW_MODES = ["read", "write", "randread", "randwrite", "rw", "randrw", "trim", "randtrim", "trimwrite"]
ENGINES = ["libaio", "io_uring", "psync", "sync", "pvsync2", "posixaio", "mmap"]
UNITS = {"": 0, "k": 10, "kb": 10, "kib": 10, "m": 20, "mb": 20, "mib": 20,
         "g": 30, "gb": 30, "gib": 30, "t": 40, "tb": 40, "tib": 40}


def step(key: str, value: str | None, up: bool) -> str | None:
    """Returns the next (``up``) or previous value of an option, or None if
    the option has no obvious progression."""
    value = value or ""
    if key in ("rw", "readwrite"):
        return _cycle(RW_MODES, value, up)
    if key == "ioengine":
        return _cycle(ENGINES, value, up)
    if key in ("rwmixread", "rwmixwrite"):
        if not value.isdigit():
            return None
        return str(max(0, min(100, int(value) + (10 if up else -10))))
    if value in ("0", "1") and not _is_count(key):
        return "1" if value == "0" else "0"
    n = _parse_size(value)
    if n is None:
        return None
    return _format_size(n * 2 if up else max(1, n // 2), value)


def _is_count(key: str) -> bool:
    return key.startswith("iodepth") or key in ("numjobs", "nrfiles", "openfiles")


def _cycle(values: list[str], value: str, up: bool) -> str:
    i = values.index(value) if value in values else 0
    return values[(i + (1 if up else -1)) % len(values)]


def _parse_size(s: str) -> int | None:
    m = re.fullmatch(r"(\d+)([a-zA-Z]*)", s.strip())
    if not m or m.group(2).lower() not in UNITS:
        return None
    return int(m.group(1)) << UNITS[m.group(2).lower()]


def _format_size(n: int, original: str) -> str:
    """Formats ``n`` with the largest unit dividing it evenly; plain numbers
    (like ``iodepth``) stay plain."""
    if original.isdigit():
        return str(n)
    for shift, unit in ((40, "t"), (30, "g"), (20, "m"), (10, "k")):
        if n >= 1 << shift and n % (1 << shift) == 0:
            return f"{n >> shift}{unit}"
    return str(n)
