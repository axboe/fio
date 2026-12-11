#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check short-I/O accounting on Linux; requires at least 2 GiB of memory."""

import argparse
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parent.parent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-f", "--fio", default=str(ROOT / "fio"))
    args = parser.parse_args()
    fio = str(Path(args.fio).resolve())
    # A limit just above 8 GiB exposes retries counted as new submissions.
    for engine, extra, shorts, expected in (
            ("psync", [], 4, 8 * 1024**3),
            ("io_uring", ["--io_size=8589938688"], 5, 10 * 1024**3),
            ("io_uring", ["--number_ios=1"], 1, 2 * 1024**3),
            ("psync", ["--size=16g", "--io_size=8589938688"], 5, 10 * 1024**3)):
        result = subprocess.run(
            [fio, "--name=short-io", "--filename=/dev/null",
             f"--ioengine={engine}", "--rw=write", "--size=8g", "--bs=2g",
             "--thread=1", "--iodepth=1", "--output-format=json"] + extra,
            check=True, capture_output=True, text=True, timeout=120,
        )
        job = json.loads(result.stdout)["jobs"][0]
        write = job["write"]
        completed = write["clat_ns"]["N"]
        if (job["error"] != 0 or write["short_ios"] != shorts or
                not completed or write["io_bytes"] != completed * 2 * 1024**3 or
                write["io_bytes"] != expected):
            raise AssertionError(
                f"{engine}: error={job['error']}, "
                f"short_ios={write['short_ios']}, "
                f"io_bytes={write['io_bytes']}, completed_ios={completed}"
            )
        print(f"{engine}{' ' + ' '.join(extra) if extra else ''}: passed")


if __name__ == "__main__":
    main()
