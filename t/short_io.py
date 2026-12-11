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
    for engine in ("psync", "io_uring"):
        result = subprocess.run(
            [fio, "--name=short-io", "--filename=/dev/null",
             f"--ioengine={engine}", "--rw=write", "--size=8g", "--bs=2g",
             "--thread=1", "--iodepth=1", "--output-format=json"],
            check=True, capture_output=True, text=True, timeout=120,
        )
        job = json.loads(result.stdout)["jobs"][0]
        write = job["write"]
        completed = write["clat_ns"]["N"]
        if (job["error"] != 0 or write["short_ios"] != 4 or
                not completed or write["io_bytes"] != completed * 2 * 1024**3):
            raise AssertionError(
                f"{engine}: error={job['error']}, "
                f"short_ios={write['short_ios']}, "
                f"io_bytes={write['io_bytes']}, completed_ios={completed}"
            )
        print(f"{engine}: passed")


if __name__ == "__main__":
    main()
