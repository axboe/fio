#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# Regression test for holed sequential I/O with a non-zero offset.
#
"""
Test that positive hole-based sequential I/O wraps to the requested range.
"""

import argparse
import subprocess
from pathlib import Path


BLOCK_SIZE = 32 * 1024
SKIP_SIZE = 96 * 1024


def run_case(fio, offset, size, file_size):
    filename = Path(f"offset-wrap-{offset}-{file_size}.img")
    iolog = Path(f"offset-wrap-{offset}-{file_size}.iolog")
    with filename.open("wb") as test_file:
        test_file.truncate(file_size)

    command = [
        fio,
        "--name=offset-wrap",
        f"--filename={filename}",
        "--ioengine=psync",
        "--direct=0",
        f"--offset={offset}",
        f"--size={size}",
        f"--bs={BLOCK_SIZE}",
        f"--rw=write:{SKIP_SIZE}",
        f"--write_iolog={iolog}",
    ]
    result = subprocess.run(
        command, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True, timeout=30
    )
    if result.returncode != 0:
        raise AssertionError(
            f"fio failed with {result.returncode}: {result.stdout}{result.stderr}"
        )

    offsets = []
    with iolog.open("r", encoding="utf-8") as log:
        for line in log:
            fields = line.split()
            if len(fields) >= 5 and fields[2] == "write":
                offsets.append(int(fields[3]))

    expected_start = [
        offset,
        offset + 128 * 1024,
        offset + 256 * 1024,
        offset + 384 * 1024,
    ]
    expected_count = size // BLOCK_SIZE
    if offsets[:4] != expected_start:
        raise AssertionError(
            f"offset={offset}: first pass was {offsets[:4]}, "
            f"expected {expected_start}"
        )
    if len(offsets) != expected_count:
        raise AssertionError(
            f"offset={offset}: got {len(offsets)} writes, "
            f"expected {expected_count}"
        )
    if offsets[4:8] != expected_start:
        raise AssertionError(
            f"offset={offset}: wrapped pass was {offsets[4:8]}, "
            f"expected {expected_start}"
        )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-f", "--fio", required=True)
    args = parser.parse_args()

    run_case(args.fio, 32 * 1024, 480 * 1024, 512 * 1024)
    run_case(args.fio, 64 * 1024, 448 * 1024, 512 * 1024)
    run_case(args.fio, 64 * 1024, 448 * 1024, 1024 * 1024)
    print("holed sequential I/O preserved both non-zero offsets after wrap")


if __name__ == "__main__":
    main()
