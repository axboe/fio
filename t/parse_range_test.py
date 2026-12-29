#!/usr/bin/env python3
#
# parse_range_test.py
#
# Out-of-range numeric option values must be rejected instead of
# silently wrapping/truncating to a different value. Regression test
# for the parse.c validation fixes (see issue #975 for the original
# FIO_OPT_INT report).
#
# Usage: parse_range_test.py ./fio
#
import subprocess
import sys

BASE = ["--parse-only", "--name=t", "--filename=parse_range_test.dat",
        "--size=16k", "--rw=randrw"]

REJECT = [
    "--iodepth=4294967297",      # wrapped to 1
    "--iodepth=4294967296",      # wrapped to 0
    "--iodepth=-4294967295",     # wrapped to 1
    "--iodepth=50%",             # percent encoding stored as -51
    "--numjobs=4294967297",
    "--numjobs=-1",              # wrapped to UINT_MAX jobs
    "--direct=4294967297",       # sscanf %u wrapped to 1
    "--direct=-1",
    "--direct=1garbage",
    "--direct=0x100000001",
    "--size=9223372036854775807k",  # suffix multiply overflow
    "--size=9007199254740992p",     # wrapped to 0
    "--size=-1",
    "--size=-50%",
    "--bs=50%",                  # percent not decoded for bs
    "--rate=-1",
    "--runtime=-5s",
    "--runtime=999999999999999999d",
    "--percentage_random=50%",
    "--percentile_list=nan",     # nan slips past range checks
    "--latency_percentile=nan",
    "--nice=-21",
    "--nice=20",
]

ACCEPT = [
    "--iodepth=1",
    "--iodepth=1024",
    "--numjobs=4",
    "--direct=1",
    "--direct=0",
    "--direct=0x1",
    "--size=16k",
    "--size=50%",
    "--size=1p",
    "--size=5z",
    "--offset=10%",
    "--io_size=50%",
    "--bs=4k",
    "--rate=8G",
    "--runtime=5s",
    "--runtime=5m",
    "--percentage_random=50",
    "--percentile_list=50:95:99.9",
    "--nice=-20",
    "--nice=19",
    "--nice=0",
]


def run(fio, opt):
    return subprocess.call([fio] + BASE + [opt],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)


def main():
    fio = sys.argv[1] if len(sys.argv) > 1 else "./fio"
    failed = 0
    for opt in REJECT:
        if run(fio, opt) == 0:
            print("FAILED: %s was accepted" % opt)
            failed += 1
    for opt in ACCEPT:
        if run(fio, opt) != 0:
            print("FAILED: %s was rejected" % opt)
            failed += 1
    if failed:
        print("%d parse range tests failed" % failed)
        return 1
    print("All %d parse range tests passed" % (len(REJECT) + len(ACCEPT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
