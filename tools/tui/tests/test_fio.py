# SPDX-License-Identifier: GPL-2.0-only
# Copyright 2026 Nutanix Inc
# Author: Thanos Makatos <thanos.makatos@nutanix.com>

import json

from fio_tui.fio import Rates, ReportSplitter


def report(ts: int, ios: int) -> str:
    obj = {
        "timestamp_ms": ts,
        "jobs": [{
            "read": {"io_bytes": ios * 4096, "total_ios": ios, "lat_ns": {"mean": 100.0, "N": ios}},
            "write": {"io_bytes": 0, "total_ios": 0},
        }],
    }
    return json.dumps(obj, indent=2) + "\n"


def test_report_stream():
    text = "noise\n" + report(1000, 10) + "fio: terminating on signal 2\n" + report(1500, 60)
    splitter = ReportSplitter()
    got = [t for line in text.splitlines(keepends=True) if (t := splitter.feed(line))]
    assert len(got) == 2
    r = Rates.between(got[0], got[1])
    assert r.iops[0] == 100.0
    assert r.bw[0] == 100.0 * 4096
    assert r.lat_us[0] == 0.1
    assert r.lat_us[1] is None
