# SPDX-License-Identifier: GPL-2.0-only
# Copyright 2026 Nutanix Inc
# Author: Thanos Makatos <thanos.makatos@nutanix.com>

from pathlib import Path

import pytest

from fio_tui.params import Param, Params, step


@pytest.mark.parametrize("key,value,up,expected", [
    ("bs", "4k", True, "8k"),
    ("bs", "4k", False, "2k"),
    ("bs", "1k", False, "512"),
    ("bs", "512k", True, "1m"),
    ("iodepth", "32", True, "64"),
    ("iodepth", "1", False, "1"),
    ("iodepth", "1", True, "2"),
    ("numjobs", "2", False, "1"),
    ("direct", "1", True, "0"),
    ("rwmixread", "95", True, "100"),
    ("rw", "randread", True, "randwrite"),
    ("rw", "read", False, "trimwrite"),
    ("bs", "4k-8k", True, None),
    ("filename", "/dev/sda", True, None),
])
def test_step(key, value, up, expected):
    assert step(key, value, up) == expected


def test_diff_and_parse():
    a = Params.defaults()
    b = a.copy()
    b.push(Param.parse("iodepth=64"))
    b.push(Param.parse("--time_based"))
    assert b.diff(a) == "iodepth=64 time_based"
    assert a.diff(b) == "iodepth=32 -time_based"
    assert a.diff(a) == "(same)"
    assert Param.parse("bad key=1") is None


def test_load_job_file(tmp_path: Path):
    job = tmp_path / "j.fio"
    job.write_text("; comment\n[global]\nbs=8k\ndirect=1\n[a]\nrw=write\ntime_based\n[b]\nrw=read\n")
    params, warning = Params.load_job_file(job)
    assert [str(p) for p in params.items] == ["bs=8k", "direct=1", "rw=write", "time_based"]
    assert "b" in warning
    assert "[fio-tui]\nbs=8k\n" in params.to_job_file()
