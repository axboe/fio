# SPDX-License-Identifier: GPL-2.0-only
# Copyright 2026 Nutanix Inc
# Author: Thanos Makatos <thanos.makatos@nutanix.com>

import pytest

from fio_tui.params import Param, Params, check


@pytest.mark.parametrize("text,ok", [
    ("bs=4k", True),
    ("zero_buffers", True),
    ("hugepage-size=2m", True),
    ("9x=1", False),
    ("-x=1", False),
    ("x.y=1", False),
    ("filename=[global]", False),
    ("filename=a\x01b", False),
])
def test_check(text, ok):
    assert (check(Param.parse(text)) is None) == ok


def test_changes():
    a = Params.defaults()
    b = a.copy()
    b.push(Param.parse("rw=read"))
    b.push(Param.parse("time_based"))
    b.items = [p for p in b.items if p.key != "numjobs"]
    assert b.changes(a) == "rw randread → read, +time_based, -numjobs"
    assert a.changes(a) == "restart"


def test_from_text_round_trip():
    a = Params.defaults()
    assert Params.from_text(a.to_text()) == a


def test_from_text():
    p = Params.from_text("# comment\n\n  bs=64k \n; other\ntime_based\n--iodepth=8\nbs=128k\n")
    assert [str(x) for x in p.items] == ["bs=128k", "time_based", "iodepth=8"]


def test_from_text_errors():
    for text, msg in [("bs=4k\n[job]\n", "line 2: sections"),
                      ("bs=4k\nbad key=1\n", "line 2: cannot parse"),
                      ("9x=1\n", "line 1: invalid option name")]:
        with pytest.raises(ValueError, match=msg):
            Params.from_text(text)
