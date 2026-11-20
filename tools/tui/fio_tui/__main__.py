# SPDX-License-Identifier: GPL-2.0-only
# Copyright 2026 Nutanix Inc
# Author: Thanos Makatos <thanos.makatos@nutanix.com>

"""Live fio performance plots with on-the-fly workload changes.

Runs a single fio job and plots per-interval IOPS, bandwidth and latency.
Whenever a parameter is changed, the running fio is stopped and restarted with
the new job, and the change is marked on the plots.

The initial job is built from the defaults, then JOBFILE (its [global] section
and first job section), then any key=value arguments, e.g.:

  fio-tui filename=/dev/nvme0n1 rw=randwrite bs=16k

With --web the same interface is served to a browser instead of the terminal.
"""

from __future__ import annotations

import argparse
import getpass
import os
import shlex
import shutil
import sys
import tempfile
from pathlib import Path

from .app import LOCK_ENV, Config, FioTui
from .params import Param, Params, check


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="fio-tui", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("items", nargs="*", metavar="JOBFILE|KEY=VALUE",
                    help="a fio job file and/or job options as key=value (or bare flags)")
    ap.add_argument("--fio", default="fio", help="fio binary to run (default: %(default)s)")
    ap.add_argument("--wrap", metavar="CMD",
                    help='command prefix to run fio with, e.g. "sudo" or "ssh storage-host"; '
                         "the job file is passed on stdin, so fio need not see local files")
    ap.add_argument("--interval", type=int, default=1000, metavar="MS",
                    help="status report interval in milliseconds (default: %(default)s)")
    ap.add_argument("--settle", type=float, default=3.0, metavar="SECS",
                    help="seconds after each restart excluded from the per-run means "
                         "(default: %(default)s)")
    ap.add_argument("--log-dir", type=Path, metavar="DIR",
                    help="save each run's job file and all samples (CSV) under DIR/<timestamp>/")
    ap.add_argument("--no-defaults", action="store_true",
                    help="don't start from the built-in default options")
    ap.add_argument("--theme", choices=("light", "dark"), default="light",
                    help="color theme, toggled with 't' (default: %(default)s)")
    web = ap.add_argument_group("web interface")
    web.add_argument("--web", action="store_true", help="serve the interface over HTTP")
    web.add_argument("--host", default="localhost", help="address to listen on (default: %(default)s)")
    web.add_argument("--port", type=int, default=8000, help="port to listen on (default: %(default)s)")
    web.add_argument("--public-url", metavar="URL",
                     help="URL the browser should use, if behind a proxy or port forward")
    args = ap.parse_args(argv)
    if args.interval < 100:
        ap.error("--interval must be at least 100")
    return args


def build_params(args: argparse.Namespace) -> tuple[Params, str | None]:
    params = Params() if args.no_defaults else Params.defaults()
    warning = None
    for item in args.items:
        if "=" not in item and Path(item).is_file():
            loaded, warning = Params.load_job_file(Path(item))
            for p in loaded.items:
                if err := check(p):
                    raise ValueError(f"{item}: {err}")
                params.push(p)
        else:
            p = Param.parse(item)
            if p is None:
                raise ValueError(f"cannot parse '{item}', expected a job file or key=value")
            if err := check(p):
                raise ValueError(err)
            params.push(p)
    return params, warning


def child_argv(args: argparse.Namespace) -> list[str]:
    """Arguments for the per-session processes started by the web server."""
    argv = ["--fio", args.fio, "--interval", str(args.interval), "--settle", str(args.settle),
            "--theme", args.theme]
    if args.wrap:
        argv += ["--wrap", args.wrap]
    if args.log_dir:
        argv += ["--log-dir", str(args.log_dir.resolve())]
    if args.no_defaults:
        argv.append("--no-defaults")
    for item in args.items:
        argv.append(str(Path(item).resolve()) if "=" not in item and Path(item).is_file() else item)
    return argv


def serve(args: argparse.Namespace) -> None:
    from textual_serve.server import Server

    if args.host not in ("localhost", "127.0.0.1", "::1"):
        print(f"warning: anyone who can reach {args.host}:{args.port} can run fio with arbitrary "
              f"options as user {getpass.getuser()}", file=sys.stderr)
    pkg_parent = str(Path(__file__).resolve().parent.parent)
    os.environ["PYTHONPATH"] = os.pathsep.join(
        p for p in (pkg_parent, os.environ.get("PYTHONPATH")) if p)
    lock = Path(tempfile.gettempdir()) / f"fio-tui-{os.getuid()}-{args.port}.lock"
    os.environ[LOCK_ENV] = str(lock)
    command = shlex.join([sys.executable, "-m", "fio_tui", *child_argv(args)])
    Server(command, host=args.host, port=args.port, title="fio-tui",
           public_url=args.public_url).serve()


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        params, warning = build_params(args)
    except (OSError, ValueError) as e:
        print(f"fio-tui: {e}", file=sys.stderr)
        return 1
    # with --wrap, fio is looked up by the wrapper (possibly on another host)
    if not args.wrap and not shutil.which(args.fio):
        print(f"fio-tui: fio binary '{args.fio}' not found, use --fio PATH", file=sys.stderr)
        return 1
    if args.web:
        serve(args)
        return 0
    cfg = Config(
        fio=args.fio,
        wrap=shlex.split(args.wrap) if args.wrap else [],
        interval_ms=args.interval,
        settle_s=args.settle,
        log_dir=args.log_dir,
        warning=warning,
        theme=args.theme,
    )
    app = FioTui(cfg, params)
    app.run()
    return app.return_code or 0


if __name__ == "__main__":
    sys.exit(main())
