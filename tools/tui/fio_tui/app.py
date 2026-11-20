# SPDX-License-Identifier: GPL-2.0-only
# Copyright 2026 Nutanix Inc
# Author: Thanos Makatos <thanos.makatos@nutanix.com>

"""The Textual application: parameter editing, run control and live plots."""

from __future__ import annotations

import asyncio
import dataclasses
import fcntl
import os
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.theme import BUILTIN_THEMES
from textual.timer import Timer
from textual.widgets import DataTable, Footer, Input, Label, ProgressBar, Static, TextArea
from textual_plotext import PlotextPlot

from . import params as P
from .fio import DIRS, FioRun, Rates, Totals, fio_argv, parse_check
from .params import Param, Params

DEBOUNCE_S = 0.6
STOP_GRACE_S = 3.0
STDERR_KEEP = 20
DIR_COLORS = {"dark": ("cyan", "magenta", "yellow"), "light": ("blue", "red", "green")}
LIGHT_THEME = dataclasses.replace(
    BUILTIN_THEMES["textual-light"],
    name="fio-light", background="#FFFFFF", surface="#FFFFFF", panel="#EEEEEE",
)
THEMES = {"dark": "textual-dark", "light": LIGHT_THEME.name}
LOCK_ENV = "FIO_TUI_LOCK"
# what a shell (e.g. behind --wrap ssh) returns when it cannot find a command
EXIT_NOT_FOUND = 127


@dataclass
class Config:
    fio: str = "fio"
    wrap: list[str] = field(default_factory=list)
    interval_ms: int = 1000
    settle_s: float = 3.0
    log_dir: Path | None = None
    warning: str | None = None
    theme: str = "light"


@dataclass
class Sample:
    t: float
    segment: int
    rates: Rates


@dataclass
class Segment:
    """One fio run with a fixed set of parameters."""

    start_t: float
    change: str
    params: Params
    failed: bool = False
    end_t: float | None = None
    # how the parameters changed from the previous run, shown on the plots
    annotation: str = ""


class ParamTable(DataTable):
    BINDINGS = [
        Binding("left", "step(False)", "Step -", show=False),
        Binding("right", "step(True)", "Step ±"),
        Binding("enter,e", "edit", "Edit"),
        Binding("d,delete", "delete", "Delete"),
    ]

    def action_step(self, up: bool) -> None:
        self.app.step_selected(up)

    def action_edit(self) -> None:
        self.app.edit_selected()

    def action_delete(self) -> None:
        self.app.delete_selected()


HELP = [
    ("Parameters", [
        ("↑ ↓", "select an option"),
        ("← →", "step the value (bs/iodepth halve/double, rw/ioengine cycle, 0/1 toggle)"),
        ("Enter, e", "edit the value"),
        ("a", "add an option (key=value or flag)"),
        ("d, Del", "delete the option"),
        ("j", "edit all options at once (Ctrl+S applies, Esc cancels)"),
    ]),
    ("Runs", [
        ("Space", "start/stop fio"),
        ("r", "restart fio now"),
        ("w", "save the current job file"),
    ]),
    ("View", [
        ("m", "switch between IOPS and bandwidth"),
        ("i", "show/hide the IOPS/bandwidth plot"),
        ("l", "show/hide the latency plot"),
        ("[ ]", "zoom the time window in/out"),
        ("c", "switch the time axis between elapsed and wall clock"),
        ("t", "switch between light and dark theme"),
        ("h, ?", "show this help"),
        ("q", "quit"),
    ]),
]


class HelpScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape,h,question_mark,q", "close", "Close")]

    def compose(self) -> ComposeResult:
        text = Text()
        for section, keys in HELP:
            text.append(f"{section}\n", style="bold")
            for key, desc in keys:
                text.append(f"  {key:<10}", style="bold green")
                text.append(f"{desc}\n")
            text.append("\n")
        text.append("Changes restart fio after a short pause. Press Esc to close.", style="italic")
        with Vertical(id="help"):
            yield Static(text)

    def action_close(self) -> None:
        self.dismiss()


class ErrorScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape,enter,q", "close", "Close")]

    def __init__(self, title: str, body: str, hint: str | None = None) -> None:
        super().__init__()
        self.title_text = title
        self.body = body
        self.hint = hint

    def compose(self) -> ComposeResult:
        text = Text(self.title_text + "\n\n", style="bold red")
        text.append(self.body + "\n")
        if self.hint:
            text.append("\n" + self.hint + "\n", style="italic")
        text.append("\nPress Enter or Esc to close.", style="dim")
        with Vertical(id="error"):
            yield Static(text)

    def action_close(self) -> None:
        self.dismiss()


class PromptScreen(ModalScreen[str | None]):
    """Asks for a single line of text."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, prompt: str, value: str = "") -> None:
        super().__init__()
        self.prompt = prompt
        self.value = value

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label(self.prompt)
            yield Input(value=self.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.dismiss(event.value)

    def action_cancel(self) -> None:
        self.dismiss(None)


class JobEditScreen(ModalScreen[str | None]):
    """Edits all options at once, one per line."""

    BINDINGS = [
        Binding("ctrl+s", "apply", "Apply"),
        Binding("escape", "cancel", "Cancel"),
    ]

    def __init__(self, text: str) -> None:
        super().__init__()
        self.initial = text

    def compose(self) -> ComposeResult:
        with Vertical(id="job-editor"):
            yield Label("One option per line (key=value or flag). "
                        "Ctrl+S applies, Esc cancels.")
            yield TextArea(self.initial, show_line_numbers=True)

    def action_apply(self) -> None:
        self.dismiss(self.query_one(TextArea).text)

    def action_cancel(self) -> None:
        self.dismiss(None)


class FioTui(App):
    TITLE = "fio-tui"
    CSS = """
    #left { width: 50; }
    #params { height: 55%; border: round $accent; border-title-color: $text; }
    #runs { height: 45%; border: round $accent; }
    #thr { height: 3fr; }
    #lat { height: 2fr; }
    DataTable:focus { background-tint: $foreground 0%; }
    #progress { height: 1; padding: 0 1; }
    #progress-label { width: auto; }
    #progress-bar { width: 1fr; padding: 0 1; }
    #progress-bar Bar { width: 1fr; }
    #status { height: 1; padding: 0 1; }
    PromptScreen { align: center middle; }
    #dialog { width: 70; height: auto; padding: 1 2; border: thick $accent; background: $surface; }
    HelpScreen, ErrorScreen { align: center middle; }
    #error { width: 90; height: auto; max-height: 80%; padding: 1 2; border: thick $error;
             background: $surface; overflow-y: auto; }
    JobEditScreen { align: center middle; }
    #job-editor { width: 80; height: 80%; padding: 1 2; border: thick $accent; background: $surface; }
    #job-editor TextArea { height: 1fr; margin-top: 1; }
    #help { width: 90; height: auto; padding: 1 2; border: thick $accent; background: $surface; }
    """
    BINDINGS = [
        Binding("a", "add", "Add"),
        Binding("j", "edit_job", "Edit job"),
        Binding("space", "start_stop", "Start/stop"),
        Binding("r", "restart", "Restart"),
        Binding("m", "metric", "IOPS/BW"),
        Binding("i", "toggle_plot('thr')", "IOPS plot", show=False),
        Binding("l", "toggle_plot('lat')", "Latency plot", show=False),
        Binding("left_square_bracket", "zoom(0.5)", "Zoom in", key_display="["),
        Binding("right_square_bracket", "zoom(2)", "Zoom out", key_display="]"),
        Binding("w", "save", "Save job"),
        Binding("t", "toggle_theme", "Light/dark"),
        Binding("c", "toggle_clock", "Wall clock", show=False),
        Binding("h,question_mark", "help", "Help"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, cfg: Config, params: Params) -> None:
        super().__init__()
        self.cfg = cfg
        self.params = params
        self.metric = "iops"
        self.window_s = 120.0
        self.samples: list[Sample] = []
        self.segments: list[Segment] = []
        self.want_running = False
        self.started = time.monotonic()
        self.started_wall = time.time()
        self.wall_clock = False

        self.fio_run: FioRun | None = None
        self.starting = False
        self.stopping = False
        self.start_pending = False
        self.prev_totals: Totals | None = None
        self.finished = False
        self.next_run_id = 0
        self.stderr_lines: list[str] = []
        # the parameters of the last started run, restored if an edit is invalid
        self.applied: Params | None = None
        self.dirty_timer: Timer | None = None
        self.message: tuple[str, bool] | None = None
        self.csv = None
        self.log_dir: Path | None = None
        self.lock_file = None

    # ---- setup -------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Horizontal():
            with Vertical(id="left"):
                yield ParamTable(id="params", cursor_type="row", zebra_stripes=True)
                yield DataTable(id="runs", cursor_type="none")
            with Vertical():
                yield PlotextPlot(id="thr")
                yield PlotextPlot(id="lat")
        with Horizontal(id="progress"):
            yield Label(id="progress-label")
            yield ProgressBar(id="progress-bar", show_eta=False)
        yield Static(id="status")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#params", ParamTable)
        table.border_title = "Parameters"
        table.add_columns("option", "value")
        runs = self.query_one("#runs", DataTable)
        runs.border_title = f"Runs (mean after {self.cfg.settle_s:g}s)"
        runs.add_columns("#", "change", "time", "IOPS", "BW", "lat")
        self.register_theme(LIGHT_THEME)
        self.theme = THEMES[self.cfg.theme]
        self.refresh_params()
        self.set_interval(1.0, self.redraw)
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGHUP, signal.SIGTERM):
            loop.add_signal_handler(sig, lambda: self.run_worker(self.action_quit(), group="quit"))

        if not self.acquire_lock():
            self.set_message("another fio-tui session is running fio; this one stays idle", True)
            return
        if self.cfg.log_dir:
            self.log_dir = self.cfg.log_dir / time.strftime("%Y%m%d-%H%M%S")
            self.log_dir.mkdir(parents=True, exist_ok=True)
            self.csv = open(self.log_dir / "samples.csv", "w", buffering=1)
            self.csv.write("time_s,run," + ",".join(
                f"{d}_{m}" for m in ("iops", "bw", "lat_us") for d in DIRS) + "\n")
        if self.params.has_target():
            self.want_running = True
            self.request_restart()
        else:
            self.set_message("no target set: press 'a' and add filename=<file or device>, then Space")
        if self.cfg.warning:
            self.set_message(self.cfg.warning, True)
        self.redraw()

    def acquire_lock(self) -> bool:
        """In web mode every browser session is a separate process; a shared
        lock ensures only one of them drives fio at a time."""
        path = os.environ.get(LOCK_ENV)
        if not path:
            return True
        self.lock_file = open(path, "a")
        try:
            fcntl.flock(self.lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            self.lock_file.close()
            self.lock_file = None
            return False

    def now(self) -> float:
        return time.monotonic() - self.started

    def show_error(self, title: str, body: str, hint: str | None = None) -> None:
        if isinstance(self.screen, ErrorScreen):
            self.pop_screen()
        self.push_screen(ErrorScreen(title, body, hint))

    def set_message(self, msg: str | None, error: bool = False) -> None:
        self.message = (msg, error) if msg else None
        self.refresh_status()

    # ---- fio run control --------------------------------------------

    def request_restart(self) -> None:
        """Validates the current parameters, then stops the current run (if
        any) and starts a new one once it has exited. Invalid parameters are
        reverted and the current run is left alone."""
        if self.dirty_timer:
            self.dirty_timer.stop()
            self.dirty_timer = None
        if os.environ.get(LOCK_ENV) and not self.lock_file:
            return
        self.run_worker(self.validate_and_restart(), group="validate", exclusive=True)

    async def validate_and_restart(self) -> None:
        candidate = self.params.copy()
        try:
            rc, out = await parse_check(self.cfg.fio, self.cfg.wrap, candidate.to_job_file())
        except OSError as e:
            self.exit(return_code=1, message=f"fio-tui: cannot run fio: {e.strerror or e}")
            return
        if rc == EXIT_NOT_FOUND:
            self.exit(return_code=1, message=f"fio-tui: could not run {self.cfg.fio}: {out}")
            return
        if self.params != candidate:
            return  # edited again meanwhile; that edit triggers its own restart
        if rc != 0:
            if self.applied is not None:
                self.params = self.applied.copy()
                self.refresh_params()
            self.show_error("fio rejected the job", out or f"fio --parse-only exited with {rc}",
                            "The change was reverted." if self.applied else None)
            return
        if self.fio_run or self.starting:
            self.start_pending = True
            self.stop_fio()
        else:
            self.run_worker(self.start_fio(), group="fio")

    def stop_fio(self) -> None:
        run = self.fio_run
        if run and not self.stopping:
            run.signal(signal.SIGINT)
            self.stopping = True
            self.set_timer(STOP_GRACE_S, lambda: self.fio_run is run and run.kill_tree())
        self.refresh_status()

    async def start_fio(self) -> None:
        self.starting = True
        run_id = self.next_run_id
        self.next_run_id += 1
        job = self.params.to_job_file()
        if self.log_dir:
            (self.log_dir / f"run-{len(self.segments) + 1:03}.fio").write_text(job)
        argv = fio_argv(self.cfg.fio, self.cfg.wrap, self.cfg.interval_ms)
        try:
            run = await FioRun.start(run_id, argv, job)
        except OSError as e:
            self.starting = self.start_pending = self.want_running = False
            self.exit(return_code=1, message=f"fio-tui: cannot run {argv[0]}: {e.strerror or e}")
            return
        prev = self.segments[-1].params if self.segments else None
        self.segments.append(Segment(
            start_t=self.now(),
            change=self.params.diff(prev) if prev else "initial",
            params=self.params.copy(),
            annotation=self.params.changes(prev) if prev else "",
        ))
        self.applied = self.params.copy()
        self.fio_run, self.starting, self.stopping = run, False, False
        self.prev_totals = None
        self.stderr_lines = []
        self.finished = False
        self.set_message(None)
        self.refresh_runs()
        self.refresh_progress()
        if self.start_pending:
            self.start_pending = False
            self.request_restart()
        rc = await run.communicate(
            lambda t: self.on_report(run, t),
            lambda line: self.on_stderr(run, line),
        )
        self.on_exit(run, rc)

    def on_report(self, run: FioRun, totals: Totals) -> None:
        if run is not self.fio_run or self.stopping:
            return
        prev, self.prev_totals = self.prev_totals, totals
        self.refresh_progress()
        rates = Rates.between(prev, totals) if prev else None
        if not rates:
            return
        sample = Sample(self.now(), len(self.segments) - 1, rates)
        self.samples.append(sample)
        if self.csv:
            lat = ["" if v is None else f"{v:.2f}" for v in rates.lat_us]
            vals = [f"{v:.0f}" for v in rates.iops + rates.bw] + lat
            self.csv.write(f"{sample.t:.3f},{sample.segment + 1}," + ",".join(vals) + "\n")
        self.redraw()

    def on_stderr(self, run: FioRun, line: str) -> None:
        if run is self.fio_run and not self.stopping:
            self.stderr_lines = (self.stderr_lines + [line])[-STDERR_KEEP:]

    def on_exit(self, run: FioRun, rc: int) -> None:
        if run is not self.fio_run:
            return
        expected = self.stopping
        self.fio_run, self.stopping = None, False
        self.segments[-1].end_t = self.now()
        last = self.stderr_lines[-1] if self.stderr_lines else ""
        if rc == EXIT_NOT_FOUND and self.prev_totals is None:
            self.exit(return_code=1,
                      message=f"fio-tui: {' '.join(self.cfg.wrap)} could not run "
                              f"{self.cfg.fio}: {last or 'not found'}")
            return
        if not expected and rc == 0:
            self.finished = True
            self.set_message(f"run {len(self.segments)} finished; change a parameter or press r to run again")
        elif not expected:
            self.segments[-1].failed = True
            self.set_message(f"fio exited ({rc}) {last}", True)
            self.refresh_runs()
            self.show_error(f"fio failed (run {len(self.segments)}, exit code {rc})",
                            "\n".join(self.stderr_lines) or "fio printed no error message.",
                            "Fix the parameters; fio restarts after the next change.")
        self.refresh_progress()
        if self.start_pending:
            self.start_pending = False
            self.run_worker(self.start_fio(), group="fio")
        self.refresh_status()

    async def shutdown_fio(self) -> None:
        self.start_pending = False
        self.stop_fio()
        deadline = time.monotonic() + STOP_GRACE_S
        while self.fio_run and time.monotonic() < deadline:
            await asyncio.sleep(0.1)
        if self.fio_run:
            self.fio_run.kill_tree()
            try:
                await asyncio.wait_for(self.fio_run.proc.wait(), 1.0)
            except asyncio.TimeoutError:
                pass

    async def action_quit(self) -> None:
        await self.shutdown_fio()
        self.exit()

    async def on_unmount(self) -> None:
        await self.shutdown_fio()

    # ---- parameter editing -------------------------------------------

    def selected(self) -> int:
        return self.query_one("#params", ParamTable).cursor_row

    def mark_dirty(self) -> None:
        self.refresh_params()
        if self.dirty_timer:
            self.dirty_timer.stop()
        if self.want_running:
            self.dirty_timer = self.set_timer(DEBOUNCE_S, self.request_restart)

    def apply_now(self) -> None:
        """Applies an explicit edit immediately rather than after the debounce."""
        self.refresh_params()
        if not self.want_running and not self.segments and self.params.has_target():
            self.want_running = True
        if self.want_running:
            self.request_restart()

    def step_selected(self, up: bool) -> None:
        if not self.params.items:
            return
        p = self.params.items[self.selected()]
        value = P.step(p.key, p.value, up)
        if value is None:
            self.set_message(f"no preset steps for '{p.key}', press Enter to edit")
            return
        p.value = value
        self.mark_dirty()

    def edit_selected(self) -> None:
        if not self.params.items:
            return
        p = self.params.items[self.selected()]

        def done(value: str | None) -> None:
            if value is None:
                return
            new = Param(p.key, value.strip() or None)
            if err := P.check(new):
                self.show_error("Invalid value", err)
                return
            p.value = new.value
            self.apply_now()

        self.push_screen(PromptScreen(f"{p.key} (empty for a flag):", p.value or ""), done)

    def delete_selected(self) -> None:
        if self.params.items:
            del self.params.items[self.selected()]
            self.mark_dirty()

    def action_add(self) -> None:
        def done(value: str | None) -> None:
            if value is None or not value.strip():
                return
            p = Param.parse(value)
            err = P.check(p) if p else f"cannot parse '{value}', expected key=value or a flag"
            if err:
                self.show_error("Invalid option", err)
                return
            self.params.push(p)
            self.apply_now()
            keys = [q.key for q in self.params.items]
            self.query_one("#params", ParamTable).move_cursor(row=keys.index(p.key))

        self.push_screen(PromptScreen("Add option (key=value or flag):"), done)

    def action_edit_job(self, text: str | None = None) -> None:
        def done(text: str | None) -> None:
            if text is None:
                return
            try:
                new = Params.from_text(text)
            except ValueError as e:
                # reopen with the user's text so the edits are not lost
                self.action_edit_job(text)
                self.show_error("Invalid job", str(e))
                return
            if new == self.params:
                return
            self.params = new
            self.apply_now()

        self.push_screen(JobEditScreen(self.params.to_text() if text is None else text), done)

    def action_start_stop(self) -> None:
        if self.want_running:
            self.want_running = self.start_pending = False
            if self.dirty_timer:
                self.dirty_timer.stop()
            self.stop_fio()
        else:
            self.want_running = True
            self.request_restart()

    def action_restart(self) -> None:
        self.want_running = True
        self.request_restart()

    def action_metric(self) -> None:
        self.metric = "bw" if self.metric == "iops" else "iops"
        self.redraw()

    def action_toggle_plot(self, name: str) -> None:
        plot = self.query_one(f"#{name}", PlotextPlot)
        other = self.query_one("#lat" if name == "thr" else "#thr", PlotextPlot)
        if plot.display and not other.display:
            self.set_message("at least one plot must stay visible")
            return
        plot.display = not plot.display
        self.redraw()

    def action_toggle_clock(self) -> None:
        self.wall_clock = not self.wall_clock
        self.redraw()

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def theme_name(self) -> str:
        return "light" if self.theme == THEMES["light"] else "dark"

    def action_toggle_theme(self) -> None:
        self.theme = THEMES["dark" if self.theme_name() == "light" else "light"]
        self.refresh_params()
        self.redraw()

    def action_zoom(self, factor: float) -> None:
        self.window_s = min(3600.0, max(10.0, self.window_s * factor))
        self.redraw()

    def action_save(self) -> None:
        path = Path(f"fio-tui-{max(1, len(self.segments))}.fio")
        try:
            path.write_text(self.params.to_job_file())
            self.set_message(f"saved {path}")
        except OSError as e:
            self.set_message(f"writing {path}: {e}", True)

    # ---- rendering ---------------------------------------------------

    def ui_alive(self) -> bool:
        """False while shutting down, after the widgets have been removed."""
        return bool(self.query("#status"))

    def refresh_params(self) -> None:
        if not self.ui_alive():
            return
        table = self.query_one("#params", ParamTable)
        row = table.cursor_row
        table.clear()
        for p in self.params.items:
            table.add_row(Text(p.key, style="green"), p.value or "")
        if self.params.items:
            table.move_cursor(row=min(row, len(self.params.items) - 1))

    def segment_stats(self, index: int) -> tuple[float, float, float | None] | None:
        """Mean IOPS, bandwidth and latency of a run, excluding the settle time."""
        start = self.segments[index].start_t + self.cfg.settle_s
        picked = [s.rates for s in self.samples if s.segment == index and s.t >= start]
        if not picked:
            return None
        iops = sum(sum(r.iops) for r in picked) / len(picked)
        bw = sum(sum(r.bw) for r in picked) / len(picked)
        weighted = [(lat * r.iops[i], r.iops[i]) for r in picked
                    for i, lat in enumerate(r.lat_us) if lat is not None]
        weight = sum(w for _, w in weighted)
        lat = sum(v for v, _ in weighted) / weight if weight else None
        return iops, bw, lat

    def refresh_runs(self) -> None:
        if not self.ui_alive():
            return
        table = self.query_one("#runs", DataTable)
        table.clear()
        for i, seg in enumerate(self.segments):
            duration = fmt_secs((seg.end_t or self.now()) - seg.start_t)
            stats = self.segment_stats(i)
            if stats is None:
                vals = ["failed", "", ""] if seg.failed else ["-", "-", "-"]
                style = "red" if seg.failed else ""
                table.add_row(str(i + 1), Text(seg.change, style=style), Text(duration, style=style),
                              *[Text(v, style=style) for v in vals])
            else:
                iops, bw, lat = stats
                table.add_row(str(i + 1), seg.change, duration, human(iops), human_bytes(bw),
                              fmt_us(lat) if lat is not None else "-")
        table.scroll_end(animate=False)

    def refresh_progress(self) -> None:
        if not self.ui_alive():
            return
        label = self.query_one("#progress-label", Label)
        bar = self.query_one("#progress-bar", ProgressBar)
        totals = self.prev_totals
        seg = self.segments[-1] if self.segments else None
        run = f"Run {len(self.segments)}: "
        if self.finished:
            label.update(run + "finished")
            bar.update(total=100, progress=100)
        elif not self.fio_run or self.stopping or seg is None:
            label.update("No run" if seg is None else run + "stopped")
            bar.update(total=100, progress=0)
        elif totals is None:
            label.update(run + "starting")
            bar.update(total=None)
        elif seg.params.get("runtime") is None and seg.params.get("time_based") is None:
            label.update(run + f"{fmt_secs(totals.elapsed_s)} elapsed, continuous "
                               "(add runtime=<secs> for a timed run)")
            bar.update(total=None)
        elif totals.eta_s is None:
            label.update(run + f"{fmt_secs(totals.elapsed_s)} elapsed, ETA unknown (ramping up?)")
            bar.update(total=None)
        else:
            label.update(run + f"{fmt_secs(totals.elapsed_s)} elapsed, ETA {fmt_secs(totals.eta_s)}")
            bar.update(total=totals.elapsed_s + totals.eta_s, progress=totals.elapsed_s)

    def refresh_status(self) -> None:
        if not self.ui_alive():
            return
        if self.fio_run and not self.stopping:
            state = Text(f" ● running run {len(self.segments)} (pid {self.fio_run.pid}) ", style="green")
        elif self.fio_run or self.starting:
            warn = "dark_orange3" if self.theme_name() == "light" else "yellow"
            state = Text(" ◌ restarting " if self.want_running else " ◌ stopping ", style=warn)
        else:
            state = Text(" ■ stopped ", style="red")
        if self.message:
            msg, error = self.message
            state.append(" " + msg, style="red" if error else "")
        self.query_one("#status", Static).update(state)

    def redraw(self) -> None:
        if not self.ui_alive():
            return
        # the plot fills from the left until the window is full, then scrolls
        x1 = max(self.now(), self.window_s)
        x0 = x1 - self.window_s
        visible = [s for s in self.samples if s.t >= x0]
        markers = [(seg.start_t, seg.annotation) for seg in self.segments if seg.start_t >= x0]

        if self.metric == "iops":
            title, unit, scale = "IOPS", *_unit(visible, lambda r: r.iops, 1000, ["", "k", "M", "G"])
            value = lambda r, i: r.iops[i]
        else:
            title, unit, scale = "Bandwidth", *_unit(visible, lambda r: r.bw, 1024,
                                                      ["B/s", "KiB/s", "MiB/s", "GiB/s"])
            value = lambda r, i: r.bw[i]
        now_total = ""
        if visible:
            last = visible[-1].rates
            total = sum(last.iops) if self.metric == "iops" else sum(last.bw)
            now_total = f" - now {human(total) if self.metric == 'iops' else human_bytes(total)}"
        # IOPS: whole thousands, but millions need decimals to show changes
        ydecimals = (2 if unit in ("M", "G") else 0) if self.metric == "iops" else None
        unit = f" ({unit})" if unit else ""
        self._plot("#thr", f"{title}{unit}{now_total}", (x0, x1), visible, markers,
                   lambda r, i: value(r, i) / scale, ydecimals)
        self._plot("#lat", "Mean latency (µs)", (x0, x1), visible, markers,
                   lambda r, i: r.lat_us[i])
        self.refresh_runs()
        self.refresh_progress()
        self.refresh_status()

    def _plot(self, selector, title, xlim, samples, markers, value, ydecimals=None) -> None:
        widget = self.query_one(selector, PlotextPlot)
        plt = widget.plt
        plt.clear_figure()
        plt.title(title)
        plt.xlim(*xlim)
        plt.xlabel("Time")
        if self.wall_clock:
            x0, x1 = xlim
            ticks = [x0 + (x1 - x0) * k / 4 for k in range(5)]
            plt.xticks(ticks, [time.strftime("%H:%M:%S", time.localtime(self.started_wall + t))
                               for t in ticks])
        colors = DIR_COLORS[self.theme_name()]
        ymax = 0.0
        for i, name in enumerate(DIRS):
            points = [(s.t, value(s.rates, i)) for s in samples]
            points = [(x, y) for x, y in points if y is not None]
            if not any(y > 0 for _, y in points):
                continue
            ymax = max(ymax, max(y for _, y in points))
            plt.plot([x for x, _ in points], [y for _, y in points],
                     label=name, color=colors[i], marker="braille")
        top = ymax * 1.15 if ymax > 0 else 1
        plt.ylim(0, top)
        if ydecimals is not None:
            ticks = [top * k / 5 for k in range(6)]
            plt.yticks(ticks, [f"{t:.{ydecimals}f}" for t in ticks])
        x0, x1 = xlim
        cols = max(1, widget.size.width - 8)  # roughly, minus the y axis and frame
        for i, (x, label) in enumerate(markers):
            plt.vline(x, "gray")
            if not label:
                continue
            # keep the label clear of the next marker
            end = markers[i + 1][0] if i + 1 < len(markers) else x1
            room = int((end - x) / (x1 - x0) * cols) - 2
            if room < 4:
                continue
            if len(label) > room:
                label = label[:room - 1] + "…"
            plt.text(label, x + (x1 - x0) / cols, top * 0.97, color="gray", alignment="left")
        widget.refresh()


def _unit(samples, get, base, units) -> tuple[str, float]:
    peak = max((sum(get(s.rates)) for s in samples), default=0.0)
    i = 0
    while peak >= base ** (i + 1) and i + 1 < len(units):
        i += 1
    return units[i], float(base ** i)


def human(v: float) -> str:
    for div, unit in ((1e9, "G"), (1e6, "M"), (1e3, "k")):
        # 999.6k would round to "1000k"
        if v >= div or round(v / div * 1000) >= 1000:
            v /= div
            return f"{v:.0f}{unit}" if unit == "k" else f"{v:.2f}{unit}"
    return f"{v:.0f}"


def human_bytes(v: float) -> str:
    units = ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"]
    i = 0
    while v >= 1024 and i + 1 < len(units):
        v /= 1024
        i += 1
    return f"{v:.0f}{units[i]}" if v >= 100 or i == 0 else f"{v:.1f}{units[i]}"


def fmt_secs(s: int) -> str:
    h, rem = divmod(int(s), 3600)
    m, s = divmod(rem, 60)
    return f"{h}h{m:02}m{s:02}s" if h else f"{m}m{s:02}s" if m else f"{s}s"


def fmt_us(v: float) -> str:
    if v >= 1e6:
        return f"{v / 1e6:.1f}s"
    if v >= 1e3:
        return f"{v / 1e3:.1f}ms"
    return f"{v:.0f}µs"
