# fio-tui

fio-tui is a Python wrapper around fio that internally starts fio and presents a
live graph of the workload's performance (IOPS or bandwidth) and latency. It
also allows setting common jobs parameters on the fly or editing the entire job
file. When a parameter is changed, or the editor exiting, `fio-tui` restarts fio
with the new job specification. It also keeps a list of jobs parameter changes.

## Installation

fio-tui requires python3.9 or greater and the following packages:
- textual >= 1.0
- textual-plotext >= 1.0
- textual-serve >= 1.1

To install in a virtual environment run:

```
python3 -m venv tools/tui/.venv && tools/tui/.venv/bin/pip install -e tools/tui
```

## Usage

To spawn the TUI run `toos/tui/fio-tui`. There's no option currently to spawn
the TUI via some fio option.

To specify arguments at invocation time pass key=value pairs after the optional
arguments, e.g.:

```
tools/tui/fio-tui ioengine=sync
```

### Remote Mode

`fio-tui` can run fio remotely, to do this specify the `--wrap` option:

```
tools/tui/fio-tui --wrap "ssh HOST"
```

### Web Mode

`fio-tui` can also act as a HTTP web server, to enable this mode run:

```
tools/tui/fio-tui --web --host 127.0.0.1 --port PORT
```

And open your browser at 127.0.0.1:PORT.
