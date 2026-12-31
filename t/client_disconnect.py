#!/usr/bin/env python3
"""
# client_disconnect.py
#
# Test that a fio client gives up with an error message when it can't reach
# the server or loses the connection.
#
# USAGE
# see python3 client_disconnect.py --help
#
# EXAMPLES
# python3 t/client_disconnect.py
# python3 t/client_disconnect.py -f ./fio
#
# REQUIREMENTS
# Python 3.6
#
"""
import os
import sys
import socket
import argparse
import tempfile
import threading
import subprocess
from pathlib import Path

TIMEOUT = 20
MAX_OUTPUT = 4096


class LostServer:
    """
    Drop every connection as soon as the client has sent something.

    The connection is reset. With shutdown=True it is shut down first, then the
    next send of the client raises SIGPIPE instead of failing with ECONNRESET.
    """

    def __init__(self, shutdown=False):
        self.shutdown = shutdown
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        """Serve until the script exits."""

        while True:
            conn, _ = self.sock.accept()
            # Closing a socket that still has data to read resets the connection
            conn.recv(1)
            if self.shutdown:
                conn.shutdown(socket.SHUT_WR)
            conn.close()


def unused_port():
    """Return a port that nobody listens on."""

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run_client(fio_path, args):
    """Run a client. Return its exit code, None after a timeout, and output."""

    # A broken client can write gigabytes, so don't collect that in memory
    with tempfile.TemporaryFile() as out:
        try:
            ret = subprocess.run([fio_path] + args, stdout=out, timeout=TIMEOUT,
                                 stderr=subprocess.STDOUT, check=False).returncode
        except subprocess.TimeoutExpired:
            ret = None
        size = out.seek(0, os.SEEK_END)
        out.seek(0)
        return ret, size, out.read(MAX_OUTPUT).decode(errors="replace")


def main():
    """Run the tests."""

    parser = argparse.ArgumentParser()
    parser.add_argument('-f', '--fio', help='path to fio executable (e.g., ./fio)')
    args = parser.parse_args()

    if args.fio:
        fio_path = str(Path(args.fio).absolute())
    else:
        fio_path = os.path.join(os.path.dirname(__file__), '../fio')
    print(f"fio path is {fio_path}")

    reset_port = LostServer().port
    closed_port = LostServer(shutdown=True).port
    job = [os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "client_server", "test01.fio")]
    lost = ["failed to start the job", "failed to send job file", "disconnected"]

    # name, client arguments, messages of which one must be in the output
    tests = [
        ("connection reset, local job file",
         [f"--client=127.0.0.1,{reset_port}"] + job, lost),
        ("connection reset, remote job file",
         [f"--client=127.0.0.1,{reset_port}", "--remote-config=test.fio"], lost),
        ("connection reset, server given by name",
         [f"--client=localhost,{reset_port}"] + job, lost),
        # one send for each job file, so that some come after the shutdown
        ("connection closed, many job files",
         [f"--client=127.0.0.1,{closed_port}"] + job * 50, lost),
        ("connection refused",
         [f"--client=127.0.0.1,{unused_port()}"] + job, ["failed to connect"]),
    ]

    failed = 0
    for name, client_args, messages in tests:
        ret, size, output = run_client(fio_path, client_args)
        if ret is None:
            reason = f"no exit after {TIMEOUT} seconds"
        elif ret != 1:
            reason = f"exit code {ret} instead of 1"
        elif size > MAX_OUTPUT:
            reason = f"{size} bytes of output"
        elif not any(message in output for message in messages):
            reason = "no useful error message"
        else:
            print(f"PASSED: {name}")
            continue

        failed += 1
        print(f"FAILED: {name}: {reason}")
        print("\n".join(f"    {line}" for line in output.splitlines()[:5]))

    sys.exit(failed)


if __name__ == '__main__':
    main()
