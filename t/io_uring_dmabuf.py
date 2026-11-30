#!/usr/bin/env python3

"""
# io_uring_dmabuf.py
#
# Test dmabuf backed fixed buffers with the io_uring ioengine.
#
# USAGE
# See python3 io_uring_dmabuf.py --help
#
# EXAMPLES (THIS IS A DESTRUCTIVE TEST!!)
# python3 t/io_uring_dmabuf.py --dut /dev/nvme1n1 -f ./fio
# python3 t/io_uring_dmabuf.py --dut /dev/nvme1n1 /dev/nvme2n1 --dmabuf rocm
#
# REQUIREMENTS
# Python 3.6
# Linux 7.4 or later
# NVMe block device(s) that are not multipath devices
# /dev/udmabuf for --dmabuf udmabuf
# An AMD GPU and fio configured with --enable-rocm-dmabuf for --dmabuf rocm
#
"""

import os
import sys
import time
import locale
import argparse
from pathlib import Path
from fiotestlib import FioJobCmdTest, run_fio_tests
from fiotestcommon import SUCCESS_NONZERO


class DmabufTest(FioJobCmdTest):
    """
    io_uring dmabuf test class.
    """

    def setup(self, parameters):
        """Setup a test."""

        fio_args = [
            "--name=io_uring_dmabuf",
            "--ioengine=io_uring",
            f"--filename={self.fio_opts['filename']}",
            f"--dmabuf={self.fio_opts['dmabuf']}",
            f"--rw={self.fio_opts['rw']}",
            f"--output={os.path.basename(self.filenames['output'])}",
            f"--output-format={self.fio_opts['output-format']}",
        ]
        for opt in ['direct', 'bs', 'bsrange', 'iodepth', 'size', 'io_size',
                    'number_ios', 'verify', 'do_verify', 'refill_buffers',
                    'registerfiles', 'sqthread_poll', 'hipri', 'numjobs',
                    'offset_increment', 'file_service_type']:
            if opt in self.fio_opts:
                option = f"--{opt}={self.fio_opts[opt]}"
                fio_args.append(option)

        super().setup(fio_args)

    def check_result(self):
        super().check_result()

        if not self.passed:
            return

        # A job that has to be rejected may also fail for another reason,
        # such as a bad device, so look for the message of the check
        if 'errmsg' in self.fio_opts:
            with open(self.filenames['stderr'], 'r',
                      encoding=locale.getpreferredencoding()) as file:
                if self.fio_opts['errmsg'] not in file.read():
                    self.failure_reason = f"{self.failure_reason} " \
                        f"'{self.fio_opts['errmsg']}' not in stderr,"
                    self.passed = False

        if 'ddirs' not in self.fio_opts:
            return

        for job in self.json_data['jobs']:
            if job['error']:
                print(f"Job {job['jobname']} failed with error {job['error']}")
                self.passed = False
            if not self.check_all_ddirs(self.fio_opts['ddirs'], job):
                self.passed = False


TEST_LIST = [
    {
        # Sequential write, then read the data back and verify it
        "test_id": 1,
        "fio_opts": {
            "rw": 'write',
            "direct": 1,
            "bs": '64k',
            "iodepth": 32,
            "size": '256M',
            "verify": 'crc32c',
            "ddirs": ['read', 'write'],
            },
        "test_class": DmabufTest,
    },
    {
        # Mixed random IO with variable block sizes and verification, the
        # buffers are addressed by offset into a single registration
        "test_id": 2,
        "fio_opts": {
            "rw": 'randrw',
            "direct": 1,
            "bsrange": '4k-128k',
            "iodepth": 64,
            "size": '256M',
            "verify": 'crc32c',
            "ddirs": ['read', 'write'],
            },
        "test_class": DmabufTest,
    },
    {
        # Random reads without verification
        "test_id": 3,
        "fio_opts": {
            "rw": 'randread',
            "direct": 1,
            "bs": '4k',
            "iodepth": 128,
            "number_ios": 65536,
            "ddirs": ['read'],
            },
        "test_class": DmabufTest,
    },
    {
        # Writes with refilled buffers and without verification
        "test_id": 4,
        "fio_opts": {
            "rw": 'randwrite',
            "direct": 1,
            "bs": '16k',
            "iodepth": 16,
            "size": '128M',
            "refill_buffers": 1,
            "ddirs": ['write'],
            },
        "test_class": DmabufTest,
    },
    {
        # Registered files have to be the files the buffers are bound to
        "test_id": 5,
        "fio_opts": {
            "rw": 'write',
            "direct": 1,
            "bs": '64k',
            "iodepth": 32,
            "size": '256M',
            "verify": 'crc32c',
            "registerfiles": 1,
            "ddirs": ['read', 'write'],
            },
        "test_class": DmabufTest,
    },
    {
        # SQ thread polling, which implies registered files
        "test_id": 6,
        "fio_opts": {
            "rw": 'randrw',
            "direct": 1,
            "bs": '8k',
            "iodepth": 32,
            "size": '128M',
            "verify": 'crc32c',
            "sqthread_poll": 1,
            "ddirs": ['read', 'write'],
            },
        "test_class": DmabufTest,
    },
    {
        # Several jobs, each with its own dmabuf, and switching between
        # the files for every IO if more than one device was given
        "test_id": 7,
        "fio_opts": {
            "rw": 'randwrite',
            "direct": 1,
            "bs": '32k',
            "iodepth": 16,
            "size": '64M',
            "numjobs": 4,
            "offset_increment": '64M',
            "file_service_type": 'roundrobin:1',
            "verify": 'crc32c',
            "ddirs": ['read', 'write'],
            },
        "test_class": DmabufTest,
    },
    {
        # Polled IO is not supported and has to be rejected
        "test_id": 101,
        "fio_opts": {
            "rw": 'read',
            "direct": 1,
            "bs": '4k',
            "size": '16M',
            "hipri": 1,
            "errmsg": 'dmabuf cannot be combined with hipri',
            },
        "test_class": DmabufTest,
        "success": SUCCESS_NONZERO,
    },
    {
        # Buffered IO is not supported and has to be rejected
        "test_id": 102,
        "fio_opts": {
            "rw": 'read',
            "direct": 0,
            "bs": '4k',
            "size": '16M',
            "errmsg": 'dmabuf requires direct=1',
            },
        "test_class": DmabufTest,
        "success": SUCCESS_NONZERO,
    },
    {
        # IO buffers of more than 4GiB have to be rejected
        "test_id": 103,
        "fio_opts": {
            "rw": 'read',
            "direct": 1,
            "bs": '1G',
            "iodepth": 8,
            "size": '1G',
            "errmsg": 'has to be under 4GiB',
            },
        "test_class": DmabufTest,
        "success": SUCCESS_NONZERO,
    },
]


def parse_args():
    """Parse command-line arguments."""

    parser = argparse.ArgumentParser()
    parser.add_argument('-d', '--debug', help='Enable debug messages', action='store_true')
    parser.add_argument('-f', '--fio', help='path to file executable (e.g., ./fio)')
    parser.add_argument('-a', '--artifact-root', help='artifact root directory')
    parser.add_argument('-s', '--skip', nargs='+', type=int,
                        help='list of test(s) to skip')
    parser.add_argument('-o', '--run-only', nargs='+', type=int,
                        help='list of test(s) to run, skipping all others')
    parser.add_argument('--dut', nargs='+', required=True,
                        help='target device(s) to test (e.g., /dev/nvme1n1). '
                        'WARNING: THIS IS A DESTRUCTIVE TEST')
    parser.add_argument('--dmabuf', default='udmabuf', choices=['udmabuf', 'rocm'],
                        help='dmabuf exporter to test')
    args = parser.parse_args()

    return args


def main():
    """Run tests of dmabuf backed fixed buffers."""

    args = parse_args()

    artifact_root = args.artifact_root if args.artifact_root else \
        f"io_uring_dmabuf-test-{time.strftime('%Y%m%d-%H%M%S')}"
    os.mkdir(artifact_root)
    print(f"Artifact directory is {artifact_root}")

    if args.fio:
        fio_path = str(Path(args.fio).absolute())
    else:
        fio_path = os.path.join(os.path.dirname(__file__), '../fio')
    print(f"fio path is {fio_path}")

    for test in TEST_LIST:
        test['fio_opts']['filename'] = ':'.join(args.dut)
        test['fio_opts']['dmabuf'] = args.dmabuf
        test['fio_opts']['output-format'] = 'json'

    test_env = {
              'fio_path': fio_path,
              'fio_root': str(Path(__file__).absolute().parent.parent),
              'artifact_root': artifact_root,
              'basename': 'io_uring_dmabuf',
              }

    _, failed, _ = run_fio_tests(TEST_LIST, test_env, args)
    sys.exit(failed)


if __name__ == '__main__':
    main()
