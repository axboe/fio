#!/usr/bin/env python3

"""
# libhipfile.py
#
# Test the libhipfile ioengine with both of its IO types.
#
# USAGE
# See python3 libhipfile.py --help
#
# EXAMPLES
# python3 t/libhipfile.py --directory /mnt/nvme -f ./fio
# python3 t/libhipfile.py --directory /mnt/nvme --gpu 1
#
# REQUIREMENTS
# Python 3.6
# An AMD GPU and fio configured with --enable-libhipfile
# A directory on a filesystem that hipFile can do IO to directly from the
# GPU, and a GPU driver that supports that. hipFile's fallback is disabled.
#
"""

import os
import sys
import time
import argparse
from pathlib import Path
from fiotestlib import FioJobCmdTest, run_fio_tests
from fiotestcommon import SUCCESS_NONZERO


class HipFileTest(FioJobCmdTest):
    """
    libhipfile test class.
    """

    def setup(self, parameters):
        """Setup a test."""

        fio_args = [
            "--name=libhipfile",
            "--ioengine=libhipfile",
            # hipMalloc fails if too many processes attach to the GPU
            "--thread",
            f"--directory={self.fio_opts['directory']}",
            f"--gpu_dev_ids={self.fio_opts['gpu_dev_ids']}",
            f"--rocm_io={self.fio_opts['rocm_io']}",
            f"--rw={self.fio_opts['rw']}",
            f"--output={os.path.basename(self.filenames['output'])}",
            f"--output-format={self.fio_opts['output-format']}",
        ]
        for opt in ['direct', 'bs', 'size', 'verify', 'numjobs']:
            if opt in self.fio_opts:
                option = f"--{opt}={self.fio_opts[opt]}"
                fio_args.append(option)

        super().setup(fio_args)

    def check_result(self):
        super().check_result()

        if not self.passed or 'ddirs' not in self.fio_opts:
            return

        for job in self.json_data['jobs']:
            if job['error']:
                print(f"Job {job['jobname']} failed with error {job['error']}")
                self.passed = False
            if not self.check_all_ddirs(self.fio_opts['ddirs'], job):
                self.passed = False


def io_tests(first_id, rocm_io, direct):
    """The IO tests are the same for both IO types."""

    tests = [
        {
            # Sequential write, then read the data back and verify it
            "rw": 'write',
            "bs": '64k',
            "size": '16M',
            "verify": 'crc32c',
            "ddirs": ['read', 'write'],
        },
        {
            # Random write with verification
            "rw": 'randwrite',
            "bs": '16k',
            "size": '8M',
            "verify": 'crc32c',
            "ddirs": ['read', 'write'],
        },
        {
            # Random reads without verification, fio lays the file out
            "rw": 'randread',
            "bs": '4k',
            "size": '8M',
            "ddirs": ['read'],
        },
        {
            # Mixed IO without verification
            "rw": 'randrw',
            "bs": '128k',
            "size": '16M',
            "ddirs": ['read', 'write'],
        },
        {
            # Several threads sharing the GPU, each with its own file
            "rw": 'write',
            "bs": '64k',
            "size": '8M',
            "numjobs": 4,
            "verify": 'crc32c',
            "ddirs": ['read', 'write'],
        },
    ]

    return [{
        "test_id": first_id + i,
        "fio_opts": {**opts, "rocm_io": rocm_io, "direct": direct},
        "test_class": HipFileTest,
    } for i, opts in enumerate(tests)]


TEST_LIST = io_tests(1, 'posix', 0) + io_tests(11, 'hipfile', 1) + [
    {
        # hipFile IO has to be a multiple of 4k
        "test_id": 101,
        "fio_opts": {
            "rocm_io": 'hipfile',
            "rw": 'write',
            "direct": 1,
            "bs": '6k',
            "size": '6M',
            },
        "test_class": HipFileTest,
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
    parser.add_argument('--directory', required=True,
                        help='directory to create the test files in')
    parser.add_argument('--gpu', default='0',
                        help='GPU ID(s) to use, see the gpu_dev_ids option')
    args = parser.parse_args()

    return args


def main():
    """Run tests of the libhipfile ioengine."""

    args = parse_args()

    artifact_root = args.artifact_root if args.artifact_root else \
        f"libhipfile-test-{time.strftime('%Y%m%d-%H%M%S')}"
    os.mkdir(artifact_root)
    print(f"Artifact directory is {artifact_root}")

    if args.fio:
        fio_path = str(Path(args.fio).absolute())
    else:
        fio_path = os.path.join(os.path.dirname(__file__), '../fio')
    print(f"fio path is {fio_path}")

    # IO that hipFile cannot do directly to the GPU has to fail, not be done
    # with its fallback instead
    os.environ['HIPFILE_ALLOW_COMPAT_MODE'] = 'false'

    for test in TEST_LIST:
        test['fio_opts']['directory'] = str(Path(args.directory).absolute())
        test['fio_opts']['gpu_dev_ids'] = args.gpu
        test['fio_opts']['output-format'] = 'json'

    test_env = {
              'fio_path': fio_path,
              'fio_root': str(Path(__file__).absolute().parent.parent),
              'artifact_root': artifact_root,
              'basename': 'libhipfile',
              }

    _, failed, _ = run_fio_tests(TEST_LIST, test_env, args)
    sys.exit(failed)


if __name__ == '__main__':
    main()
