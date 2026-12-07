#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check whitespace with git diff --check and commit messages with gitlint."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

SOURCE_PATHS = (':(top,glob)**/*.c', ':(top,glob)**/*.h')
UPSTREAM_REFS = ('origin/master', 'master')


def git(repo, *arguments):
    return subprocess.check_output(['git', '-C', str(repo), *arguments],
                                   stderr=subprocess.PIPE)


def default_base(repo):
    for ref in UPSTREAM_REFS:
        try:
            return git(repo, 'merge-base', 'HEAD', ref).decode().strip(), ref
        except subprocess.CalledProcessError:
            continue
    raise RuntimeError('cannot find {}; use --base <commit>'.format(
        ' or '.join(UPSTREAM_REFS)))


def check_commits(repo, base):
    """Run gitlint on base..HEAD; return 'PASS', 'FAIL' or 'SKIP'."""
    binary = shutil.which('gitlint')
    if binary is None:
        print('SKIP: gitlint is not installed')
        return 'SKIP'
    commit_range = base + '..HEAD'
    shown_range = base[:12] + '..HEAD'
    if not git(repo, 'rev-list', '--max-count=1', commit_range).strip():
        print('SKIP: gitlint (no commits in {})'.format(shown_range))
        return 'SKIP'
    result = subprocess.run(
        [binary, '--target', str(repo), '--config', str(repo / '.gitlint'),
         '--ignore-stdin', '--commits', commit_range],
        cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.stdout:
        print(result.stdout.decode('utf-8', errors='replace'), end='')
    if result.stderr:
        print(result.stderr.decode('utf-8', errors='replace'),
              end='', file=sys.stderr)
    if result.returncode < 0 or result.returncode >= 253:
        raise RuntimeError('gitlint failed (exit {})'.format(
            result.returncode))
    status = 'FAIL' if result.returncode else 'PASS'
    print('{}: gitlint ({})'.format(status, shown_range))
    return status


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path,
                        default=Path(__file__).resolve().parents[1],
                        help='repository directory '
                            '(default: fio source tree)')
    parser.add_argument('--base',
                        help='base commit (default: merge-base of HEAD and '
                             'origin/master, or master)')
    parser.add_argument('--staged', action='store_true',
                        help='check index content only for whitespace, '
                             'ignoring unstaged edits')
    parser.add_argument('--no-gitlint', dest='gitlint', action='store_false',
                        help='skip commit message checks (otherwise run '
                             'gitlint when installed)')
    return parser.parse_args()


def check(args):
    repo = Path(os.fsdecode(git(args.repo, 'rev-parse', '--show-toplevel'))
                .rstrip('\n'))
    if args.base:
        label = args.base
        base = git(repo, 'rev-parse', '--verify', '--end-of-options',
                   args.base + '^{commit}').decode().strip()
    else:
        base, ref = default_base(repo)
        label = 'merge-base with ' + ref
    diff = ['diff', '--no-ext-diff', '--no-textconv', '--no-renames',
            '--no-color']
    if args.staged:
        diff.append('--cached')
    raw_names = git(repo, *diff, '--name-only', '-z', '--diff-filter=ACMT',
                    base, '--', *SOURCE_PATHS)
    names = [os.fsdecode(name) for name in raw_names.split(b'\0') if name]
    print('FIO Style Checker ({}, base {} = {})'.format(
        'staged changes' if args.staged else 'tracked changes', label,
        base[:12]))
    result = subprocess.run(['git', '-C', str(repo), *diff, '--check',
                             base, '--', *SOURCE_PATHS],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode not in (0, 2):
        result.check_returncode()
    if result.stdout:
        print(result.stdout.decode('utf-8', errors='replace'), end='')
    if result.stderr:
        print(result.stderr.decode('utf-8', errors='replace'),
              end='', file=sys.stderr)
    diff_status = 'FAIL' if result.returncode else 'PASS'
    print('{}: git diff --check'.format(diff_status))

    if args.gitlint:
        gitlint_status = check_commits(repo, base)
    else:
        print('SKIP: gitlint (disabled by --no-gitlint)')
        gitlint_status = 'SKIP'

    failed = 'FAIL' in (diff_status, gitlint_status)
    print('{}: {} file(s), git diff --check: {}, gitlint: {}'.format(
        'FAIL' if failed else 'PASS', len(names), diff_status,
        gitlint_status))
    if not names:
        print('No changed C/header files found; use --base <commit> to '
              'check a different range.')
    print('Untracked files are excluded; git add new files to check them.')
    return 1 if failed else 0


def main():
    args = parse_args()
    try:
        return check(args)
    except subprocess.CalledProcessError as error:
        message = error.stderr.decode('utf-8', errors='replace').strip()
        print('ERROR: {}'.format(message), file=sys.stderr)
    except (OSError, RuntimeError) as error:
        print('ERROR: {}'.format(error), file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main())
