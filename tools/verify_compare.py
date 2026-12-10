#!/usr/bin/env python3
"""Executable regression for CVS1 dual-frame comparison.

Two parts:

1. The full unittest suite (including tests/test_compare.py small-frame
   checks) is run in a child process and must pass.
2. The mandated resource workload, in this single Python process, serially:
   - ``random.Random(61573)`` generates 32 x 256 KiB raw byte values which
     form a root array encoded with the existing encoder (left frame);
   - the valid differing right frame zeroes the first payload byte of value 0
     and is regenerated canonically (correct summary);
   - the late-error variant flips the lowest bit of the differing right
     frame's final summary byte;
   - the three comparisons (identical / differing / late-checksum-corrupt)
     run with both sides delivered in blocks of at most 8192 bytes, one
     warm-up round followed by three measured rounds.

Before every comparison ``tracemalloc`` is (re)started; the Python allocation
peak from the start of consumption until the comparison returns/rejects must
stay at or below 2 MiB for every measured sample.  Sample generation and the
independent ``tests/reference.py`` cross-check happen outside the measured
interval; chunks produced while comparing, internal objects and the result
all count.

Prints one ``compare-regression-v1`` JSON line and exits non-zero on failure.
"""
import argparse
import hashlib
import json
import os
import platform
import random
import re
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

import canonical_value_stream as cvs  # noqa: E402
from canonical_value_stream.compare import compare  # noqa: E402
from reference import read as reference_read  # noqa: E402

SEED = 61573
VALUE_COUNT = 32
VALUE_SIZE = 256 << 10
CHUNK_MAX = 8192
MEMORY_LIMIT = 2 << 20
WARMUP_ROUNDS = 1
MEASURED_ROUNDS = 3

# Layout of left_frame: 6-byte header, root array tag (offset 6), element 0
# bytes tag (7), 3-byte minimal LEB128 length of 262144 (8..10), payload at
# 11..262154, so the complete value-0 interval is [7, 262155).
VALUE0_SPAN = (7, 7 + 1 + 3 + VALUE_SIZE)
VALUE0_PAYLOAD_START = 11


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def chunk_blocks(frame, size=CHUNK_MAX):
    """On-demand <=size slices; every slice is allocated during consumption."""
    for start in range(0, len(frame), size):
        yield frame[start:start + size]


def build_workload():
    rng = random.Random(SEED)
    values = [rng.randbytes(VALUE_SIZE) for _ in range(VALUE_COUNT)]
    require(len(values) == VALUE_COUNT, 'value count')
    require(all(len(value) == VALUE_SIZE for value in values), 'value sizes')
    require(values[0][0] != 0, 'seeded first byte must be nonzero for the mutation')

    left_output = __import__('io').BytesIO()
    cvs.encode(values, left_output.write)
    left_frame = left_output.getvalue()

    changed_zero = b'\x00' + values[0][1:]
    right_values = [changed_zero, *values[1:]]
    right_output = __import__('io').BytesIO()
    cvs.encode(right_values, right_output.write)
    diff_frame = right_output.getvalue()

    # The regenerated right frame is byte-identical to the left except the
    # single mutated payload byte and the recomputed 32-byte summary.
    require(left_frame[:VALUE0_PAYLOAD_START] == diff_frame[:VALUE0_PAYLOAD_START],
            'prefix through value-0 length must match')
    require(diff_frame[VALUE0_PAYLOAD_START] == 0, 'mutated byte must be zero')
    require(left_frame[VALUE0_PAYLOAD_START] != 0, 'left seeded byte differs')
    require(left_frame[VALUE0_PAYLOAD_START + 1:-32]
            == diff_frame[VALUE0_PAYLOAD_START + 1:-32],
            'all remaining body bytes must stay identical')
    require(left_frame[-32:] != diff_frame[-32:], 'summary must be recomputed')

    late_bad_frame = bytearray(diff_frame)
    late_bad_frame[-1] ^= 1
    late_bad_frame = bytes(late_bad_frame)
    require(late_bad_frame[-1] != diff_frame[-1], 'digest flip must change byte')

    return values, left_frame, diff_frame, late_bad_frame


def independent_crosscheck(values, left_frame, diff_frame):
    """Outside the measured interval: independent whole-buffer reference."""
    left_value, left_events = reference_read(left_frame)
    right_value, right_events = reference_read(diff_frame)
    require(left_value == values, 'reference left root mismatch')
    expected_right = [b'\x00' + values[0][1:], *values[1:]]
    require(right_value == expected_right, 'reference right root mismatch')
    require(len(left_events) > VALUE_COUNT, 'reference events present')
    # The corrupted variant must fail the independent reader's digest check.
    corrupted = bytearray(diff_frame)
    corrupted[-1] ^= 1
    try:
        reference_read(bytes(corrupted))
    except ValueError as exc:
        require(str(exc) == 'digest', f'expected reference digest failure, got {exc}')
    else:
        raise RuntimeError('corrupted frame unexpectedly passed reference read')


def run_test_suite():
    executable = sys.executable or os.readlink('/proc/self/exe')
    command = [executable, '-B', '-m', 'unittest', 'discover', '-s', 'tests']
    started = time.monotonic()
    completed = subprocess.run(command, cwd=str(ROOT), capture_output=True,
                               timeout=300)
    stderr = completed.stderr.decode('utf-8', 'backslashreplace')
    match = re.search(r'^Ran (\d+) tests?\b', stderr, re.MULTILINE)
    return {'command': command, 'returncode': completed.returncode,
            'seconds': round(time.monotonic() - started, 3),
            'tests_run': int(match.group(1)) if match else None,
            'stdout': completed.stdout.decode('utf-8', 'backslashreplace')[-4000:],
            'stderr': stderr[-4000:]}


def measure_case(case, left_frame, right_frame, round_index, warmup):
    if tracemalloc.is_tracing():
        tracemalloc.stop()
    tracemalloc.start(25)
    started = time.perf_counter()
    result = compare(chunk_blocks(left_frame), chunk_blocks(right_frame))
    elapsed = time.perf_counter() - started
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    sample = {'case': case, 'round': round_index, 'warmup': warmup,
              'elapsed_s': round(elapsed, 6),
              'peak_bytes': peak, 'current_bytes': current,
              'peak_mib': round(peak / (1 << 20), 4),
              'limit_bytes': MEMORY_LIMIT, 'status': result.status}
    require(peak <= MEMORY_LIMIT,
            f'{case} round {round_index} peak {peak} > {MEMORY_LIMIT}')

    if case == 'same':
        require(result.status == 'equal', f'same case status {result.status}: {result.issues}')
        require(result.difference is None and not result.issues, 'same case verdict')
    elif case == 'different':
        require(result.status == 'different',
                f'different case status {result.status}: {result.issues}')
        diff = result.difference
        require(diff is not None, 'missing difference')
        require(diff.path == (0,), f'path {diff.path!r}')
        require(len(diff.steps) == 1 and isinstance(diff.steps[0], cvs.IndexPath)
                and diff.steps[0].index == 0, f'steps {diff.steps!r}')
        require(diff.divergence == 'value', diff.divergence)
        require(diff.left.kind == 'bytes' and diff.right.kind == 'bytes',
                (diff.left.kind, diff.right.kind))
        require(diff.left.span == VALUE0_SPAN and diff.right.span == VALUE0_SPAN,
                (diff.left.span, diff.right.span))
    elif case == 'late_checksum':
        require(result.status == 'invalid',
                f'late case status {result.status}')
        require(result.difference is None, 'vetoed comparison must not carry diff')
        require(len(result.issues) == 1, result.issues)
        issue = result.issues[0]
        require(issue.role == 'right' and issue.category == 'checksum', issue)
        require(issue.offset == len(right_frame) - 1,
                f'checksum offset {issue.offset} != {len(right_frame) - 1}')
    else:  # pragma: no cover
        raise RuntimeError(f'unknown case {case}')
    return sample


def environment():
    cgroup = Path('/sys/fs/cgroup')

    def read(name):
        try:
            return (cgroup / name).read_text().strip()
        except OSError:
            return 'unknown'

    return {'python': platform.python_version(), 'platform': platform.platform(),
            'machine': platform.machine(), 'cpu_count': os.cpu_count(),
            'cgroup_cpu_max': read('cpu.max'), 'cgroup_memory_max': read('memory.max'),
            'cgroup_v2': cgroup.exists()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    parser.add_argument('--skip-tests', action='store_true',
                        help='skip the subprocess unittest run')
    args = parser.parse_args()
    report = {'kind': 'compare-regression-v1', 'seed': SEED,
              'value_count': VALUE_COUNT, 'value_size': VALUE_SIZE,
              'chunk_max_bytes': CHUNK_MAX, 'memory_limit_bytes': MEMORY_LIMIT,
              'warmup_rounds': WARMUP_ROUNDS, 'measured_rounds': MEASURED_ROUNDS,
              'environment': environment(), 'samples': [], 'checks': []}
    failed = False
    try:
        require(sys.version_info >= (3, 11), 'Python 3.11+ required')
        if not args.skip_tests:
            suite = run_test_suite()
            report['unittest'] = suite
            require(suite['returncode'] == 0, 'unittest suite failed')
            report['checks'].append(
                f"full unittest suite ({suite['tests_run']} tests) passes")
        values, left_frame, diff_frame, late_bad_frame = build_workload()
        report['frame_sizes'] = {'left': len(left_frame), 'different': len(diff_frame),
                                'late_corrupt': len(late_bad_frame)}
        independent_crosscheck(values, left_frame, diff_frame)
        report['checks'].append('independent reference reader cross-checks workload')

        cases = [('same', left_frame, left_frame),
                 ('different', left_frame, diff_frame),
                 ('late_checksum', left_frame, late_bad_frame)]
        for round_index in range(WARMUP_ROUNDS):
            for case, left, right in cases:
                report['samples'].append(
                    measure_case(case, left, right, round_index, True))
        for round_index in range(MEASURED_ROUNDS):
            for case, left, right in cases:
                report['samples'].append(
                    measure_case(case, left, right, round_index, False))

        measured = [s for s in report['samples'] if not s['warmup']]
        peaks = [s['peak_bytes'] for s in measured]
        require(len(measured) == MEASURED_ROUNDS * len(cases), 'sample count')
        require(all(peak <= MEMORY_LIMIT for peak in peaks), 'memory gate failed')
        report['peak_bytes_max'] = max(peaks)
        report['peak_bytes_min'] = min(peaks)
        report['peak_bytes_median'] = sorted(peaks)[len(peaks) // 2]
        report['elapsed_s_total'] = round(sum(s['elapsed_s'] for s in report['samples']), 3)
        report['checks'].extend([
            'identical frames compare equal under <=8192-byte chunks',
            'seeded one-byte difference localized to path (0,) with exact value spans',
            'late final-summary corruption reports only the right checksum error',
            f'all {len(measured)} measured tracemalloc peaks <= 2 MiB '
            f'(max {max(peaks)} bytes)',
            'warmup round plus three measured rounds run serially in one process',
        ])
        report['passed'] = True
    except Exception as exc:
        failed = True
        import traceback
        report['passed'] = False
        report['failure'] = traceback.format_exc()
    rendered = json.dumps(report, ensure_ascii=False, allow_nan=False,
                          separators=(',', ':'))
    if args.report_dir:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        payload = (rendered + '\n').encode('utf-8')
        (args.report_dir / 'compare.json').write_bytes(payload)
        (args.report_dir / 'compare.sha256').write_text(
            hashlib.sha256(payload).hexdigest() + '  compare.json\n')
    print(rendered)
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
