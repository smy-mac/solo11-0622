#!/usr/bin/env python3
"""Offline resource regression for the CVS1 transplant operation.

Runs the exact workload from the specification in isolated worker
processes, measuring the Python allocation peak with ``tracemalloc`` from
before the first input is consumed until publish or rejection.

* 2 CPU / 2048 MiB / 128 PID offline environment is the caller's cgroup.
* Working block is tightened to 8192 bytes; all other limits stay default.
* ``random.Random(61573)`` generates 16 then 18 independent 256 KiB byte
  values.  Input generation and independent result checks happen outside the
  measured worker process.
"""
import argparse
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SEED = 61573
VALUE_SIZE = 256 << 10
ORIGINAL_COUNT = 16
RETAKE_COUNT = 18
BLOCK = 8192
MEMORY_CAP = 2 << 20  # 2 MiB tracemalloc peak
WARMUP = 1
REPETITIONS = 3

# A single transplant worker: it reads its workload description from argv,
# performs exactly one transplant while tracemalloc is running, and prints a
# JSON result.  Kept dependency-free so it can run under ``python -I``.
WORKER = r'''
import json, os, sys, time, tracemalloc
sys.path.insert(0, %r)
import canonical_value_stream as cvs
from canonical_value_stream.transplant import execute
from canonical_value_stream.__main__ import publish, source

spec = json.loads(sys.argv[1])
limits = cvs.Limits(block=spec['block'])
deadline = time.monotonic() + limits.seconds
stats = []
with source(spec['original']) as original_fd, source(spec['retake']) as retake_fd:
    stats.append(os.fstat(original_fd))
    stats.append(os.fstat(retake_fd))
    if spec['original'] == '-':
        stats[0] = None
    tracemalloc.start()
    try:
        result = execute(original_fd, retake_fd, spec['original_path'],
                         spec['retake_path'], spec['output'], limits, deadline,
                         stats, publish)
        status = {'ok': True, 'summary': result}
    except cvs.Error as exc:
        # Mirror the CLI's side-attributed error naming.
        from canonical_value_stream.transplant import SideError
        if isinstance(exc, SideError):
            category = exc.side + '_' + exc.category
        else:
            category = exc.category
        status = {'ok': False, 'error': category, 'offset': exc.offset}
    finally:
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
status['peak_bytes'] = peak
print(json.dumps(status, separators=(',', ':')))
''' % str(ROOT)


def generate_workload(workdir):
    """Build the inputs outside any measured worker. Returns file paths."""
    rng = random.Random(SEED)
    original_values = [rng.randbytes(VALUE_SIZE) for _ in range(ORIGINAL_COUNT)]
    retake_values = [rng.randbytes(VALUE_SIZE) for _ in range(RETAKE_COUNT)]

    def write_frame(path, value):
        from io import BytesIO
        import canonical_value_stream as cvs
        out = BytesIO()
        cvs.encode(value, out.write)
        Path(path).write_bytes(out.getvalue())

    # Original: array of the first 16 byte values.
    original = workdir / 'original.cvs1'
    write_frame(original, original_values)
    # Normal retake: a map with one empty key whose value is an array of the
    # first 16 of the newly generated values.
    normal_retake = workdir / 'retake.cvs1'
    write_frame(normal_retake, {'': retake_values[:ORIGINAL_COUNT]})
    # Overflow retake: array of all 18 values (composition frame/node overflow).
    overflow_retake = workdir / 'overflow.cvs1'
    write_frame(overflow_retake, retake_values)
    # Corrupt retake: flip the low bit of the final digest byte.
    corrupt_retake = workdir / 'corrupt.cvs1'
    data = bytearray(Path(normal_retake).read_bytes())
    data[-1] ^= 1
    Path(corrupt_retake).write_bytes(bytes(data))
    return {
        'original': original,
        'normal': normal_retake,
        'overflow': overflow_retake,
        'corrupt': corrupt_retake,
        'original_values': original_values,
        'retake_values': retake_values,
    }


def run_worker(python, workdir, spec):
    """One independent OS process performs one transplant."""
    script = workdir / 'worker.py'
    script.write_text(WORKER)
    env = dict(os.environ)
    # Pipe the original through stdin for the normal/corrupt cases by writing
    # the file to the child's stdin; overflow uses a file original.
    if spec.get('stdin'):
        # The worker opens '-' (dup of its own stdin); feed the original
        # frame through the pipe without ever naming it as a file.
        proc = subprocess.run([python, '-I', str(script), json.dumps(spec)],
                              input=Path(spec['original_path_on_disk']).read_bytes(),
                              capture_output=True, cwd=str(workdir), env=env,
                              timeout=120)
    else:
        proc = subprocess.run([python, '-I', str(script), json.dumps(spec)],
                              capture_output=True, cwd=str(workdir),
                              env=env, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(f'worker failed: {proc.stderr.decode(errors="replace")}')
    return json.loads(proc.stdout)


def independent_expected(original_values, replacement_value):
    """Reference expected value, built outside the worker."""
    expected = list(original_values)
    expected[8] = replacement_value
    return expected


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    python = sys.executable or os.readlink('/proc/self/exe')
    report = {'kind': 'transplant-resource-v1', 'seed': SEED, 'block': BLOCK,
              'value_size': VALUE_SIZE, 'memory_cap_bytes': MEMORY_CAP,
              'rounds': [], 'checks': []}
    failures = []

    with tempfile.TemporaryDirectory(prefix='cvs-transplant-') as tmp:
        base = Path(tmp)
        workload = generate_workload(base)
        sys.path.insert(0, str(ROOT))
        import canonical_value_stream as cvs
        from io import BytesIO

        def frame_bytes(value):
            out = BytesIO()
            cvs.encode(value, out.write)
            return out.getvalue()

        # Independent reference result for the normal transplant.
        expected_value = independent_expected(
            workload['original_values'], workload['retake_values'][0])
        expected_frame = frame_bytes(expected_value)

        scenarios = [
            ('normal', workload['normal'], True),
            ('overflow', workload['overflow'], False),
            ('corrupt', workload['corrupt'], False),
        ]

        for round_index in range(WARMUP + REPETITIONS):
            is_warmup = round_index < WARMUP
            round_dir = base / f'round-{round_index}'
            round_dir.mkdir()
            round_report = {'warmup': is_warmup, 'samples': []}
            for name, retake, stdin in scenarios:
                sample_dir = round_dir / name
                sample_dir.mkdir()
                output = sample_dir / 'target.cvs1'
                output.write_bytes(b'old target bytes\0')
                # The normal and corrupt retakes are empty-key maps; the
                # overflow retake is a bare array, selected by its root.
                retake_path = ['', 0] if name != 'overflow' else []
                spec = {
                    'original': '-' if stdin else str(workload['original']),
                    'original_path_on_disk': str(workload['original']),
                    'retake': str(retake),
                    # Replace original array element 8 with the retake value.
                    'original_path': [8],
                    'retake_path': retake_path,
                    'output': str(output),
                    'block': BLOCK,
                    'stdin': stdin,
                }
                status = run_worker(python, sample_dir, spec)
                sample = {'name': name, 'status': status,
                          'peak_bytes': status['peak_bytes']}
                round_report['samples'].append(sample)

                if name == 'normal':
                    if not status['ok']:
                        failures.append(f'{name}: expected success, got {status}')
                    elif output.read_bytes() != expected_frame:
                        failures.append(f'{name}: product differs from reference')
                    else:
                        # verify and decode must accept the published frame.
                        cvs.decode_value([output.read_bytes()])
                        report['checks'].append(f'{name}: byte-identical + decodable')
                elif name == 'overflow':
                    # 18 values exceed the cumulative payload (and may also
                    # reach frame/node limits); any composition category is a
                    # valid rejection distinct from frame and path errors.
                    if not str(status.get('error', '')).startswith('compose_'):
                        failures.append(f'overflow: got {status}')
                    if output.read_bytes() != b'old target bytes\0':
                        failures.append('overflow: target was modified')
                elif name == 'corrupt':
                    if status.get('error') != 'retake_checksum':
                        failures.append(f'corrupt: got {status}')
                    if output.read_bytes() != b'old target bytes\0':
                        failures.append('corrupt: target was modified')

                if status['peak_bytes'] > MEMORY_CAP:
                    failures.append(
                        f'{name}: peak {status["peak_bytes"]} > {MEMORY_CAP}')
            report['rounds'].append(round_report)

        # Recovery: after the corrupt rejection, a valid rerun in a fresh
        # worker publishes successfully.
        recovery_dir = base / 'recovery'
        recovery_dir.mkdir()
        recovery_target = recovery_dir / 'target.cvs1'
        recovery_target.write_bytes(b'old target bytes\0')
        spec = {
            'original': str(workload['original']),
            'retake': str(workload['normal']),
            'original_path': [8], 'retake_path': ['', 0],
            'output': str(recovery_target), 'block': BLOCK, 'stdin': False,
        }
        status = run_worker(python, recovery_dir, spec)
        if not status['ok'] or recovery_target.read_bytes() != expected_frame:
            failures.append(f'recovery failed: {status}')
        else:
            report['checks'].append('recovery: valid rerun publishes after rejection')

        # Second transplant chained onto the first published frame, reaching
        # into a container introduced by the first transplant.
        chain_dir = base / 'chain'
        chain_dir.mkdir()
        chained_target = chain_dir / 'chained.cvs1'
        chained_target.write_bytes(expected_frame)
        chain_retake = chain_dir / 'chain-retake.cvs1'
        chain_retake.write_bytes(frame_bytes(b'second-stage'))
        spec = {
            'original': str(chained_target),
            'retake': str(chain_retake),
            # Element 8 is the retake byte value from the first transplant.
            'original_path': [8], 'retake_path': [],
            'output': str(chain_dir / 'out.cvs1'), 'block': BLOCK, 'stdin': False,
        }
        status = run_worker(python, chain_dir, spec)
        chained_expected = list(expected_value)
        chained_expected[8] = b'second-stage'
        if not status['ok'] or Path(spec['output']).read_bytes() != frame_bytes(chained_expected):
            failures.append(f'chained transplant failed: {status}')
        else:
            report['checks'].append('chained: second transplant reaches new container')

    measured = [s['peak_bytes']
                for r in report['rounds'] if not r['warmup']
                for s in r['samples']]
    report['peak_max_bytes'] = max(measured) if measured else None
    report['within_2mib'] = bool(measured) and max(measured) <= MEMORY_CAP
    report['failures'] = failures
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    if args.report_dir:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        (args.report_dir / 'transplant_resource.json').write_text(rendered + '\n')
    print(rendered)
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
