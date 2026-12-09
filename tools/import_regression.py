#!/usr/bin/env python3
"""Acceptance regression for the CVS1 order-tolerant ``import`` entry.

Implements the archive-station protocol from the task specification:

  * seed 61573 fixed load: one shuffled 31-key big map and one array of 31
    small maps, each structure carrying 31 x 256 KiB raw byte values;
  * one warmup round followed by three measured rounds, each in fresh
    directories, with two independent import processes running concurrently
    on their respective fixed inputs;
  * per-process gates from the ``--metrics`` report:
      - tracemalloc Python allocation peak <= 4 MiB (whole import),
      - private staging logical-length high-water <= 20 MiB
        (unpublished product plus unlinked-open spools),
      - every source/output read/write request <= 64 KiB;
  * independent verification with the existing ``verify``/``decode`` tools,
    byte equality against ``cvs.encode`` of the relaxed-decoded value, and a
    second import of the published file that is byte-identical;
  * the strict ``verify`` CLI still rejects the raw out-of-order records;
  * single-byte chunking (``--max-block 1``) over the small fault vectors
    checks categories and zero-based offsets and target preservation;
  * the full ``unittest`` suite (including SIGKILL recovery) is executed.

Usage:

    python3 -B tools/import_regression.py [--report-dir DIR] [--keep]

Prints a final ``systems-import-v1`` JSON line and writes
``import-regression.json`` (+ ``.sha256``) into ``--report-dir`` when given.
Exits non-zero if any byte, rejection, recovery or resource check fails.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import threading
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(1, str(ROOT / 'tests'))

import canonical_value_stream as cvs  # noqa: E402
from import_support import (SEED, seed_records, fault_vectors,  # noqa: E402
                            canonical_of)

CAP_TRACE = 4 << 20
CAP_STAGING = 20 << 20
CAP_REQUEST = 64 << 10
WARMUP = 1
ROUNDS = 3
WORKERS = 2


def command(*args):
    return [sys.executable or os.readlink('/proc/self/exe'), '-B',
            '-m', 'canonical_value_stream', *map(str, args)]


def environment():
    cgroup = Path('/sys/fs/cgroup')

    def text(name):
        try:
            return (cgroup / name).read_text().strip() or 'unknown'
        except OSError:
            return 'unknown'

    return {
        'machine': platform.node() or 'unknown',
        'architecture': platform.machine(),
        'platform': platform.platform(),
        'python': platform.python_version(),
        'cpu_count': os.cpu_count(),
        'cgroup_cpu_max': text('cpu.max'),
        'cgroup_memory_max': text('memory.max'),
        'cgroup_pids_max': text('pids.max'),
        'module_path': str(Path(cvs.__file__).resolve()),
        'seed': SEED,
    }


class FdSampler(threading.Thread):
    """Best-effort external cross-check of private staging logical bytes.

    Sums ``st_size`` of open ``/proc/<pid>/fd`` targets whose path mentions
    the ``.cvs1-`` private prefix (the unpublished ``.partial`` product and
    unlinked ``.cvs1-import-*.spool`` files).  The authoritative gate is the
    importer's own accounting; this sample is evidence only.
    """

    def __init__(self, pid):
        super().__init__(daemon=True)
        self.pid = pid
        self.max_bytes = 0
        self._stop_event = threading.Event()

    def stop_sampling(self):
        self._stop_event.set()
        self.join(timeout=2)

    def run(self):
        proc_fd = Path(f'/proc/{self.pid}/fd')
        while not self._stop_event.is_set():
            total = 0
            try:
                for link in proc_fd.iterdir():
                    try:
                        target = os.readlink(link)
                    except OSError:
                        continue
                    if '.cvs1-' not in target:
                        continue
                    try:
                        total += os.stat(link).st_size
                    except OSError:
                        pass
            except OSError:
                pass
            if total > self.max_bytes:
                self.max_bytes = total
            self._stop_event.wait(0.002)


def run_import_process(input_path, output_path):
    """Start one import CLI process with metrics; return (Popen, sampler)."""
    cmd = command('import', input_path, '--output', output_path, '--metrics')
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            cwd=str(ROOT), env=env)
    sampler = FdSampler(proc.pid)
    sampler.start()
    return proc, sampler


def verify_output(output_path, expected_frame, expected_sha, label, checks):
    result = subprocess.run(command('verify', output_path), capture_output=True,
                            timeout=60, cwd=str(ROOT))
    if result.returncode != 0:
        raise AssertionError(f'{label}: verify failed: {result.stderr.decode()}')
    summary = json.loads(result.stdout)
    if summary['sha256'] != expected_sha:
        raise AssertionError(f'{label}: verify sha {summary["sha256"]} != {expected_sha}')
    checks.append(f'{label}: verify ok ({summary["root_type"]}, {summary["nodes"]} nodes)')


def run_round(round_dir, records, measured, report_rounds, round_index, checks):
    """Run the two concurrent imports and all independent checks."""
    round_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    handles = []
    for label, frame, input_name in records:
        station = round_dir / label
        station.mkdir(exist_ok=True)
        input_path = station / input_name
        input_path.write_bytes(frame)
        output_path = station / 'published.cvs'
        handles.append((label, frame, input_path, output_path,
                        *run_import_process(input_path, output_path)))
    process_rows = []
    for label, frame, input_path, output_path, proc, sampler in handles:
        try:
            stdout, stderr = proc.communicate(timeout=180)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate(timeout=10)
            sampler.stop_sampling()
            raise AssertionError(f'round {round_index} {label}: import timed out')
        sampler.stop_sampling()
        elapsed = time.monotonic() - started
        row = {'label': label, 'pid': proc.pid, 'returncode': proc.returncode,
               'elapsed_s': round(elapsed, 4),
               'external_staging_sample_max': sampler.max_bytes}
        if proc.returncode != 0:
            raise AssertionError(
                f'round {round_index} {label}: import exited {proc.returncode}\n'
                f'stdout={stdout.decode(errors="backslashreplace")}\n'
                f'stderr={stderr.decode(errors="backslashreplace")}')
        body = json.loads(stdout)
        metrics = body.get('metrics') or {}
        row['summary'] = {k: body.get(k) for k in ('root_type', 'nodes', 'sha256')}
        row['metrics'] = metrics
        for key, cap in (('tracemalloc_peak', CAP_TRACE),
                         ('staging_peak', CAP_STAGING),
                         ('read_request_max', CAP_REQUEST),
                         ('write_request_max', CAP_REQUEST)):
            value = metrics.get(key)
            if not isinstance(value, int) or value > cap:
                raise AssertionError(
                    f'round {round_index} {label}: metric {key}={value} exceeds cap {cap}')
        if metrics.get('tracemalloc_peak') is None:
            raise AssertionError(f'{label}: missing tracemalloc metric')
        # Independent byte identity against the library's canonical encode.
        value = cvs.decode_value([frame], unordered=True)
        expected = canonical_of(value)
        expected_sha = hashlib.sha256(expected[:-32]).hexdigest()
        produced = output_path.read_bytes()
        if produced != expected:
            raise AssertionError(f'round {round_index} {label}: published bytes differ '
                                 f'from cvs.encode (got {len(produced)}, expected {len(expected)})')
        if body['sha256'] != expected_sha:
            raise AssertionError(f'round {round_index} {label}: reported sha mismatch')
        verify_output(output_path, expected, expected_sha,
                      f'round {round_index} {label}', checks)
        # Existing decode consumes the published file.
        events_path = station / 'events.jsonl'
        decoded = subprocess.run(command('decode', output_path, '--output', events_path),
                                capture_output=True, timeout=60, cwd=str(ROOT))
        if decoded.returncode != 0:
            raise AssertionError(f'{label}: decode failed: {decoded.stderr.decode()}')
        # Second import of the published file must be byte-identical.
        reimported = station / 'reimport.cvs'
        again = subprocess.run(command('import', output_path, '--output', reimported),
                               capture_output=True, timeout=120, cwd=str(ROOT))
        if again.returncode != 0:
            raise AssertionError(f'{label}: re-import failed: {again.stderr.decode()}')
        if reimported.read_bytes() != produced:
            raise AssertionError(f'{label}: second import differs byte-for-byte')
        # The strict entry must still reject the raw unordered original.
        strict = subprocess.run(command('verify', input_path), capture_output=True,
                                timeout=60, cwd=str(ROOT))
        if strict.returncode == 0:
            raise AssertionError(f'{label}: strict verify unexpectedly accepted unordered input')
        strict_error = json.loads(strict.stderr)
        if strict_error.get('error') != 'key_order':
            raise AssertionError(f'{label}: strict verify error was {strict_error}')
        checks.append(f'round {round_index} {label}: canonical identity, verify/decode, '
                      f're-import equality and strict key_order rejection all ok')
        process_rows.append(row)
        if measured:
            report_rounds.setdefault('measured', []).append(row)
    return process_rows


def run_single_byte_fault_vectors(work_dir, checks):
    """Drive every small fault vector through the CLI at --max-block 1."""
    vectors = fault_vectors()
    target = work_dir / 'fault-target.cvs'
    for label, kind, offset, frame in vectors:
        source = work_dir / f'fault-{label}.cvs'
        source.write_bytes(frame)
        target.write_bytes(b'fault-target-keep\0')
        result = subprocess.run(command('import', source, '--output', target,
                                        '--max-block', '1'),
                                capture_output=True, timeout=60, cwd=str(ROOT))
        if result.returncode == 0:
            raise AssertionError(f'fault {label}: expected rejection {kind}@{offset}')
        if result.stdout != b'':
            raise AssertionError(f'fault {label}: stdout not empty on failure')
        error = json.loads(result.stderr)
        if error != {'error': kind, 'offset': offset}:
            raise AssertionError(f'fault {label}: got {error}, expected '
                                 f'{{"error":"{kind}","offset":{offset}}}')
        if target.read_bytes() != b'fault-target-keep\0':
            raise AssertionError(f'fault {label}: existing target was modified')
    checks.append(f'single-byte CLI chunking checked {len(vectors)} fault vectors '
                  f'with exact categories/offsets and target preservation')
    return len(vectors)


def run_unittest_suite(report):
    cmd = [sys.executable, '-B', '-m', 'unittest', 'discover', '-s', 'tests']
    started = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, timeout=600)
    report['unittest'] = {
        'command': cmd, 'exit': proc.returncode,
        'seconds': round(time.monotonic() - started, 2),
        'stdout_tail': proc.stdout.decode('utf-8', 'backslashreplace')[-4000:],
        'stderr_tail': proc.stderr.decode('utf-8', 'backslashreplace')[-4000:],
    }
    if proc.returncode != 0:
        raise AssertionError('unittest suite failed:\n'
                             + proc.stderr.decode('utf-8', 'backslashreplace')[-4000:])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    parser.add_argument('--keep', action='store_true', help='keep the temporary work directory')
    args = parser.parse_args()

    deadline = time.monotonic() + 900
    report = {'kind': 'systems-import-v1', 'environment': environment(),
              'caps': {'tracemalloc_peak': CAP_TRACE, 'staging_peak': CAP_STAGING,
                       'request_bytes': CAP_REQUEST},
              'seed': SEED, 'warmup_rounds': WARMUP, 'measured_rounds': ROUNDS,
              'workers_per_round': WORKERS, 'checks': [], 'rounds': []}
    checks = report['checks']
    work = Path(tempfile.mkdtemp(prefix='cvs-import-regression-'))
    report['work_dir'] = str(work)
    failed = False
    try:
        require_python()
        run_unittest_suite(report)
        run_single_byte_fault_vectors(work, checks)

        frame_a, frame_b = seed_records()
        records = [
            ('big-map', frame_a, 'big-map.cvs'),
            ('array-maps', frame_b, 'array-maps.cvs'),
        ]
        measured_rows = []
        for index in range(WARMUP + ROUNDS):
            warmup = index < WARMUP
            round_dir = work / ('warmup' if warmup else f'round-{index - WARMUP + 1}')
            round_report = {'index': index + 1, 'warmup': warmup, 'workers': []}
            rows = run_round(round_dir, records, not warmup, round_report,
                             index + 1, checks)
            round_report['workers'] = rows
            report['rounds'].append(round_report)
            if not warmup:
                measured_rows.extend(rows)

        max_trace = max(r['metrics']['tracemalloc_peak'] for r in measured_rows)
        max_stage = max(r['metrics']['staging_peak'] for r in measured_rows)
        max_read = max(r['metrics']['read_request_max'] for r in measured_rows)
        max_write = max(r['metrics']['write_request_max'] for r in measured_rows)
        max_external = max(r['external_staging_sample_max'] for r in measured_rows)
        report['measurements'] = {
            'processes': len(measured_rows),
            'max_tracemalloc_peak': max_trace,
            'max_staging_peak': max_stage,
            'max_read_request': max_read,
            'max_write_request': max_write,
            'max_external_staging_sample': max_external,
            'slowest_round_seconds': max(
                max(r['elapsed_s'] for r in rnd['workers']) for rnd in report['rounds']
                if not rnd['warmup']),
        }
        gates = {
            'tracemalloc <= 4 MiB': max_trace <= CAP_TRACE,
            'staging <= 20 MiB': max_stage <= CAP_STAGING,
            'read request <= 64 KiB': max_read <= CAP_REQUEST,
            'write request <= 64 KiB': max_write <= CAP_REQUEST,
        }
        report['resource_gates'] = gates
        if not all(gates.values()):
            raise AssertionError(f'resource gates failed: {gates}; measurements={report["measurements"]}')
        checks.append(
            f'resource maxima over {len(measured_rows)} measured processes: '
            f'tracemalloc={max_trace} ({max_trace/1048576:.2f} MiB), '
            f'staging={max_stage} ({max_stage/1048576:.2f} MiB), '
            f'read_req={max_read}, write_req={max_write}')
        report['ok'] = True
    except Exception:
        failed = True
        report['ok'] = False
        report['failure'] = traceback.format_exc()
    finally:
        rendered = json.dumps(report, ensure_ascii=False, allow_nan=False,
                              separators=(',', ':'))
        if args.report_dir:
            args.report_dir.mkdir(parents=True, exist_ok=True)
            payload = (rendered + '\n').encode('utf-8')
            (args.report_dir / 'import-regression.json').write_bytes(payload)
            (args.report_dir / 'import-regression.sha256').write_text(
                hashlib.sha256(payload).hexdigest() + '  import-regression.json\n')
        print('systems-import-v1 ' + json.dumps(
            {'ok': not failed,
             'measurements': report.get('measurements'),
             'gates': report.get('resource_gates'),
             'failure': (report.get('failure') or '').splitlines()[-1:] if failed else None},
            ensure_ascii=False, separators=(',', ':')))
        if args.keep:
            print(f'work directory retained: {work}', file=sys.stderr)
        elif not failed:
            import shutil
            shutil.rmtree(work, ignore_errors=True)
    return int(failed)


def require_python():
    if sys.version_info < (3, 11):
        raise RuntimeError('Python 3.11 or newer is required')
    if not Path(cvs.__file__).resolve().is_relative_to(ROOT):
        raise RuntimeError('production core imported outside checkout')


if __name__ == '__main__':
    sys.exit(main())
