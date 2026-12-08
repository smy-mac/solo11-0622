#!/usr/bin/env python3
"""Run offline correctness checks and timed CVS1 workers on the local platform."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import py_compile
import random
import select
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(1, str(ROOT / 'tests'))
import canonical_value_stream as cvs
from reference import read, typed, typed_events

SEED = 61573
WORKERS = 2
ROOTS = 12
WARMUP = 1
REPETITIONS = 3


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def fixtures():
    rng = random.Random(SEED)
    digest = hashlib.sha256()
    batches = []
    for worker in range(WORKERS):
        roots = []
        for index in range(ROOTS):
            if index % 3 == 0:
                value = rng.randbytes(256 << 10)
            elif index % 3 == 1:
                value = [
                    (None, False, True, rng.randrange(-(1 << 63), 1 << 63),
                     rng.randbytes(7), f'值😀{worker}:{child}')[child % 6]
                    for child in range(1024)
                ]
            else:
                value = rng.randbytes(17)
                for depth in range(24):
                    value = {f'层{depth}😀': value}
            plan = tuple(rng.randint(1, 8192) for _ in range(17))

            def binary_as_hex(obj):
                if type(obj) is bytes:
                    return {'$bytes': obj.hex()}
                raise TypeError(type(obj))

            description = json.dumps([value, plan], default=binary_as_hex, ensure_ascii=False,
                                     separators=(',', ':'), sort_keys=True).encode()
            digest.update(description + b'\n')
            roots.append((value, plan))
        batches.append(roots)
    return batches, digest.hexdigest()


def chunks(path, plan):
    with path.open('rb', buffering=0) as file:
        index = 0
        while data := file.read(plan[index % len(plan)]):
            yield data
            index += 1


def worker(roots, folder, start, ready, validate):
    folder.mkdir()
    with (folder / 'stdout.log').open('w', buffering=1) as stdout, \
            (folder / 'stderr.log').open('w', buffering=1) as stderr:
        sys.stdout, sys.stderr = stdout, stderr
        try:
            os.write(ready, b'!')
            require(os.read(start, 1) == b'!', 'start barrier closed')
            os.close(start)
            observed = []
            for index, (value, plan) in enumerate(roots):
                path = folder / f'{index}.cvs'
                with path.open('wb', buffering=0) as file:
                    summary = cvs.encode(value, file.write, limits=cvs.Limits(block=plan[0]))
                events = []
                parsed = cvs.decode(chunks(path, plan), events.append)
                decoded = cvs.decode_value(chunks(path, plan[::-1]))
                observed.append((path, events, decoded, summary, parsed))
            end = time.monotonic_ns()
            os.write(ready, b'!')
            os.close(ready)
            require(os.read(validate, 1) == b'!', 'validation barrier closed')
            os.close(validate)
            for (value, _), (path, events, decoded, summary, parsed) in zip(roots, observed, strict=True):
                expected, reference_events = read(path.read_bytes())
                require(typed(value) == typed(expected) == typed(decoded), str(path) + ': values')
                require(typed_events(events) == typed_events(reference_events), str(path) + ': events')
                require(summary == parsed, str(path) + ': summary')
            print(json.dumps({'end_ns': end, 'validated': len(observed), 'pid': os.getpid()}))
            return 0
        except BaseException:
            traceback.print_exc()
            return 1


def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError('baseline deadline exceeded')
    return left


def read_ready(fd, deadline):
    count = 0
    while count < WORKERS:
        if not select.select([fd], [], [], remaining(deadline))[0]:
            raise TimeoutError('worker readiness')
        data = os.read(fd, WORKERS - count)
        require(data and data == b'!' * len(data), 'worker readiness pipe closed')
        count += len(data)


def round_run(folder, inputs, total_deadline, output):
    folder.mkdir()
    deadline = min(total_deadline, time.monotonic() + 120)
    start_r, start_w = os.pipe()
    ready_r, ready_w = os.pipe()
    validate_r, validate_w = os.pipe()
    descriptors = {start_r, start_w, ready_r, ready_w, validate_r, validate_w}
    pending = {}
    finished = {}

    def close(fd):
        os.close(fd)
        descriptors.remove(fd)

    try:
        for index, roots in enumerate(inputs):
            location = folder / f'worker-{index}'
            pid = os.fork()
            if pid == 0:
                os.close(start_w)
                os.close(ready_r)
                os.close(validate_w)
                try:
                    status = worker(roots, location, start_r, ready_w, validate_r)
                except BaseException:
                    traceback.print_exc()
                    status = 1
                os._exit(status)
            pending[pid] = location
        close(start_r)
        close(ready_w)
        close(validate_r)
        read_ready(ready_r, deadline)
        begin = time.monotonic_ns()
        require(os.write(start_w, b'!' * WORKERS) == WORKERS, 'short barrier write')
        close(start_w)
        read_ready(ready_r, deadline)
        close(ready_r)
        require(os.write(validate_w, b'!' * WORKERS) == WORKERS, 'short validation barrier write')
        close(validate_w)
        while pending:
            for pid, location in list(pending.items()):
                waited, status, usage = os.wait4(pid, os.WNOHANG)
                if waited:
                    finished[pid] = (location, status, usage)
                    del pending[pid]
            if pending:
                time.sleep(min(0.01, remaining(deadline)))
    finally:
        for fd in descriptors:
            os.close(fd)
        for pid in pending:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for pid, location in pending.items():
            _, status, usage = os.wait4(pid, 0)
            finished[pid] = (location, status, usage)
        for pid, (location, status, usage) in finished.items():
            output.append({'pid': pid, 'exit': os.waitstatus_to_exitcode(status),
                           'ru_maxrss': usage.ru_maxrss,
                           'stdout': text_file(location / 'stdout.log'),
                           'stderr': text_file(location / 'stderr.log')})
    ends = []
    for item in output:
        require(item['exit'] == 0, f"worker {item['pid']} exited {item['exit']}")
        result = json.loads(item['stdout'])
        require(result['pid'] == item['pid'] and result['validated'] == ROOTS, 'worker verification')
        require(result['end_ns'] > begin, 'invalid completion timestamp')
        ends.append(result['end_ns'])
    return (max(ends) - begin) / 1e9


def text_file(path):
    if not path.exists():
        return ''
    return path.read_text(encoding='utf-8', errors='backslashreplace')


def environment():
    system = platform.system()
    cgroup = Path('/sys/fs/cgroup')
    cgroup_limits = {name: text_file(cgroup / name).strip() or 'unknown'
                     for name in ('cpu.max', 'memory.max', 'pids.max')}
    try:
        interfaces = [name for _, name in socket.if_nameindex()]
    except OSError:
        interfaces = [line.split(':', 1)[0].strip() for line in
                      text_file(Path('/proc/net/dev')).splitlines()[2:]] or 'unknown'
    return {'machine': platform.node() or 'unknown', 'architecture': platform.machine(),
            'platform': platform.platform(), 'host_platform': os.getenv('BASELINE_HOST_PLATFORM', 'unknown'),
            'python': platform.python_version(), 'image': os.getenv('BASELINE_IMAGE', 'unknown'),
            'image_digest': os.getenv('BASELINE_IMAGE_DIGEST', 'unknown'),
            'cgroup_limits': cgroup_limits, 'network_interfaces': interfaces,
            'network_disabled_env': os.getenv('CODEX_SANDBOX_NETWORK_DISABLED', 'unknown'),
            'kernel': system, 'module_path': str(Path(cvs.__file__).resolve())}


def tests(folder, deadline, log):
    executable = sys.executable or os.readlink('/proc/self/exe')
    command = [executable, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v']
    log.update(command=command)
    with (folder / 'test.stdout').open('w+b') as stdout, (folder / 'test.stderr').open('w+b') as stderr:
        with subprocess.Popen(command, cwd=ROOT, stdout=stdout, stderr=stderr, start_new_session=True) as child:
            try:
                child.wait(timeout=remaining(deadline))
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=10)
                stdout.seek(0)
                stderr.seek(0)
                log.update(exit=child.returncode, stdout=stdout.read().decode('utf-8', 'backslashreplace'),
                           stderr=stderr.read().decode('utf-8', 'backslashreplace'))
    require(log['exit'] == 0, 'unittest failed')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    deadline = time.monotonic() + 600
    metadata = environment()
    report = {'kind': 'systems-baseline-v1', 'environment': metadata,
              'command': ['python3', '-B', 'tools/verify_baseline.py', *sys.argv[1:]],
              'tests': {}, 'rounds': [], 'checks': [], 'measurements': []}
    failed = False
    try:
        require(Path(cvs.__file__).resolve().is_relative_to(ROOT), 'production core imported outside checkout')
        require(sys.version_info >= (3, 11), 'Python 3.11 or newer is required')
        factor = {'Linux': 1, 'Darwin': 1024}.get(metadata['kernel'])
        require(factor is not None and hasattr(os, 'wait4'), 'unknown RSS convention')
        with tempfile.TemporaryDirectory(prefix='cvs-baseline-') as temp:
            folder = Path(temp)
            production = sorted((ROOT / 'canonical_value_stream').glob('*.py'))
            for source in production:
                py_compile.compile(str(source), str(folder / (source.stem + '.pyc')), doraise=True)
            tests(folder, deadline, report['tests'])
            inputs, digest = fixtures()
            report['workload'] = {'records': WORKERS * ROOTS, 'concurrency': WORKERS,
                                  'warmup': WARMUP, 'repetitions': REPETITIONS, 'seed': SEED,
                                  'input_sha256': digest, 'roots_per_worker': ROOTS,
                                  'bytes_root_size': 256 << 10, 'mixed_array_items': 1024,
                                  'map_depth': 24, 'roots_per_kind_per_worker': 4,
                                  'leaf_bytes': 17, 'chunk_plan_entries': 17, 'chunk_max_bytes': 8192}
            for index in range(WARMUP + REPETITIONS):
                run = {'warmup': index < WARMUP, 'workers': []}
                report['rounds'].append(run)
                seconds = round_run(folder / f'round-{index}', inputs, deadline, run['workers'])
                run['seconds'] = seconds
                run['roots_per_second'] = WORKERS * ROOTS / seconds
            rounds = report['rounds'][WARMUP:]
            rss = [row['ru_maxrss'] / factor for run in rounds for row in run['workers']]
            throughput = statistics.median(run['roots_per_second'] for run in rounds)
            require(len(rss) == WORKERS * REPETITIONS and all(math.isfinite(v) and v > 0 for v in rss + [throughput]),
                    'missing or invalid measurements')
            report['rss_scope'] = 'maximum single-worker lifecycle wait4 ru_maxrss over six timed workers, in KiB'
            report['measurements'] = [{'name': 'throughput', 'value': throughput, 'unit': 'roots/s'},
                                      {'name': 'peak_rss', 'value': max(rss), 'unit': 'KiB'}]
            report['checks'] = [{'name': name, 'passed': True} for name in (
                'golden vectors, independent reference and file/stream round trips',
                'two synchronized workers validate all mixed roots and event sequences',
                'malformed frames, budgets, stalled EOF, sink failures and same-target contention',
                'SIGKILL before publish preserves old encode and decode targets and restart validates both',
            )]
    except Exception:
        failed = True
        report['failure'] = traceback.format_exc()
    rendered = json.dumps(report, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
    if args.report_dir:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        payload = (rendered + '\n').encode('utf-8')
        (args.report_dir / 'baseline.json').write_bytes(payload)
        (args.report_dir / 'baseline.sha256').write_text(hashlib.sha256(payload).hexdigest() + '  baseline.json\n')
    print(rendered)
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
