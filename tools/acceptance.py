#!/usr/bin/env python3
"""CVS1 memory-acceptance runner for the bounded-memory handoff.

One command runs the delivered regression and the mandated resource protocol:

  * the full ``unittest discover -s tests`` suite (byte compatibility,
    malformed diagnostics, split reads, publication recovery, block limits);
  * the deterministic fixed sample (262138 NULs + U+1F600 + LF + quote in a
    text scalar of exactly 256 KiB, plus 256 bytes repeated 1024 times);
  * on BOTH the frozen baseline commit and the working tree: one warmup round
    and three measured rounds; every round starts two independent worker
    processes concurrently, each in its own directory, serially running the
    successful round trip and the two late errors (flipped final digest byte
    to ``decode``; missing final LF to ``encode``), reusing the published
    targets;
  * each conversion is measured separately with ``tracemalloc`` from just
    before ``run()`` consumes input until it returns or rejects, covering
    input blocks, conversion, readback and publication allocations.

The changed commands must stay at or below ``CAP_BYTES`` peak in every
measured worker operation (judged per process per operation).  Evidence is
written as ``acceptance.json`` plus ``acceptance.sha256``.

Usage:
    python3 -B tools/acceptance.py [--report-dir DIR] [--rounds 3] [--warmup 1]
                                  [--skip-tests] [--skip-frozen]
    python3 -B tools/acceptance.py fixture --dir DIR
    python3 -B tools/acceptance.py worker --pkg-root DIR --workdir DIR \
        --fixture DIR --result FILE --version LABEL --worker N --round R \
        [--start-fd FD] [--cap-bytes N]
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
import tracemalloc

ROOT = Path(__file__).resolve().parents[1]
BASELINE_COMMIT = '8c365d6'
CAP_BYTES = 4 * 1024 * 1024
TRACE_FRAMES = 1  # tracemalloc default depth; peak sizes are depth-independent
WORKER_TIMEOUT = 300
TEST_TIMEOUT = 600

# The fixed sample is deterministic and contains no random input.
SAMPLE_TEXT = '\x00' * 262138 + '\U0001F600' + '\n' + '"'
SAMPLE_BYTES = bytes(range(256)) * 1024


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b''):
            digest.update(chunk)
    return digest.hexdigest()


def independent_canonical_events():
    """Hand-rolled canonical event file (not the CLI serializer)."""
    def quote(value):
        out = ['"']
        for ch in value:
            code = ord(ch)
            if ch == '"':
                out.append('\\"')
            elif ch == '\\':
                out.append('\\\\')
            elif ch == '\b':
                out.append('\\b')
            elif ch == '\f':
                out.append('\\f')
            elif ch == '\n':
                out.append('\\n')
            elif ch == '\r':
                out.append('\\r')
            elif ch == '\t':
                out.append('\\t')
            elif code < 0x20:
                out.append('\\u%04x' % code)
            else:
                out.append(ch)
        out.append('"')
        return ''.join(out).encode('utf-8')

    parts = [b'["array_start"]',
             b'["text",' + quote(SAMPLE_TEXT) + b']',
             b'["bytes","' + SAMPLE_BYTES.hex().encode('ascii') + b'"]',
             b'["array_end"]']
    return b'\n'.join(parts) + b'\n'


def build_fixture(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(ROOT))
    import canonical_value_stream as cvs  # noqa: E402  (only the orchestrator builds)
    import io
    buffer = io.BytesIO()
    summary = cvs.encode([SAMPLE_TEXT, SAMPLE_BYTES], buffer.write)
    frame = buffer.getvalue()
    events = independent_canonical_events()
    (directory / 'sample.cvs').write_bytes(frame)
    (directory / 'canonical.events').write_bytes(events)
    flipped = bytearray(frame)
    flipped[-1] ^= 1  # flip the lowest bit of the last summary byte
    (directory / 'frame.flip.cvs').write_bytes(bytes(flipped))
    (directory / 'events.nolf').write_bytes(events[:-1])  # drop only the final LF
    meta = {
        'kind': 'cvs-fixed-sample-v1',
        'text_chars': len(SAMPLE_TEXT),
        'text_utf8_bytes': len(SAMPLE_TEXT.encode('utf-8')),
        'raw_bytes': len(SAMPLE_BYTES),
        'frame_bytes': len(frame),
        'events_bytes': len(events),
        'text_line_bytes': 1572848,
        'frame_sha256': hashlib.sha256(frame).hexdigest(),
        'events_sha256': hashlib.sha256(events).hexdigest(),
        'flip_offset': len(frame) - 1,
        'nolf_offset': len(events) - 1,
        'summary': summary,
    }
    (directory / 'meta.json').write_text(json.dumps(meta, sort_keys=True) + '\n')
    return meta


def cgroup_limits():
    cgroup = Path('/sys/fs/cgroup')
    info = {}
    for name in ('cpu.max', 'memory.max', 'pids.max'):
        try:
            info[name] = (cgroup / name).read_text().strip()
        except OSError:
            info[name] = 'unknown'
    return info


def run_unittest_suite(report_dir):
    log_out = report_dir / 'unittest.stdout'
    log_err = report_dir / 'unittest.stderr'
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT) + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
    command = [sys.executable, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v']
    started = time.monotonic()
    with open(log_out, 'wb') as out, open(log_err, 'wb') as err:
        proc = subprocess.run(command, cwd=str(ROOT), stdout=out, stderr=err,
                              env=env, timeout=TEST_TIMEOUT)
    duration = time.monotonic() - started
    return {'exit': proc.returncode, 'duration_s': round(duration, 2),
            'stdout_log': str(log_out), 'stderr_log': str(log_err),
            'stdout_tail': log_out.read_text(errors='backslashreplace')[-4000:],
            'stderr_tail': log_err.read_text(errors='backslashreplace')[-4000:]}


def worker_main(args):
    pkg_root = str(Path(args.pkg_root).resolve())
    sys.path.insert(0, pkg_root)
    for module in list(sys.modules):
        if module == 'canonical_value_stream' or module.startswith('canonical_value_stream.'):
            del sys.modules[module]
    from argparse import Namespace
    from canonical_value_stream import Limits
    from canonical_value_stream.__main__ import run

    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    fixture = Path(args.fixture)
    frame_src = fixture / 'sample.cvs'
    events_src = fixture / 'canonical.events'
    frame = workdir / 'sample.cvs'
    events_canonical = workdir / 'canonical.events'
    flip = workdir / 'frame.flip.cvs'
    nolf = workdir / 'events.nolf'
    shutil.copyfile(frame_src, frame)
    shutil.copyfile(events_src, events_canonical)
    shutil.copyfile(fixture / 'frame.flip.cvs', flip)
    shutil.copyfile(fixture / 'events.nolf', nolf)

    dec_target = workdir / 'dec.events'
    enc_target = workdir / 'enc.cvs'
    expected_frame = frame.read_bytes()
    expected_events = events_canonical.read_bytes()

    # Barrier: both workers of a round are released from the orchestrator's
    # pipe write at (nearly) the same instant; setup is already finished.
    if args.start_fd is not None:
        if os.read(int(args.start_fd), 1) != b'!':
            raise RuntimeError('bad start barrier byte')

    records = []

    def measure(name, action, source, target, expected_status):
        argv = Namespace(action=action, input=str(source), output=str(target))
        tracemalloc.start(TRACE_FRAMES)
        started_ns = time.monotonic_ns()
        record = {'name': name, 'command': action, 'expected': expected_status}
        try:
            result = run(argv, Limits())  # default limits: stable regular files
            record['status'] = 'ok'
            record['summary'] = result
        except Exception as exc:  # Error carries category/offset; OSError too
            record['status'] = 'fail'
            record['error'] = getattr(exc, 'category', type(exc).__name__)
            record['offset'] = getattr(exc, 'offset', None)
            record['errno'] = getattr(exc, 'errno', None)
        finally:
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
        record['peak_bytes'] = peak
        record['current_bytes'] = current
        record['wall_ns'] = time.monotonic_ns() - started_ns
        records.append(record)
        return record

    r1 = measure('decode_good', 'decode', frame, dec_target, 'ok')
    published_events = dec_target.read_bytes() if dec_target.exists() else b''
    r2 = measure('encode_good', 'encode', dec_target, enc_target, 'ok')
    published_frame = enc_target.read_bytes() if enc_target.exists() else b''
    dec_before_flip = dec_target.read_bytes() if dec_target.exists() else b''
    r3 = measure('decode_flip', 'decode', flip, dec_target, 'fail_checksum')
    dec_after_flip = dec_target.read_bytes() if dec_target.exists() else b''
    enc_before_nolf = enc_target.read_bytes() if enc_target.exists() else b''
    r4 = measure('encode_nolf', 'encode', nolf, enc_target, 'fail_truncated_line')
    enc_after_nolf = enc_target.read_bytes() if enc_target.exists() else b''

    checks = {
        'decode_published_canonical': published_events == expected_events,
        'encode_published_frame': published_frame == expected_frame,
        'decode_flip_diagnostic': r3.get('error') == 'checksum'
                                  and r3.get('offset') == len(expected_frame) - 1,
        'decode_flip_target_preserved': dec_after_flip == dec_before_flip == expected_events,
        'encode_nolf_diagnostic': r4.get('error') == 'truncated_line'
                                  and r4.get('offset') == len(expected_events) - 1,
        'encode_nolf_target_preserved': enc_after_nolf == enc_before_nolf == expected_frame,
        'good_ops_succeeded': r1['status'] == 'ok' and r2['status'] == 'ok',
    }
    cap_ok = all(r['peak_bytes'] <= args.cap_bytes for r in records)
    checks['memory_cap'] = cap_ok
    correctness_passed = all(value for key, value in checks.items() if key != 'memory_cap')
    result = {
        'version': args.version,
        'worker': args.worker,
        'round': args.round,
        'pid': os.getpid(),
        'pkg_root': pkg_root,
        'workdir': str(workdir),
        'python': sys.version.split()[0],
        'ops': records,
        'checks': checks,
        'correctness_passed': correctness_passed,
        'all_checks_pass': correctness_passed and cap_ok,
        'max_peak_bytes': max(r['peak_bytes'] for r in records),
    }
    Path(args.result).write_text(json.dumps(result, separators=(',', ':')) + '\n')
    # The cap is a gate for the changed tree; frozen workers are measured for
    # comparison and may exit non-zero solely because they exceed the cap.
    return 0 if correctness_passed and (args.version != 'changed' or cap_ok) else 1


def prepare_frozen_worktree(report_dir, commit):
    worktree = report_dir / 'baseline-worktree'
    if worktree.exists():
        subprocess.run(['git', '-C', str(ROOT), 'worktree', 'remove', '--force', str(worktree)],
                       capture_output=True)
        shutil.rmtree(worktree, ignore_errors=True)
    proc = subprocess.run(['git', '-C', str(ROOT), 'worktree', 'add', '--detach',
                          str(worktree), commit], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError('cannot create frozen worktree: ' + proc.stderr.strip())
    return worktree


def run_round(label, pkg_root, report_runs, round_index, warmup, args):
    round_dir = report_runs / label / f'round-{round_index}'
    round_dir.mkdir(parents=True, exist_ok=True)
    start_r, start_w = os.pipe()
    procs = []
    started = time.monotonic()
    try:
        for worker_index in range(2):
            worker_dir = round_dir / f'worker-{worker_index}'
            result_file = round_dir / f'worker-{worker_index}.json'
            cmd = [sys.executable, '-B', str(ROOT / 'tools' / 'acceptance.py'), 'worker',
                   '--pkg-root', str(pkg_root), '--workdir', str(worker_dir),
                   '--fixture', str(report_runs.parent / 'fixture'),
                   '--result', str(result_file), '--version', label,
                   '--worker', str(worker_index), '--round', str(round_index),
                   '--start-fd', str(start_r), '--cap-bytes', str(CAP_BYTES)]
            env = dict(os.environ)
            env.pop('PYTHONPATH', None)  # the worker inserts --pkg-root first
            proc = subprocess.Popen(cmd, pass_fds=(start_r,), stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, env=env)
            procs.append((proc, result_file))
        os.close(start_r)
        start_r = -1
        written = os.write(start_w, b'!!')
        assert written == 2
        os.close(start_w)
        start_w = -1
        workers = []
        for worker_index, (proc, result_file) in enumerate(procs):
            stdout, stderr = proc.communicate(timeout=WORKER_TIMEOUT)
            worker_result = None
            if result_file.exists():
                worker_result = json.loads(result_file.read_text())
            if worker_result is None:
                worker_result = {'version': label, 'worker': worker_index,
                                 'round': round_index, 'all_checks_pass': False,
                                 'fatal': 'worker produced no result',
                                 'returncode': proc.returncode,
                                 'stderr': stderr.decode('utf-8', 'backslashreplace')[-2000:],
                                 'stdout': stdout.decode('utf-8', 'backslashreplace')[-2000:]}
            else:
                worker_result['returncode'] = proc.returncode
                correctness = worker_result.get('correctness_passed',
                                                worker_result.get('all_checks_pass'))
                if proc.returncode != 0 and not correctness:
                    worker_result['all_checks_pass'] = False
                    worker_result['fatal'] = ('worker exit %s; stderr: %s'
                                              % (proc.returncode,
                                                 stderr.decode('utf-8', 'backslashreplace')[-1000:]))
            workers.append(worker_result)
    finally:
        if start_r != -1:
            os.close(start_r)
        if start_w != -1:
            os.close(start_w)
        for proc, _ in procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
    duration = time.monotonic() - started
    return {'round': round_index, 'warmup': warmup, 'duration_s': round(duration, 2),
            'workers': workers}


def aggregate(version_rounds, measured_only=True):
    rounds = [r for r in version_rounds if not (measured_only and r['warmup'])]
    ops = [op for r in rounds for w in r['workers'] for op in w.get('ops', [])]
    peaks = {op['name']: op['peak_bytes'] for op in ops}
    max_peak = max((op['peak_bytes'] for op in ops), default=0)
    functional = all(w.get('correctness_passed', w.get('all_checks_pass'))
                     for r in rounds for w in r['workers'])
    return {'rounds': rounds, 'ops': ops, 'max_peak_bytes': max_peak,
            'max_peak_mib': round(max_peak / 1048576, 3), 'peaks_by_op': peaks,
            'functional_passed': functional}


def main_measure(args):
    report_dir = Path(args.report_dir).resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    runs_dir = report_dir / 'runs'
    shutil.rmtree(runs_dir, ignore_errors=True)
    runs_dir.mkdir(parents=True)

    report = {
        'kind': 'cvs-memory-acceptance-v1',
        'created_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'command': ['python3', '-B', 'tools/acceptance.py', *sys.argv[1:]],
        'environment': {
            'python': sys.version.replace('\n', ' '),
            'executable': sys.executable,
            'platform': platform.platform(),
            'machine': platform.machine(),
            'cpu_count': os.cpu_count(),
            'cgroup': cgroup_limits(),
        },
        'protocol': {'warmup_rounds': args.warmup, 'measured_rounds': args.rounds,
                     'workers_per_round': 2, 'tracemalloc_nframe': TRACE_FRAMES,
                     'limits': 'default Limits()', 'input': 'stable regular files, deterministic',
                     'cap_bytes': CAP_BYTES, 'cap_mib': CAP_BYTES / 1048576},
    }

    tests = None
    if not args.skip_tests:
        print('== running unittest regression suite ==', flush=True)
        tests = run_unittest_suite(report_dir)
        report['tests'] = {k: v for k, v in tests.items() if k not in ('stdout_tail', 'stderr_tail')}
        report['tests']['stdout_tail'] = tests['stdout_tail']
        report['tests']['stderr_tail'] = tests['stderr_tail']
        print(f"   unittest exit={tests['exit']} in {tests['duration_s']}s", flush=True)

    print('== building deterministic fixed sample ==', flush=True)
    fixture_meta = build_fixture(report_dir / 'fixture')
    report['fixture'] = fixture_meta

    frozen_worktree = None
    try:
        versions = [('changed', ROOT)]
        if not args.skip_frozen:
            print(f'== preparing frozen baseline worktree {BASELINE_COMMIT} ==', flush=True)
            frozen_worktree = prepare_frozen_worktree(report_dir, BASELINE_COMMIT)
            versions.append(('frozen', frozen_worktree))

        report['versions'] = []
        summaries = {}
        for label, pkg_root in versions:
            print(f'== measuring version: {label} ({pkg_root}) ==', flush=True)
            rounds = []
            for index in range(args.warmup + args.rounds):
                warmup = index < args.warmup
                phase = 'warmup' if warmup else 'measured'
                print(f'   round {index} ({phase}) ...', flush=True)
                round_data = run_round(label, pkg_root, runs_dir, index, warmup, args)
                rounds.append(round_data)
                peaks = [op['peak_bytes'] for w in round_data['workers']
                         for op in w.get('ops', [])]
                print('      peaks MiB:',
                      [round(p / 1048576, 3) for p in peaks],
                      f"duration={round_data['duration_s']}s", flush=True)
            summary = aggregate(rounds)
            report['versions'].append({'label': label, 'pkg_root': str(pkg_root),
                                       'warmup_rounds': rounds[:args.warmup],
                                       'measured': summary})
            summaries[label] = summary

        changed = summaries.get('changed')
        frozen = summaries.get('frozen')
        cap_passed = bool(changed and changed['max_peak_bytes'] <= CAP_BYTES
                          and changed['functional_passed'])
        tests_passed = tests is None or tests['exit'] == 0
        frozen_reproduced = bool(frozen and frozen['max_peak_bytes'] > 10 << 20)
        report['gate'] = {
            'changed_max_peak_bytes': changed['max_peak_bytes'] if changed else None,
            'changed_max_peak_mib': changed['max_peak_mib'] if changed else None,
            'cap_bytes': CAP_BYTES,
            'cap_passed': cap_passed,
            'changed_functional_passed': changed['functional_passed'] if changed else False,
            'tests_passed': tests_passed,
            'frozen_max_peak_bytes': frozen['max_peak_bytes'] if frozen else None,
            'frozen_max_peak_mib': frozen['max_peak_mib'] if frozen else None,
            'frozen_reproduced_over_10mib': frozen_reproduced,
            'passed': bool(cap_passed and tests_passed),
        }
    finally:
        if frozen_worktree is not None:
            subprocess.run(['git', '-C', str(ROOT), 'worktree', 'remove', '--force',
                            str(frozen_worktree)], capture_output=True)
            subprocess.run(['git', '-C', str(ROOT), 'worktree', 'prune'], capture_output=True)

    rendered = json.dumps(report, ensure_ascii=False, allow_nan=False, separators=(',', ':')) + '\n'
    (report_dir / 'acceptance.json').write_text(rendered)
    (report_dir / 'acceptance.sha256').write_text(
        hashlib.sha256(rendered.encode('utf-8')).hexdigest() + '  acceptance.json\n')

    print('\n== acceptance summary ==')
    for version in report.get('versions', []):
        measured = version['measured']
        print(f"  {version['label']:7s} max measured peak = {measured['max_peak_mib']:7.3f} MiB"
              f"  functional={measured['functional_passed']}")
        for name, peak in sorted(measured['peaks_by_op'].items()):
            print(f"      {name:16s} {peak/1048576:7.3f} MiB")
    gate = report['gate']
    print(f"  unittest passed      : {gate['tests_passed']}")
    print(f"  changed <= 4 MiB     : {gate['cap_passed']} "
          f"(max {gate['changed_max_peak_mib']} MiB)")
    if 'frozen_max_peak_mib' in gate and gate['frozen_max_peak_mib'] is not None:
        print(f"  frozen > 10 MiB reproduced: {gate['frozen_reproduced_over_10mib']} "
              f"(max {gate['frozen_max_peak_mib']} MiB)")
    print(f"  REPORT: {report_dir / 'acceptance.json'}")
    print('  RESULT:', 'PASS' if gate['passed'] else 'FAIL')
    return 0 if gate['passed'] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='mode')
    measure = sub.add_parser('measure', aliases=['run'], help='run tests and memory protocol (default)')
    measure.add_argument('--report-dir', default='/tmp/cvs-acceptance')
    measure.add_argument('--rounds', type=int, default=3)
    measure.add_argument('--warmup', type=int, default=1)
    measure.add_argument('--skip-tests', action='store_true')
    measure.add_argument('--skip-frozen', action='store_true')
    fixture = sub.add_parser('fixture')
    fixture.add_argument('--dir', required=True)
    worker = sub.add_parser('worker')
    worker.add_argument('--pkg-root', required=True)
    worker.add_argument('--workdir', required=True)
    worker.add_argument('--fixture', required=True)
    worker.add_argument('--result', required=True)
    worker.add_argument('--version', default='changed')
    worker.add_argument('--worker', type=int, default=0)
    worker.add_argument('--round', type=int, default=0)
    worker.add_argument('--start-fd', default=None)
    worker.add_argument('--cap-bytes', type=int, default=CAP_BYTES)
    args = parser.parse_args()
    if args.mode == 'worker':
        return worker_main(args)
    if args.mode == 'fixture':
        meta = build_fixture(Path(args.dir))
        print(json.dumps(meta, separators=(',', ':')))
        return 0
    if args.mode in (None, 'measure', 'run'):
        if args.mode is None:
            args.report_dir = '/tmp/cvs-acceptance'
            args.rounds = 3
            args.warmup = 1
            args.skip_tests = False
            args.skip_frozen = False
        if args.warmup < 0 or args.rounds < 1:
            parser.error('warmup must be >= 0 and rounds >= 1')
        return main_measure(args)
    parser.error('unknown mode')


if __name__ == '__main__':
    sys.exit(main())
