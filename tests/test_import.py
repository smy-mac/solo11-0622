"""Regression tests for the order-tolerant CVS1 ``import`` entry point.

Covers byte-identical canonicalization against ``cvs.encode``, exact error
categories/offsets with chunk invariance (including true single-byte CLI
chunking via ``--max-block 1``), rejection/recovery/rerun behavior, stdin
and SIGKILL atomic-publish semantics, and the seed-61573 fixed workload
resource ceilings (tracemalloc <= 4 MiB, staging <= 20 MiB, requests <=
64 KiB).
"""
import json
import os
from pathlib import Path
import random
import signal
import subprocess
import sys
import tempfile
import time
import unittest

import canonical_value_stream as cvs
from canonical_value_stream.importer import ImportMetrics, import_canonical
from import_support import (SEED, seed_records, shuffled_pair_frames, fault_vectors,
                             unordered_value_frames, canonical_of, seal)

ROOT = Path(__file__).resolve().parents[1]
MILLI = 1024 * 1024


def command(*args):
    return [sys.executable or os.readlink('/proc/self/exe'), '-B',
            '-m', 'canonical_value_stream', *map(str, args)]


def cli_run(*args, timeout=30, input=None):
    return subprocess.run(command(*args), input=input, capture_output=True, timeout=timeout,
                           cwd=str(ROOT))


def partitions(frame, widths):
    start = 0
    index = 0
    while start < len(frame):
        width = widths[index % len(widths)]
        yield frame[start:start + width]
        start += width
        index += 1


def engine_import(frame, directory, widths=(999,), trace=False):
    """Run the library engine over ``frame`` partitions; return metrics."""
    out = tempfile.TemporaryFile()
    metrics = ImportMetrics(trace=trace)
    chunks = [frame] if widths == (999,) else partitions(frame, widths)
    try:
        summary = import_canonical(chunks, out.fileno(), directory=str(directory),
                                  metrics=metrics)
        out.seek(0)
        produced = out.read()
        return summary, produced, metrics
    finally:
        out.close()


class Canonicalization(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_shuffled_batteries_match_encode_across_splits(self):
        batteries = unordered_value_frames()
        self.assertGreaterEqual(len(batteries), 7)
        for index, (value, frame) in enumerate(batteries):
            with self.subTest(index=index):
                expected = canonical_of(value)
                # The relaxed whole-value reader recovers exact typed values.
                decoded = cvs.decode_value([frame], unordered=True)
                self.assertEqual(decoded, value)
                for widths in ((999,), (1,), (3, 17, 5)):
                    _summary, produced, _metrics = engine_import(frame, self.dir, widths)
                    self.assertEqual(produced, expected)
                # And the published bytes are exactly what strict encode makes.
                path = self.dir / f'battery-{index}.cvs'
                path.write_bytes(frame)
                target = self.dir / f'out-{index}.cvs'
                result = cli_run('import', path, '--output', target)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(target.read_bytes(), expected)
                summary = json.loads(result.stdout)
                # CVS1's sha256 covers header..marker, i.e. the frame minus
                # its own trailing 32-byte digest.
                import hashlib
                self.assertEqual(summary['sha256'],
                                 hashlib.sha256(expected[:-32]).hexdigest())

    def test_many_key_orders_yield_one_frame(self):
        value = {'a': 1, 'b': {'x': [1, 2, 3], 'y': {'p': 1, 'q': 2}},
                 'c': b'zz', 'd': [{'m': None, 'n': True}]}
        expected = canonical_of(value)
        rng = random.Random(4242)

        def emit(item):
            kind = type(item)
            if item is None:
                return b'\x00'
            if kind is bool:
                return bytes([1 + int(item)])
            if kind is int:
                return b'\x03' + cvs._leb((item << 1) ^ (item >> 63))
            if kind is bytes:
                return b'\x04' + cvs._leb(len(item)) + item
            if kind is str:
                raw = item.encode()
                return b'\x05' + cvs._leb(len(raw)) + raw
            if kind is list:
                return b'\x06' + b''.join(emit(child) for child in item) + b'\x08'
            items = list(item.items())
            rng.shuffle(items)
            body = bytearray(b'\x07')
            for key, child in items:
                raw = key.encode()
                body += b'\x05' + cvs._leb(len(raw)) + raw + emit(child)
            body += b'\x08'
            return bytes(body)

        orders = {seal(emit(value)) for _ in range(12)}
        self.assertGreater(len(orders), 1)  # the shuffles really differ
        for frame in orders:
            _s, produced, _m = engine_import(frame, self.dir, (1, 7, 31))
            self.assertEqual(produced, expected)

    def test_empty_key_unicode_bytes_and_shared_names(self):
        frames = shuffled_pair_frames()
        inv = frames['inversion']
        expected = canonical_of({'b': None, 'a': None})
        _s, produced, _m = engine_import(inv, self.dir)
        self.assertEqual(produced, expected)
        # Raw UTF-8 byte order: '' < e+combining < NFC e < U+10000.
        value = {'é': 'nfc', 'é': 'nfd', '': 'empty', '𐀀': b'\0'}
        frame = seal(self._emit_shuffled(value))
        _s, produced, _m = engine_import(frame, self.dir)
        self.assertEqual(produced, canonical_of(value))
        # Same key name at different map levels is legal.
        nested = {'a': {'a': 1, 'b': 2}, 'b': {'a': 3}}
        frame = seal(self._emit_shuffled(nested))
        _s, produced, _m = engine_import(frame, self.dir)
        self.assertEqual(produced, canonical_of(nested))

    @staticmethod
    def _emit_shuffled(value):
        rng = random.Random(7)

        def emit(item):
            if item is None:
                return b'\x00'
            if type(item) is bool:
                return bytes([1 + int(item)])
            if type(item) is int:
                return b'\x03' + cvs._leb((item << 1) ^ (item >> 63))
            if type(item) is bytes:
                return b'\x04' + cvs._leb(len(item)) + item
            if type(item) is str:
                raw = item.encode()
                return b'\x05' + cvs._leb(len(raw)) + raw
            if type(item) is list:
                return b'\x06' + b''.join(emit(c) for c in item) + b'\x08'
            items = list(item.items())
            rng.shuffle(items)
            out = bytearray(b'\x07')
            for key, child in items:
                raw = key.encode()
                out += b'\x05' + cvs._leb(len(raw)) + raw + emit(child)
            out += b'\x08'
            return bytes(out)

        return emit(value)

    def test_seed_61573_workload_bytes_and_resource_ceiling(self):
        frame_a, frame_b = seed_records()
        self.assertEqual(SEED, 61573)
        for label, frame in (('big-map', frame_a), ('array-maps', frame_b)):
            with self.subTest(label=label):
                path = self.dir / f'{label}.cvs'
                path.write_bytes(frame)
                value = cvs.decode_value([frame], unordered=True)
                expected = canonical_of(value)
                # Mirror the CLI: 64 KiB source requests from a real file.
                metrics = ImportMetrics(trace=True)
                out = tempfile.TemporaryFile()
                try:
                    with path.open('rb') as source_file:
                        chunks = iter(lambda: source_file.read(65536), b'')
                        summary = import_canonical(chunks, out.fileno(),
                                                    directory=str(self.dir), metrics=metrics)
                    out.seek(0)
                    produced = out.read()
                finally:
                    out.close()
                self.assertEqual(produced, expected)
                import hashlib
                self.assertEqual(summary['sha256'],
                                 hashlib.sha256(expected[:-32]).hexdigest())
                self.assertLessEqual(metrics.tracemalloc_peak, 4 * MILLI,
                                     metrics.tracemalloc_peak)
                self.assertLessEqual(metrics.staging_peak, 20 * MILLI,
                                     metrics.staging_peak)
                self.assertLessEqual(metrics.read_request_max, 65536)
                self.assertLessEqual(metrics.write_request_max, 65536)
                # The strict entry still rejects the raw collector ordering.
                with self.assertRaises(cvs.Error) as ctx:
                    cvs.decode([frame])
                self.assertEqual(ctx.exception.category, 'key_order')
                verify = cli_run('verify', path)
                self.assertNotEqual(verify.returncode, 0)
                self.assertEqual(json.loads(verify.stderr)['error'], 'key_order')
                # Subprocess CLI with metrics reports the same ceilings.
                target = self.dir / f'{label}-published.cvs'
                result = cli_run('import', path, '--output', target, '--metrics')
                self.assertEqual(result.returncode, 0, result.stderr)
                body = json.loads(result.stdout)
                m = body['metrics']
                self.assertLessEqual(m['tracemalloc_peak'], 4 * MILLI, m)
                self.assertLessEqual(m['staging_peak'], 20 * MILLI, m)
                self.assertLessEqual(m['read_request_max'], 65536)
                self.assertLessEqual(m['write_request_max'], 65536)
                self.assertEqual(target.read_bytes(), expected)
                # Existing verify/decode consume the published file, and a
                # second import of it is byte-identical.
                verified = cli_run('verify', target)
                self.assertEqual(verified.returncode, 0, verified.stderr)
                self.assertEqual(json.loads(verified.stdout)['sha256'], body['sha256'])
                again = self.dir / f'{label}-reimport.cvs'
                reimported = cli_run('import', target, '--output', again)
                self.assertEqual(reimported.returncode, 0, reimported.stderr)
                self.assertEqual(again.read_bytes(), expected)


class RejectionAndOffsets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.target = self.dir / 'target.cvs'
        self.target.write_bytes(b'old target bytes\0')

    def test_fault_vectors_split_invariance(self):
        vectors = fault_vectors()
        self.assertGreaterEqual(len(vectors), 18)
        for label, kind, offset, frame in vectors:
            for widths in ((999,), (1,), (7, 31, 3)):
                with self.subTest(label=label, widths=widths):
                    with self.assertRaises(cvs.Error) as ctx:
                        engine_import(frame, self.dir, widths)
                    self.assertEqual((ctx.exception.category, ctx.exception.offset),
                                     (kind, offset), label)

    def test_duplicate_offset_is_last_key_byte_or_length_byte(self):
        frames = shuffled_pair_frames()
        with self.assertRaises(cvs.Error) as ctx:
            engine_import(frames['non_adjacent_duplicate'], self.dir)
        self.assertEqual((ctx.exception.category, ctx.exception.offset),
                         ('duplicate_key', 17))
        frame = frames['non_adjacent_duplicate']
        self.assertEqual(frame[17], ord('a'))  # last byte of second key
        empty_frame = frames['empty_duplicate']
        with self.assertRaises(cvs.Error) as ctx:
            engine_import(empty_frame, self.dir)
        self.assertEqual((ctx.exception.category, ctx.exception.offset),
                         ('duplicate_key', 15))
        self.assertEqual(empty_frame[15], 0)  # length byte of second empty key

    def test_truncation_reports_received_length(self):
        frame = shuffled_pair_frames()['inversion']
        for length in range(len(frame)):
            with self.subTest(length=length):
                with self.assertRaises(cvs.Error) as ctx:
                    engine_import(frame[:length], self.dir)
                self.assertEqual((ctx.exception.category, ctx.exception.offset),
                                 ('truncated', length))

    def test_cli_single_byte_chunk_fault_vectors_preserve_target(self):
        vectors = fault_vectors()
        for label, kind, offset, frame in vectors:
            with self.subTest(label=label):
                source = self.dir / f'fault-{label}.cvs'
                source.write_bytes(frame)
                self.target.write_bytes(b'old target bytes\0')
                result = cli_run('import', source, '--output', self.target, '--max-block', '1')
                self.assertNotEqual(result.returncode, 0, label)
                self.assertEqual(result.stdout, b'')
                self.assertEqual(json.loads(result.stderr),
                                 {'error': kind, 'offset': offset}, label)
                self.assertEqual(self.target.read_bytes(), b'old target bytes\0')

    def test_declared_limit_rejected_before_payload(self):
        # Root bytes value of five bytes; length varint terminates at offset 7.
        frame = seal(bytes.fromhex('04 05 6162636465'))
        source = self.dir / 'five.cvs'
        source.write_bytes(frame)
        for flag, kind in (('--max-scalar', 'length_limit'),
                           ('--max-payload', 'payload_limit')):
            self.target.write_bytes(b'old\0')
            result = cli_run('import', source, '--output', self.target, flag, '3'
                             if flag == '--max-scalar' else '4')
            self.assertNotEqual(result.returncode, 0)
            error = json.loads(result.stderr)
            self.assertEqual(error['error'], kind)
            self.assertEqual(error['offset'], 7)
            self.assertEqual(self.target.read_bytes(), b'old\0')
        result = cli_run('import', source, '--output', self.target, '--max-frame', '20')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stderr)['error'], 'frame_limit')
        self.assertEqual(self.target.read_bytes(), b'old\0')

    def test_bad_digest_and_trailing_bytes(self):
        null_frame = seal(b'\x00')
        corrupted = null_frame[:8] + bytes([null_frame[8] ^ 0xFF]) + null_frame[9:]
        source = self.dir / 'bad-digest.cvs'
        source.write_bytes(corrupted)
        result = cli_run('import', source, '--output', self.target)
        self.assertEqual(json.loads(result.stderr), {'error': 'checksum', 'offset': 8})
        self.assertEqual(self.target.read_bytes(), b'old target bytes\0')
        trailing = null_frame + b'X'
        source.write_bytes(trailing)
        result = cli_run('import', source, '--output', self.target)
        self.assertEqual(json.loads(result.stderr),
                         {'error': 'trailing', 'offset': len(null_frame)})
        self.assertEqual(self.target.read_bytes(), b'old target bytes\0')

    def test_rerun_after_failure_and_success_is_clean(self):
        bad = self.dir / 'bad.cvs'
        bad.write_bytes(shuffled_pair_frames()['non_adjacent_duplicate'])
        result = cli_run('import', bad, '--output', self.target)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.target.read_bytes(), b'old target bytes\0')
        # Same output target, valid input now: must publish despite the prior
        # failed attempt (publish removes the private stale partial).
        good = self.dir / 'good.cvs'
        good.write_bytes(shuffled_pair_frames()['inversion'])
        expected = canonical_of({'b': None, 'a': None})
        result = cli_run('import', good, '--output', self.target)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.target.read_bytes(), expected)
        self.assertEqual(list(self.dir.glob('*.partial')), [])
        self.assertEqual([p.name for p in self.dir.iterdir() if 'import-' in p.name], [])
        # Rerun with the same valid input keeps publishing identical bytes.
        result = cli_run('import', good, '--output', self.target)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.target.read_bytes(), expected)


class CliEntryPoints(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.frame = shuffled_pair_frames()['inversion']
        self.expected = canonical_of({'b': None, 'a': None})
        self.input = self.dir / 'unordered.cvs'
        self.input.write_bytes(self.frame)
        self.output = self.dir / 'published.cvs'

    def test_file_cli_verify_decode_and_second_import(self):
        result = cli_run('import', self.input, '--output', self.output)
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(set(summary), {'root_type', 'nodes', 'sha256'})
        self.assertEqual(self.output.read_bytes(), self.expected)
        verify = cli_run('verify', self.output)
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertEqual(json.loads(verify.stdout)['sha256'], summary['sha256'])
        events = self.dir / 'events.jsonl'
        decoded = cli_run('decode', self.output, '--output', events)
        self.assertEqual(decoded.returncode, 0, decoded.stderr)
        self.assertIn(b'"map_end"', events.read_bytes())
        second = self.dir / 'second.cvs'
        again = cli_run('import', self.output, '--output', second)
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(second.read_bytes(), self.output.read_bytes())

    def test_stdin_entry_and_standalone_wrapper(self):
        target = self.dir / 'stdin.cvs'
        result = cli_run('import', '-', '--output', target, input=self.frame)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), self.expected)
        wrapper = ROOT / 'tools' / 'cvs_import.py'
        wrapped = subprocess.run([sys.executable, '-B', str(wrapper), str(self.input),
                                  '--output', self.dir / 'wrap.cvs'],
                                 capture_output=True, timeout=30, cwd=str(ROOT))
        self.assertEqual(wrapped.returncode, 0, wrapped.stderr)
        self.assertEqual((self.dir / 'wrap.cvs').read_bytes(), self.expected)
        self.assertTrue(os.access(wrapper, os.X_OK))

    def test_metrics_payload(self):
        result = cli_run('import', self.input, '--output', self.output, '--metrics')
        self.assertEqual(result.returncode, 0, result.stderr)
        metrics = json.loads(result.stdout)['metrics']
        for key in ('tracemalloc_peak', 'staging_peak', 'read_request_max',
                    'write_request_max', 'input_bytes', 'output_bytes'):
            self.assertIn(key, metrics)
        self.assertLessEqual(metrics['read_request_max'], 65536)
        self.assertLessEqual(metrics['write_request_max'], 65536)
        self.assertLessEqual(metrics['tracemalloc_peak'], 4 * MILLI)
        self.assertLessEqual(metrics['staging_peak'], 20 * MILLI)

    def test_dangerous_destinations(self):
        result = cli_run('import', self.input, '--output', self.input)
        self.assertEqual(json.loads(result.stderr)['error'], 'same_input')
        self.output.symlink_to(self.input)
        result = cli_run('import', self.input, '--output', self.output)
        self.assertEqual(json.loads(result.stderr)['error'], 'output_type')
        self.output.unlink()
        bad_name = self.dir / '.cvs1-evil.cvs'
        result = cli_run('import', self.input, '--output', bad_name)
        self.assertEqual(json.loads(result.stderr)['error'], 'output_name')

    def test_stdin_stalled_eof_keeps_target(self):
        self.output.write_bytes(b'keep me\0')
        with subprocess.Popen(command('import', '-', '--output', self.output,
                                      '--max-seconds', '0.25'),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, cwd=str(ROOT)) as proc:
            try:
                proc.stdin.write(self.frame)
                proc.stdin.flush()
                # Intentionally keep stdin open: no real EOF yet.
                self.assertEqual(proc.wait(timeout=10), 1)
                error = json.loads(proc.stderr.read())
                self.assertEqual(error['error'], 'deadline')
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdin is not None:
                    proc.stdin.close()
        self.assertEqual(self.output.read_bytes(), b'keep me\0')

    def test_sigkill_before_replace_preserves_target_and_recovers(self):
        self.output.write_bytes(b'old output\0')
        notice_r, notice_w = os.pipe()
        release_r, release_w = os.pipe()
        env = dict(os.environ, CVS1_TEST_BARRIER='1', CVS1_TEST_NOTICE_FD=str(notice_w),
                   CVS1_TEST_RELEASE_FD=str(release_r))
        try:
            child = subprocess.Popen(command('import', self.input, '--output', self.output),
                                     pass_fds=(notice_w, release_r), env=env,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     cwd=str(ROOT))
            try:
                ready = __import__('select').select([notice_r], [], [], 10)[0]
                self.assertTrue(ready)
                self.assertEqual(os.read(notice_r, 1), b'!')
                busy = cli_run('import', self.input, '--output', self.output)
                self.assertNotEqual(busy.returncode, 0)
                self.assertEqual(json.loads(busy.stderr)['error'], 'busy')
                os.kill(child.pid, signal.SIGKILL)
                stdout, stderr = child.communicate(timeout=10)
                self.assertEqual((child.returncode, stdout, stderr),
                                 (-signal.SIGKILL, b'', b''))
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
        finally:
            for fd in (notice_r, notice_w, release_r, release_w):
                os.close(fd)
        self.assertEqual(self.output.read_bytes(), b'old output\0')
        self.assertEqual(len(list(self.dir.glob('*.partial'))), 1)
        result = cli_run('import', self.input, '--output', self.output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_bytes(), self.expected)
        self.assertEqual(list(self.dir.glob('*.partial')), [])


if __name__ == '__main__':
    unittest.main()
