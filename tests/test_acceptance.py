"""Acceptance regression for the bounded-memory CVS1 handoff.

Covers the fixed 256 KiB-control-character record, byte-identical canonical
event output, escaped/whitespace input forms, tightened line/event limits at
the exact boundary, malformed diagnostics and offsets, split reads, atomic
publication recovery, fault injection, pipe-still-open behaviour and the
per-operation tracemalloc ceiling.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from argparse import Namespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import canonical_value_stream as cvs
from canonical_value_stream import Limits
from canonical_value_stream.__main__ import (
    Error as CvsError,
    lines,
    parse_event_line,
    run,
    utf8_error_start,
)
from reference import read, typed

CAP_BYTES = 4 * 1024 * 1024
TEXT = '\x00' * 262138 + '\U0001F600' + '\n' + '"'
RAW = bytes(range(256)) * 1024
VALUE = [TEXT, RAW]
TEXT_LINE_BYTES = 1572848
EVENTS_BYTES = 2097179
FRAME_BYTES = 524337


def independent_canonical_events():
    """Hand-rolled canonical event file, deliberately not using the CLI
    serializer: compact JSON, direct UTF-8, fixed \\u00xx escapes, LF."""
    def quote(s):
        out = ['"']
        for ch in s:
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
             b'["text",' + quote(TEXT) + b']',
             b'["bytes","' + RAW.hex().encode('ascii') + b'"]',
             b'["array_end"]']
    return b'\n'.join(parts) + b'\n'


def build_fixture(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    frame = io.BytesIO()
    summary = cvs.encode(VALUE, frame.write)
    frame_bytes = frame.getvalue()
    (directory / 'sample.cvs').write_bytes(frame_bytes)
    events = independent_canonical_events()
    (directory / 'canonical.events').write_bytes(events)
    flipped = bytearray(frame_bytes)
    flipped[-1] ^= 1
    (directory / 'frame.flip.cvs').write_bytes(bytes(flipped))
    (directory / 'events.nolf').write_bytes(events[:-1])
    meta = {
        'frame_bytes': len(frame_bytes),
        'events_bytes': len(events),
        'text_line_bytes': TEXT_LINE_BYTES,
        'frame_sha256': hashlib.sha256(frame_bytes).hexdigest(),
        'events_sha256': hashlib.sha256(events).hexdigest(),
        'summary': summary,
        'flip_offset': len(frame_bytes) - 1,
        'nolf_offset': len(events) - 1,
    }
    (directory / 'meta.json').write_text(json.dumps(meta, sort_keys=True))
    return meta


def command(*args):
    exe = sys.executable or os.readlink('/proc/self/exe')
    return [exe, '-B', '-m', 'canonical_value_stream', *map(str, args)]


def cli(*args, env_extra=None, stdin=None):
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT) + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
    if env_extra:
        env.update(env_extra)
    return subprocess.run(command(*args), capture_output=True, timeout=60, env=env, input=stdin)


class FixtureCase(unittest.TestCase):
    fixture_dir = None
    meta = None

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix='cvs-accept-')
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.fixture_dir = Path(cls.tmp.name) / 'fixture'
        cls.meta = build_fixture(cls.fixture_dir)
        cls.frame = (cls.fixture_dir / 'sample.cvs').read_bytes()
        cls.events = (cls.fixture_dir / 'canonical.events').read_bytes()

    def setUp(self):
        self.work = Path(self.tmp.name) / ('w-' + self._testMethodName)
        self.work.mkdir(parents=True)

    def path(self, name):
        return self.work / name


class TestFixedSampleContract(FixtureCase):
    def test_fixture_shapes(self):
        self.assertEqual(len(self.frame), FRAME_BYTES)
        self.assertEqual(len(self.events), EVENTS_BYTES)
        self.assertEqual(self.meta['flip_offset'], FRAME_BYTES - 1)
        self.assertEqual(self.meta['nolf_offset'], EVENTS_BYTES - 1)
        # The text payload is exactly 256 KiB inside the frame.
        self.assertEqual(len(TEXT.encode('utf-8')), 256 << 10)
        self.assertEqual(len(RAW), 256 << 10)

    def test_decode_matches_independent_canonical_bytes(self):
        published = self.path('published.events')
        result = cli('decode', self.fixture_dir / 'sample.cvs', '--output', published)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(published.read_bytes(), self.events)
        summary = json.loads(result.stdout)
        self.assertEqual(summary['root_type'], 'array')
        self.assertEqual(summary['nodes'], 3)
        verified = cli('verify', self.fixture_dir / 'sample.cvs')
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(json.loads(verified.stdout)['sha256'], summary['sha256'])
        # Independent whole-frame reader confirms types, values and order.
        independent_value, independent_events = read(self.frame)
        self.assertEqual(typed(independent_value), typed(VALUE))
        event_names = [event[0] for event in independent_events]
        self.assertEqual(event_names, ['array_start', 'text', 'bytes', 'array_end'])
        self.assertEqual(independent_events[1][1], TEXT)
        self.assertEqual(independent_events[2][1], RAW)

    def test_encode_published_events_is_byte_identical_frame(self):
        published = self.path('published.events')
        self.assertEqual(cli('decode', self.fixture_dir / 'sample.cvs', '--output', published).returncode, 0)
        rebuilt = self.path('rebuilt.cvs')
        result = cli('encode', published, '--output', rebuilt)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(rebuilt.read_bytes(), self.frame)
        self.assertEqual(cli('verify', rebuilt).returncode, 0)
        independent_value, _ = read(rebuilt.read_bytes())
        self.assertEqual(typed(independent_value), typed(VALUE))
        # The independent canonical file itself round-trips too.
        direct = self.path('direct.cvs')
        self.assertEqual(cli('encode', self.fixture_dir / 'canonical.events', '--output', direct).returncode, 0)
        self.assertEqual(direct.read_bytes(), self.frame)

    def test_per_operation_tracemalloc_peak_under_4mib(self):
        dec_target = self.path('dec.events')
        enc_target = self.path('enc.cvs')
        peaks = {}

        def measure(name, action, inp, out):
            args = Namespace(action=action, input=str(inp), output=str(out))
            tracemalloc.start(1)
            try:
                run(args, Limits())
                status = 'ok'
            except CvsError as exc:
                status = exc.category
            finally:
                _, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()
            peaks[name] = peak
            self.assertLessEqual(peak, CAP_BYTES, f'{name} peak {peak/1048576:.2f} MiB')
            return status

        self.assertEqual(measure('decode_good', 'decode', self.fixture_dir / 'sample.cvs', dec_target), 'ok')
        self.assertEqual(dec_target.read_bytes(), self.events)
        self.assertEqual(measure('encode_good', 'encode', dec_target, enc_target), 'ok')
        self.assertEqual(enc_target.read_bytes(), self.frame)
        # Late errors reuse the published targets.
        flip = self.fixture_dir / 'frame.flip.cvs'
        self.assertEqual(measure('decode_flip', 'decode', flip, dec_target), 'checksum')
        self.assertEqual(dec_target.read_bytes(), self.events)
        nolf = self.fixture_dir / 'events.nolf'
        self.assertEqual(measure('encode_nolf', 'encode', nolf, enc_target), 'truncated_line')
        self.assertEqual(enc_target.read_bytes(), self.frame)
        # Report the measured numbers for evidence in test output.
        print('\ntracemalloc peaks (MiB):',
              {k: round(v / 1048576, 3) for k, v in peaks.items()})


class TestEventSyntaxVariants(FixtureCase):
    def encode_events_bytes(self, data, name='variant.events'):
        src = self.path(name)
        src.write_bytes(data)
        out = self.path(name + '.cvs')
        result = cli('encode', src, '--output', out)
        self.assertEqual(result.returncode, 0, result.stderr)
        return out

    def test_whitespace_and_json_escapes_accepted(self):
        # Each raw event is built from a normal str so JSON escape sequences
        # stay as two-character backslash forms in the file.
        simple_escapes = r'["text","\"\\\/\b\f\n\r\t"]' + '\n'
        cases = [
            (b'[ \t "null" \t ] \n', None),
            (b'["bool",  true ]\n', True),
            ('\t["text","a\\u0000b\\u00e9"]\t\n'.encode('utf-8'), 'a\x00bé'),
            (b'["text","\\ud83d\\ude00"]\n', '😀'),  # surrogate pair == U+1F600
            ('["text","雪😀"]\n'.encode('utf-8'), '雪😀'),
            (simple_escapes.encode('utf-8'), '"\\/\b\f\n\r\t'),
        ]
        for data, expected in cases:
            with self.subTest(data=data):
                out = self.encode_events_bytes(data)
                value = cvs.decode_value([out.read_bytes()])
                if expected is None:
                    self.assertIsNone(value)
                elif isinstance(expected, bool):
                    self.assertIs(value, expected)
                else:
                    self.assertEqual(value, expected)

    def test_surrogate_pair_matches_direct_emoji_value(self):
        pair = self.encode_events_bytes(b'["text","\\ud83d\\ude00"]\n', 'pair.events')
        direct = self.encode_events_bytes('["text","😀"]\n'.encode(), 'direct.events')
        self.assertEqual(pair.read_bytes(), direct.read_bytes())
        self.assertEqual(cvs.decode_value([pair.read_bytes()]), '😀')

    def test_escaped_uppercase_hex_bytes_rejected(self):
        src = self.path('upper-hex.events')
        src.write_bytes(b'["bytes","\\u0041\\u0042"]\n')  # decodes to "AB"
        target = self.path('upper-hex.out')
        target.write_bytes(b'old')
        result = cli('encode', src, '--output', target)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stderr), {'error': 'event_line', 'offset': 0})
        self.assertEqual(target.read_bytes(), b'old')

    def test_parser_unit_values(self):
        raw = b'["text","\\ud83d\\ude00"]'
        self.assertEqual(parse_event_line(raw, 0, len(raw)), ['text', '😀'])
        raw = b'["key","\\u0041\\u00e9"]'
        self.assertEqual(parse_event_line(raw, 3, len(raw)), ['key', 'Aé'])
        with self.assertRaises(CvsError) as ctx:
            parse_event_line(b'["text","\\ud800"]', 0)
        self.assertEqual((ctx.exception.category, ctx.exception.offset), ('utf8', 0))


class TestTightenedLimits(FixtureCase):
    def test_line_limit_exact_boundary_cli(self):
        line = b'["text","' + b'A' * 20 + b'"]\n'
        self.assertEqual(len(line), 32)  # 9 + 20 + 3
        src = self.path('line32.events')
        src.write_bytes(line)
        out = self.path('line32.cvs')
        ok = cli('encode', src, '--output', out, '--max-line', '32')
        self.assertEqual(ok.returncode, 0, ok.stderr)
        bad = cli('encode', src, '--output', self.path('line31.cvs'), '--max-line', '31')
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(json.loads(bad.stderr), {'error': 'line_limit', 'offset': 31})

    def test_events_total_limit_exact_boundary_cli(self):
        # One root array: start line 16 bytes + one ["null"] line 9 bytes +
        # end line 14 bytes = 39 bytes total (LF included everywhere).
        data = b'["array_start"]\n["null"]\n["array_end"]\n'
        self.assertEqual(len(data), 39)
        src = self.path('array-one-null.events')
        src.write_bytes(data)
        ok = cli('encode', src, '--output', self.path('array.cvs'), '--max-events', '39')
        self.assertEqual(ok.returncode, 0, ok.stderr)
        bad = cli('encode', src, '--output', self.path('array-bad.cvs'), '--max-events', '38')
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(json.loads(bad.stderr), {'error': 'events_limit', 'offset': 38})

    def test_decode_big_line_exact_and_over_tight_line_limit(self):
        target_ok = self.path('exact.events')
        ok = cli('decode', self.fixture_dir / 'sample.cvs', '--output', target_ok,
                 '--max-line', str(TEXT_LINE_BYTES))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(target_ok.read_bytes(), self.events)
        target_bad = self.path('over.events')
        target_bad.write_bytes(b'old')
        bad = cli('decode', self.fixture_dir / 'sample.cvs', '--output', target_bad,
                  '--max-line', str(TEXT_LINE_BYTES - 1))
        self.assertNotEqual(bad.returncode, 0)
        # The callback-raised limit error is positioned by the decoder at the
        # frame byte after the text payload (same as the frozen baseline).
        self.assertEqual(json.loads(bad.stderr), {'error': 'line_limit', 'offset': 262154})
        self.assertEqual(target_bad.read_bytes(), b'old')

    def test_decode_big_events_total_exact_and_over(self):
        target_ok = self.path('total-exact.events')
        ok = cli('decode', self.fixture_dir / 'sample.cvs', '--output', target_ok,
                 '--max-events', str(EVENTS_BYTES))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        target_bad = self.path('total-over.events')
        target_bad.write_bytes(b'old')
        bad = cli('decode', self.fixture_dir / 'sample.cvs', '--output', target_bad,
                  '--max-events', str(EVENTS_BYTES - 1))
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(json.loads(bad.stderr), {'error': 'events_limit', 'offset': 524303})
        self.assertEqual(target_bad.read_bytes(), b'old')

    def test_lines_generator_accounts_lf_and_partial_chunks(self):
        limits = Limits(line=10, events=100)
        data = b'["null"]\n["null"]\n'  # each line 9 bytes incl LF
        drained = [(e, off) for e, off in lines(iter([data[:5], data[5:12], data[12:]]), limits)]
        self.assertEqual([off for _, off in drained], [0, 9])
        with self.assertRaises(CvsError) as ctx:
            list(lines(iter([b'["null"]\n', b'["nul']), Limits(line=32)))
        self.assertEqual((ctx.exception.category, ctx.exception.offset), ('truncated_line', 14))


class TestMalformedDiagnostics(FixtureCase):
    DIAGNOSTIC_CASES = [
        ('raw-invalid-utf8', b'["text","\xff"]\n', 'utf8', 9),
        ('bad-continuation', b'["text","\xc2a"]\n', 'utf8', 9),
        ('cesu8-surrogate-bytes', b'["text","\xed\xa0\x80"]\n', 'utf8', 9),
        ('truncated-utf8', b'["text","\xc2"]\n', 'utf8', 9),
        ('lone-surrogate-escape', b'["text","\\ud800"]\n', 'utf8', 0),
        ('lone-low-surrogate', b'["text","\\udfff"]\n', 'utf8', 0),
        ('bad-escape', b'["text","\\q"]\n', 'event_line', 0),
        ('bad-u-short', b'["text","\\u12"]\n', 'event_line', 0),
        ('bad-u-hex', b'["text","\\uZZ00"]\n', 'event_line', 0),
        ('uppercase-bytes-hex', b'["bytes","AA"]\n', 'event_line', 0),
        ('odd-bytes-hex', b'["bytes","0"]\n', 'event_line', 0),
        ('missing-final-lf', b'["null"]', 'truncated_line', 8),
        ('crlf', b'["null"]\r\n', 'event_line', 0),
        ('bom', b'\xef\xbb\xbf["null"]\n', 'event_line', 0),
        ('float', b'["int",1.0]\n', 'event_line', 0),
        ('trailing-garbage', b'["null"]x\n', 'event_line', 0),
        ('extra-field', b'["null",0,0]\n', 'event_line', 0),
        ('extra-arg-to-null', b'["null",0]\n', 'event', 0),
        ('nested-array', b'[["null"]]\n', 'event_line', 0),
        ('raw-tab-in-string', b'["text","a\tb"]\n', 'event_line', 0),
        ('int-20-digits', b'["int",12345678901234567890]\n', 'event_line', 0),
        ('int-overflow', b'["int",9999999999999999999]\n', 'int_range', 0),
    ]

    def test_encode_diagnostics_and_target_preservation(self):
        for name, data, category, offset in self.DIAGNOSTIC_CASES:
            with self.subTest(name=name):
                src = self.path(name + '.events')
                src.write_bytes(data)
                target = self.path(name + '.out')
                target.write_bytes(b'old-target')
                result = cli('encode', src, '--output', target)
                self.assertNotEqual(result.returncode, 0, name)
                self.assertEqual(json.loads(result.stderr), {'error': category, 'offset': offset},
                                 name)
                self.assertEqual(target.read_bytes(), b'old-target', name)

    def test_checksum_valid_but_structurally_malformed_frame(self):
        import hashlib as _hl

        def sealed(body):
            prefix = b'CVS1\x01\x00' + body + b'\xfe'
            return prefix + _hl.sha256(prefix).digest()

        cases = [
            (sealed(b'\x06\x99\x08'), 'tag', 7),
            (sealed(b'\x07\x05\x01\x61\x08'), 'unexpected_end', 10),
            (sealed(b'\x00\x00'), 'marker', 7),  # first null closes the root; second byte must be fe
            (sealed(b'\x03\x80\x00'), 'varint_nonminimal', 8),
        ]
        for frame, category, offset in cases:
            with self.subTest(category=category):
                src = self.path('bad.cvs')
                src.write_bytes(frame)
                target = self.path('bad.events')
                target.write_bytes(b'old')
                result = cli('decode', src, '--output', target)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stderr), {'error': category, 'offset': offset})
                self.assertEqual(target.read_bytes(), b'old')

    def test_utf8_validator_matches_codec_offsets(self):
        import random
        rng = random.Random(20261210)
        atoms = [b'\x00', b'A', b'\n', b'\xc2\x80', b'\xe0\xa0\x80', b'\xed\x9f\xbf',
                 b'\xf0\x90\x80\x80', b'\xf4\x8f\xbf\xbf', b'\xe2\x98\x83', b'\xf0\x9f\x98\x80']
        for _ in range(120000):
            data = b''.join(rng.choice(atoms) for _ in range(rng.randrange(0, 8)))
            if data and rng.random() < 0.7:
                ba = bytearray(data)
                ba[rng.randrange(len(ba))] = rng.randrange(256)
                data = bytes(ba)
            try:
                data.decode('utf-8')
                reference = None
            except UnicodeDecodeError as exc:
                reference = exc.start
            self.assertEqual(utf8_error_start(data), reference, data.hex())


class TestSplitBoundaries(FixtureCase):
    BOUNDARY_DATA = [
        b'["text","' + b'\\u0000' * 150 + '😀'.encode() + b'\\ud83d\\ude00'
        + b'\\n' + b'\\"' + b'"]\n',
        b'["bytes","' + bytes(range(256)).hex().encode() * 4 + b'"]\n',
        b'["array_start"]\n' + '["text","雪"]\n'.encode()
        + b'["bytes","00ff"]\n["array_end"]\n',
    ]

    def test_every_cut_position_and_width_pattern(self):
        limits = Limits()
        for case_index, data in enumerate(self.BOUNDARY_DATA):
            with self.subTest(case=case_index):
                whole = [(e, off) for e, off in lines(iter([data]), limits)]
                for cut in range(1, len(data)):
                    got = [(e, off) for e, off in lines(iter([data[:cut], data[cut:]]), limits)]
                    self.assertEqual(got, whole, f'cut {cut}')
                for widths in ([1], [2], [3], [7], [13], [64], [65], [1000], [1, 5, 17, 3, 100]):
                    chunks, i, k = [], 0, 0
                    while i < len(data):
                        width = widths[k % len(widths)]
                        k += 1
                        chunks.append(data[i:i + width])
                        i += width
                    got = [(e, off) for e, off in lines(iter(chunks), limits)]
                    self.assertEqual(got, whole, f'widths {widths}')

    def test_stdin_byte_split_round_trips(self):
        events = '["array_start"]\n["text","split-\U0001F600-\\u0000"]\n["array_end"]\n'.encode('utf-8')
        proc = subprocess.Popen(command('encode', '-', '--output', str(self.path('stdin.cvs'))),
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                env=dict(os.environ, PYTHONPATH=str(ROOT)))
        try:
            for byte in events:
                os.write(proc.stdin.fileno(), bytes([byte]))
                time.sleep(0.0005)
            proc.stdin.close()
            proc.stdin = None
            stdout, stderr = proc.communicate(timeout=30)
            self.assertEqual(proc.returncode, 0, stderr)
            frame = self.path('stdin.cvs').read_bytes()
            self.assertEqual(cvs.decode_value([frame]), ['split-😀-\x00'])
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def test_stdin_decode_byte_split(self):
        buf = io.BytesIO()
        cvs.encode(['é', b'\0\xff'], buf.write)
        frame = buf.getvalue()
        out = self.path('stdin-dec.events')
        proc = subprocess.Popen(command('decode', '-', '--output', str(out)),
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                env=dict(os.environ, PYTHONPATH=str(ROOT)))
        try:
            for byte in frame:
                os.write(proc.stdin.fileno(), bytes([byte]))
                time.sleep(0.0005)
            proc.stdin.close()
            proc.stdin = None
            _, stderr = proc.communicate(timeout=30)
            self.assertEqual(proc.returncode, 0, stderr)
            self.assertEqual(out.read_bytes(),
                             b'["array_start"]\n["text","\xc3\xa9"]\n["bytes","00ff"]\n["array_end"]\n')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


class TestPublicationRecovery(FixtureCase):
    def test_roundtrip_then_two_late_errors_reuse_targets(self):
        dec = self.path('dec.events')
        enc = self.path('enc.cvs')
        r1 = cli('decode', self.fixture_dir / 'sample.cvs', '--output', dec)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(dec.read_bytes(), self.events)
        r2 = cli('encode', dec, '--output', enc)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(enc.read_bytes(), self.frame)

        r3 = cli('decode', self.fixture_dir / 'frame.flip.cvs', '--output', dec)
        self.assertNotEqual(r3.returncode, 0)
        self.assertEqual(json.loads(r3.stderr),
                         {'error': 'checksum', 'offset': FRAME_BYTES - 1})
        self.assertEqual(dec.read_bytes(), self.events)  # old published target intact

        r4 = cli('encode', self.fixture_dir / 'events.nolf', '--output', enc)
        self.assertNotEqual(r4.returncode, 0)
        self.assertEqual(json.loads(r4.stderr),
                         {'error': 'truncated_line', 'offset': EVENTS_BYTES - 1})
        self.assertEqual(enc.read_bytes(), self.frame)  # old published frame intact

        # Preserved files remain usable as next-step inputs.
        self.assertEqual(cli('verify', enc).returncode, 0)
        dec2 = self.path('dec2.events')
        self.assertEqual(cli('decode', enc, '--output', dec2).returncode, 0)
        self.assertEqual(dec2.read_bytes(), self.events)
        enc2 = self.path('enc2.cvs')
        self.assertEqual(cli('encode', dec, '--output', enc2).returncode, 0)
        self.assertEqual(enc2.read_bytes(), self.frame)
        # Only the retained lock file may carry the .cvs1- prefix.
        leftovers = [p.name for p in self.work.glob('.cvs1-*') if p.name != '.cvs1-publish.lock']
        self.assertEqual(leftovers, [])

    def test_write_and_readback_faults_preserve_and_rerun_recovers(self):
        src_events = self.path('small.events')
        src_events.write_bytes(b'["array_start"]\n["null"]\n["array_end"]\n')
        src_frame = self.path('small.cvs')
        buf = io.BytesIO()
        cvs.encode([None], buf.write)
        src_frame.write_bytes(buf.getvalue())
        for hook, action, src in (('CVS1_TEST_WRITE_FAIL', 'encode', src_events),
                                  ('CVS1_TEST_READBACK_FAIL', 'encode', src_events),
                                  ('CVS1_TEST_WRITE_FAIL', 'decode', src_frame),
                                  ('CVS1_TEST_READBACK_FAIL', 'decode', src_frame)):
            with self.subTest(hook=hook, action=action):
                target = self.path(f'fault-{hook}-{action}.out')
                target.write_bytes(b'keep-me')
                env = {hook: '1'}
                result = cli(action, src, '--output', target, env_extra=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(target.read_bytes(), b'keep-me')
                self.assertEqual(list(self.work.glob('*.partial')), [])
                # Rerun with the fault removed publishes successfully.
                good = cli(action, src, '--output', target)
                self.assertEqual(good.returncode, 0, good.stderr)
                self.assertNotEqual(target.read_bytes(), b'keep-me')

    def test_full_input_with_open_pipe_keeps_old_target(self):
        target = self.path('pipe-target')
        target.write_bytes(b'old-pipe-target')
        frame = io.BytesIO()
        cvs.encode(['pipe'], frame.write)
        proc = subprocess.Popen(
            command('decode', '-', '--output', target, '--max-seconds', '1'),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=dict(os.environ, PYTHONPATH=str(ROOT)))
        try:
            os.write(proc.stdin.fileno(), frame.getvalue())
            time.sleep(0.3)
            self.assertIsNone(proc.poll())  # input delivered, pipe still open
            rc = proc.wait(timeout=10)
            err = proc.stderr.read().decode()
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(err)['error'], 'deadline')
            self.assertEqual(target.read_bytes(), b'old-pipe-target')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()


class TestBlockSizeConstraint(FixtureCase):
    def test_read_and_write_requests_respect_block(self):
        text = 'A' * 50000
        raw = bytes(range(256)) * 200
        frame_path = self.path('block.cvs')
        buf = io.BytesIO()
        cvs.encode([text, raw], buf.write)
        frame_path.write_bytes(buf.getvalue())
        block = 4096
        read_sizes = []
        write_sizes = []
        real_read = os.read
        real_write = os.write

        def counting_read(fd, size):
            read_sizes.append(size)
            return real_read(fd, size)

        def counting_write(fd, data):
            write_sizes.append(len(data))
            return real_write(fd, data)

        dec_out = self.path('block.events')
        args = Namespace(action='decode', input=str(frame_path), output=str(dec_out))
        with mock.patch.object(os, 'read', counting_read), mock.patch.object(os, 'write', counting_write):
            run(args, Limits(block=block))
        self.assertTrue(read_sizes)
        self.assertTrue(write_sizes)
        self.assertTrue(all(size <= block for size in read_sizes))
        self.assertTrue(all(size <= block for size in write_sizes))
        # Encode direction under the same block setting.
        read_sizes.clear()
        write_sizes.clear()
        enc_out = self.path('block2.cvs')
        args = Namespace(action='encode', input=str(dec_out), output=str(enc_out))
        with mock.patch.object(os, 'read', counting_read), mock.patch.object(os, 'write', counting_write):
            run(args, Limits(block=block))
        self.assertTrue(all(size <= block for size in read_sizes))
        self.assertTrue(all(size <= block for size in write_sizes))
        self.assertEqual(enc_out.read_bytes(), frame_path.read_bytes())


if __name__ == '__main__':
    unittest.main(verbosity=2)
