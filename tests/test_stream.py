import hashlib
import io
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest

import canonical_value_stream as cvs
from canonical_value_stream.__main__ import event_line
from reference import read, typed, typed_events

GOLDEN = (
    ([False, True, -1, 1], '4356533101000601020301030208fe'
     'c042e46729d52a37e98d9ee183aa0bcc31bafb3dc1b794b8ebf872fe2e41f6fa'),
    (None, '43565331010000fed696cd528b10300c8f46703f438afa17636166cc3f834bdc3b45806e7458592a'),
    ({'é': ['😀'], '': b'\0\xff'},
     '435653310100070500040200ff0502c3a9060504f09f98800808fe'
     '2101e19e49ea1f89dce0648932c16f90dcf419e8f9acd59052f3495a6d457422'),
)


def sealed(body, head='435653310100'):
    prefix = bytes.fromhex(head + body + 'fe')
    return prefix + hashlib.sha256(prefix).digest()


def encoded(value, **options):
    out = io.BytesIO()
    cvs.encode(value, out.write, **options)
    return out.getvalue()


def partitions(frame, widths):
    start = 0
    index = 0
    while start < len(frame):
        width = widths[index % len(widths)]
        yield frame[start:start + width]
        start += width
        index += 1


BAD = (
    ('magic', 2, sealed('00', '435600310100')),
    ('version', 4, sealed('00', '435653310200')),
    ('flags', 5, sealed('00', '435653310101')),
    ('tag', 6, sealed('99')),
    ('unexpected_end', 6, sealed('08')),
    ('unexpected_end', 10, sealed('0705016108')),
    ('expected_key', 7, sealed('0700')),
    ('duplicate_key', 13, sealed('07050161000501610008')),
    ('key_order', 13, sealed('07050162000501610008')),
    ('varint_nonminimal', 8, sealed('038000')),
    ('varint_overflow', 16, sealed('03' + 'ff' * 9 + '02')),
    ('length_limit', 9, sealed('04818010')),
    ('utf8', 9, sealed('0502c261')),
    ('utf8', 9, sealed('0503eda080')),
    ('marker', 7, sealed('0000')),
    ('checksum', 8, sealed('00')[:8] + bytes([sealed('00')[8] ^ 1]) + sealed('00')[9:]),
    ('trailing', 40, sealed('00') + b'X'),
)


class Core(unittest.TestCase):
    def test_golden_and_independent_reference(self):
        for value, hex_frame in GOLDEN:
            frame = bytes.fromhex(hex_frame)
            self.assertEqual(encoded(value), frame)
            self.assertEqual(typed(cvs.decode_value([frame])), typed(value))
            self.assertEqual(typed(read(frame)[0]), typed(value))
        value = [False, 0, True, 1, -(2 ** 63), 2 ** 63 - 1, {}, [], '', b'',
                 {'é': 2, 'e\u0301': 3, '': None, '𐀀': b'\0'}]
        frame = encoded(value)
        expected, expected_events = read(frame)
        for widths in ([1], [3, 19, 2, 79]):
            events = []
            cvs.decode(partitions(frame, widths), events.append)
            self.assertEqual(typed_events(events), typed_events(expected_events))
            self.assertEqual(typed(cvs.decode_value(partitions(frame, widths))), typed(expected))
        out = io.BytesIO()
        cvs.encode_events(iter(expected_events), out.write)
        self.assertEqual(out.getvalue(), frame)
        self.assertEqual(encoded({'z': 1, 'a': False}), encoded({'a': False, 'z': 1}))

    def test_malformed_split_invariance_and_terminal(self):
        for kind, offset, frame in BAD:
            for widths in ([1], [7, 31, 3], [999]):
                with self.subTest(kind=kind, widths=widths):
                    decoder = cvs.Decoder()
                    with self.assertRaises(cvs.Error) as ctx:
                        for chunk in partitions(frame, widths):
                            decoder.feed(chunk)
                        decoder.finish()
                    self.assertEqual((ctx.exception.category, ctx.exception.offset), (kind, offset))
                    with self.assertRaisesRegex(cvs.Error, 'terminal'):
                        decoder.finish()

    def test_all_truncations(self):
        frame = bytes.fromhex(GOLDEN[-1][1])
        for length in range(len(frame)):
            with self.assertRaises(cvs.Error) as ctx:
                cvs.decode([frame[:length]])
            self.assertEqual((ctx.exception.category, ctx.exception.offset), ('truncated', length))

    def test_limits_preflight_and_expansion(self):
        for limits, value, kind in (
            (cvs.Limits(payload=2), [b'ab', b'c'], 'payload_limit'),
            (cvs.Limits(key=1), {'é': None}, 'length_limit'),
            (cvs.Limits(depth=1), [[]], 'depth_limit'),
            (cvs.Limits(nodes=2), {'': False}, 'node_limit'),
            (cvs.Limits(items=1), [None, None], 'item_limit'),
            (cvs.Limits(frame=39), None, 'frame_limit'),
        ):
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(cvs.Error, kind):
                    cvs.decode([encoded(value)], limits=limits)
                with self.assertRaisesRegex(cvs.Error, kind):
                    encoded(value, limits=limits)
        cycle = []
        cycle.append(cycle)
        with self.assertRaisesRegex(cvs.Error, 'cycle'):
            encoded(cycle)
        shared = [b'abc']
        with self.assertRaisesRegex(cvs.Error, 'payload_limit'):
            encoded([shared, shared], limits=cvs.Limits(payload=5))
        with self.assertRaisesRegex(cvs.Error, 'event'):
            cvs.encode_events([('int', True)], io.BytesIO().write)
        for value, error in ((1 << 63, 'int_range'), ('\ud800', 'utf8')):
            with self.assertRaisesRegex(cvs.Error, error):
                encoded(value)

    def test_receiver_reset_reentry_and_interleaving(self):
        def fail(_):
            raise RuntimeError('sink failure')

        first = cvs.Decoder(fail)
        with self.assertRaisesRegex(cvs.Error, 'receiver'):
            first.feed(encoded(None))
        self.assertIsNone(first.tree)
        with self.assertRaisesRegex(cvs.Error, 'terminal'):
            first.feed(b'')
        first.reset(lambda _: first.reset())
        with self.assertRaisesRegex(cvs.Error, 'reentrant'):
            first.feed(encoded(False))
        output = []
        first.reset(output.append)
        second = cvs.Decoder()
        frame = encoded('é')
        for a, b in zip(frame, frame):
            first.feed(bytes([a]))
            second.feed(bytes([b]))
        self.assertEqual(first.finish(), second.finish())
        self.assertEqual(output, [('text', 'é')])
        first.reset(deadline=time.monotonic() - 1)
        with self.assertRaisesRegex(cvs.Error, 'deadline'):
            first.feed(b'')

    def test_short_write_and_write_failure(self):
        result = bytearray()

        def writer(piece):
            result.extend(piece[:2])
            return min(len(piece), 2)

        cvs.encode([b'abc', None], writer, limits=cvs.Limits(block=3))
        self.assertEqual(bytes(result), encoded([b'abc', None]))
        with self.assertRaisesRegex(cvs.Error, 'write'):
            cvs.encode(None, lambda _: 0)


def command(*args):
    return [sys.executable or os.readlink("/proc/self/exe"), '-B', '-m', 'canonical_value_stream', *map(str, args)]


def cli(*args):
    return subprocess.run(command(*args), capture_output=True, timeout=10)


class CLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.input = self.directory / 'input'
        self.output = self.directory / 'output'
        self.output.write_bytes(b'old output\0')

    def assert_success(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('sha256', json.loads(result.stdout))

    def test_corruption_preserves_old_file(self):
        for kind, offset, frame in BAD:
            with self.subTest(kind=kind):
                self.input.write_bytes(frame)
                result = cli('decode', self.input, '--output', self.output)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stderr), {'error': kind, 'offset': offset})
                self.assertEqual(result.stdout, b'')
                self.assertEqual(self.output.read_bytes(), b'old output\0')

    def test_cli_limits_and_dangerous_destinations(self):
        self.input.write_bytes(encoded('a\0'))
        for flag in ('--max-events', '--max-line'):
            result = cli('decode', self.input, '--output', self.output, flag, '10')
            self.assertEqual(json.loads(result.stderr)['error'], flag[6:] + '_limit')
            self.assertEqual(self.output.read_bytes(), b'old output\0')
        self.assertEqual(json.loads(cli('decode', self.input, '--output', self.input).stderr)['error'],
                         'same_input')
        self.output.unlink()
        self.output.symlink_to(self.input)
        self.assertEqual(json.loads(cli('decode', self.input, '--output', self.output).stderr)['error'],
                         'output_type')
        self.output.unlink()
        os.link(self.input, self.output)
        self.assertEqual(json.loads(cli('decode', self.input, '--output', self.output).stderr)['error'],
                         'same_input')

    def test_invalid_event_syntax(self):
        for data in (b'["int",true]\n', b'["int",1.0]\n', b'["int",NaN]\n', b'["null"]',
                     b'["bytes","AA"]\n', b'["bytes","0"]\n', b'["text","\\ud800"]\n',
                     b'\xef\xbb\xbf["null"]\n', b'[["null"]]\n', b'["null",0,0]\n',
                     b'["null"]\r\n', b'["text","\xff"]\n'):
            self.input.write_bytes(data)
            result = cli('encode', self.input, '--output', self.output)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.output.read_bytes(), b'old output\0')

    def test_stdin_short_reads_and_stalled_eof(self):
        with subprocess.Popen(command('verify', '-'), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                for byte in encoded(['é', b'\0']):
                    os.write(child.stdin.fileno(), bytes([byte]))
                    time.sleep(0.001)
                child.stdin.close()
                child.stdin = None
                stdout, stderr = child.communicate(timeout=5)
                self.assertEqual(child.returncode, 0, stderr)
                self.assertEqual(json.loads(stdout)['root_type'], 'array')
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
        with subprocess.Popen(command('verify', '-', '--max-seconds', '0.25'), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                os.write(child.stdin.fileno(), encoded(None))
                self.assertEqual(child.wait(timeout=5), 1)
                self.assertEqual(json.loads(child.stderr.read())['error'], 'deadline')
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)

    def test_sigkill_encode_decode_contention_and_recovery(self):
        value = {'é': [b'\0\xff', False, 1]}
        frame = encoded(value)
        events = b''.join(map(event_line, read(frame)[1]))
        for action, source, expected in [('encode', events, frame), ('decode', frame, events)]:
            with self.subTest(action=action):
                self.input.write_bytes(source)
                self.output.write_bytes(b'old output\0')
                notice_r, notice_w = os.pipe()
                release_r, release_w = os.pipe()
                env = dict(os.environ, CVS1_TEST_BARRIER='1', CVS1_TEST_NOTICE_FD=str(notice_w),
                           CVS1_TEST_RELEASE_FD=str(release_r))
                try:
                    with subprocess.Popen(command(action, self.input, '--output', self.output),
                                          pass_fds=(notice_w, release_r), env=env,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                        try:
                            self.assertTrue(select.select([notice_r], [], [], 5)[0])
                            self.assertEqual(os.read(notice_r, 1), b'!')
                            busy = cli(action, self.input, '--output', self.output)
                            self.assertNotEqual(busy.returncode, 0)
                            self.assertEqual(json.loads(busy.stderr)['error'], 'busy')
                            os.kill(child.pid, signal.SIGKILL)
                            stdout, stderr = child.communicate(timeout=5)
                            self.assertEqual((child.returncode, stdout, stderr), (-signal.SIGKILL, b'', b''))
                        finally:
                            if child.poll() is None:
                                child.kill()
                                child.wait(timeout=5)
                finally:
                    for fd in (notice_r, notice_w, release_r, release_w):
                        os.close(fd)
                self.assertEqual(self.output.read_bytes(), b'old output\0')
                self.assertEqual(len(list(self.directory.glob('*.partial'))), 1)
                self.assert_success(cli(action, self.input, '--output', self.output))
                self.assertEqual(self.output.read_bytes(), expected)
                self.assertEqual(list(self.directory.glob('*.partial')), [])
                if action == 'encode':
                    self.assertEqual(typed(read(self.output.read_bytes())[0]), typed(value))
                else:
                    rebuilt = self.directory / 'rebuilt'
                    self.assert_success(cli('encode', self.output, '--output', rebuilt))
                    self.assertEqual(typed(read(rebuilt.read_bytes())[0]), typed(value))


if __name__ == '__main__':
    unittest.main()
