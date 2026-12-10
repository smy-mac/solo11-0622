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
from types import SimpleNamespace
from unittest import mock

import canonical_value_stream as cvs
from canonical_value_stream import cbor
from canonical_value_stream.__main__ import event_line, run
import cbor_reference
from reference import read, typed, typed_events
from test_stream import BAD, GOLDEN, cli, command, encoded, partitions, sealed

# (value, CBOR hex, CVS1 body hex) independent byte vectors.
VECTORS = (
    (None, 'f6', '00'),
    (False, 'f4', '01'),
    (True, 'f5', '02'),
    (0, '00', '0300'),
    (1, '01', '0302'),
    (-1, '20', '0301'),
    (24, '1818', '0330'),
    (255, '18ff', '03fe03'),
    (256, '190100', '038004'),
    (-25, '3818', '0331'),
    (65536, '1a00010000', '03808008'),
    (2 ** 63 - 1, '1b7fffffffffffffff', '03feffffffffffffffff01'),
    (-(2 ** 63), '3b7fffffffffffffff', '03ffffffffffffffffff01'),
    (b'', '40', '0400'),
    (b'\x00\xff', '4200ff', '040200ff'),
    ('', '60', '0500'),
    ('é', '62c3a9', '0502c3a9'),
    ('😀', '64f09f9880', '0504f09f9880'),
    ([], '80', '0608'),
    ({}, 'a0', '0708'),
    ([False, 0, b'', ''], '84f4004060', '060103000400050008'),
    ([[None, None]], '8182f6f6', '060600000808'),
    ({'': 0}, 'a16000', '070500030008'),
    ({'aa': 1, 'b': 2}, 'a262616101616202', '07050261610302050162030408'),
    ({'é': ['😀'], '': b'\x00\xff'}, 'a2604200ff62c3a98164f09f9880',
     '070500040200ff0502c3a9060504f09f98800808'),
    ({'𐀀': None}, 'a164f0908080f6', '070504f09080800008'),
    ({'a': {'b': []}}, 'a16161a1616280', '070501610705016206080808'),
)


def nested_vectors():
    vectors = []
    for count in (24, 300):  # 2- and 3-byte container count forms
        item = (b'\x98\x18' if count < 256 else b'\x99' + count.to_bytes(2, 'big')) + b'\xf6' * count
        vectors.append(([None] * count, item, b'\x06' + b'\x00' * count + b'\x08'))
    pairs = [(f'k{i:02}', i) for i in range(24)]
    item = bytearray(b'\xb8\x18')
    body = bytearray(b'\x07')
    for key, number in pairs:
        raw = key.encode()
        item += b'\x63' + raw + bytes([number])
        body += b'\x05\x03' + raw + b'\x03' + bytes([number << 1])
    vectors.append((dict(pairs), bytes(item), bytes(body) + b'\x08'))
    vectors.append(([[None] * 24, {'a': []}],
                    b'\x82' + b'\x98\x18' + b'\xf6' * 24 + b'\xa1\x61\x61\x80',
                    b'\x06' + b'\x06' + b'\x00' * 24 + b'\x08' + b'\x07\x05\x01\x61\x06\x08\x08\x08'))
    return vectors


def _as_bytes(data):
    return data if isinstance(data, bytes) else bytes.fromhex(data)


ALL_VECTORS = tuple((value, _as_bytes(item), _as_bytes(body))
                    for value, item, body in VECTORS + tuple(nested_vectors()))

# (category, offset, CBOR hex) rejection vectors.
CBOR_BAD = (
    ('type', 0, 'e0'), ('type', 0, 'f7'), ('type', 0, 'f8'), ('type', 0, 'f820'),
    ('type', 0, 'f9'), ('type', 0, 'fa'), ('type', 0, 'fb'), ('type', 0, 'fc'), ('type', 0, 'ff'),
    ('type', 0, 'c0'), ('type', 0, 'c7'), ('type', 0, 'd820'),
    ('type', 0, 'dbffffffffffffffff'),
    ('type', 0, '5f'), ('type', 0, '7f'), ('type', 0, '9f'), ('type', 0, 'bf'),
    ('type', 0, '1c'), ('type', 0, '1d'), ('type', 0, '1e'), ('type', 0, '1f'),
    ('type', 0, '3c'), ('type', 0, '5e'), ('type', 0, '7c'), ('type', 0, '9c'), ('type', 0, 'bc'),
    ('type', 1, 'a1410000'),
    ('type', 1, 'a1f600'),
    ('nonminimal', 1, '1817'), ('nonminimal', 1, '3800'),
    ('nonminimal', 2, '1900ff'),
    ('nonminimal', 4, '1a00000100'),
    ('nonminimal', 8, '1b00000000ffffffff'),
    ('nonminimal', 1, '5805'), ('nonminimal', 1, '7817'),
    ('nonminimal', 1, '9817'), ('nonminimal', 1, 'b817'),
    ('nonminimal', 2, '990018'), ('nonminimal', 4, '5a000000ff'),
    ('int_range', 8, '1b8000000000000000'),
    ('int_range', 8, '1bffffffffffffffff'),
    ('int_range', 8, '3b8000000000000000'),
    ('utf8', 2, '62c261'), ('utf8', 1, '61c2'), ('utf8', 2, '62c2c2'),
    ('utf8', 2, '63eda080'), ('utf8', 3, '63f09f98'),
    ('duplicate_key', 3, 'a260006000'),
    ('duplicate_key', 5, 'a2616100616100'),
    ('key_order', 5, 'a2616200616100'),
    ('key_order', 5, 'a2626161006000'),
    ('length_limit', 4, '5a00040001'),
    ('length_limit', 3, 'a1790401'),
    ('item_limit', 2, '992001'),
    ('item_limit', 2, 'b92001'),
    ('truncated', 0, ''), ('truncated', 1, '18'), ('truncated', 1, '61'),
    ('truncated', 2, '4200'), ('truncated', 2, '82f6'), ('truncated', 2, 'a160'),
    ('truncated', 2, '9901'),
    ('trailing', 1, 'f6f6'), ('trailing', 1, '8000'), ('trailing', 2, '810001'),
)

# (category, offset, CBOR hex, limits) declarations rejected before the body.
CBOR_LIMITS = (
    ('node_limit', 0, '8100', cvs.Limits(nodes=1)),
    ('node_limit', 1, '9818', cvs.Limits(nodes=10)),
    ('node_limit', 2, '9903e8', cvs.Limits(nodes=100)),
    ('depth_limit', 32, '81' * 33, cvs.Limits()),
    ('item_limit', 2, '990401', cvs.Limits(items=1000)),
    ('payload_limit', 0, '44', cvs.Limits(payload=3)),
    ('payload_limit', 4, '1a00010000', cvs.Limits(payload=2)),
    ('length_limit', 0, '41', cvs.Limits(scalar=0)),
    ('frame_limit', 4, '5a00040000', cvs.Limits(frame=100)),
    ('frame_limit', 1, '9818', cvs.Limits(frame=10)),
    ('frame_limit', 6, 'a2616100616200', cvs.Limits(frame=6)),
)


def to_cbor(events, limits=cvs.Limits()):
    with tempfile.TemporaryFile() as tmp:
        encoder = cbor.CborEncoder(tmp.write, limits=limits)
        for event in events:
            encoder.feed(event)
        final = encoder.finish()
        tmp.flush()
        actual = cbor.compact(tmp.fileno(), encoder.positions, encoder.counts,
                              encoder.offset, limits.block, time.monotonic() + 60)
        assert actual == final
        tmp.seek(0)
        return tmp.read(final)


class Core(unittest.TestCase):
    def test_golden_vectors_and_independent_reference(self):
        for value, item, body in ALL_VECTORS:
            with self.subTest(cbor=item.hex()):
                frame = sealed(body.hex())
                self.assertEqual(encoded(value), frame)
                self.assertEqual(cbor_reference.dumps(value), item)
                self.assertEqual(typed(cbor_reference.loads(item)), typed(value))
                cvs_events, cbor_events = [], []
                summary = cvs.decode([frame], cvs_events.append)
                for widths in ([1], [3, 19, 2, 79], [999]):
                    cbor_events.clear()
                    cbor_summary = cbor.cbor_decode(partitions(item, widths), cbor_events.append)
                    self.assertEqual(typed_events(cbor_events), typed_events(cvs_events))
                    self.assertEqual(cbor_summary['root_type'], summary['root_type'])
                    self.assertEqual(cbor_summary['nodes'], summary['nodes'])
                    self.assertEqual(cbor_summary['sha256'], hashlib.sha256(item).hexdigest())
                self.assertEqual(to_cbor(cvs_events), item)
                encoder = cvs.EventEncoder(io.BytesIO().write)
                for event in cbor_events:
                    encoder.feed(event)
                self.assertEqual(encoder.finish(), summary)

    def test_malformed_split_invariance_and_terminal(self):
        for kind, offset, hex_item in CBOR_BAD:
            for widths in ([1], [7, 31, 3], [999]):
                with self.subTest(kind=kind, hex=hex_item, widths=widths):
                    decoder = cbor.CborDecoder()
                    with self.assertRaises(cvs.Error) as ctx:
                        for chunk in partitions(bytes.fromhex(hex_item), widths):
                            decoder.feed(chunk)
                        decoder.finish()
                    self.assertEqual((ctx.exception.category, ctx.exception.offset), (kind, offset))
                    with self.assertRaisesRegex(cvs.Error, 'terminal'):
                        decoder.finish()

    def test_declaration_limits_split_invariance(self):
        for kind, offset, hex_item, limits in CBOR_LIMITS:
            for widths in ([1], [5, 2, 63], [999]):
                with self.subTest(kind=kind, hex=hex_item, widths=widths):
                    with self.assertRaises(cvs.Error) as ctx:
                        cbor.cbor_decode(partitions(bytes.fromhex(hex_item), widths), limits=limits)
                    self.assertEqual((ctx.exception.category, ctx.exception.offset), (kind, offset))

    def test_all_truncations(self):
        for value, item, body in ALL_VECTORS:
            for length in range(len(item)):
                with self.assertRaises(cvs.Error) as ctx:
                    cbor.cbor_decode([item[:length]])
                self.assertEqual((ctx.exception.category, ctx.exception.offset),
                                 ('truncated', length), (item.hex(), length))

    def test_receiver_reset_reentry_and_interleaving(self):
        def fail(_):
            raise RuntimeError('sink failure')

        first = cbor.CborDecoder(fail)
        with self.assertRaisesRegex(cvs.Error, 'receiver'):
            first.feed(b'\xf6')
        with self.assertRaisesRegex(cvs.Error, 'terminal'):
            first.feed(b'')
        first.reset(lambda _: first.reset())
        with self.assertRaisesRegex(cvs.Error, 'reentrant'):
            first.feed(b'\xf4')
        output = []
        first.reset(output.append)
        second = cbor.CborDecoder()
        item = bytes.fromhex('62c3a9')
        for a, b in zip(item, item):
            first.feed(bytes([a]))
            second.feed(bytes([b]))
        self.assertEqual(first.finish()['nodes'], second.finish()['nodes'])
        self.assertEqual(output, [('text', 'é')])
        encoder = cvs.EventEncoder(io.BytesIO().write)
        encoder.feed(('null',))
        with self.assertRaisesRegex(cvs.Error, 'extra_root'):
            encoder.feed(('null',))
        encoder.finish()
        with self.assertRaisesRegex(cvs.Error, 'terminal'):
            encoder.feed(('null',))
        with self.assertRaisesRegex(cvs.Error, 'terminal'):
            encoder.finish()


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

    def test_round_trip_products_usable(self):
        for value, item, body in ALL_VECTORS:
            with self.subTest(cbor=item.hex()):
                frame = sealed(body.hex())
                expected_events = b''.join(map(event_line, read(frame)[1]))
                self.input.write_bytes(frame)
                self.assert_success(cli('export', self.input, '--output', self.output))
                self.assertEqual(self.output.read_bytes(), item)
                back = self.directory / 'back'
                self.assert_success(cli('import', self.output, '--output', back))
                self.assertEqual(back.read_bytes(), frame)
                self.assert_success(cli('verify', back))
                events = self.directory / 'events'
                self.assert_success(cli('decode', back, '--output', events))
                self.assertEqual(events.read_bytes(), expected_events)
                self.input.write_bytes(item)
                self.assert_success(cli('import', self.input, '--output', self.output))
                self.assertEqual(self.output.read_bytes(), frame)
                again = self.directory / 'again'
                self.assert_success(cli('export', self.output, '--output', again))
                self.assertEqual(again.read_bytes(), item)

    def test_stdin_round_trip(self):
        frame = sealed('070500040200ff0502c3a9060504f09f98800808')
        item = bytes.fromhex('a2604200ff62c3a98164f09f9880')
        for action, data, expected in (('export', frame, item), ('import', item, frame)):
            with self.subTest(action=action):
                result = subprocess.run(command(action, '-', '--output', self.output),
                                        input=data, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.output.read_bytes(), expected)

    def test_cvs1_rejections_preserved_by_export(self):
        for kind, offset, frame in BAD:
            with self.subTest(kind=kind):
                self.input.write_bytes(frame)
                result = cli('export', self.input, '--output', self.output)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stderr), {'error': kind, 'offset': offset})
                self.assertEqual(result.stdout, b'')
                self.assertEqual(self.output.read_bytes(), b'old output\0')

    def test_cbor_rejections_by_import(self):
        for kind, offset, hex_item in CBOR_BAD:
            with self.subTest(kind=kind, hex=hex_item):
                self.input.write_bytes(bytes.fromhex(hex_item))
                result = cli('import', self.input, '--output', self.output)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stderr), {'error': kind, 'offset': offset})
                self.assertEqual(result.stdout, b'')
                self.assertEqual(self.output.read_bytes(), b'old output\0')

    def test_failed_handoff_preserves_published_and_reusable(self):
        value = {'é': [b'\0\xff', False, 1], '': {'𐀀': [None, True]}}
        frame = encoded(value)
        item = cbor_reference.dumps(value)
        self.input.write_bytes(frame)
        self.assert_success(cli('export', self.input, '--output', self.output))
        self.assertEqual(self.output.read_bytes(), item)
        damaged = frame[:-1] + bytes([frame[-1] ^ 1])  # last digest byte corrupted
        self.input.write_bytes(damaged)
        result = cli('export', self.input, '--output', self.output)
        self.assertEqual(json.loads(result.stderr), {'error': 'checksum', 'offset': len(frame) - 1})
        self.assertEqual(self.output.read_bytes(), item)
        back = self.directory / 'back'
        self.assert_success(cli('import', self.output, '--output', back))
        self.assertEqual(back.read_bytes(), frame)

        frame = encoded([None, None])
        item = cbor_reference.dumps([None, None])
        self.input.write_bytes(item)
        self.assert_success(cli('import', self.input, '--output', self.output))
        self.assertEqual(self.output.read_bytes(), frame)
        self.input.write_bytes(item[:-1])  # last container member missing
        result = cli('import', self.input, '--output', self.output)
        self.assertEqual(json.loads(result.stderr), {'error': 'truncated', 'offset': len(item) - 1})
        self.assertEqual(self.output.read_bytes(), frame)
        again = self.directory / 'again'
        self.assert_success(cli('export', self.output, '--output', again))
        self.assertEqual(again.read_bytes(), item)

    def test_cli_identity_and_dangerous_destinations(self):
        frame = encoded({'é': 1})
        item = cbor_reference.dumps({'é': 1})
        for action, data in (('export', frame), ('import', item)):
            with self.subTest(action=action):
                self.input.write_bytes(data)
                self.assertEqual(json.loads(cli(action, self.input, '--output', self.input).stderr)
                                 ['error'], 'same_input')
                self.output.unlink()
                self.output.symlink_to(self.input)
                self.assertEqual(json.loads(cli(action, self.input, '--output', self.output).stderr)
                                 ['error'], 'output_type')
                self.output.unlink()
                os.link(self.input, self.output)
                self.assertEqual(json.loads(cli(action, self.input, '--output', self.output).stderr)
                                 ['error'], 'same_input')
                self.output.unlink()
                self.output.write_bytes(b'old output\0')

    def test_stdin_short_reads_and_stalled_eof(self):
        frame = encoded(['é', b'\0'])
        item = cbor_reference.dumps(['é', b'\0'])
        for action, data, root_type in (('export', frame, 'array'), ('import', item, 'array')):
            with self.subTest(action=action):
                with subprocess.Popen(command(action, '-', '--output', self.output),
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as child:
                    try:
                        for byte in data:
                            os.write(child.stdin.fileno(), bytes([byte]))
                            time.sleep(0.001)
                        child.stdin.close()
                        child.stdin = None
                        stdout, stderr = child.communicate(timeout=5)
                        self.assertEqual(child.returncode, 0, stderr)
                        self.assertEqual(json.loads(stdout)['root_type'], root_type)
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=5)
        for action, data in (('export', frame), ('import', item)):
            with self.subTest(action=action, stalled=True):
                self.output.write_bytes(b'old output\0')
                with subprocess.Popen(command(action, '-', '--output', self.output,
                                              '--max-seconds', '0.25'),
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as child:
                    try:
                        os.write(child.stdin.fileno(), data)
                        self.assertEqual(child.wait(timeout=5), 1)
                        self.assertEqual(json.loads(child.stderr.read())['error'], 'deadline')
                        self.assertEqual(self.output.read_bytes(), b'old output\0')
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=5)

    def test_sigkill_export_import_contention_and_recovery(self):
        value = {'é': [b'\0\xff', False, 1]}
        frame = encoded(value)
        item = cbor_reference.dumps(value)
        for action, source, expected in [('export', frame, item), ('import', item, frame)]:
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
                self.assertEqual(len(list(self.directory.glob('*.partial'))), 1)
                self.assert_success(cli(action, self.input, '--output', self.output))
                self.assertEqual(self.output.read_bytes(), expected)
                self.assertEqual(list(self.directory.glob('*.partial')), [])
                other = self.directory / 'other'
                if action == 'export':
                    self.assert_success(cli('import', self.output, '--output', other))
                    self.assertEqual(other.read_bytes(), frame)
                else:
                    self.assert_success(cli('export', self.output, '--output', other))
                    self.assertEqual(other.read_bytes(), item)

    def test_single_request_size_cap(self):
        value = [{'é': [b'\x00\xff' * 40000, False, 1, '𐀀']}, [None] * 300, {'aa': 1, 'b': 2}]
        frame = encoded(value)
        item = cbor_reference.dumps(value)
        digest = hashlib.sha256(frame[:-32]).hexdigest()
        for action, source, expected in (('export', frame, item), ('import', item, frame)):
            with self.subTest(action=action):
                self.input.write_bytes(source)
                requests = []
                real = {name: getattr(os, name) for name in ('read', 'write', 'pread', 'pwrite')}

                def wrap(name):
                    def inner(fd, data, *args):
                        requests.append(len(data) if name in ('write', 'pwrite') else data)
                        return real[name](fd, data, *args)
                    return inner

                args = SimpleNamespace(action=action, input=str(self.input), output=str(self.output))
                patches = [mock.patch(f'os.{name}', wrap(name)) for name in real]
                with patches[0], patches[1], patches[2], patches[3]:
                    result = run(args, cvs.Limits(block=8192))
                self.assertEqual(result['sha256'], digest)
                self.assertTrue(requests)
                self.assertLessEqual(max(requests), 8192)
                self.assertEqual(self.output.read_bytes(), expected)
                self.output.unlink()


if __name__ == '__main__':
    unittest.main()
