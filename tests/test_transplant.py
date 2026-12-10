"""Regression tests for the CVS1 transplant command."""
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
from canonical_value_stream.transplant import (
    Tracker, check_composition, parse_path,
)
from reference import typed


def frame(value, limits=None):
    out = io.BytesIO()
    cvs.encode(value, out.write, limits=limits or cvs.Limits())
    return out.getvalue()


def body(value):
    # Encoded value subtree: tag byte through final payload byte (no marker).
    return frame(value)[len(cvs.HEADER):-33]


def command(*args):
    return [sys.executable or os.readlink('/proc/self/exe'), '-B', '-m',
            'canonical_value_stream', 'transplant', *map(str, args)]


def cli(*args, stdin=None):
    return subprocess.run(command(*args), cwd=Path(__file__).resolve().parents[1],
                          input=stdin, capture_output=True, timeout=20)


def sealed(body_hex, head='435653310100'):
    prefix = bytes.fromhex(head + body_hex + 'fe')
    return prefix + hashlib.sha256(prefix).digest()


class PathParsing(unittest.TestCase):
    def test_accepts_strings_and_non_negative_ints(self):
        self.assertEqual(parse_path('[]'), [])
        self.assertEqual(parse_path('["a", "", 0, 123]'), ['a', '', 0, 123])

    def test_rejects_bools_floats_negatives_and_non_arrays(self):
        for raw in ('[true]', '[false]', '[1.0]', '[-1]', '[null]', '{}',
                    '"x"', '3', 'not-json', '["a", -2]', '[{}]'):
            with self.assertRaisesRegex(cvs.Error, 'path_syntax'):
                parse_path(raw)


class TrackerResolution(unittest.TestCase):
    def _track(self, value, path, widths=(1,)):
        data = frame(value)
        tracker = Tracker(path, 'original')
        session = cvs.Decoder(limits=cvs.Limits())
        session.reset(lambda event: tracker.receive(event, None))
        index = 0
        while index < len(data):
            width = widths[index % len(widths)]
            session.feed(data[index:index + width])
            index += width
        session.finish()
        return data, tracker.finish()

    def test_spans_and_errors_are_chunk_invariant(self):
        ok = [
            ([1, {'复采': [b'OLD', 99]}, 'keep', None], [1, '复采', 0], b'OLD'),
            ([1, [2, 3], 4], [1], [2, 3]),
            ([1, {'a': [[1, 2], [3, 4]]}], [1, 'a', 1], [3, 4]),
            ({'': [b'A'], 'é': 1}, ['', 0], b'A'),
            ([None, 1], [0, 'deep'], None),
            (b'ROOT', [], b'ROOT'),
        ]
        for value, path, wanted in ok:
            for widths in ((1,), (7, 3, 19), (9999,)):
                data, result = self._track(value, path, widths)
                self.assertIsNone(result['path_error'], (value, path))
                span = result['selected']
                self.assertEqual(data[span['start']:span['end']], body(wanted))

    def test_missing_distinct_from_wrong_type(self):
        self.assertEqual(self._track({'a': 1}, ['b'])[1]['path_error'], 'path_missing')
        self.assertEqual(self._track([1], [5])[1]['path_error'], 'path_missing')
        self.assertEqual(self._track([1], [0, 'k'])[1]['path_error'], 'path_not_container')
        self.assertEqual(self._track([1], ['a'])[1]['path_error'], 'path_not_container')
        self.assertEqual(self._track(5, [0])[1]['path_error'], 'path_not_container')
        # A null hit succeeds even with tokens left over.
        self.assertIsNone(self._track([None], [0, 'x'])[1]['path_error'])

    def test_node_payload_and_depth_accounting(self):
        data, result = self._track([b'ab', {'k': 1, 'z': 'xé'}, None], [1, 'z'])
        self.assertEqual(result['nodes'], 8)
        self.assertEqual(result['payload'], 8)
        self.assertEqual((result['capture_nodes'], result['capture_payload']), (1, 3))
        data, result = self._track([1, {'a': [[1, 2], [3, 4]]}], [1, 'a'])
        self.assertEqual(result['capture_rel_max'], 2)
        self.assertEqual(result['capture_nodes'], 7)


class CLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        self.orig = self.d / 'orig'
        self.retake = self.d / 'retake'
        self.out = self.d / 'out'
        self.orig_value = [1, {'复采': [b'OLD', 99]}, 'keep', None]
        self.retake_value = {'复采': [b'NEW-VALUE']}
        self.orig.write_bytes(frame(self.orig_value))
        self.retake.write_bytes(frame(self.retake_value))
        self.out.write_bytes(b'previous target\0')
        self.op = json.dumps([1, '复采', 0])
        self.rp = json.dumps(['复采', 0])

    def _run(self, orig=None, retake=None, op=None, rp=None, out=None, **limits):
        args = [str(orig or self.orig), str(retake or self.retake),
                '--original-path', self.op if op is None else op,
                '--retake-path', self.rp if rp is None else rp,
                '--output', str(out or self.out)]
        for name, value in limits.items():
            args += ['--max-' + name, str(value)]
        return cli(*args)

    def test_byte_identical_splice_and_acceptance(self):
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = frame([1, {'复采': [b'NEW-VALUE', 99]}, 'keep', None])
        product = self.out.read_bytes()
        self.assertEqual(product, expected)
        # verify and decode accept the product, summary matches.
        summary = cvs.decode_value([product])
        self.assertEqual(typed(summary), typed([1, {'复采': [b'NEW-VALUE', 99]}, 'keep', None]))
        verify = subprocess.run(
            [sys.executable, '-B', '-m', 'canonical_value_stream', 'verify', str(self.out)],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True)
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertEqual(json.loads(result.stdout)['sha256'],
                         hashlib.sha256(product[:-32]).hexdigest())

    def test_type_change_and_whole_root(self):
        retake2 = self.d / 'r2'
        retake2.write_bytes(frame({'复采': {'k': True}}))
        result = self._run(retake=retake2, rp=json.dumps(['复采']))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.out.read_bytes(),
                         frame([1, {'复采': [{'k': True}, 99]}, 'keep', None]))
        result = self._run(op='[]', rp='[]')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.out.read_bytes(), frame(self.retake_value))
        self.assertEqual(json.loads(result.stdout)['root_type'], 'map')

    def test_stdin_original_piped_byte_by_byte(self):
        data = frame(self.orig_value)
        with subprocess.Popen(command('-', str(self.retake), '--original-path', self.op,
                                      '--retake-path', self.rp, '--output', str(self.out)),
                              cwd=Path(__file__).resolve().parents[1],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                for byte in data:
                    os.write(child.stdin.fileno(), bytes([byte]))
                    time.sleep(0.0005)
                child.stdin.close()
                child.stdin = None
                stdout, stderr = child.communicate(timeout=10)
                self.assertEqual(child.returncode, 0, stderr)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
        self.assertEqual(self.out.read_bytes(),
                         frame([1, {'复采': [b'NEW-VALUE', 99]}, 'keep', None]))

    def test_path_error_categories_and_side_priority(self):
        cases = [
            ('[1,"nope"]', '[]', 'original_path_missing'),
            ('[0,"k"]', '[]', 'original_path_not_container'),
            ('[99]', '[]', 'original_path_missing'),
            ('[true]', '[]', 'original_path_syntax'),
            ('not-json', '[]', 'original_path_syntax'),
            ('[]', '["nope"]', 'retake_path_missing'),
            ('[]', '[0]', 'retake_path_not_container'),
        ]
        for op, rp, want in cases:
            result = self._run(op=op, rp=rp)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stderr)['error'], want)
            self.assertEqual(self.out.read_bytes(), b'previous target\0')
        # Both paths fail: original side wins.
        result = self._run(op='[99]', rp='["nope"]')
        self.assertEqual(json.loads(result.stderr)['error'], 'original_path_missing')

    def test_frame_errors_identify_side_and_keep_offset_and_old_target(self):
        bad = sealed('00', '435600310100')  # magic error at offset 2
        bad_original = self.d / 'bad_orig'
        bad_original.write_bytes(bad)
        result = self._run(orig=bad_original)
        self.assertEqual(json.loads(result.stderr),
                         {'error': 'original_magic', 'offset': 2})
        bad_retake = self.d / 'bad_retake'
        bad_retake.write_bytes(sealed('99'))  # unknown tag at offset 6
        result = self._run(retake=bad_retake)
        self.assertEqual(json.loads(result.stderr),
                         {'error': 'retake_tag', 'offset': 6})
        self.assertEqual(self.out.read_bytes(), b'previous target\0')

    def test_original_frame_error_precedes_retake_frame_error(self):
        bad_original = self.d / 'bad_orig'
        bad_original.write_bytes(sealed('00', '435600310100'))
        bad_retake = self.d / 'bad_retake'
        bad_retake.write_bytes(sealed('99'))
        result = self._run(orig=bad_original, retake=bad_retake)
        self.assertEqual(json.loads(result.stderr)['error'], 'original_magic')

    def test_frame_error_precedes_path_error(self):
        bad_original = self.d / 'bad_orig'
        bad_original.write_bytes(sealed('99'))
        result = self._run(orig=bad_original, op='[99]', rp='["nope"]')
        self.assertEqual(json.loads(result.stderr)['error'], 'original_tag')

    def test_late_errors_after_values_found(self):
        good = frame(self.orig_value)
        # Bad checksum: flip the low bit of the final digest byte.
        corrupt = bytearray(good)
        corrupt[-1] ^= 1
        bad = self.d / 'corrupt'
        bad.write_bytes(bytes(corrupt))
        result = self._run(retake=bad)
        self.assertEqual(json.loads(result.stderr)['error'], 'retake_checksum')
        self.assertEqual(json.loads(result.stderr).get('offset'), len(good) - 1)
        # Truncation after a structurally complete prefix.
        trunc = self.d / 'trunc'
        trunc.write_bytes(good[:-40])
        result = self._run(retake=trunc)
        self.assertEqual(json.loads(result.stderr)['error'], 'retake_truncated')
        # Trailing byte after the digest.
        trail = self.d / 'trail'
        trail.write_bytes(good + b'X')
        result = self._run(retake=trail)
        self.assertEqual(json.loads(result.stderr)['error'], 'retake_trailing')
        self.assertEqual(self.out.read_bytes(), b'previous target\0')

    def test_valid_summary_but_illegal_structure_rejected(self):
        # Non-minimal varint still gets a recomputed digest, so the summary
        # is valid but the tree grammar must reject it.
        bad = sealed('038000')
        path = self.d / 'badstruct'
        path.write_bytes(bad)
        result = self._run(orig=path)
        self.assertEqual(json.loads(result.stderr)['error'],
                         'original_varint_nonminimal')

    def test_composition_limits_are_distinct_from_path_errors(self):
        limits = cvs.Limits()
        # Frame: an original frame just under the cap grows past it when its
        # small selected value is replaced by a larger (still individually
        # valid) retake value.
        cap = 4096
        cap_limits = cvs.Limits(frame=cap)
        # Both inputs fit the cap; the larger replacement makes the spliced
        # product exceed it (product length is checked arithmetically because
        # an over-cap frame cannot itself be encoded).
        prefix_pad = b'P' * 3950
        big_value = [prefix_pad, b'x']
        replacement = b'R' * 105
        wide_orig = self.d / 'wide_orig'
        wide_orig.write_bytes(frame(big_value, cap_limits))
        wide_retake = self.d / 'wide_retake'
        wide_retake.write_bytes(frame(replacement, cap_limits))
        old_span = len(frame(b'x', cap_limits)) - 39
        new_span = len(frame(replacement, cap_limits)) - 39
        product_len = len(wide_orig.read_bytes()) - old_span + new_span
        self.assertGreater(product_len, cap)
        result = self._run(orig=wide_orig, retake=wide_retake,
                           op='[1]', rp='[]', frame=cap)
        self.assertEqual(json.loads(result.stderr)['error'], 'compose_frame_limit')
        # Node limit: original already uses most of the budget; a retake that
        # is itself legal pushes the splice product over the tightened cap.
        node_limits = cvs.Limits(nodes=12)
        node_orig_value = [0, 1, 2, 3, 4, 5, 6, 7, 8]  # 10 nodes, fits
        node_retake_value = [None, None, None]          # 4 nodes, fits
        node_orig = self.d / 'node_orig'
        node_orig.write_bytes(frame(node_orig_value, node_limits))
        node_retake = self.d / 'node_retake'
        node_retake.write_bytes(frame(node_retake_value, node_limits))
        # Product keeps 9 original nodes, swaps one scalar (1) for 4 -> 12+.
        result = self._run(orig=node_orig, retake=node_retake,
                           op='[0]', rp='[]', nodes=12)
        self.assertEqual(json.loads(result.stderr)['error'], 'compose_node_limit')
        # Payload limit: the original already carries most of the budget; a
        # retake value that is individually legal overflows what remains
        # after removing the small original scalar.
        pay_limits = cvs.Limits(payload=200)
        pay_orig_value = [b'Q' * 180, b'ab']
        pay_orig = self.d / 'pay_orig'
        pay_orig.write_bytes(frame(pay_orig_value, pay_limits))
        pay_retake = self.d / 'pay_retake'
        pay_retake.write_bytes(frame(b'R' * 40, pay_limits))  # legal alone
        # Product payload = 180 (kept) + 40 (replacement) = 220 > 200.
        result = self._run(orig=pay_orig, retake=pay_retake,
                           op='[1]', rp='[]', payload=200)
        self.assertEqual(json.loads(result.stderr)['error'], 'compose_payload_limit')
        # Depth limit: the retake alone fits the default depth budget, but at
        # its transplanted position inside the original array it runs deeper
        # than the tightened cap.
        deep_value = 0
        for _ in range(4):       # retake root reaches value depth 4
            deep_value = [deep_value]
        depth_limits = cvs.Limits(depth=4)
        depth_orig = self.d / 'depth_orig'
        depth_orig.write_bytes(frame([0], depth_limits))
        depth_retake = self.d / 'depth_retake'
        depth_retake.write_bytes(frame(deep_value, depth_limits))  # legal alone
        # At array slot 0 the deepest value sits at depth 1 + 4 = 5 > 4.
        result = self._run(orig=depth_orig, retake=depth_retake,
                           op='[0]', rp='[]', depth=4)
        self.assertEqual(json.loads(result.stderr)['error'], 'compose_depth_limit')

        # Items limit is per-container and survives a splice unchanged for a
        # given container, so exercise the composition check directly: a
        # retake carrying a wide container is rejected when the caller
        # tightens the items budget below its width, while both frames were
        # built and remain decodable under the permissive construction limit.
        build = cvs.Limits(items=16)
        wide = [0, 1, 2, 3, 4]
        item_orig = self.d / 'item_orig'
        item_orig.write_bytes(frame([1, 2], build))
        item_retake = self.d / 'item_retake'
        item_retake.write_bytes(frame(wide, build))
        data_o, res_o = self._track_library([1, 2], [])
        data_r, res_r = self._track_library(wide, [])
        res_o['frame_length'] = len(data_o)
        res_r['frame_length'] = len(data_r)
        with self.assertRaisesRegex(cvs.Error, 'compose_item_limit'):
            check_composition(res_o, res_r, cvs.Limits(items=3))
        # Under a sufficient cap the same composition passes the item check.
        check_composition(res_o, res_r, cvs.Limits(items=8))
        self.assertEqual(self.out.read_bytes(), b'previous target\0')

    def _track_library(self, value, path):
        data = frame(value)
        tracker = Tracker(path, 'original')
        session = cvs.Decoder(limits=cvs.Limits())
        session.reset(lambda event: tracker.receive(event, None))
        session.feed(data)
        session.finish()
        return data, tracker.finish()
        self.assertEqual(self.out.read_bytes(), b'previous target\0')

    def test_same_file_rejected_for_either_input(self):
        result = self._run(out=self.orig)
        self.assertEqual(json.loads(result.stderr)['error'], 'same_input')
        result = self._run(out=self.retake)
        self.assertEqual(json.loads(result.stderr)['error'], 'same_input')

    def test_rerun_publishes_after_failures_and_interruption(self):
        # A failed attempt leaves the old bytes; a valid rerun publishes.
        bad = self.d / 'bad'
        bad.write_bytes(sealed('99'))
        self._run(retake=bad)
        self.assertEqual(self.out.read_bytes(), b'previous target\0')
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        first = self.out.read_bytes()
        self.assertEqual(first, frame([1, {'复采': [b'NEW-VALUE', 99]}, 'keep', None]))
        # The published frame stays decodable, and a second run republishes.
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.out.read_bytes(), first)

    def test_block_size_does_not_change_diagnostics(self):
        bad = sealed('0502c261')  # illegal UTF-8 at offset 9
        path = self.d / 'utf8bad'
        path.write_bytes(bad)
        for block in (1, 7, 8192):
            result = self._run(orig=path, block=block)
            self.assertEqual(json.loads(result.stderr),
                             {'error': 'original_utf8', 'offset': 9}, block)

    def test_block_size_does_not_change_product(self):
        expected = frame([1, {'复采': [b'NEW-VALUE', 99]}, 'keep', None])
        products = set()
        for block in (1, 17, 1024, 8192):
            target = self.d / f'out-{block}'
            result = self._run(out=target, block=block)
            self.assertEqual(result.returncode, 0, result.stderr)
            products.add(target.read_bytes())
        self.assertEqual(products, {expected})
        result = self._run(out=self.d / 'summary')
        summary = json.loads(result.stdout)
        self.assertEqual(set(summary), {'root_type', 'nodes', 'sha256'})
        self.assertEqual(summary['root_type'], 'array')

    def test_sigkill_before_replace_keeps_old_bytes_then_republishes(self):
        notice_r, notice_w = os.pipe()
        release_r, release_w = os.pipe()
        env = dict(os.environ, CVS1_TEST_BARRIER='1',
                   CVS1_TEST_NOTICE_FD=str(notice_w),
                   CVS1_TEST_RELEASE_FD=str(release_r))
        cmd = command(str(self.orig), str(self.retake),
                      '--original-path', self.op, '--retake-path', self.rp,
                      '--output', str(self.out))
        try:
            with subprocess.Popen(cmd, cwd=Path(__file__).resolve().parents[1],
                                  pass_fds=(notice_w, release_r), env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                try:
                    self.assertTrue(select.select([notice_r], [], [], 10)[0])
                    self.assertEqual(os.read(notice_r, 1), b'!')
                    # A concurrent attempt loses the non-blocking publish lock.
                    busy = self._run()
                    self.assertEqual(json.loads(busy.stderr)['error'], 'busy')
                    os.kill(child.pid, signal.SIGKILL)
                    stdout, stderr = child.communicate(timeout=10)
                    self.assertEqual(child.returncode, -signal.SIGKILL)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=5)
        finally:
            for fd in (notice_r, notice_w, release_r, release_w):
                os.close(fd)
        # Old target bytes survive; the unpublished staging file remains.
        self.assertEqual(self.out.read_bytes(), b'previous target\0')
        partials = list(self.d.glob('.cvs1-*.partial'))
        self.assertEqual(len(partials), 1)
        # A clean rerun republishes and clears the staging residue.
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.out.read_bytes(),
                         frame([1, {'复采': [b'NEW-VALUE', 99]}, 'keep', None]))
        self.assertEqual(list(self.d.glob('.cvs1-*.partial')), [])
        # The published target is independently verifiable.
        verify = subprocess.run(
            [sys.executable, '-B', '-m', 'canonical_value_stream', 'verify', str(self.out)],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True)
        self.assertEqual(verify.returncode, 0, verify.stderr)


if __name__ == '__main__':
    unittest.main()
