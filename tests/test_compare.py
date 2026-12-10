"""Small-frame regression for canonical_value_stream.compare.

Covers single-byte chunking invariance, empty keys and array indices,
missing members versus null, bool/int/text/bytes type preservation,
container and map-value intervals, truncation, trailing bytes, both-side
errors with left-first ordering, late-error adjudication, the repair loop,
limit tightening and parity of per-side errors with the standalone decoder.
"""
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(TESTS))

import canonical_value_stream as cvs  # noqa: E402
from canonical_value_stream.compare import (  # noqa: E402
    IndexPath, KeyPath, compare, result_to_jsonable,
)
from test_stream import BAD, GOLDEN  # noqa: E402


def encoded(value, **options):
    output = io.BytesIO()
    cvs.encode(value, output.write, **options)
    return output.getvalue()


def chunked(frame, widths=(1,)):
    """Yield frame slices, cycling through ``widths`` (never more than the
    largest plan entry; widths are exact requested block sizes)."""
    start = 0
    index = 0
    while start < len(frame):
        width = widths[index % len(widths)]
        yield frame[start:start + width]
        start += width
        index += 1


def pair(left, right, widths=(1,), **options):
    return compare(chunked(left, widths), chunked(right, widths), **options)


def sealed(body, head='435653310100'):
    prefix = bytes.fromhex(head + body + 'fe')
    return prefix + hashlib.sha256(prefix).digest()


def reparsed_span(frame, span):
    """Wrap the exact interval as a standalone sealed frame and decode it."""
    piece = frame[span[0]:span[1]]
    prefix = cvs.HEADER + piece + b'\xfe'
    frame2 = prefix + hashlib.sha256(prefix).digest()
    return cvs.decode_value([frame2])


def standalone_error(frame, widths=(1,)):
    try:
        cvs.decode(chunked(frame, widths))
    except cvs.Error as exc:
        return exc.category, exc.offset
    return None


class EqualAndChunking(unittest.TestCase):
    def test_identical_and_independently_encoded(self):
        for value, hex_frame in GOLDEN:
            frame = bytes.fromhex(hex_frame)
            for widths in ([1], [2], [3, 7, 13], [8192], [999]):
                with self.subTest(widths=widths):
                    result = pair(frame, frame, widths)
                    self.assertEqual(result.status, 'equal', result.issues)
                    self.assertIsNone(result.difference)
                    self.assertEqual(result.issues, ())
                    self.assertEqual(result.summaries['left']['sha256'],
                                     result.summaries['right']['sha256'])
        value = {'z': [1, 'x', None, b'\0'], 'a': {'': True, 'é': [1, 2]}}
        left = encoded(value)
        right = encoded(dict(reversed(list(value.items()))))
        for widths in ([1], [7, 31, 3], [8192]):
            self.assertEqual(pair(left, right, widths).status, 'equal')

    def test_report_json_invariant_to_chunking(self):
        left = encoded({'a': [1, {'k': [10, 20]}], 'b': 'x'})
        right = encoded({'a': [1, {'k': [10, 21]}], 'b': 'x'})
        reports = []
        for widths in ([1], [2], [5, 11], [8192]):
            result = pair(left, right, widths)
            self.assertEqual(result.status, 'different')
            reports.append(json.dumps(result_to_jsonable(result), sort_keys=True))
        self.assertEqual(len(set(reports)), 1)
        report = json.loads(reports[0])
        self.assertEqual(report['difference']['path'], ['a', 1, 'k', 1])

    def test_accepts_bytes_lists_and_generators(self):
        frame = encoded(None)
        self.assertEqual(compare(frame, frame).status, 'equal')
        self.assertEqual(compare([frame], [frame]).status, 'equal')
        self.assertEqual(compare(iter([frame]), iter([frame])).status, 'equal')
        self.assertEqual(compare(bytearray(frame), memoryview(frame)).status, 'equal')


class PathsAndOrder(unittest.TestCase):
    def test_array_indices_and_text_keys_are_distinguished(self):
        result = pair(encoded([{'k': [1]}]), encoded([{'k': [2]}]), [1])
        diff = result.difference
        self.assertEqual(diff.path, (0, 'k', 0))
        self.assertEqual([type(step) for step in diff.steps],
                         [IndexPath, KeyPath, IndexPath])
        self.assertEqual(diff.steps[0], IndexPath(0))
        self.assertEqual(diff.steps[1], KeyPath('k', b'k'))
        self.assertEqual(diff.steps[2], IndexPath(0))
        self.assertEqual(diff.divergence, 'value')
        self.assertEqual((diff.left.kind, diff.left.value), ('int', 1))
        self.assertEqual((diff.right.kind, diff.right.value), ('int', 2))
        self.assertEqual(diff.left.span, diff.right.span)
        self.assertEqual(reparsed_span(encoded([{'k': [1]}]), diff.left.span), 1)

    def test_empty_key_is_a_valid_text_step(self):
        result = pair(encoded({'': 0}), encoded({'': 1}), [1])
        diff = result.difference
        self.assertEqual(diff.path, ('',))
        self.assertIsInstance(diff.steps[0], KeyPath)
        self.assertEqual(diff.steps[0].key, '')
        self.assertEqual(diff.steps[0].raw, b'')
        self.assertEqual(diff.left.span, (9, 11))
        self.assertEqual(diff.right.span, (9, 11))

    def test_empty_key_sorts_before_other_keys(self):
        result = pair(encoded({'': 5, 'a': 1}), encoded({'': 5, 'a': 2}))
        self.assertEqual(result.difference.path, ('a',))

    def test_common_member_content_compared_before_later_members(self):
        # The common 'a' member differs inside; 'b' also differs but must not
        # be reported first.
        result = pair(encoded({'a': [1], 'b': 2}), encoded({'a': [2], 'b': 99}))
        self.assertEqual(result.difference.path, ('a', 0))
        result = pair(encoded({'a': 1, 'b': 2}), encoded({'a': 1, 'b': 3}))
        self.assertEqual(result.difference.path, ('b',))

    def test_raw_utf8_key_order_without_normalization(self):
        precomposed = '\u00e9'          # U+00E9, raw bytes c3 a9
        decomposed = 'e\u0301'          # U+0065 U+0301, raw bytes 65 cc 81
        self.assertEqual(precomposed.encode('utf-8'), b'\xc3\xa9')
        self.assertEqual(decomposed.encode('utf-8'), b'e\xcc\x81')
        left = encoded({precomposed: 1})
        right = encoded({decomposed: 1})
        result = pair(left, right, [1])
        diff = result.difference
        # Raw byte order puts the decomposed key (0x65...) first even though
        # the two spellings look alike; no Unicode normalization is applied.
        self.assertEqual(diff.path, (decomposed,))
        self.assertEqual(diff.steps[0].key, decomposed)
        self.assertEqual(diff.steps[0].raw, b'e\xcc\x81')
        self.assertEqual(diff.divergence, 'member')
        self.assertFalse(diff.left.exists)
        self.assertEqual(diff.left.kind, 'missing')
        self.assertTrue(diff.right.exists)
        self.assertEqual(diff.right.kind, 'int')
        self.assertEqual(reparsed_span(right, diff.right.span), 1)
        # Swapping roles keeps the same canonical first key, now on the left.
        reversed_result = pair(right, left, [1])
        rdiff = reversed_result.difference
        self.assertEqual(rdiff.path, (decomposed,))
        self.assertTrue(rdiff.left.exists)
        self.assertEqual(rdiff.left.kind, 'int')
        self.assertFalse(rdiff.right.exists)
        self.assertEqual(rdiff.right.kind, 'missing')

    def test_key_spelling_preserved(self):
        key = '图'
        frame = encoded({key: 0})
        result = compare([frame], [encoded({key: 1})])
        self.assertEqual(result.difference.path, (key,))
        self.assertEqual(result.difference.steps[0].raw, key.encode('utf-8'))

    def test_root_difference_has_empty_path(self):
        result = pair(encoded(None), encoded([1]), [1])
        diff = result.difference
        self.assertEqual(diff.path, ())
        self.assertEqual(diff.steps, ())
        self.assertEqual(diff.divergence, 'type')
        self.assertEqual(diff.left.kind, 'null')
        self.assertEqual(diff.left.span, (6, 7))
        self.assertEqual(diff.right.kind, 'array')
        self.assertEqual(diff.right.span, (6, 10))
        self.assertEqual(reparsed_span(encoded([1]), diff.right.span), [1])
        result = pair(encoded([1]), encoded({'a': 1}))
        diff = result.difference
        self.assertEqual(diff.path, ())
        self.assertEqual((diff.left.kind, diff.left.span), ('array', (6, 10)))
        self.assertEqual((diff.right.kind, diff.right.span), ('map', (6, 13)))


class TypesAndMissing(unittest.TestCase):
    def test_missing_member_vs_explicit_null(self):
        result = pair(encoded({'a': None}), encoded({'a': 1}))
        diff = result.difference
        self.assertEqual(diff.path, ('a',))
        self.assertEqual(diff.divergence, 'type')
        self.assertEqual((diff.left.kind, diff.left.value), ('null', None))
        self.assertEqual(diff.left.span, (10, 11))
        self.assertEqual(diff.right.kind, 'int')

        result = pair(encoded({'a': None}), encoded({}))
        diff = result.difference
        self.assertEqual(diff.path, ('a',))
        self.assertEqual(diff.divergence, 'member')
        self.assertTrue(diff.left.exists)
        self.assertEqual(diff.left.kind, 'null')
        self.assertEqual(diff.left.span, (10, 11))
        self.assertFalse(diff.right.exists)
        self.assertEqual(diff.right.kind, 'missing')
        self.assertIsNone(diff.right.span)

        result = pair(encoded({}), encoded({'a': None}))
        diff = result.difference
        self.assertEqual(diff.path, ('a',))
        self.assertFalse(diff.left.exists)
        self.assertEqual(diff.right.kind, 'null')
        self.assertEqual(diff.right.span, (10, 11))

    def test_array_missing_element_vs_null(self):
        result = pair(encoded([None]), encoded([]))
        diff = result.difference
        self.assertEqual(diff.path, (0,))
        self.assertEqual(diff.divergence, 'member')
        self.assertEqual(diff.left.kind, 'null')
        self.assertEqual(diff.left.span, (7, 8))
        self.assertEqual(diff.right.kind, 'missing')
        result = pair(encoded([]), encoded([None]))
        self.assertEqual(result.difference.left.kind, 'missing')
        self.assertEqual(result.difference.right.kind, 'null')

    def test_bool_and_int_keep_distinct_types(self):
        result = pair(encoded([False]), encoded([0]), [1])
        diff = result.difference
        self.assertEqual(diff.path, (0,))
        self.assertEqual(diff.divergence, 'type')
        self.assertEqual((diff.left.kind, diff.left.value), ('bool', False))
        self.assertEqual(diff.left.span, (7, 8))
        self.assertEqual((diff.right.kind, diff.right.value), ('int', 0))
        self.assertEqual(diff.right.span, (7, 9))  # tag 03 + zigzag zero 00
        self.assertEqual(reparsed_span(encoded([False]), diff.left.span), False)
        self.assertEqual(reparsed_span(encoded([0]), diff.right.span), 0)

        result = pair(encoded([True]), encoded([False]))
        diff = result.difference
        self.assertEqual(diff.divergence, 'value')
        self.assertEqual(diff.left.value, True)
        self.assertEqual(diff.right.value, False)
        self.assertEqual(diff.left.span, (7, 8))

    def test_text_bytes_null_and_int_types(self):
        left = encoded(['a'])
        right = encoded([b'a'])
        result = pair(left, right, [1])
        diff = result.difference
        self.assertEqual(diff.divergence, 'type')
        self.assertEqual(diff.left.kind, 'text')
        self.assertEqual(diff.right.kind, 'bytes')
        self.assertEqual(diff.left.span, (7, 10))   # 05 01 61
        self.assertEqual(diff.right.span, (7, 10))   # 04 01 61
        self.assertEqual(reparsed_span(left, diff.left.span), 'a')
        self.assertEqual(reparsed_span(right, diff.right.span), b'a')

        for lv, rv, lk, rk in ((None, 0, 'null', 'int'),
                               (0, b'', 'int', 'bytes'),
                               ('', None, 'text', 'null'),
                               (True, 1, 'bool', 'int')):
            with self.subTest(lv=lv, rv=rv):
                result = pair(encoded([lv]), encoded([rv]))
                self.assertEqual(result.difference.divergence, 'type')
                self.assertEqual(result.difference.left.kind, lk)
                self.assertEqual(result.difference.right.kind, rk)


class Intervals(unittest.TestCase):
    def test_container_type_mismatch_spans_include_close(self):
        left = encoded({'a': [1, 2]})
        right = encoded({'a': {'b': 1}})
        result = pair(left, right, [1])
        diff = result.difference
        self.assertEqual(diff.path, ('a',))
        self.assertEqual(diff.divergence, 'type')
        self.assertEqual(diff.left.kind, 'array')
        self.assertEqual(diff.left.span, (10, 16))
        self.assertEqual(left[diff.left.start], 0x06)
        self.assertEqual(left[diff.left.end - 1], 0x08)
        self.assertEqual(reparsed_span(left, diff.left.span), [1, 2])
        self.assertEqual(diff.right.kind, 'map')
        self.assertEqual(diff.right.span, (10, 17))
        self.assertEqual(right[diff.right.start], 0x07)
        self.assertEqual(right[diff.right.end - 1], 0x08)
        self.assertEqual(reparsed_span(right, diff.right.span), {'b': 1})

    def test_map_member_span_starts_at_value_tag(self):
        left = encoded({'a': [1, 2]})
        right = encoded({'b': [1, 2]})
        result = pair(left, right, [1])
        diff = result.difference
        self.assertEqual(diff.path, ('a',))
        self.assertEqual(diff.divergence, 'member')
        # Key 'a' lives at offsets 7..9; the value array tag is at 10.
        self.assertEqual(diff.left.span, (10, 16))
        self.assertEqual(left[diff.left.start], 0x06)
        self.assertEqual(reparsed_span(left, diff.left.span), [1, 2])
        self.assertIsNone(diff.right.span)

        left_scalar = encoded({'a': 1})
        right_scalar = encoded({'b': 1})
        diff = pair(left_scalar, right_scalar, [1]).difference
        self.assertEqual(diff.path, ('a',))
        self.assertEqual(diff.left.span, (10, 12))  # 03 02 (zigzag 1 -> 2)
        self.assertEqual(left_scalar[diff.left.start], 0x03)
        self.assertEqual(reparsed_span(left_scalar, diff.left.span), 1)

    def test_array_element_container_span(self):
        left = encoded([[1]])
        right = encoded([None])
        diff = pair(left, right, [1]).difference
        self.assertEqual(diff.path, (0,))
        self.assertEqual(diff.left.kind, 'array')
        self.assertEqual(diff.left.span, (7, 11))  # 06 03 02 08
        self.assertEqual(reparsed_span(left, diff.left.span), [1])
        self.assertEqual(diff.right.kind, 'null')
        self.assertEqual(diff.right.span, (7, 8))

    def test_deep_scalar_span_is_leaf_encoding(self):
        left = encoded({'root': [0, {'deep': -1}]})
        right = encoded({'root': [0, {'deep': -2}]})
        diff = pair(left, right, [1, 3]).difference
        self.assertEqual(diff.path, ('root', 1, 'deep'))
        self.assertEqual(diff.left.kind, 'int')
        self.assertEqual(diff.left.value, -1)
        self.assertEqual(diff.right.value, -2)
        self.assertEqual(reparsed_span(left, diff.left.span), -1)
        self.assertEqual(reparsed_span(right, diff.right.span), -2)


class MalformedInputs(unittest.TestCase):
    def test_all_bad_fixtures_match_standalone_error_all_chunkings(self):
        good = encoded(None)
        for kind, offset, frame in BAD:
            for widths in ([1], [7, 31, 3], [999]):
                with self.subTest(kind=kind, widths=widths):
                    result = pair(frame, good, widths)
                    self.assertEqual(result.status, 'invalid')
                    issue = result.issue_for('left')
                    self.assertIsNotNone(issue)
                    self.assertEqual((issue.category, issue.offset), (kind, offset))
                    self.assertIsNone(result.issue_for('right'))
                    self.assertIsNone(result.difference)
                    self.assertEqual(standalone_error(frame, widths), (kind, offset))

    def test_every_truncation_matches_standalone_offset(self):
        frame = bytes.fromhex(GOLDEN[-1][1])
        good = encoded(None)
        for length in range(len(frame)):
            prefix = frame[:length]
            result = compare(chunked(prefix, [1]), chunked(good, [1]))
            self.assertEqual(result.status, 'invalid', length)
            issue = result.issue_for('left')
            self.assertEqual((issue.category, issue.offset), ('truncated', length), length)
            self.assertIsNone(result.issue_for('right'))
            self.assertEqual(standalone_error(prefix, [1]), ('truncated', length))
        self.assertEqual(compare(iter(()), iter([good])).issue_for('left').category,
                         'truncated')

    def test_trailing_bytes(self):
        frame = encoded(None)
        trailed = frame + b'X'
        result = compare([trailed], [frame])
        self.assertEqual(result.status, 'invalid')
        issue = result.issue_for('left')
        self.assertEqual((issue.role, issue.category, issue.offset),
                         ('left', 'trailing', len(frame)))
        result = compare([frame], [frame + b'\x00'])
        self.assertEqual(result.issue_for('right').category, 'trailing')
        self.assertEqual(result.issue_for('right').offset, len(frame))

    def test_both_side_errors_reported_left_then_right(self):
        magic = next(f for k, _o, f in BAD if k == 'magic')
        checksum = next(f for k, _o, f in BAD if k == 'checksum')
        tag_bad = next(f for k, _o, f in BAD if k == 'tag')
        result = compare([magic], [checksum])
        self.assertEqual([(i.role, i.category, i.offset) for i in result.issues],
                         [('left', 'magic', 2), ('right', 'checksum', 8)])
        result = compare([checksum], [magic])
        self.assertEqual([(i.role, i.category, i.offset) for i in result.issues],
                         [('left', 'checksum', 8), ('right', 'magic', 2)])
        result = compare([tag_bad], [tag_bad])
        self.assertEqual(len(result.issues), 2)
        self.assertEqual([i.role for i in result.issues], ['left', 'right'])
        self.assertTrue(all(i.category == 'tag' and i.offset == 6 for i in result.issues))


class LateAdjudicationAndRepair(unittest.TestCase):
    def test_late_checksum_corruption_vetoes_early_difference(self):
        left = encoded({'a': [1, 2, 3]})
        right_ok = encoded({'a': [1, 2, 4]})
        self.assertEqual(pair(left, right_ok).difference.path, ('a', 2))
        corrupted = bytearray(right_ok)
        corrupted[-1] ^= 1
        result = pair(left, bytes(corrupted), [1, 4096])
        self.assertEqual(result.status, 'invalid')
        self.assertIsNone(result.difference)
        self.assertEqual([(i.role, i.category, i.offset) for i in result.issues],
                         [('right', 'checksum', len(right_ok) - 1)])
        self.assertIsNone(result.issue_for('left'))
        # Symmetric: corruption on the left is reported as the left error.
        corrupted_left = bytearray(left)
        corrupted_left[-1] ^= 1
        result = pair(bytes(corrupted_left), right_ok)
        self.assertEqual(result.issues[0].role, 'left')
        self.assertEqual(result.issues[0].category, 'checksum')

    def test_late_syntax_defects_with_recomputed_digest_veto(self):
        good = encoded({'a': None, 'b': 1})
        # First member 'a' differs (null vs 0) but the right frame later carries
        # a non-minimal integer with a correctly recomputed summary.
        late_bad_int = sealed('070501610005016203800008')
        result = pair(good, late_bad_int, [1])
        self.assertEqual(result.status, 'invalid')
        issue = result.issue_for('right')
        self.assertEqual((issue.category, issue.offset), ('varint_nonminimal', 16))
        self.assertIsNone(result.difference)

        for body, kind, offset in (
            ('038000', 'varint_nonminimal', 8),
            ('0502c261', 'utf8', 9),
            ('07050161000501610008', 'duplicate_key', 13),
        ):
            with self.subTest(kind=kind):
                result = pair(encoded(None), sealed(body), [1])
                issue = result.issue_for('right')
                self.assertEqual((issue.category, issue.offset), (kind, offset))

    def test_repair_unique_difference_then_equal_and_reuse(self):
        left = encoded({'x': [1, 2]})
        broken = encoded({'x': [1, 3]})
        repaired = encoded({'x': [1, 2]})

        def fresh_pair(lf, rf, widths=(1,)):
            return compare(chunked(lf, widths), chunked(rf, widths))

        self.assertEqual(fresh_pair(left, broken).status, 'different')
        fixed = fresh_pair(left, repaired)
        self.assertEqual(fixed.status, 'equal')
        self.assertEqual(fixed.difference, None)
        # Same process, new independent inputs after a failure and after success.
        magic = next(f for k, _o, f in BAD if k == 'magic')
        for _ in range(3):
            self.assertEqual(compare([magic], [left]).status, 'invalid')
            self.assertEqual(fresh_pair(left, broken).status, 'different')
            self.assertEqual(fresh_pair(repaired, left).status, 'equal')
        self.assertEqual(compare(chunked(left, [1]), chunked(repaired, [7])).status, 'equal')


class Limits(unittest.TestCase):
    def test_per_side_tightened_scalar_limit(self):
        frame = encoded({'t': 'x' * 300})
        result = compare(chunked(frame, [1]), chunked(frame, [1]),
                         right_limits=cvs.Limits(scalar=10))
        self.assertEqual(result.status, 'invalid')
        issue = result.issue_for('right')
        self.assertEqual((issue.category, issue.offset), ('length_limit', 12))
        self.assertIsNone(result.issue_for('left'))
        result = compare(chunked(frame, [1]), chunked(frame, [1]),
                         left_limits=cvs.Limits(scalar=10))
        self.assertEqual(result.issue_for('left').category, 'length_limit')

    def test_shared_node_limit_matches_standalone(self):
        frame = encoded({'': False})
        limits = cvs.Limits(nodes=2)
        result = compare([frame], [frame], limits=limits)
        self.assertEqual(result.status, 'invalid')
        categories = {i.category for i in result.issues}
        self.assertIn('node_limit', categories)
        with self.assertRaises(cvs.Error) as ctx:
            cvs.decode([frame], limits=limits)
        self.assertEqual(ctx.exception.category, 'node_limit')

    def test_default_limits_handle_256kib_scalar(self):
        payload = bytes((i * 7 + 1) & 255 for i in range(256 << 10))
        frame = encoded([payload])
        result = pair(frame, frame, [8192])
        self.assertEqual(result.status, 'equal', result.issues)
        # Mutate the first payload byte of the sole array element and re-seal
        # so the frame stays valid; the value span must stay exact.
        mutated = bytearray(frame)
        self.assertEqual(mutated[11], payload[0])  # payload starts at offset 11
        mutated[11] ^= 0xFF
        body = bytes(mutated[:-32])
        resealed = body + hashlib.sha256(body).digest()
        result = pair(frame, resealed, [8192])
        self.assertEqual(result.status, 'different')
        self.assertEqual(result.difference.path, (0,))
        self.assertEqual(result.difference.left.span, (7, 262155))
        self.assertEqual(result.difference.right.span, (7, 262155))


if __name__ == '__main__':
    unittest.main(verbosity=2)
