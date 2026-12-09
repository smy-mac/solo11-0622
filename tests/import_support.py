"""Shared deterministic fixtures and fault vectors for CVS1 import regressions.

The seed-61573 fixed load is built exactly as the task specifies:
  * record A: one map with the 31 keys ``0000é``..``0030é``, shuffled with
    ``random.Random(61573)``; every value is a distinct 256 KiB bytes blob;
  * record B: an array of 31 independent small maps; each map arrives as
    key ``é`` -> null followed by key ``a`` -> a 256 KiB bytes value.

Both records are sealed with a correct SHA-256 frame digest but deliberately
violate the strict key-order rule, so the existing strict ``verify`` rejects
them while the order-tolerant ``import`` canonicalizes them.
"""
import hashlib
import random

import canonical_value_stream as cvs

SEED = 61573
BLOB = 256 << 10
KEYS = [f'{i:04d}é' for i in range(31)]


def leb(number):
    return cvs._leb(number)


def seal(body, head='435653310100'):
    """Wrap a body (without marker/digest) in a complete CVS1 frame."""
    prefix = bytes.fromhex(head) + body + b'\xfe'
    return prefix + hashlib.sha256(prefix).digest()


def seed_records():
    """Return ``(big_map_frame, array_maps_frame)`` for seed 61573."""
    rng = random.Random(SEED)

    keys = list(KEYS)
    rng.shuffle(keys)
    body_a = bytearray(b'\x07')  # map start
    for key in keys:
        raw_key = key.encode('utf-8')
        blob = rng.randbytes(BLOB)
        body_a += b'\x05' + leb(len(raw_key)) + raw_key
        body_a += b'\x04' + leb(len(blob)) + blob
    body_a += b'\x08'  # map end
    frame_a = seal(bytes(body_a))

    body_b = bytearray(b'\x06')  # array start
    for _ in range(31):
        blob = rng.randbytes(BLOB)
        body_b += b'\x07'  # small map start
        body_b += b'\x05\x02\xc3\xa9\x00'              # key é -> null
        body_b += b'\x05\x01a' + b'\x04' + leb(len(blob)) + blob  # key a -> bytes
        body_b += b'\x08'  # small map end
    body_b += b'\x08'  # array end
    frame_b = seal(bytes(body_b))
    return frame_a, frame_b


def shuffled_pair_frames():
    """Small unordered frames with hand-computed semantics."""
    inversion = seal(bytes.fromhex('07050162000501610008'))
    non_adjacent_dup = seal(bytes.fromhex(
        '07'
        '050161 00'          # key a -> null        (key bytes at 7,8,9)
        '050162 00'          # key b -> null
        '050161 00'          # second key a completes at offset 17
        '08'))
    empty_dup = seal(bytes.fromhex(
        '07'
        '0500 00'            # empty key (length byte at offset 8) -> null
        '050161 00'          # key a -> null
        '0500 00'            # second empty key: length byte at offset 15
        '08'))
    return {
        'inversion': inversion,
        'non_adjacent_duplicate': non_adjacent_dup,
        'empty_duplicate': empty_dup,
    }


# (label, category, offset, frame) vectors that the import entry must reject
# with the same judgment order and offsets as the strict parser.  The
# key-order inversion is intentionally absent: import accepts it.
def fault_vectors():
    from test_stream import BAD  # reuse the baseline pinned vectors
    vectors = [(label, kind, offset, frame)
               for label, (kind, offset, frame) in enumerate(BAD)
               if kind != 'key_order']
    extra = shuffled_pair_frames()
    vectors.append(('non_adjacent_duplicate', 'duplicate_key', 17,
                    extra['non_adjacent_duplicate']))
    vectors.append(('empty_duplicate', 'duplicate_key', 15,
                    extra['empty_duplicate']))
    return vectors


def canonical_of(value):
    import io
    out = io.BytesIO()
    cvs.encode(value, out.write)
    return out.getvalue()


def unordered_value_frames():
    """A battery of values encoded with map keys in non-canonical arrival
    order (the external collector's behavior).  Returns ``(value, frame)``
    pairs; each frame has a valid digest."""
    frames = []

    def emit(value, rng):
        kind = type(value)
        if value is None:
            return b'\x00'
        if kind is bool:
            return bytes([1 + int(value)])
        if kind is int:
            return b'\x03' + leb((value << 1) ^ (value >> 63))
        if kind is bytes:
            return b'\x04' + leb(len(value)) + value
        if kind is str:
            raw = value.encode('utf-8')
            return b'\x05' + leb(len(raw)) + raw
        if kind is list:
            return b'\x06' + b''.join(emit(child, rng) for child in value) + b'\x08'
        if kind is dict:
            items = list(value.items())
            if rng is not None and len(items) > 1:
                rng.shuffle(items)
            body = bytearray(b'\x07')
            for key, child in items:
                raw_key = key.encode('utf-8')
                body += b'\x05' + leb(len(raw_key)) + raw_key
                body += emit(child, rng)
            body += b'\x08'
            return bytes(body)
        raise TypeError(kind)

    rng = random.Random(99173)
    values = [
        {'b': None, 'a': True, 'c': False},
        {'': b'', 'é': b'\0\xff', 'a': [False, True, -1, 1, -(2 ** 63), 2 ** 63 - 1]},
        {'z': {'b': 2, 'a': 1}, 'a': {'y': [1, 2], 'x': {'d': 4, 'c': 3}}},
        {'a': {'a': 'same name in nested map', 'b': 7}, 'b': {'a': 'again', 'é': 'x'}},
        {'é': 'NFC', 'é': 'NFD', '': 'empty', '𐀀': [b'\x00' * 16]},
        [[{'é': None, 'a': b'x'} for _ in range(5)], {'k': [{'z': 1, 'a': 2}]}],
        {'mix': [None, False, True, -42, 42, b'abc', '文本', {'q': 1, 'p': 2}]},
    ]
    for value in values:
        frames.append((value, seal(emit(value, rng))))
    return frames
