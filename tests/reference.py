"""Independent, whole-buffer CVS1 reader for trusted-size verification fixtures."""
import hashlib


def read(frame):
    if frame[:6] != b'CVS1\x01\x00' or len(frame) < 40:
        raise ValueError('header')
    body, digest = frame[:-32], frame[-32:]
    if hashlib.sha256(body).digest() != digest:
        raise ValueError('digest')
    p = 6
    events = []

    def number():
        nonlocal p
        digits = []
        for _ in range(10):
            byte = body[p]
            p += 1
            digits.append(byte % 128)
            if byte < 128:
                total = sum(digit * 128 ** i for i, digit in enumerate(digits))
                if (len(digits) > 1 and digits[-1] == 0) or total >= 2 ** 64:
                    raise ValueError('integer')
                return total
        raise ValueError('integer')

    def string():
        nonlocal p
        length = number()
        raw = body[p:p + length]
        if len(raw) != length:
            raise ValueError('length')
        p += length
        return raw

    def value():
        nonlocal p
        tag = body[p]
        p += 1
        if tag == 0:
            events.append(('null',))
            return None
        if tag in (1, 2):
            events.append(('bool', tag == 2))
            return tag == 2
        if tag == 3:
            magnitude = number()
            result = magnitude // 2 if magnitude % 2 == 0 else -1 - magnitude // 2
            events.append(('int', result))
            return result
        if tag in (4, 5):
            raw = string()
            result = raw if tag == 4 else raw.decode('utf-8')
            events.append(('bytes' if tag == 4 else 'text', result))
            return result
        if tag == 6:
            events.append(('array_start',))
            result = []
            while body[p] != 8:
                result.append(value())
            p += 1
            events.append(('array_end',))
            return result
        if tag == 7:
            events.append(('map_start',))
            result = {}
            previous = None
            while body[p] != 8:
                if body[p] != 5:
                    raise ValueError('key')
                p += 1
                raw = string()
                if previous is not None and previous >= raw:
                    raise ValueError('order')
                previous = raw
                key = raw.decode('utf-8')
                events.append(('key', key))
                result[key] = value()
            p += 1
            events.append(('map_end',))
            return result
        raise ValueError('tag')

    result = value()
    if body[p:] != b'\xfe':
        raise ValueError('tail')
    return result, events


def typed(value):
    if type(value) is list:
        return (list, [typed(child) for child in value])
    if type(value) is dict:
        return (dict, {key: typed(child) for key, child in value.items()})
    return type(value), value


def typed_events(events):
    return [tuple(typed(part) for part in event) for event in events]
