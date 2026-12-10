"""Canonical Value Stream v1. Events are tuples such as ('bytes', b'\0')."""
import codecs
from dataclasses import dataclass, fields
import hashlib
import math
import time

HEADER = b'CVS1\x01\x00'


class Error(ValueError):
    def __init__(self, category, offset=None):
        self.category = category
        self.offset = offset
        super().__init__(category, offset)


@dataclass(frozen=True)
class Limits:
    frame: int = 10 << 20
    events: int = 64 << 20
    line: int = 2 << 20
    scalar: int = 256 << 10
    key: int = 1024
    payload: int = 8 << 20
    nodes: int = 65536
    depth: int = 32
    items: int = 8192
    block: int = 64 << 10
    seconds: float = 60

    def __post_init__(self):
        for field in fields(self):
            value = getattr(self, field.name)
            if field.name == 'seconds':
                valid = type(value) in (int, float) and 0 < value <= field.default
            else:
                valid = type(value) is int and int(field.name == 'block') <= value <= field.default
            if not valid:
                raise ValueError(field.name)


def check_time(deadline):
    if time.monotonic() >= deadline:
        raise Error('deadline')


@dataclass
class Container:
    kind: str
    count: int = 0
    previous: bytes | None = None
    needs_key: bool = True


class Tree:
    def __init__(self, limits):
        self.limits = limits
        self.stack = []
        self.root = None
        self.nodes = self.payload = 0

    @property
    def done(self):
        return self.root is not None and not self.stack

    def begin(self, kind, offset):
        parent = self.stack[-1] if self.stack else None
        if kind == 'end':
            if parent is None or (parent.kind == 'map' and not parent.needs_key):
                raise Error('unexpected_end', offset)
            return self.stack.pop().kind + '_end'
        key_expected = parent is not None and parent.kind == 'map' and parent.needs_key
        if key_expected != (kind == 'key'):
            raise Error('expected_key' if key_expected else 'unexpected_key', offset)
        if self.done:
            raise Error('extra_root', offset)
        if self.nodes >= self.limits.nodes:
            raise Error('node_limit', offset)
        if kind in ('map', 'array') and len(self.stack) >= self.limits.depth:
            raise Error('depth_limit', offset)
        if parent and (parent.kind == 'array' or kind == 'key'):
            if parent.count >= self.limits.items:
                raise Error('item_limit', offset)
            parent.count += 1
        self.nodes += 1
        if parent and parent.kind == 'map':
            parent.needs_key = not parent.needs_key
        if self.root is None:
            self.root = kind
        if kind in ('map', 'array'):
            self.stack.append(Container(kind))
            return kind + '_start'
        return kind

    def charge(self, kind, length, offset):
        cap = self.limits.key if kind == 'key' else self.limits.scalar
        if kind in ('key', 'text', 'bytes') and length > cap:
            raise Error('length_limit', offset)
        if length > self.limits.payload - self.payload:
            raise Error('payload_limit', offset)
        self.payload += length

    def key(self, data, offset):
        top = self.stack[-1]
        if top.previous is not None and data <= top.previous:
            raise Error('duplicate_key' if data == top.previous else 'key_order', offset)
        top.previous = data


class Decoder:
    """Incremental event session. Events are provisional until finish succeeds."""
    def __init__(self, receive=None, *, limits=Limits(), deadline=None):
        self.limits = limits
        self.active = False
        self.reset(receive, deadline=deadline)

    def reset(self, receive=None, *, deadline=None):
        if self.active:
            raise Error('reentrant')
        self.deadline = _deadline(self.limits, deadline)
        self.receive = receive
        self.state = 'header'
        self.tree = Tree(self.limits)
        self.digest = hashlib.sha256()
        self.offset = 0
        self.buffer = bytearray()
        self.remaining = self.number = self.width = 0
        self.kind = None
        self.utf8 = None
        self.expected_digest = None

    def _terminal(self, state):
        self.state = state
        self.tree = self.digest = self.receive = None
        self.buffer.clear()
        self.utf8 = self.expected_digest = None

    def _enter(self):
        if self.active:
            raise Error('reentrant')
        if self.state in ('failed', 'finished'):
            raise Error('terminal', self.offset)
        self.active = True

    def _emit(self, event):
        if self.receive is not None:
            try:
                check_time(self.deadline)
                self.receive(event)
            except Error as exc:
                if exc.offset is None:
                    raise Error(exc.category, self.offset - 1) from exc
                raise
            except Exception as exc:
                raise Error('receiver', self.offset - 1) from exc
            check_time(self.deadline)
        self.state = 'marker' if self.tree.done else 'tag'

    def _payload(self):
        raw = bytes(self.buffer)
        self.buffer.clear()
        if self.kind == 'bytes':
            value = raw
        else:
            value = raw.decode('utf-8')
            if self.kind == 'key':
                self.tree.key(raw, self.offset - 1)
        self._emit((self.kind, value))

    def feed(self, data):
        self._enter()
        try:
            self._feed(memoryview(data).cast('B'))
        except BaseException:
            self._terminal('failed')
            raise
        finally:
            self.active = False

    def _feed(self, data):
        check_time(self.deadline)
        cursor = 0
        while cursor < len(data):
            check_time(self.deadline)
            position = self.offset
            state = self.state
            if state == 'eof':
                raise Error('trailing', position)
            available = self.limits.frame - position
            if not available:
                raise Error('frame_limit', position)
            if state == 'payload':
                count = min(self.remaining, len(data) - cursor, available, self.limits.block)
                chunk = data[cursor:cursor + count]
                if self.utf8 is not None:
                    start = position - len(self.utf8.getstate()[0])
                    try:
                        self.utf8.decode(chunk, final=count == self.remaining)
                    except UnicodeDecodeError as exc:
                        index = _utf8_failure(exc.object, exc.start)
                        raise Error('utf8', start + index) from exc
                self.buffer.extend(chunk)
                self.digest.update(chunk)
                self.offset += count
                cursor += count
                self.remaining -= count
                if not self.remaining:
                    self._payload()
                continue
            byte = data[cursor]
            if state != 'digest':
                self.digest.update(data[cursor:cursor + 1])
            cursor += 1
            self.offset += 1
            if state == 'header':
                if byte != HEADER[position]:
                    raise Error(('magic', 'version', 'flags')[max(0, position - 3)], position)
                if self.offset == len(HEADER):
                    self.state = 'tag'
            elif state == 'tag':
                self._tag(byte, position)
            elif state == 'varint':
                self._varint(byte, position)
            elif state == 'marker':
                if byte != 254:
                    raise Error('marker', position)
                self.expected_digest = self.digest.digest()
                self.remaining = 32
                self.state = 'digest'
            elif state == 'digest':
                if byte != self.expected_digest[32 - self.remaining]:
                    raise Error('checksum', position)
                self.remaining -= 1
                if not self.remaining:
                    self.state = 'eof'

    def _tag(self, byte, position):
        kinds = ('null', 'bool', 'bool', 'int', 'bytes', 'text', 'array', 'map', 'end')
        if byte >= len(kinds):
            raise Error('tag', position)
        kind = kinds[byte]
        if kind == 'text' and self.tree.stack:
            top = self.tree.stack[-1]
            if top.kind == 'map' and top.needs_key:
                kind = 'key'
        name = self.tree.begin(kind, position)
        if byte in (3, 4, 5):
            self.kind = kind
            self.width = self.number = 0
            self.state = 'varint'
        elif byte in (1, 2):
            self._emit((name, byte == 2))
        else:
            self._emit((name,))

    def _varint(self, byte, position):
        self.width += 1
        if self.width == 10 and byte > 1:
            raise Error('varint_overflow', position)
        self.number |= (byte & 127) << (7 * (self.width - 1))
        if byte & 128:
            return
        if self.width > 1 and byte == 0:
            raise Error('varint_nonminimal', position)
        if self.kind == 'int':
            self.tree.charge('int', self.width, position)
            self._emit(('int', (self.number >> 1) ^ -(self.number & 1)))
        else:
            self.tree.charge(self.kind, self.number, position)
            if self.number > self.limits.frame - self.offset - 33:
                raise Error('frame_limit', position)
            self.remaining = self.number
            self.utf8 = None if self.kind == 'bytes' else codecs.getincrementaldecoder('utf-8')()
            self.state = 'payload'
            if not self.remaining:
                self._payload()

    def finish(self):
        self._enter()
        try:
            check_time(self.deadline)
            if self.state != 'eof':
                raise Error('truncated', self.offset)
            result = _summary(self.tree, self.expected_digest)
            self._terminal('finished')
            return result
        except BaseException:
            self._terminal('failed')
            raise
        finally:
            self.active = False


def _utf8_failure(raw, start):
    """Locate the invalid continuation or, for an incomplete scalar, its last byte."""
    lead = raw[start]
    if not 194 <= lead <= 244:
        return start
    width = 2 if lead < 224 else 3 if lead < 240 else 4
    for step in range(1, width):
        index = start + step
        if index == len(raw):
            return index - 1
        lower = {224: 160, 240: 144}.get(lead, 128) if step == 1 else 128
        upper = {237: 159, 244: 143}.get(lead, 191) if step == 1 else 191
        if not lower <= raw[index] <= upper:
            return index
    return start


def _deadline(limits, deadline):
    default = time.monotonic() + limits.seconds
    if deadline is None:
        return default
    if not math.isfinite(deadline):
        raise ValueError('deadline')
    return min(default, deadline)


def _summary(tree, digest):
    return {'root_type': tree.root, 'nodes': tree.nodes, 'sha256': digest.hex()}


def decode(chunks, receive=None, *, limits=Limits(), deadline=None):
    session = Decoder(receive, limits=limits, deadline=deadline)
    try:
        for chunk in chunks:
            session.feed(chunk)
        return session.finish()
    except BaseException:
        if session.state != 'failed':
            session._terminal('failed')
        raise


def decode_value(chunks, *, limits=Limits(), deadline=None):
    stack = []
    root = None

    def build(event):
        nonlocal root
        name = event[0]
        if name.endswith('_end'):
            stack.pop()
            return
        if name == 'key':
            stack[-1][1] = event[1]
            return
        if name == 'array_start':
            value = []
        elif name == 'map_start':
            value = {}
        else:
            value = event[1] if len(event) == 2 else None
        if stack:
            parent, key = stack[-1]
            if type(parent) is list:
                parent.append(value)
            else:
                parent[key] = value
                stack[-1][1] = None
        else:
            root = value
        if name.endswith('_start'):
            stack.append([value, None])

    try:
        decode(chunks, build, limits=limits, deadline=deadline)
    except BaseException:
        root = None
        stack.clear()
        raise
    return root


def _leb(number):
    result = bytearray()
    while number >= 128:
        result.append((number & 127) | 128)
        number >>= 7
    result.append(number)
    return bytes(result)


def write_all(write, data, deadline, block):
    view = memoryview(data).toreadonly()
    while view:
        check_time(deadline)
        piece = view[:block]
        count = write(piece)
        if type(count) is not int or not 0 < count <= len(piece):
            raise Error('write')
        view = view[count:]
    check_time(deadline)


def _text(value, cap):
    if len(value) > cap:
        raise Error('length_limit')
    try:
        raw = value.encode('utf-8')
    except UnicodeEncodeError as exc:
        raise Error('utf8') from exc
    if len(raw) > cap:
        raise Error('length_limit')
    return raw


_EVENT_TYPES = {'bool': bool, 'int': int, 'bytes': bytes, 'text': str, 'key': str}
_EVENT_TAGS = {'null': 0, 'int': 3, 'bytes': 4, 'text': 5, 'key': 5,
               'array_start': 6, 'map_start': 7, 'array_end': 8, 'map_end': 8}


class EventEncoder:
    """Incremental CVS1 frame writer fed one event at a time."""
    def __init__(self, write, *, limits=Limits(), deadline=None):
        self.limits = limits
        self.deadline = _deadline(limits, deadline)
        self.write = write
        self.tree = Tree(limits)
        self.digest = hashlib.sha256()
        self.offset = 0
        self.pending = bytearray()
        self.finished = False
        self._output(HEADER)

    def _output(self, data, hashed=True):
        if len(data) > self.limits.frame - self.offset:
            raise Error('frame_limit', self.offset)
        self.offset += len(data)
        view = memoryview(data)
        for cursor in range(0, len(view), self.limits.block):
            check_time(self.deadline)
            piece = view[cursor:cursor + self.limits.block]
            if hashed:
                self.digest.update(piece)
            space = self.limits.block - len(self.pending)
            self.pending.extend(piece[:space])
            if len(self.pending) == self.limits.block:
                write_all(self.write, self.pending, self.deadline, self.limits.block)
                self.pending.clear()
            self.pending.extend(piece[space:])

    def feed(self, event):
        check_time(self.deadline)
        if self.finished:
            raise Error('terminal')
        limits = self.limits
        tree = self.tree
        if type(event) not in (tuple, list) or not event or type(event[0]) is not str:
            raise Error('event')
        name = event[0]
        expected = _EVENT_TYPES.get(name)
        if expected is None:
            if name not in _EVENT_TAGS or len(event) != 1:
                raise Error('event')
        elif len(event) != 2 or type(event[1]) is not expected:
            raise Error('event')
        if name.endswith('_end'):
            if not tree.stack or tree.stack[-1].kind + '_end' != name:
                raise Error('unexpected_end')
            kind = 'end'
        else:
            kind = name.removesuffix('_start')
        tree.begin(kind, self.offset)
        payload = b''
        header = bytes([_EVENT_TAGS[name]]) if name != 'bool' else bytes([1 + event[1]])
        if name == 'int':
            number = event[1]
            if not -(1 << 63) <= number < 1 << 63:
                raise Error('int_range')
            raw = _leb((number << 1) ^ (number >> 63))
            tree.charge(name, len(raw), self.offset)
            header += raw
        elif name in ('text', 'key', 'bytes'):
            cap = limits.key if name == 'key' else limits.scalar
            payload = event[1] if name == 'bytes' else _text(event[1], cap)
            tree.charge(name, len(payload), self.offset)
            if name == 'key':
                tree.key(payload, self.offset)
            header += _leb(len(payload))
        if len(header) + len(payload) + 33 > limits.frame - self.offset:
            raise Error('frame_limit', self.offset)
        self._output(header)
        self._output(payload)

    def finish(self):
        if self.finished:
            raise Error('terminal')
        if not self.tree.done:
            raise Error('incomplete_events')
        self._output(b'\xfe')
        checksum = self.digest.digest()
        self._output(checksum, False)
        write_all(self.write, self.pending, self.deadline, self.limits.block)
        self.pending.clear()
        self.finished = True
        return _summary(self.tree, checksum)


def encode_events(events, write, *, limits=Limits(), deadline=None):
    encoder = EventEncoder(write, limits=limits, deadline=deadline)
    for event in events:
        encoder.feed(event)
    return encoder.finish()


def encode(value, write, *, limits=Limits(), deadline=None):
    deadline = _deadline(limits, deadline)
    ancestors = set()
    names = {bool: 'bool', int: 'int', bytes: 'bytes', str: 'text'}

    def visit(item):
        check_time(deadline)
        kind = type(item)
        if item is None:
            yield ('null',)
        elif kind in names:
            yield (names[kind], item)
        elif kind in (list, dict):
            if id(item) in ancestors:
                raise Error('cycle')
            if len(item) > limits.items:
                raise Error('item_limit')
            ancestors.add(id(item))
            if kind is list:
                yield ('array_start',)
                for child in item:
                    yield from visit(child)
                yield ('array_end',)
            else:
                yield ('map_start',)
                keys = []
                for key in item:
                    check_time(deadline)
                    if type(key) is not str:
                        raise Error('event')
                    _text(key, limits.key)
                    keys.append(key)
                keys.sort()  # Valid scalar order agrees with lexicographic UTF-8 order.
                for key in keys:
                    yield ('key', key)
                    yield from visit(item[key])
                yield ('map_end',)
            ancestors.remove(id(item))
        else:
            raise Error('event')

    return encode_events(visit(value), write, limits=limits, deadline=deadline)
