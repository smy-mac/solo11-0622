"""CBOR handoff subset exchanged with the offline review workstation.

Each CBOR file holds exactly one bare data item: null, false, true, an int64,
a definite-length byte string, a definite-length strict UTF-8 text string, a
definite-length array, or a definite-length map with text keys. Integers and
lengths use the shortest CBOR representation; string and container lengths are
definite; map lengths count key/value pairs. Map keys are strictly increasing
by raw UTF-8 bytes at every level, empty keys allowed, original Unicode
spelling preserved. Tags, floats, and other simple values are not part of the
handoff format. One input and one product are each at most ``Limits.frame``
(10 MiB) including framing bytes. Values and structures obey the same scalar,
key, payload, node, depth, and item budgets as CVS1; an int charges payload by
the LEB128 width of its CVS1 ZigZag encoding.

Decoder errors report the applicable zero-based input byte offset and are
invariant under chunking:

- ``type``: illegal major type, simple value, float, tag, break, reserved or
  indefinite additional information, or a non-text map key; offset of the
  initial byte.
- ``nonminimal``: integer or length not in shortest form; offset of the last
  argument byte.
- ``int_range``: integer outside int64; offset of the last argument byte.
- ``utf8``: first invalid UTF-8 byte in a text or key payload, or the last
  payload byte when the declared length ends inside a scalar.
- ``duplicate_key`` / ``key_order``: offset of the key's last byte, or of the
  length byte for an empty key.
- ``length_limit`` / ``payload_limit`` / ``item_limit`` / ``node_limit`` /
  ``frame_limit`` for declarations: offset where the offending declaration
  completes. Lengths and container counts already known to exceed a budget
  are rejected there, before any body byte arrives.
- ``depth_limit`` / ``node_limit`` for the item itself: offset of the initial
  byte.
- ``frame_limit`` at the stream cap: offset of the first byte that no longer
  fits.
- ``truncated``: input ended before the root item completed; offset is the
  number of bytes received. ``trailing``: first byte after the root item.
"""
from array import array
import codecs
import hashlib
import os

from . import Error, Limits, _deadline, _utf8_failure, check_time, write_all

_SHORTEST = {1: 24, 2: 256, 4: 65536, 8: 1 << 32}
_KINDS = ('int', 'int', 'bytes', 'text', 'array', 'map')
_COUNT_MASK = (1 << 63) - 1


class CborDecoder:
    """Incremental decoder for the handoff subset. Events mirror CVS1."""
    def __init__(self, receive=None, *, limits=Limits(), deadline=None):
        self.limits = limits
        self.active = False
        self.reset(receive, deadline=deadline)

    def reset(self, receive=None, *, deadline=None):
        if self.active:
            raise Error('reentrant')
        self.deadline = _deadline(self.limits, deadline)
        self.receive = receive
        self.state = 'item'
        self.stack = []
        self.root = None
        self.nodes = self.payload = 0
        self.offset = 0
        self.buffer = bytearray()
        self.remaining = self.arg_left = self.arg_value = self.arg_width = 0
        self.major = 0
        self.kind = None
        self.utf8 = None
        self.digest = hashlib.sha256()

    def _terminal(self, state):
        self.state = state
        self.stack = self.receive = None
        self.buffer.clear()
        self.utf8 = None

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
            if state == 'done':
                raise Error('trailing', position)
            if position >= self.limits.frame:
                raise Error('frame_limit', position)
            if state == 'payload':
                count = min(self.remaining, len(data) - cursor,
                            self.limits.frame - position, self.limits.block)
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
                    self._string(bytes(self.buffer))
                continue
            byte = data[cursor]
            self.digest.update(data[cursor:cursor + 1])
            cursor += 1
            self.offset += 1
            if state == 'arg':
                self.arg_value = (self.arg_value << 8) | byte
                self.arg_left -= 1
                if not self.arg_left:
                    self.state = 'item'
                    self._argument(self.arg_value, self.offset - 1)
            else:
                self._initial(byte, position)

    def _node(self, position, kind):
        if self.nodes >= self.limits.nodes:
            raise Error('node_limit', position)
        self.nodes += 1
        if self.root is None:
            self.root = kind

    def _initial(self, byte, position):
        major = byte >> 5
        info = byte & 31
        key_slot = bool(self.stack) and self.stack[-1][0] == 'map' and self.stack[-1][3]
        if major == 7:
            if info not in (20, 21, 22) or key_slot:
                raise Error('type', position)
            self._node(position, 'null' if info == 22 else 'bool')
            self._emit(('null',) if info == 22 else ('bool', info == 21))
            self._value_complete()
            return
        if major == 6 or info >= 28:
            raise Error('type', position)
        if key_slot and major != 3:
            raise Error('type', position)
        kind = _KINDS[major]
        if major == 3 and key_slot:
            kind = 'key'
        self._node(position, kind)
        if major in (4, 5) and len(self.stack) >= self.limits.depth:
            raise Error('depth_limit', position)
        self.major = major
        self.kind = kind
        if info < 24:
            self.arg_width = 0
            self._argument(info, position)
        else:
            self.arg_width = 1 << (info - 24)
            self.arg_left = self.arg_width
            self.arg_value = 0
            self.state = 'arg'

    def _argument(self, value, position):
        if self.arg_width and value < _SHORTEST[self.arg_width]:
            raise Error('nonminimal', position)
        major = self.major
        if major in (0, 1):
            number = value if major == 0 else -1 - value
            if not -(1 << 63) <= number < 1 << 63:
                raise Error('int_range', position)
            zigzag = (number << 1) ^ (number >> 63)
            width = max(1, (zigzag.bit_length() + 6) // 7)
            if width > self.limits.payload - self.payload:
                raise Error('payload_limit', position)
            self.payload += width
            self._emit(('int', number))
            self._value_complete()
        elif major in (2, 3):
            cap = self.limits.key if self.kind == 'key' else self.limits.scalar
            if value > cap:
                raise Error('length_limit', position)
            if value > self.limits.payload - self.payload:
                raise Error('payload_limit', position)
            self.payload += value
            if value > self.limits.frame - self.offset:
                raise Error('frame_limit', position)
            if not value:
                self._string(b'')
                return
            self.remaining = value
            self.utf8 = None if self.kind == 'bytes' else codecs.getincrementaldecoder('utf-8')()
            self.state = 'payload'
        else:
            if value > self.limits.items:
                raise Error('item_limit', position)
            minimum = value if major == 4 else 2 * value
            if minimum > self.limits.nodes - self.nodes:
                raise Error('node_limit', position)
            if minimum > self.limits.frame - self.offset:
                raise Error('frame_limit', position)
            kind = self.kind
            self._emit((kind + '_start',))
            if value:
                self.stack.append([kind, value, None, True])
                self.state = 'item'
            else:
                self._emit((kind + '_end',))
                self._value_complete()

    def _string(self, raw):
        self.buffer.clear()
        if self.kind == 'bytes':
            self._emit(('bytes', raw))
            self._value_complete()
        elif self.kind == 'key':
            top = self.stack[-1]
            if top[2] is not None and raw <= top[2]:
                raise Error('duplicate_key' if raw == top[2] else 'key_order', self.offset - 1)
            top[2] = raw
            top[3] = False
            self._emit(('key', raw.decode('utf-8')))
            self.state = 'item'
        else:
            self._emit(('text', raw.decode('utf-8')))
            self._value_complete()

    def _value_complete(self):
        while self.stack:
            top = self.stack[-1]
            if top[0] == 'array':
                top[1] -= 1
                if top[1]:
                    self.state = 'item'
                    return
                self.stack.pop()
                self._emit(('array_end',))
                continue
            top[3] = True
            top[1] -= 1
            if top[1]:
                self.state = 'item'
                return
            self.stack.pop()
            self._emit(('map_end',))
            continue
        self.state = 'done'

    def finish(self):
        self._enter()
        try:
            check_time(self.deadline)
            if self.state != 'done':
                raise Error('truncated', self.offset)
            result = {'root_type': self.root, 'nodes': self.nodes,
                      'sha256': self.digest.hexdigest()}
            self._terminal('finished')
            return result
        except BaseException:
            self._terminal('failed')
            raise
        finally:
            self.active = False


def cbor_decode(chunks, receive=None, *, limits=Limits(), deadline=None):
    session = CborDecoder(receive, limits=limits, deadline=deadline)
    try:
        for chunk in chunks:
            session.feed(chunk)
        return session.finish()
    except BaseException:
        if session.state != 'failed':
            session._terminal('failed')
        raise


def _head(major, value):
    base = major << 5
    if value < 24:
        return bytes([base | value])
    if value < 256:
        return bytes([base | 24, value])
    if value < 65536:
        return bytes([base | 25, value >> 8, value & 255])
    if value < 1 << 32:
        return bytes([base | 26]) + value.to_bytes(4, 'big')
    return bytes([base | 27]) + value.to_bytes(8, 'big')


class CborEncoder:
    """Event sink producing one handoff-subset item.

    Container counts are unknown when a container starts, so headers are
    written as 3-byte placeholders (recorded in ``positions``/``counts``) and
    shortened in place by :func:`compact` once the stream is complete.
    """
    def __init__(self, write, *, limits=Limits(), deadline=None):
        self.limits = limits
        self.deadline = _deadline(limits, deadline)
        self.write = write
        self.offset = 0
        self.pending = bytearray()
        self.stack = []
        self.positions = array('Q')
        self.counts = array('Q')
        self.root = False
        self.done = False

    def _output(self, data):
        if len(data) > self.limits.frame + 2 * self.limits.nodes - self.offset:
            raise Error('frame_limit')
        self.offset += len(data)
        view = memoryview(data)
        for cursor in range(0, len(view), self.limits.block):
            check_time(self.deadline)
            piece = view[cursor:cursor + self.limits.block]
            space = self.limits.block - len(self.pending)
            self.pending.extend(piece[:space])
            if len(self.pending) == self.limits.block:
                write_all(self.write, self.pending, self.deadline, self.limits.block)
                self.pending.clear()
            self.pending.extend(piece[space:])

    def _value(self):
        if self.stack:
            top = self.stack[-1]
            if top[0] == 'array':
                self.counts[top[1]] += 1
            else:
                if top[2]:
                    raise Error('event')
                top[2] = True
        elif self.root:
            raise Error('event')
        else:
            self.root = True

    def feed(self, event):
        check_time(self.deadline)
        if self.done:
            raise Error('event')
        if type(event) not in (tuple, list) or not event or type(event[0]) is not str:
            raise Error('event')
        name = event[0]
        if name in ('array_end', 'map_end'):
            if len(event) != 1 or not self.stack or self.stack[-1][0] + '_end' != name:
                raise Error('event')
            self.stack.pop()
        elif name == 'null':
            if len(event) != 1:
                raise Error('event')
            self._value()
            self._output(b'\xf6')
        elif name == 'bool':
            if len(event) != 2 or type(event[1]) is not bool:
                raise Error('event')
            self._value()
            self._output(b'\xf5' if event[1] else b'\xf4')
        elif name == 'int':
            if len(event) != 2 or type(event[1]) is not int:
                raise Error('event')
            number = event[1]
            if not -(1 << 63) <= number < 1 << 63:
                raise Error('int_range')
            self._value()
            self._output(_head(0, number) if number >= 0 else _head(1, -1 - number))
        elif name == 'bytes':
            if len(event) != 2 or type(event[1]) is not bytes:
                raise Error('event')
            data = event[1]
            if len(data) > self.limits.scalar:
                raise Error('length_limit')
            self._value()
            self._output(_head(2, len(data)))
            self._output(data)
        elif name in ('text', 'key'):
            if len(event) != 2 or type(event[1]) is not str:
                raise Error('event')
            try:
                raw = event[1].encode('utf-8')
            except UnicodeEncodeError as exc:
                raise Error('utf8') from exc
            if len(raw) > (self.limits.key if name == 'key' else self.limits.scalar):
                raise Error('length_limit')
            if name == 'key':
                if not self.stack or self.stack[-1][0] != 'map' or not self.stack[-1][2]:
                    raise Error('event')
                self.stack[-1][2] = False
                self.counts[self.stack[-1][1]] += 1
            else:
                self._value()
            self._output(_head(3, len(raw)))
            self._output(raw)
        elif name in ('array_start', 'map_start'):
            if len(event) != 1:
                raise Error('event')
            self._value()
            kind = name[:-6]
            self.positions.append(self.offset)
            self.counts.append(1 << 63 if kind == 'map' else 0)
            self.stack.append([kind, len(self.positions) - 1, True])
            self._output(b'\xb9\x00\x00' if kind == 'map' else b'\x99\x00\x00')
        else:
            raise Error('event')
        self.done = self.root and not self.stack

    def finish(self):
        check_time(self.deadline)
        if not self.done:
            raise Error('incomplete_events')
        write_all(self.write, self.pending, self.deadline, self.limits.block)
        self.pending.clear()
        savings = 0
        for entry in self.counts:
            count = entry & _COUNT_MASK
            savings += 2 if count < 24 else 1 if count < 256 else 0
        final = self.offset - savings
        if final > self.limits.frame:
            raise Error('frame_limit')
        return final


def _copy(fd, read_cursor, write_cursor, length, block, deadline):
    while length:
        check_time(deadline)
        chunk = os.pread(fd, min(block, length), read_cursor)
        if not chunk:
            raise Error('staging_mismatch')
        read_cursor += len(chunk)
        length -= len(chunk)
        view = memoryview(chunk)
        while view:
            check_time(deadline)
            written = os.pwrite(fd, view, write_cursor)
            if not written:
                raise Error('write')
            write_cursor += written
            view = view[written:]
    return read_cursor, write_cursor


def compact(fd, positions, counts, end, block, deadline):
    """Shorten placeholder container headers in place; return final length."""
    if not positions:
        return end
    read_cursor = write_cursor = 0
    for position, entry in zip(positions, counts):
        read_cursor, write_cursor = _copy(fd, read_cursor, write_cursor,
                                          position - read_cursor, block, deadline)
        header = _head(5 if entry >> 63 else 4, entry & _COUNT_MASK)
        view = memoryview(header)
        while view:
            check_time(deadline)
            written = os.pwrite(fd, view, write_cursor)
            if not written:
                raise Error('write')
            write_cursor += written
            view = view[written:]
        read_cursor = position + 3
    read_cursor, write_cursor = _copy(fd, read_cursor, write_cursor,
                                      end - read_cursor, block, deadline)
    os.ftruncate(fd, write_cursor)
    return write_cursor
