"""File and non-seekable input entry points for CVS1."""
import argparse
import binascii
from contextlib import contextmanager
import errno
import fcntl
import hashlib
import json
import os
import re
import select
import stat
import sys
import time

from . import Error, Limits, check_time, decode, encode_events, write_all

PREFIX = '.cvs1-'
SPACE = re.compile(r'[ \t]*')
INTEGER = re.compile(r'-?(?:0|[1-9][0-9]{0,18})')
INTEGER_BYTES = re.compile(rb'-?(?:0|[1-9][0-9]{0,18})')
NON_HEX = re.compile(r'[^0-9a-f]')
ESCAPED = re.compile(r'["\\\x00-\x1f]')

# Bounded working chunks for streaming canonical event I/O.  A single event
# line is still accumulated by `lines` (at most one line plus one read block),
# but the expanded JSON text is never materialized as one wide Python str and
# the canonical line is never built as one multi-MiB bytes object.
STRING_CHARS = 2048
HEX_BYTES = 4096
LINE_FLUSH = 16 << 10
_SIMPLE_ESCAPES = {
    ord('"'): b'"', ord('\\'): b'\\', ord('/'): b'/',
    ord('b'): b'\b', ord('f'): b'\f', ord('n'): b'\n',
    ord('r'): b'\r', ord('t'): b'\t',
}


def ready(fd, deadline):
    check_time(deadline)
    waiter = select.poll()
    waiter.register(fd, select.POLLIN)
    if not waiter.poll(max(1, int((deadline - time.monotonic()) * 1000 + 0.999))):
        raise Error('deadline')
    check_time(deadline)


def blocks(fd, size, deadline):
    while True:
        check_time(deadline)
        try:
            chunk = os.read(fd, size)
        except BlockingIOError:
            ready(fd, deadline)
            continue
        if not chunk:
            return
        yield chunk


def lines(chunks, limits):
    offset = total = 0
    buf = bytearray()
    for chunk in chunks:
        cursor = 0
        while cursor < len(chunk):
            lf = chunk.find(b'\n', cursor)
            end = len(chunk) if lf < 0 else lf + 1
            size = end - cursor
            allowance = min(limits.events - total, limits.line - len(buf))
            if size > allowance:
                error = 'events_limit' if limits.events - total == allowance else 'line_limit'
                raise Error(error, total + allowance)
            total += size
            buf.extend(chunk[cursor:end])
            cursor = end
            if lf >= 0:
                # buf ends with the LF; parse while the bytes are contiguous,
                # then release the line buffer before the consumer processes
                # the event so a multi-MiB line is not retained alongside the
                # parsed scalar.
                line_offset = offset
                event = parse_event_line(buf, offset, len(buf) - 1)
                buf.clear()
                offset = total
                yield event, line_offset
    if buf:
        raise Error('truncated_line', total)


def utf8_error_start(raw, end=None):
    """First invalid UTF-8 index, matching UnicodeDecodeError.start for a
    strict full-buffer decode.  Works on bytes/bytearray/memoryview without
    ever materializing the decoded text."""
    n = len(raw) if end is None else end
    i = 0
    while i < n:
        c = raw[i]
        if c < 0x80:
            i += 1
            continue
        if c < 0xC2 or c >= 0xF5:
            return i
        if c <= 0xDF:
            if i + 1 >= n or not 0x80 <= raw[i + 1] <= 0xBF:
                return i
            i += 2
            continue
        if c <= 0xEF:
            low = 0xA0 if c == 0xE0 else 0x80
            high = 0x9F if c == 0xED else 0xBF
            if i + 1 >= n or not low <= raw[i + 1] <= high:
                return i
            if i + 2 >= n or not 0x80 <= raw[i + 2] <= 0xBF:
                return i
            i += 3
            continue
        low = 0x90 if c == 0xF0 else 0x80
        high = 0x8F if c == 0xF4 else 0xBF
        if i + 1 >= n or not low <= raw[i + 1] <= high:
            return i
        if i + 2 >= n or not 0x80 <= raw[i + 2] <= 0xBF:
            return i
        if i + 3 >= n or not 0x80 <= raw[i + 3] <= 0xBF:
            return i
        i += 4
    return None


def _skip_horizontal_ws(raw, i, n):
    while i < n and raw[i] in (0x20, 0x09):  # space and tab only
        i += 1
    return i


def _hex_value(raw, i):
    """Value of the four hex digits at raw[i:i+4], or -1 if not hex."""
    value = 0
    for _ in range(4):
        digit = raw[i]
        if 0x30 <= digit <= 0x39:
            value = (value << 4) | (digit - 0x30)
        elif 0x41 <= digit <= 0x46:
            value = (value << 4) | (digit - 0x41 + 10)
        elif 0x61 <= digit <= 0x66:
            value = (value << 4) | (digit - 0x61 + 10)
        else:
            return -1
        i += 1
    return value


def _append_codepoint(out, code):
    """Append the UTF-8 encoding of code directly to a bytearray.  Lone
    surrogates use the surrogate-pass (CESU-8) form so the later decode with
    errors='surrogatepass' reproduces scanstring's returned str exactly."""
    if code < 0x80:
        out.append(code)
    elif code < 0x800:
        out.append(0xC0 | (code >> 6))
        out.append(0x80 | (code & 0x3F))
    elif code < 0x10000:
        out.append(0xE0 | (code >> 12))
        out.append(0x80 | ((code >> 6) & 0x3F))
        out.append(0x80 | (code & 0x3F))
    else:
        out.append(0xF0 | (code >> 18))
        out.append(0x80 | ((code >> 12) & 0x3F))
        out.append(0x80 | ((code >> 6) & 0x3F))
        out.append(0x80 | (code & 0x3F))


def _scan_json_string(raw, i, n):
    """Scan a JSON string whose opening quote is at raw[i].

    Returns (decoded str, index just after the closing quote).  Escape rules
    mirror json.decoder.scanstring(strict=True), including \\uXXXX and
    surrogate-pair combining; lone surrogates survive in the returned str and
    are rejected by the caller with the established utf8 diagnostic.
    """
    i += 1  # skip opening quote
    out = bytearray()
    while True:
        if i >= n:
            raise ValueError('unterminated string')
        c = raw[i]
        if c == 0x22:  # closing quote
            return out.decode('utf-8', 'surrogatepass'), i + 1
        if c < 0x20:  # literal control character is forbidden in strict mode
            raise ValueError('control character in string')
        if c == 0x5C:  # backslash escape
            i += 1
            if i >= n:
                raise ValueError('unterminated escape')
            esc = raw[i]
            simple = _SIMPLE_ESCAPES.get(esc)
            if simple is not None:
                out.extend(simple)
                i += 1
                continue
            if esc != 0x75:  # 'u'
                raise ValueError('invalid escape')
            if i + 5 > n:
                raise ValueError('invalid \\uXXXX escape')
            code = _hex_value(raw, i + 1)
            if code < 0:
                raise ValueError('invalid \\uXXXX escape')
            i += 5  # position just past the four hex digits
            if 0xD800 <= code <= 0xDBFF and i + 1 < n and raw[i] == 0x5C and raw[i + 1] == 0x75:
                if i + 6 > n:
                    raise ValueError('invalid \\uXXXX escape')
                low = _hex_value(raw, i + 2)
                if low < 0:
                    raise ValueError('invalid \\uXXXX escape')
                if 0xDC00 <= low <= 0xDFFF:
                    code = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00))
                    i += 6  # consume the low surrogate escape
            _append_codepoint(out, code)
            continue
        # Ordinary content: copy the whole run of direct UTF-8 bytes.  The
        # line-level validator already proved this run is strict UTF-8.
        j = i + 1
        while j < n:
            d = raw[j]
            if d == 0x22 or d == 0x5C or d < 0x20:
                break
            j += 1
        out.extend(raw[i:j])
        i = j


def parse_event_line(raw, offset, end=None):
    """Parse one event line (LF excluded via `end`) from UTF-8 bytes.

    Diagnostic categories and offsets match the previous whole-line
    decode + json.scanstring implementation.
    """
    n = len(raw) if end is None else end
    bad = utf8_error_start(raw, n)
    if bad is not None:
        raise Error('utf8', offset + bad)
    try:
        i = _skip_horizontal_ws(raw, 0, n)
        if i >= n or raw[i] != 0x5B:  # '['
            raise ValueError
        i = _skip_horizontal_ws(raw, i + 1, n)
        name, i = _scan_json_string(raw, i, n)
        event = [name]
        i = _skip_horizontal_ws(raw, i, n)
        if i < n and raw[i] == 0x2C:  # ','
            i = _skip_horizontal_ws(raw, i + 1, n)
            if i < n and raw[i] == 0x22:
                value, i = _scan_json_string(raw, i, n)
            elif raw[i:i + 4] == b'true':
                value, i = True, i + 4
            elif raw[i:i + 5] == b'false':
                value, i = False, i + 5
            else:
                token = INTEGER_BYTES.match(raw, i)
                if token is None:
                    raise ValueError
                value = int(token.group(0))
                i = token.end()
            event.append(value)
            i = _skip_horizontal_ws(raw, i, n)
        if i >= n or raw[i] != 0x5D or _skip_horizontal_ws(raw, i + 1, n) != n:  # ']'
            raise ValueError
    except ValueError as exc:
        raise Error('event_line', offset) from exc
    if event[0] == 'bytes' and len(event) == 2:
        value = event[1]
        if type(value) is not str or len(value) % 2 or NON_HEX.search(value):
            raise Error('event_line', offset)
    elif len(event) == 2 and type(event[1]) is str:
        if any(0xD800 <= ord(char) <= 0xDFFF for char in event[1]):
            raise Error('utf8', offset)
    return event


# Backwards-compatible name: the previous whole-line parser accepted the line
# content without its trailing LF; parse_event_line defaults `end` to len(raw).
parse_line = parse_event_line


def event_line_size(event):
    """Exact canonical line length including LF, without building the line."""
    name = event[0]
    size = len(name) + 5  # ["name"] plus LF
    if len(event) == 1:
        return size
    value = event[1]
    if name == 'bytes':
        return size + 3 + 2 * len(value)
    if name in ('key', 'text'):
        utf8_bytes = 0
        escape_extra = 0
        for ch in value:
            code = ord(ch)
            if code < 0x80:
                utf8_bytes += 1
            elif code < 0x800:
                utf8_bytes += 2
            elif code < 0x10000:
                utf8_bytes += 3
            else:
                utf8_bytes += 4
            if ch == '"' or ch == '\\' or ch in '\b\f\n\r\t':
                escape_extra += 1  # two replacement bytes instead of one
            elif code < 0x20:
                escape_extra += 5  # \u00xx: six bytes instead of one
        return size + 3 + utf8_bytes + escape_extra
    return size + 1 + len(json.dumps(value))


def event_line(event):
    if event[0] == 'bytes':
        event = ('bytes', event[1].hex())
    return (json.dumps(event, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')


class StreamEventLine:
    """Accumulate canonical event bytes in a bounded buffer.

    Every byte is hashed and counted exactly once as it is accepted; the buffer
    is flushed through the same block-chunked writer as every other output, so
    individual write requests stay within ``limits.block``.
    """

    def __init__(self, write, deadline, block, hasher):
        self.write = write
        self.deadline = deadline
        self.block = block
        self.hasher = hasher
        self.length = 0
        self.buf = bytearray()

    def write_bytes(self, data):
        self.hasher.update(data)
        self.length += len(data)
        self.buf.extend(data)
        if len(self.buf) >= LINE_FLUSH:
            self.flush()

    def flush(self):
        if not self.buf:
            return
        write_all(self.write, self.buf, self.deadline, self.block)
        self.buf.clear()

    def finish(self):
        self.flush()


def emit_event_line(event, sink):
    """Write one event in the fixed compact direct-UTF-8 canonical form without
    building the whole expanded line (or its wide JSON str) at once."""
    name = event[0]
    if len(event) == 1:
        sink.write_bytes(b'["' + name.encode('ascii') + b'"]\n')
        return
    if name == 'bool':
        sink.write_bytes(b'["bool",' + (b'true' if event[1] else b'false') + b']\n')
        return
    if name == 'int':
        sink.write_bytes(b'["int",' + str(event[1]).encode('ascii') + b']\n')
        return
    if name == 'bytes':
        raw = event[1]
        sink.write_bytes(b'["bytes","')
        for start in range(0, len(raw), HEX_BYTES):
            sink.write_bytes(binascii.hexlify(raw[start:start + HEX_BYTES]))
        sink.write_bytes(b'"]\n')
        return
    # text / key: chunk the scalar so each json.dumps temporary is bounded;
    # escaping is local to a character and chunk boundaries are code points.
    value = event[1]
    sink.write_bytes(b'["' + name.encode('ascii') + b'","')
    for start in range(0, len(value), STRING_CHARS):
        chunk = value[start:start + STRING_CHARS]
        rendered = json.dumps(chunk, ensure_ascii=False, separators=(',', ':'))
        encoded = rendered.encode('utf-8')
        sink.write_bytes(encoded[1:-1])  # strip the two surrounding quotes
    sink.write_bytes(b'"]\n')


def test_fault(name):
    """Test-only deterministic I/O fault hook (default off), mirroring the
    CVS1_TEST_BARRIER interruption harness."""
    if os.environ.get('CVS1_TEST_' + name) == '1':
        raise OSError(errno.EIO, 'injected ' + name.lower() + ' failure')


@contextmanager
def source(path):
    fd = os.dup(0) if path == '-' else os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        blocking = os.get_blocking(fd)
        os.set_blocking(fd, False)
        try:
            yield fd
        finally:
            os.set_blocking(fd, blocking)
    finally:
        os.close(fd)


def check_target(directory, name, input_stat):
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode):
        raise Error('output_type')
    if os.path.samestat(info, input_stat):
        raise Error('same_input')


def private(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)


def crash_barrier(deadline):
    if os.environ.get('CVS1_TEST_BARRIER') != '1':
        return
    notice = int(os.environ['CVS1_TEST_NOTICE_FD'])
    release = int(os.environ['CVS1_TEST_RELEASE_FD'])
    deadline = min(deadline, time.monotonic() + 10)
    os.set_blocking(notice, False)
    write_all(lambda data: os.write(notice, data), b'!', deadline, 1)
    ready(release, deadline)
    if os.read(release, 1) != b'!':
        raise Error('test_barrier')


def publish(path, input_stat, generate, deadline):
    parent, name = os.path.split(path)
    if not name or name.lower().startswith(PREFIX):
        raise Error('output_name')
    directory = os.open(parent or '.', os.O_RDONLY | os.O_DIRECTORY)
    stem = PREFIX + hashlib.sha256(os.fsencode(name)).hexdigest()
    lock_name, temp_name = PREFIX + 'publish.lock', stem + '.partial'
    try:
        lock = os.open(lock_name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                       0o600, dir_fd=directory)
        try:
            if not private(os.fstat(lock)):
                raise Error('lock_type')
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Error('busy') from exc
            check_target(directory, name, input_stat)
            try:
                info = os.stat(temp_name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not private(info):
                    raise Error('staging_type')
                os.unlink(temp_name, dir_fd=directory)
            temp = os.open(temp_name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW,
                           0o600, dir_fd=directory)
            replaced = False
            try:
                result = generate(temp)
                check_time(deadline)
                os.fsync(temp)
                crash_barrier(deadline)
                check_time(deadline)
                check_target(directory, name, input_stat)
                os.replace(temp_name, name, src_dir_fd=directory, dst_dir_fd=directory)
                replaced = True
                try:
                    os.fsync(directory)
                except OSError as exc:
                    raise Error('commit_uncertain') from exc
                return result
            finally:
                os.close(temp)
                if not replaced:
                    os.unlink(temp_name, dir_fd=directory)
        finally:
            os.close(lock)
    finally:
        os.close(directory)


def run(args, limits):
    deadline = time.monotonic() + limits.seconds
    with source(args.input) as fd:
        chunks = blocks(fd, limits.block, deadline)
        if args.action == 'verify':
            return decode(chunks, limits=limits, deadline=deadline)

        def generate(temp):
            def write(data):
                test_fault('WRITE_FAIL')
                return os.write(temp, data)

            if args.action == 'encode':
                offset = 0

                def events():
                    nonlocal offset
                    for event, offset in lines(chunks, limits):
                        if event[0] == 'bytes' and len(event) == 2:
                            if len(event[1]) // 2 > limits.scalar:
                                raise Error('length_limit', offset)
                            event[1] = bytes.fromhex(event[1])
                        yield event

                try:
                    result = encode_events(events(), write, limits=limits, deadline=deadline)
                except Error as exc:
                    if exc.category in {'utf8', 'line_limit', 'events_limit', 'truncated_line',
                                        'event_line'} and exc.offset is not None:
                        raise
                    raise Error(exc.category, offset) from exc
                os.lseek(temp, 0, os.SEEK_SET)
                test_fault('READBACK_FAIL')
                if decode(blocks(temp, limits.block, deadline), limits=limits, deadline=deadline) != result:
                    raise Error('staging_mismatch')
                return result

            generated = hashlib.sha256()
            sink = StreamEventLine(write, deadline, limits.block, generated)

            def receive(event):
                size = event_line_size(event)
                if size > limits.line:
                    raise Error('line_limit')
                if size > limits.events - sink.length:
                    raise Error('events_limit')
                emit_event_line(event, sink)

            result = decode(chunks, receive, limits=limits, deadline=deadline)
            sink.finish()
            length = sink.length
            os.lseek(temp, 0, os.SEEK_SET)
            test_fault('READBACK_FAIL')
            reread = hashlib.sha256()
            count = 0
            for chunk in blocks(temp, limits.block, deadline):
                count += len(chunk)
                if count > length:
                    raise Error('staging_mismatch')
                reread.update(chunk)
            if count != length or reread.digest() != generated.digest():
                raise Error('staging_mismatch')
            return result

        return publish(args.output, os.fstat(fd), generate, deadline)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='action', required=True)
    for action in ('encode', 'decode', 'verify'):
        command = commands.add_parser(action)
        command.add_argument('input')
        if action != 'verify':
            command.add_argument('--output', required=True)
        for name in Limits.__dataclass_fields__:
            command.add_argument('--max-' + name, type=float if name == 'seconds' else int)
    args = parser.parse_args()
    overrides = {key[4:]: value for key, value in vars(args).items()
                 if key.startswith('max_') and value is not None}
    try:
        limits = Limits(**overrides)
    except ValueError:
        print('{"error":"limits"}', file=sys.stderr)
        return 1
    try:
        print(json.dumps(run(args, limits), separators=(',', ':')))
    except (Error, OSError) as exc:
        error = {'error': exc.category} if isinstance(exc, Error) else {'error': 'io', 'errno': exc.errno}
        if isinstance(exc, Error) and exc.offset is not None:
            error['offset'] = exc.offset
        print(json.dumps(error, separators=(',', ':')), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
