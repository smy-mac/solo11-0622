"""File and non-seekable input entry points for CVS1."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import re
import select
import stat
import sys
import time

from . import Error, EventEncoder, Limits, check_time, decode, encode_events, write_all
from .cbor import CborEncoder, cbor_decode, compact

PREFIX = '.cvs1-'
SPACE = re.compile(r'[ \t]*')
INTEGER = re.compile(r'-?(?:0|[1-9][0-9]{0,18})')
NON_HEX = re.compile(r'[^0-9a-f]')
ESCAPED = re.compile(r'["\\\x00-\x1f]')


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
                yield parse_line(buf[:-1], offset), offset
                buf.clear()
                offset = total
    if buf:
        raise Error('truncated_line', total)


def parse_line(raw, offset):
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise Error('utf8', offset + exc.start) from exc

    def skip(index):
        return SPACE.match(text, index).end()

    def string(index):
        if text[index:index + 1] != '"':
            raise ValueError
        return json.decoder.scanstring(text, index + 1, True)

    try:
        index = skip(0)
        if text[index:index + 1] != '[':
            raise ValueError
        name, index = string(skip(index + 1))
        event = [name]
        index = skip(index)
        if text[index:index + 1] == ',':
            index = skip(index + 1)
            if text[index:index + 1] == '"':
                value, index = string(index)
            elif text.startswith('true', index):
                value, index = True, index + 4
            elif text.startswith('false', index):
                value, index = False, index + 5
            else:
                token = INTEGER.match(text, index)
                if token is None:
                    raise ValueError
                value, index = int(token[0]), token.end()
            event.append(value)
            index = skip(index)
        if text[index:index + 1] != ']' or skip(index + 1) != len(text):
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


def event_line_size(event):
    name = event[0]
    size = len(name) + 5  # ["name"] plus LF
    if len(event) == 1:
        return size
    value = event[1]
    if name == 'bytes':
        return size + 3 + 2 * len(value)
    if name in ('key', 'text'):
        escapes = sum(1 if match[0] in '\b\f\n\r\t"\\' else 5
                      for match in ESCAPED.finditer(value))
        return size + 3 + len(value.encode('utf-8')) + escapes
    return size + 1 + len(json.dumps(value))


def event_line(event):
    if event[0] == 'bytes':
        event = ('bytes', event[1].hex())
    return (json.dumps(event, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')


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
    staging = [0]
    with source(args.input) as fd:
        chunks = blocks(fd, limits.block, deadline)
        if args.action == 'verify':
            return decode(chunks, limits=limits, deadline=deadline)

        def generate(temp):
            def write(data):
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
                if decode(blocks(temp, limits.block, deadline), limits=limits, deadline=deadline) != result:
                    raise Error('staging_mismatch')
                return result

            if args.action == 'export':
                encoder = CborEncoder(write, limits=limits, deadline=deadline)
                result = decode(chunks, encoder.feed, limits=limits, deadline=deadline)
                final = encoder.finish()
                staging[0] = encoder.offset
                if compact(temp, encoder.positions, encoder.counts, encoder.offset,
                           limits.block, deadline) != final:
                    raise Error('staging_mismatch')
                os.lseek(temp, 0, os.SEEK_SET)
                probe = EventEncoder(lambda data: len(data), limits=limits, deadline=deadline)
                cbor_decode(blocks(temp, limits.block, deadline), probe.feed,
                            limits=limits, deadline=deadline)
                if probe.finish() != result:
                    raise Error('staging_mismatch')
                return result

            if args.action == 'import':
                encoder = EventEncoder(write, limits=limits, deadline=deadline)

                def receive(event):
                    try:
                        encoder.feed(event)
                    except Error as exc:
                        raise Error(exc.category) from exc

                cbor_decode(chunks, receive, limits=limits, deadline=deadline)
                try:
                    result = encoder.finish()
                except Error as exc:
                    raise Error(exc.category) from exc
                os.lseek(temp, 0, os.SEEK_SET)
                if decode(blocks(temp, limits.block, deadline), limits=limits, deadline=deadline) != result:
                    raise Error('staging_mismatch')
                return result

            generated = hashlib.sha256()
            length = 0

            def receive(event):
                nonlocal length
                size = event_line_size(event)
                if size > limits.line:
                    raise Error('line_limit')
                if size > limits.events - length:
                    raise Error('events_limit')
                line = event_line(event)
                length += len(line)
                generated.update(line)
                write_all(write, line, deadline, limits.block)

            result = decode(chunks, receive, limits=limits, deadline=deadline)
            os.lseek(temp, 0, os.SEEK_SET)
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

        def measured(temp):
            try:
                return generate(temp)
            finally:
                staging[0] = max(staging[0], os.fstat(temp).st_size)

        result = publish(args.output, os.fstat(fd), measured, deadline)
        if os.environ.get('CVS1_MEASURE') == '1':
            result = dict(result)
            result['staging_peak'] = staging[0]
        return result


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='action', required=True)
    for action in ('encode', 'decode', 'verify', 'export', 'import'):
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
    measure = os.environ.get('CVS1_MEASURE') == '1'
    if measure:
        import tracemalloc
        tracemalloc.start()
    try:
        result = run(args, limits)
        if measure:
            result = dict(result)
            result['alloc_peak'] = tracemalloc.get_traced_memory()[1]
        print(json.dumps(result, separators=(',', ':')))
    except (Error, OSError) as exc:
        error = {'error': exc.category} if isinstance(exc, Error) else {'error': 'io', 'errno': exc.errno}
        if isinstance(exc, Error) and exc.offset is not None:
            error['offset'] = exc.offset
        if measure:
            error['alloc_peak'] = tracemalloc.get_traced_memory()[1]
        print(json.dumps(error, separators=(',', ':')), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
