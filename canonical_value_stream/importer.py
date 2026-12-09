"""Order-tolerant CVS1 import engine.

The CVS1 v1 wire contract, the single-root boundary and every limit from
:class:`~canonical_value_stream.Limits` are enforced by the ordinary
:class:`~canonical_value_stream.Decoder`; the only relaxation is
``unordered=True`` mode, where the distinct keys of a map may arrive in any
order (same-level duplicate keys are still rejected at the second key's
completion).

Canonicalization is a streaming byte rewrite.  Each open map spools its
arrival-ordered entry records into a private, immediately unlinked temporary
file.  When the map closes its descriptors are sorted by the raw UTF-8 key
bytes and the entry records are copied in canonical order into the parent
writer.  Array contents stream through in arrival order.  At any instant the
sum of logical lengths of live private files plus the unpublished target
stays close to one extra copy of the largest map body; Python objects stay
bounded by the 64 KiB working block plus at most one scalar (the existing
decoder materializes one payload of at most ``scalar`` bytes).
"""
import hashlib
import os

from . import Decoder, Error, HEADER, Limits, check_time, _deadline, _leb

__all__ = ['ImportMetrics', 'import_canonical']

O_CLOEXEC = getattr(os, 'O_CLOEXEC', 0)


class ImportMetrics:
    """Counters and high-water marks for one import process."""

    def __init__(self, trace=False):
        self.trace_enabled = bool(trace)
        self.tracemalloc_peak = None
        self.stage_live = 0
        self.staging_peak = 0
        self.read_request_max = 0
        self.read_transfer_max = 0
        self.write_request_max = 0
        self.input_bytes = 0
        self.output_bytes = 0

    def start_trace(self):
        if self.trace_enabled:
            import tracemalloc
            tracemalloc.start(1)

    def snapshot_trace(self):
        if self.trace_enabled:
            import tracemalloc
            try:
                _current, peak = tracemalloc.get_traced_memory()
                self.tracemalloc_peak = peak
            finally:
                tracemalloc.stop()

    def stage_add(self, count):
        self.stage_live += count
        if self.stage_live > self.staging_peak:
            self.staging_peak = self.stage_live

    def stage_remove(self, count):
        self.stage_live -= count

    def note_read(self, request_size, transfer_size=None):
        if request_size > self.read_request_max:
            self.read_request_max = request_size
        if transfer_size is not None and transfer_size > self.read_transfer_max:
            self.read_transfer_max = transfer_size

    def note_write(self, size):
        if size > self.write_request_max:
            self.write_request_max = size

    def report(self):
        return {
            'tracemalloc_peak': self.tracemalloc_peak,
            'staging_peak': self.staging_peak,
            'read_request_max': self.read_request_max,
            'read_transfer_max': self.read_transfer_max,
            'write_request_max': self.write_request_max,
            'input_bytes': self.input_bytes,
            'output_bytes': self.output_bytes,
        }


def fd_write(fd, data, block, metrics=None, hasher=None):
    """Write all of ``data`` in requests of at most ``block`` bytes.

    Short writes continue; a non-positive or oversized count is a write
    failure.  Bytes actually accepted are fed to ``hasher`` and to the
    staging gauge.
    """
    view = memoryview(data)
    written = 0
    while view:
        piece = view[:block]
        if metrics is not None:
            metrics.note_write(len(piece))
        count = os.write(fd, piece)
        if type(count) is not int or not 0 < count <= len(piece):
            raise Error('write')
        if hasher is not None:
            hasher.update(piece[:count])
        if metrics is not None:
            metrics.stage_add(count)
        written += count
        view = view[count:]
    return written


class FdWriter:
    """A chunked writer to the final staging file, optionally hashed."""

    __slots__ = ('fd', 'block', 'metrics', 'hasher', 'written')

    def __init__(self, fd, limits, metrics=None, hasher=None):
        self.fd = fd
        self.block = limits.block
        self.metrics = metrics
        self.hasher = hasher
        self.written = 0

    def write(self, data):
        self.written += fd_write(self.fd, data, self.block, self.metrics, self.hasher)


class MapSpool:
    """Private entry-record spool for one map.

    The file is created with ``O_EXCL`` in the output directory and unlinked
    immediately, so a killed or failed import leaves no directory entry and
    reruns never collide.  Its inode stays alive until :meth:`close`.
    """

    __slots__ = ('fd', 'name', 'size', 'block', 'metrics', 'closed')

    def __init__(self, directory_fd, sequence, limits, metrics):
        self.name = f'.cvs1-import-{os.getpid()}-{sequence}.spool'
        self.fd = os.open(self.name, os.O_CREAT | os.O_EXCL | os.O_RDWR
                          | os.O_NOFOLLOW | O_CLOEXEC, 0o600, dir_fd=directory_fd)
        # Unlink while open: the logical length still counts as private
        # staging and the kernel releases the space on close/process death.
        os.unlink(self.name, dir_fd=directory_fd)
        self.size = 0
        self.block = limits.block
        self.metrics = metrics
        self.closed = False

    def write(self, data):
        count = fd_write(self.fd, data, self.block, self.metrics)
        self.size += count
        return count

    def copy_to(self, offset, length, destination):
        """Copy ``length`` bytes from ``offset`` to ``destination`` in blocks."""
        os.lseek(self.fd, offset, os.SEEK_SET)
        remaining = length
        while remaining:
            chunk = os.read(self.fd, min(self.block, remaining))
            if not chunk:
                raise Error('staging_mismatch')
            if self.metrics is not None:
                self.metrics.note_read(len(chunk))
            destination.write(chunk)
            remaining -= len(chunk)

    def close(self):
        if self.closed:
            return
        self.closed = True
        os.close(self.fd)
        if self.metrics is not None:
            self.metrics.stage_remove(self.size)


class ArrayFrame:
    __slots__ = ('writer',)

    def __init__(self, writer):
        self.writer = writer


class MapFrame:
    __slots__ = ('spool', 'parent', 'entries', 'pending')

    def __init__(self, spool, parent):
        self.spool = spool
        self.parent = parent
        # Each descriptor is [raw key bytes, record start offset, record len].
        self.entries = []
        self.pending = None

    def finish_length(self):
        if self.pending is not None:
            key, offset, _length = self.pending
            self.pending[2] = self.spool.size - offset

    def finalize(self, canonicalizer):
        self.finish_length()
        ordered = sorted(self.entries, key=lambda descriptor: descriptor[0])
        self.parent.write(b'\x07')
        for _key, offset, length in ordered:
            self.spool.copy_to(offset, length, self.parent)
        self.parent.write(b'\x08')
        self.spool.close()


class Canonicalizer:
    """Decoder receive callback that rewrites events into canonical CVS1."""

    def __init__(self, directory_fd, limits, deadline, metrics, root_writer):
        self.directory_fd = directory_fd
        self.limits = limits
        self.deadline = deadline
        self.metrics = metrics
        self.root = root_writer
        self.stack = []
        self.sequence = 0

    def current_writer(self):
        if not self.stack:
            return self.root
        top = self.stack[-1]
        if isinstance(top, ArrayFrame):
            return top.writer
        return top.spool

    def new_spool(self):
        self.sequence += 1
        return MapSpool(self.directory_fd, self.sequence, self.limits, self.metrics)

    def cleanup(self):
        while self.stack:
            frame = self.stack.pop()
            if isinstance(frame, MapFrame):
                frame.spool.close()

    def on_event(self, event):
        check_time(self.deadline)
        name = event[0]
        if name == 'map_start':
            parent = self.current_writer()
            self.stack.append(MapFrame(self.new_spool(), parent))
            return
        if name == 'map_end':
            frame = self.stack.pop()
            frame.finalize(self)
            return
        if name == 'array_start':
            writer = self.current_writer()
            writer.write(b'\x06')
            self.stack.append(ArrayFrame(writer))
            return
        if name == 'array_end':
            self.stack.pop().writer.write(b'\x08')
            return
        if name == 'key':
            frame = self.stack[-1]
            if not isinstance(frame, MapFrame):
                raise Error('expected_key')
            key_raw = event[1].encode('utf-8')
            frame.finish_length()
            offset = frame.spool.size
            descriptor = [key_raw, offset, 0]
            frame.entries.append(descriptor)
            frame.pending = descriptor
            frame.spool.write(b'\x05' + _leb(len(key_raw)) + key_raw)
            return
        writer = self.current_writer()
        if name == 'null':
            writer.write(b'\x00')
        elif name == 'bool':
            writer.write(bytes([1 + bool(event[1])]))
        elif name == 'int':
            number = event[1]
            raw = _leb((number << 1) ^ (number >> 63))
            writer.write(b'\x03' + raw)
        elif name == 'bytes':
            payload = event[1]
            writer.write(b'\x04' + _leb(len(payload)))
            writer.write(payload)
        elif name == 'text':
            payload = event[1].encode('utf-8')
            writer.write(b'\x05' + _leb(len(payload)))
            writer.write(payload)
        else:
            raise Error('event')


def _readback_strict(out_fd, limits, deadline, metrics):
    """Consume the staging frame with the strict parser and return summary."""
    session = Decoder(None, limits=limits, deadline=deadline, unordered=False)
    while True:
        check_time(deadline)
        chunk = os.read(out_fd, limits.block)
        if metrics is not None:
            metrics.note_read(limits.block, len(chunk))
        if not chunk:
            break
        session.feed(chunk)
    return session.finish()


def import_canonical(chunks, out_fd, *, directory='.', limits=None, deadline=None,
                     metrics=None):
    """Validate an order-relaxed CVS1 record from ``chunks`` and write the
    byte-canonical CVS1 frame to ``out_fd``.

    The caller owns ``out_fd`` (the publish staging file) and the source
    chunks.  Returns the canonical frame summary
    ``{'root_type', 'nodes', 'sha256'}``.  On failure an :class:`Error` is
    raised; ``out_fd`` contents are the caller's responsibility to discard.
    """
    if limits is None:
        limits = Limits()
    if metrics is None:
        metrics = ImportMetrics()
    metrics.start_trace()
    canonicalizer = None
    directory_fd = None
    try:
        deadline = _deadline(limits, deadline)
        directory_fd = os.open(directory or '.', os.O_RDONLY | os.O_DIRECTORY | O_CLOEXEC)
        output_hasher = hashlib.sha256()
        root_writer = FdWriter(out_fd, limits, metrics, output_hasher)
        root_writer.write(HEADER)
        canonicalizer = Canonicalizer(directory_fd, limits, deadline, metrics, root_writer)
        session = Decoder(canonicalizer.on_event, limits=limits, deadline=deadline,
                          unordered=True)
        input_bytes = 0
        for chunk in chunks:
            input_bytes += len(chunk)
            metrics.input_bytes = input_bytes
            session.feed(chunk)
        parsed = session.finish()
        root_writer.write(b'\xfe')
        digest = output_hasher.digest()
        # The trailing digest is not part of the hashed body.
        fd_write(out_fd, digest, limits.block, metrics)
        metrics.output_bytes = root_writer.written + len(digest)

        os.lseek(out_fd, 0, os.SEEK_SET)
        check = _readback_strict(out_fd, limits, deadline, metrics)
        if (check['sha256'] != digest.hex()
                or check['nodes'] != parsed['nodes']
                or check['root_type'] != parsed['root_type']):
            raise Error('staging_mismatch')
        return {'root_type': parsed['root_type'], 'nodes': parsed['nodes'],
                'sha256': digest.hex()}
    finally:
        if canonicalizer is not None:
            canonicalizer.cleanup()
        if directory_fd is not None:
            os.close(directory_fd)
        metrics.snapshot_trace()
