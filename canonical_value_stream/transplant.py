"""CVS1 transplant: replace one subtree of an original frame using a re-take.

Both inputs are validated all the way to real EOF with the streaming
:class:`~canonical_value_stream.Decoder`.  The selected subtrees are located
as byte spans inside their frames, so the product is assembled on disk by
splicing encoded byte ranges.  No whole value is ever materialized in memory.
"""
import hashlib
import json
import os

from . import HEADER, Error, Limits, _leb, check_time, decode


class SideError(Error):
    """An error attributable to one input side (``'original'``/``'retake'``)."""

    def __init__(self, category, side, offset=None):
        super().__init__(category, offset)
        self.side = side


def parse_path(raw):
    """Parse a JSON-array path.  Elements are strings or non-negative ints."""
    try:
        path = json.loads(raw)
    except (json.JSONDecodeError, TypeError) as exc:
        raise Error('path_syntax') from exc
    if type(path) is not list:
        raise Error('path_syntax')
    for element in path:
        if type(element) is str:
            continue
        # bool is a subclass of int and must not be accepted as an index.
        if type(element) is int and element >= 0:
            continue
        raise Error('path_syntax')
    return path


def _scalar_span(event):
    """Encoded span length of a scalar value event (tag byte included)."""
    name = event[0]
    if len(event) == 1:  # null
        return 1
    if name == 'bool':
        return 1
    if name == 'int':
        return 1 + len(_leb((event[1] << 1) ^ (event[1] >> 63)))
    if name == 'bytes':
        return 1 + len(_leb(len(event[1]))) + len(event[1])
    raw = event[1].encode('utf-8')  # text
    return 1 + len(_leb(len(raw))) + len(raw)


# Sentinel for a path whose JSON syntax failed: frame parsing still runs,
# the path error is arbitrated only after both frames validate.
_BAD_PATH = object()


class Tracker:
    """Consume decoder events, resolve a path, and measure the whole tree.

    Resolution model
    -----------------
    ``self.chain`` mirrors the container stack but only contains containers
    reached by following the path.  ``consumed`` is the number of path tokens
    already matched and only advances when the matching value begins.  A map
    flips ``key_matched`` on its key event; the following value event then
    consumes the token.  A null value ends resolution successfully even when
    tokens remain (it cannot be descended into).
    """

    def __init__(self, path, side):
        self.path = path
        self.side = side
        self.stack = []          # all open containers
        self.chain = []          # subset of the stack reached via the path
        self.consumed = 0
        self.nodes = 0
        self.payload = 0
        self.max_depth = 0       # deepest value depth (root scalar = 0)
        self.outside_max_depth = 0
        self.path_error = 'path_syntax' if path is _BAD_PATH else None
        self.selected = None     # {'start', 'end'} byte span
        self.sel_depth = None
        self.capture = None      # marker object while the capture subtree is open
        self.capture_depth = 0   # open container depth inside the capture
        self.capture_rel_max = 0
        self.capture_nodes = 0
        self.capture_payload = 0
        self.max_items = 0           # largest element/key count of any container
        self.outside_max_items = 0  # largest count of a container outside capture
        self.capture_max_items = 0  # largest count inside the selected subtree
        self.root_type = None
        # Byte cursor: absolute frame offset of the byte about to be
        # processed.  The tree begins right after the fixed 6-byte header.
        # At a value event it equals that value's tag offset; at an end
        # event it equals the end-tag (0x08) offset.
        self.cursor = len(HEADER)

    # -- accounting -------------------------------------------------------

    def _charge(self, event):
        name = event[0]
        if name == 'key':
            amount = len(event[1].encode('utf-8'))
        elif name == 'bytes':
            amount = len(event[1])
        elif name == 'text':
            amount = len(event[1].encode('utf-8'))
        elif name == 'int':
            amount = len(_leb((event[1] << 1) ^ (event[1] >> 63)))
        else:
            amount = 0
        self.nodes += 1
        self.payload += amount
        if self.capture is not None:
            self.capture_nodes += 1
            self.capture_payload += amount

    def _fail(self, category):
        if self.path_error is None:
            self.path_error = category

    def _note_depth(self, value_depth, open_depth):
        if value_depth > self.max_depth:
            self.max_depth = value_depth
        if self.capture is None and value_depth > self.outside_max_depth:
            self.outside_max_depth = value_depth
        if self.capture is not None:
            # Nesting relative to the selected value, which itself is zero.
            # sel_depth is the open-container depth at the selected value.
            relative = max(0, open_depth - self.sel_depth)
            if relative > self.capture_rel_max:
                self.capture_rel_max = relative

    def _token(self):
        if self.path is _BAD_PATH or self.consumed >= len(self.path):
            return None
        return self.path[self.consumed]

    # -- event callback ---------------------------------------------------

    def receive(self, event, offset):
        name = event[0]

        if name in ('array_end', 'map_end'):
            end_offset = self.cursor  # the 0x08 tag sits at this offset
            self.cursor += 1
            frame = self.stack.pop()
            # Per-container item count: array elements or map key/value pairs.
            count = frame['child_count'] if frame['kind'] == 'array' else frame['key_count']
            if count > self.max_items:
                self.max_items = count
            if self.capture is not None:
                if count > self.capture_max_items:
                    self.capture_max_items = count
            elif count > self.outside_max_items:
                self.outside_max_items = count
            if self.capture is not None:
                self.capture_depth -= 1
                if self.capture_depth == 0:
                    self.selected['end'] = end_offset + 1
                    self.capture = None
            if self.chain and self.chain[-1] is frame:
                if not frame['captured'] and not frame['matched_child']:
                    # Reached the container but no child matched the next
                    # token before it closed.
                    self._fail('path_missing')
                self.chain.pop()
                # Its parent array slot is now consumed.
                parent = self.chain[-1] if self.chain else None
                if parent is not None and parent['kind'] == 'array':
                    parent['slot_passed'] = True
            return

        if name == 'key':
            self.cursor += 1 + len(_leb(len(event[1].encode('utf-8')))) \
                + len(event[1].encode('utf-8'))
            self._charge(event)
            map_frame = self.stack[-1] if self.stack else None
            if map_frame is not None and map_frame['kind'] == 'map':
                map_frame['key_count'] += 1
            if self.chain and self.chain[-1] is self.stack[-1]:
                active = self.chain[-1]
                if not active['resolved'] and not active['key_matched'] \
                        and self.path is not _BAD_PATH:
                    token = self._token()
                    if type(token) is not str:
                        self._fail('path_not_container')
                    elif event[1] == token:
                        active['key_matched'] = True
            return

        # The cursor sits on this value's tag byte when the event fires.
        start = self.cursor
        span = _scalar_span(event)
        is_container = name in ('array_start', 'map_start')
        self.cursor += 1 if is_container else span
        if self.root_type is None:
            self.root_type = name.removesuffix('_start')
        open_depth = len(self.stack)
        # Value depth for limits: root scalar 0, root container 1.
        value_depth = open_depth + (1 if is_container else 0)

        parent = self.stack[-1] if self.stack else None
        active = self.chain[-1] if self.chain else None
        on_chain = False
        select_now = False

        # The zero-based slot this value occupies in its parent array.
        array_slot = parent['child_count'] if parent is not None and parent['kind'] == 'array' else None

        if parent is None:
            on_chain = True
            select_now = self.path is not _BAD_PATH and len(self.path) == 0
        elif active is parent and not active['resolved']:
            if parent['kind'] == 'map':
                on_chain = parent['key_matched']
            elif parent['slot_passed']:
                on_chain = False
            else:
                token = self._token()
                if type(token) is not int or type(token) is bool:
                    self._fail('path_not_container')
                else:
                    on_chain = array_slot == token
            if on_chain and self.path is not _BAD_PATH:
                select_now = self.consumed + 1 == len(self.path)

        if on_chain and parent is not None:
            self.consumed += 1
            parent['matched_child'] = True
            if self.path is not _BAD_PATH and self.consumed == len(self.path):
                select_now = True
            if not is_container and not select_now:
                if name == 'null':
                    # A null cannot be descended into: it ends resolution.
                    select_now = True
                else:
                    self._fail('path_not_container')
            if select_now:
                # The target value is found.  Its parent map stops resolving
                # any further keys; its parent array marks the slot passed.
                if parent['kind'] == 'map':
                    parent['resolved'] = True
                    parent['key_matched'] = False
                else:
                    parent['slot_passed'] = True
                # Ancestor maps on the chain also stop resolving keys.
                for ancestor in self.chain[:-1]:
                    if ancestor['kind'] == 'map':
                        ancestor['resolved'] = True
                        ancestor['key_matched'] = False
            elif parent['kind'] == 'array' and self.path is not _BAD_PATH:
                # Matched slot entered with more tokens remaining: a later
                # sibling cannot be the target.
                parent['slot_passed'] = True

        if parent is None and not select_now and not is_container:
            if self.path is not _BAD_PATH and self.path and name != 'null':
                self._fail('path_not_container')

        if select_now:
            self._begin_capture(start, open_depth, is_container)

        self._note_depth(value_depth, open_depth)
        self._charge(event)

        if is_container:
            kind = 'map' if name == 'map_start' else 'array'
            frame = {
                'kind': kind, 'key_matched': select_now, 'captured': select_now,
                'matched_child': select_now, 'resolved': select_now,
                'slot_passed': False, 'child_count': 0, 'key_count': 0,
            }
            self.stack.append(frame)
            if on_chain:
                self.chain.append(frame)
            if self.capture is not None and not select_now:
                # A nested container inside the open capture.
                self.capture_depth += 1

        # Every child value, container or scalar, occupies one array slot.
        if array_slot is not None:
            parent['child_count'] = array_slot + 1

        if not is_container and self.capture is not None and self.selected['end'] is None:
            # A scalar closes its own span only when it is the directly
            # selected value (capture_depth 0); scalars inside a captured
            # container leave the capture open until the container ends.
            if self.capture_depth == 0:
                self.selected['end'] = start + span
                self.capture = None

    def _begin_capture(self, start, value_depth, is_container):
        self.selected = {'start': start, 'end': None}
        self.sel_depth = value_depth
        self.capture = object()
        # A selected container opens one level and is balanced by its end
        # event.  A directly selected scalar has nothing to balance.
        self.capture_depth = 1 if is_container else 0
        self.capture_rel_max = 0

    def finish(self):
        # Container misses are reported when the active container closes;
        # the stack is empty here.  A non-empty path can only still be
        # unresolved if the root itself was a non-null scalar.
        if self.selected is None and self.path_error is None:
            self._fail('path_missing')
        return {
            'root_type': self.root_type,
            'root_is_container': self.root_type in ('array', 'map'),
            'nodes': self.nodes,
            'payload': self.payload,
            'max_depth': self.max_depth,
            'outside_max_depth': self.outside_max_depth,
            'max_items': self.max_items,
            'outside_max_items': self.outside_max_items,
            'capture_max_items': self.capture_max_items,
            'selected': self.selected,
            'sel_depth': self.sel_depth,
            'capture_nodes': self.capture_nodes,
            'capture_payload': self.capture_payload,
            'capture_rel_max': self.capture_rel_max,
            'path_error': self.path_error,
        }


# --------------------------------------------------------------------------
# Streaming driver
# --------------------------------------------------------------------------

def _drain(fd, block, deadline):
    """Consume an input to real EOF after its decoder already failed."""
    from .__main__ import ready
    while True:
        check_time(deadline)
        try:
            chunk = os.read(fd, block)
        except BlockingIOError:
            ready(fd, deadline)
            continue
        if not chunk:
            return


def _run_side(fd, side, path, limits, deadline, spool=None):
    """Validate one side fully to real EOF.

    Frame errors are raised as :class:`SideError` immediately.  Path errors
    are recorded on the returned result instead, so both frames can finish
    before arbitration (original side first).
    """
    from . import Decoder
    from .__main__ import blocks
    tracker = Tracker(path, side)
    session = Decoder(limits=limits, deadline=deadline)

    def receive(event):
        tracker.receive(event, None)

    # The constructor leaves receive unset; bind the callback via reset so
    # every event of this independent root reaches the tracker.
    session.reset(receive, deadline=deadline)

    try:
        for chunk in blocks(fd, limits.block, deadline):
            if spool is not None:
                spool(chunk)
            session.feed(chunk)
        summary = session.finish()
    except Error as exc:
        if exc.category == 'deadline':
            raise
        _drain(fd, limits.block, deadline)
        raise SideError(exc.category, side, exc.offset) from exc
    result = tracker.finish()
    result['summary'] = summary
    return result


# --------------------------------------------------------------------------
# Composition limits and on-disk splice
# --------------------------------------------------------------------------

def check_composition(orig, retake, limits):
    """Verify the spliced product against every cumulative CVS1 limit."""
    span_o = orig['selected']
    span_r = retake['selected']
    # Frame length: original frame with the old span swapped for the new one.
    frame_length = (orig['frame_length'] - (span_o['end'] - span_o['start'])
                    + (span_r['end'] - span_r['start']))
    if frame_length > limits.frame:
        raise Error('compose_frame_limit')
    nodes = orig['nodes'] - orig['capture_nodes'] + retake['capture_nodes']
    if nodes > limits.nodes:
        raise Error('compose_node_limit')
    payload = orig['payload'] - orig['capture_payload'] + retake['capture_payload']
    if payload > limits.payload:
        raise Error('compose_payload_limit')
    # Maximum value depth: deepest value outside the original capture, or the
    # deepest value inside the new capture at its transplanted position.
    # sel_depth is the open-container depth at the selected slot; a value at
    # relative nesting r sits at absolute value depth sel_depth + 1 + r when
    # the replacement is a container, or sel_depth when it is a scalar.
    if retake['root_is_container']:
        inside_max = orig['sel_depth'] + 1 + retake['capture_rel_max']
    else:
        inside_max = orig['sel_depth']
    depth_max = max(orig['outside_max_depth'], inside_max)
    if depth_max > limits.depth:
        raise Error('compose_depth_limit')
    # Items are charged per container: the product's widest container is
    # either one untouched in the original or one carried in by the retake.
    items_max = max(orig['outside_max_items'], retake['capture_max_items'])
    if items_max > limits.items:
        raise Error('compose_item_limit')
    return frame_length, nodes, payload, depth_max


def _pread(fd, position, size):
    data = bytearray()
    while len(data) < size:
        piece = os.pread(fd, size - len(data), position + len(data))
        if not piece:
            raise Error('io')
        data.extend(piece)
    return bytes(data)


def _pwrite(fd, data, position):
    view = memoryview(data)
    while view:
        count = os.pwrite(fd, view, position)
        if type(count) is not int or count <= 0:
            raise Error('write')
        position += count
        view = view[count:]
    return position


def assemble(spool_fd, retake_fd, orig, retake, frame_length, limits, deadline):
    """Splice the product inside the single staging file and verify it back.

    Layout of the product:
      original prefix | retake span | original suffix | marker | new digest
    """
    block = limits.block
    span_o, span_r = orig['selected'], retake['selected']
    old_span = span_o['end'] - span_o['start']
    new_span = span_r['end'] - span_r['start']
    delta = new_span - old_span
    digest_region = frame_length - 32  # everything hashed up to and including marker

    # Move the tail (suffix + marker, i.e. bytes from span_o['end'] to the
    # start of the old digest) to its new position.
    old_tail_start = span_o['end']
    old_tail_end = orig['frame_length'] - 32
    new_tail_start = span_o['start'] + new_span
    tail = old_tail_end - old_tail_start
    if delta > 0:
        # Grow: move back to front so existing bytes are never overwritten.
        cursor = tail
        while cursor > 0:
            size = min(block, cursor)
            cursor -= size
            piece = _pread(spool_fd, old_tail_start + cursor, size)
            _pwrite(spool_fd, piece, new_tail_start + cursor)
            check_time(deadline)
    elif delta < 0:
        # Shrink: move front to back.
        cursor = 0
        while cursor < tail:
            size = min(block, tail - cursor)
            piece = _pread(spool_fd, old_tail_start + cursor, size)
            _pwrite(spool_fd, piece, new_tail_start + cursor)
            cursor += size
            check_time(deadline)

    # Overwrite the old span region with the selected retake subtree.
    position = span_o['start']
    remaining = new_span
    while remaining:
        size = min(block, remaining)
        piece = _pread(retake_fd, span_r['start'] + (new_span - remaining), size)
        position = _pwrite(spool_fd, piece, position)
        remaining -= size
        check_time(deadline)

    # Hash the product body, then write the fresh digest in place.
    digest = hashlib.sha256()
    remaining = digest_region
    while remaining:
        size = min(block, remaining)
        piece = _pread(spool_fd, digest_region - remaining, size)
        digest.update(piece)
        remaining -= size
        check_time(deadline)
    _pwrite(spool_fd, digest.digest(), digest_region)
    os.ftruncate(spool_fd, frame_length)

    # Formal read-back verification through the real parser.
    from .__main__ import blocks
    os.lseek(spool_fd, 0, os.SEEK_SET)
    summary = decode(blocks(spool_fd, block, deadline), limits=limits, deadline=deadline)
    return summary, digest.hexdigest()


# --------------------------------------------------------------------------
# Top-level operation
# --------------------------------------------------------------------------

def execute(original_fd, retake_fd, original_path, retake_path,
            output, limits, deadline, input_stats, publish):
    """Run one transplant; ``publish`` is the CLI atomic-publish helper."""
    from . import write_all

    def generate(temp_fd):
        spool_size = 0

        def spool(chunk):
            nonlocal spool_size
            # The single unpublished staging file must never exceed the frame
            # limit for this operation; the decoder independently enforces
            # the same bound, this keeps the staging invariant explicit.
            if len(chunk) > limits.frame - spool_size:
                raise SideError('frame_limit', 'original', spool_size)
            write_all(lambda data: os.write(temp_fd, data), chunk, deadline, limits.block)
            spool_size += len(chunk)

        # Frame validation first: a frame error on either side dominates any
        # path or composition error.  The original side runs first, so an
        # original frame error is reported before any retake frame error.
        orig = _run_side(original_fd, 'original', original_path, limits, deadline, spool)
        retake = _run_side(retake_fd, 'retake', retake_path, limits, deadline)
        orig['frame_length'] = spool_size

        # Both frames are valid to real EOF: arbitrate path errors, original
        # side first.
        if orig['path_error'] is not None:
            raise SideError(orig['path_error'], 'original')
        if retake['path_error'] is not None:
            raise SideError(retake['path_error'], 'retake')

        # Composition limits last; their categories stay distinct from paths.
        frame_length, nodes, payload, depth_max = check_composition(orig, retake, limits)
        summary, digest_hex = assemble(temp_fd, retake_fd, orig, retake,
                                       frame_length, limits, deadline)
        # A whole-root replacement can change the root type; an inner splice
        # keeps the original root type.
        root_replaced = orig['selected']['start'] == len(HEADER)
        root_type = (retake['summary']['root_type'] if root_replaced
                     else orig['summary']['root_type'])
        expected = {
            'root_type': root_type,
            'nodes': nodes,
            'sha256': digest_hex,
        }
        if summary != expected:
            raise Error('staging_mismatch')
        return expected

    return publish(output, input_stats, generate, deadline)
