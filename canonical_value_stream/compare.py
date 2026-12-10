"""Streaming, chunk-boundary-independent comparison of two CVS1 v1 frames.

The entry point :func:`compare` consumes two independent, possibly one-shot
iterables of byte blocks (a raw ``bytes``/``bytearray``/``memoryview`` is also
accepted).  Each side is parsed exactly once with the same grammar, budget and
error-priority rules as :class:`canonical_value_stream.Decoder`; the two
streams are walked in the canonical value order (arrays by zero-based index,
maps by raw UTF-8 key bytes with depth-first comparison of common members).

A result is only ever ``equal`` or ``different`` after *both* inputs have been
fully validated through the SHA-256 summary and real EOF.  Any per-side format
or budget error vetoes the comparison and is reported with the role, the same
category/offset a standalone ``verify`` would produce, and sides are reported
left-first.

The parser is pull/event driven and never materializes a whole frame or a whole
value tree: only the current scalar payload (bounded by the per-side
``Limits.scalar``/``Limits.key``) and small parser state are held.
"""
from dataclasses import dataclass, field
import hashlib
from typing import Any, Iterator

from . import Error, HEADER, Limits, Tree, _deadline, _utf8_failure, check_time

__all__ = (
    'KeyPath', 'IndexPath', 'Observation', 'Difference', 'SideIssue',
    'CompareResult', 'compare', 'result_to_jsonable',
)

TAG_KINDS = ('null', 'bool', 'bool', 'int', 'bytes', 'text', 'array', 'map', 'end')
ROLES = ('left', 'right')


@dataclass(frozen=True)
class KeyPath:
    """A map-key step.  ``key`` is the decoded text (original spelling, no
    normalization); ``raw`` is the key's original UTF-8 bytes used for order."""
    key: str
    raw: bytes


@dataclass(frozen=True)
class IndexPath:
    """A zero-based array-index step."""
    index: int


PathStep = KeyPath | IndexPath


@dataclass(frozen=True)
class Observation:
    """What one side has at the divergence point.

    ``exists`` is False for a member/element missing on that side; then
    ``kind`` is ``'missing'`` and ``span`` is None.  Otherwise ``kind`` is the
    preserved CVS1 type and ``span`` is the zero-based half-open interval
    ``[start, end)`` of the complete encoded value in that side's original
    frame (containers include their closing ``08``; a map member's span starts
    at the value tag, never at the key).  ``value`` is carried only for the
    tiny null/bool/int scalars.
    """
    role: str
    exists: bool
    kind: str | None
    start: int | None = None
    end: int | None = None
    value: Any = None

    @property
    def span(self) -> tuple[int, int] | None:
        if self.start is None or self.end is None:
            return None
        return (self.start, self.end)


@dataclass(frozen=True)
class Difference:
    """The first value-tree difference in canonical traversal order."""
    path: tuple[str | int, ...]
    steps: tuple[PathStep, ...]
    divergence: str  # 'value' | 'type' | 'member'
    left: Observation
    right: Observation


@dataclass(frozen=True)
class SideIssue:
    """The first error of one input, exactly as standalone verification reports."""
    role: str
    category: str
    offset: int | None


@dataclass(frozen=True)
class CompareResult:
    """Outcome of comparing two inputs.

    ``status`` is ``'equal'``, ``'different'`` or ``'invalid'``.  When
    ``issues`` is non-empty the comparison is vetoed and ``difference`` is
    always None; issues are ordered left then right.
    """
    status: str
    difference: Difference | None = None
    issues: tuple[SideIssue, ...] = ()
    summaries: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def equal(self) -> bool:
        return self.status == 'equal'

    @property
    def different(self) -> bool:
        return self.status == 'different'

    @property
    def invalid(self) -> bool:
        return self.status == 'invalid'

    def issue_for(self, role: str) -> SideIssue | None:
        for issue in self.issues:
            if issue.role == role:
                return issue
        return None


def _as_chunk_iter(source: Any) -> Iterator[bytes]:
    if isinstance(source, (bytes, bytearray, memoryview)):
        return iter((bytes(source),))
    return iter(source)


class FrameEvents:
    """Pull parser for one CVS1 frame yielding comparison events.

    Event shapes (all offsets are absolute zero-based frame positions and all
    spans are half-open):

    * ``('v', kind, start, end, value)`` -- complete scalar value;
      ``kind`` in null/bool/int/bytes/text; ``value`` is None/bool/int/raw
      bytes/decoded text.
    * ``('cs', kind, start)`` -- container start tag.
    * ``('ce', kind, start, end)`` -- matching container end (``end`` is just
      past the closing ``08``).
    * ``('key', raw, text, start, end)`` -- map key (followed by its value).

    Driving the generator to exhaustion runs the marker, SHA-256 and EOF
    checks; any protocol/budget violation raises :class:`Error` with the same
    category and offset as :class:`Decoder`.
    """

    def __init__(self, source: Any, limits: Limits, deadline: float, role: str):
        self.role = role
        self.limits = limits
        self.deadline = deadline
        self.it = _as_chunk_iter(source)
        self.tree = Tree(limits)
        self.digest = hashlib.sha256()
        self.offset = 0
        self.chunk: memoryview | None = None
        self.cur = 0
        self._eof = False

    # -- byte source -------------------------------------------------------
    def _refill(self) -> bool:
        while True:
            try:
                data = next(self.it)
            except StopIteration:
                self._eof = True
                self.chunk = None
                return False
            if data is None:
                continue
            view = memoryview(data)
            if view.format != 'B':
                view = view.cast('B')
            if len(view):
                self.chunk = view
                self.cur = 0
                return True

    def read_byte(self) -> int:
        if self.offset >= self.limits.frame:
            raise Error('frame_limit', self.offset)
        if self.chunk is None or self.cur >= len(self.chunk):
            if not self._refill():
                raise Error('truncated', self.offset)
        byte = self.chunk[self.cur]
        self.cur += 1
        self.offset += 1
        return byte

    def peek_byte(self) -> int | None:
        if self.chunk is None or self.cur >= len(self.chunk):
            if not self._refill():
                return None
        return self.chunk[self.cur]

    def read_hashed_byte(self) -> int:
        byte = self.read_byte()
        # Structural/envelope bytes only; payloads are hashed in bulk by
        # read_payload.  A direct one-byte update stays correct across refills.
        self.digest.update(bytes((byte,)))
        return byte

    def read_digest_byte(self) -> int:
        return self.read_byte()

    def read_payload(self, length: int, payload_start: int) -> bytes:
        out = bytearray()
        remaining = length
        while remaining:
            check_time(self.deadline)
            if self.offset >= self.limits.frame:
                raise Error('frame_limit', self.offset)
            if self.chunk is None or self.cur >= len(self.chunk):
                if not self._refill():
                    raise Error('truncated', self.offset)
            piece = self.chunk[self.cur:min(len(self.chunk), self.cur + remaining)]
            self.digest.update(piece)
            out.extend(piece)
            taken = len(piece)
            self.cur += taken
            self.offset += taken
            remaining -= taken
        return bytes(out)

    # -- envelope ----------------------------------------------------------
    def read_header(self) -> None:
        for index, expected in enumerate(HEADER):
            position = self.offset
            byte = self.read_hashed_byte()
            if byte != expected:
                category = ('magic', 'version', 'flags')[max(0, index - 3)]
                raise Error(category, position)

    def read_tag_byte(self) -> tuple[int, int]:
        position = self.offset
        byte = self.read_hashed_byte()
        if byte >= len(TAG_KINDS):
            raise Error('tag', position)
        return byte, position

    def read_varint(self, kind: str, position: int) -> tuple[int, int]:
        number = 0
        width = 0
        while True:
            check_time(self.deadline)
            byte_position = self.offset
            byte = self.read_hashed_byte()
            width += 1
            if width == 10 and byte > 1:
                raise Error('varint_overflow', byte_position)
            number |= (byte & 127) << (7 * (width - 1))
            if not (byte & 128):
                if width > 1 and byte == 0:
                    raise Error('varint_nonminimal', byte_position)
                break
        return number, width

    def complete_envelope(self) -> dict[str, Any]:
        position = self.offset
        marker = self.read_hashed_byte()
        if marker != 0xFE:
            raise Error('marker', position)
        expected_digest = self.digest.digest()
        for index in range(32):
            position = self.offset
            byte = self.read_digest_byte()
            if byte != expected_digest[index]:
                raise Error('checksum', position)
        if self.peek_byte() is not None:
            raise Error('trailing', self.offset)
        return {'root_type': self.tree.root, 'nodes': self.tree.nodes,
                'sha256': expected_digest.hex()}

    # -- grammar -----------------------------------------------------------
    def events(self) -> Iterator[tuple]:
        check_time(self.deadline)
        self.read_header()
        yield from self.read_value()
        summary = self.complete_envelope()
        return summary

    def read_value(self) -> Iterator[tuple]:
        tag, position = self.read_tag_byte()
        yield from self.value_from_tag(tag, position)

    def value_from_tag(self, tag: int, position: int) -> Iterator[tuple]:
        kind = TAG_KINDS[tag]
        self.tree.begin(kind, position)
        if tag == 0:
            yield ('v', 'null', position, position + 1, None)
            return
        if tag in (1, 2):
            yield ('v', 'bool', position, position + 1, tag == 2)
            return
        if tag == 3:
            number, width = self.read_varint('int', position)
            self.tree.charge('int', width, self.offset - 1)
            value = (number >> 1) ^ -(number & 1)
            yield ('v', 'int', position, self.offset, value)
            return
        if tag in (4, 5):
            name = 'bytes' if tag == 4 else 'text'
            length, _width = self.read_varint(name, position)
            self.tree.charge(name, length, self.offset - 1)
            if length > self.limits.frame - self.offset - 33:
                raise Error('frame_limit', self.offset - 1)
            payload_start = self.offset
            raw = self.read_payload(length, payload_start)
            end = self.offset
            if tag == 4:
                yield ('v', 'bytes', position, end, raw)
            else:
                try:
                    text = raw.decode('utf-8')
                except UnicodeDecodeError as exc:
                    index = _utf8_failure(raw, exc.start)
                    raise Error('utf8', payload_start + index) from exc
                yield ('v', 'text', position, end, text)
            return
        if tag == 6:
            yield ('cs', 'array', position)
            while True:
                next_tag, next_position = self.read_tag_byte()
                if next_tag == 8:
                    self.tree.begin('end', next_position)
                    yield ('ce', 'array', position, next_position + 1)
                    return
                yield from self.value_from_tag(next_tag, next_position)
            return
        if tag == 7:
            yield ('cs', 'map', position)
            while True:
                key_tag, key_position = self.read_tag_byte()
                if key_tag == 8:
                    self.tree.begin('end', key_position)
                    yield ('ce', 'map', position, key_position + 1)
                    return
                if key_tag != 5:
                    # tree.begin reproduces expected_key/unexpected_end and the
                    # unknown-tag check already happened in read_tag_byte.
                    self.tree.begin(TAG_KINDS[key_tag], key_position)
                self.tree.begin('key', key_position)
                length, _width = self.read_varint('key', key_position)
                self.tree.charge('key', length, self.offset - 1)
                if length > self.limits.frame - self.offset - 33:
                    raise Error('frame_limit', self.offset - 1)
                payload_start = self.offset
                raw_key = self.read_payload(length, payload_start)
                key_end = self.offset
                try:
                    key_text = raw_key.decode('utf-8')
                except UnicodeDecodeError as exc:
                    index = _utf8_failure(raw_key, exc.start)
                    raise Error('utf8', payload_start + index) from exc
                self.tree.key(raw_key, key_end - 1)
                yield ('key', raw_key, key_text, key_position, key_end)
                value_tag, value_position = self.read_tag_byte()
                if value_tag == 8:
                    self.tree.begin('end', value_position)
                yield from self.value_from_tag(value_tag, value_position)
            return
        # tag 8 as a value: begin('end') raised inside tree.begin above only
        # for container-loop handling; reaching here means a bare end tag.
        raise Error('unexpected_end', position)


_FAULT = object()
_FOUND = object()


class _AbortComparison(Exception):
    pass


class _FoundDifference(Exception):
    def __init__(self, difference: Difference):
        self.difference = difference
        super().__init__('difference found')


class Differ:
    """Locked-step canonical walk over two :class:`FrameEvents` streams."""

    def __init__(self, left: Any, right: Any, left_limits: Limits,
                 right_limits: Limits, left_deadline: float,
                 right_deadline: float):
        self.generators: dict[str, Iterator[tuple] | None] = {
            'left': FrameEvents(left, left_limits, left_deadline, 'left').events(),
            'right': FrameEvents(right, right_limits, right_deadline, 'right').events(),
        }
        self.issues: dict[str, SideIssue] = {}
        self.summaries: dict[str, dict[str, Any]] = {}
        self.difference: Difference | None = None

    # -- stream plumbing ---------------------------------------------------
    def pull(self, role: str) -> tuple | object:
        generator = self.generators[role]
        if generator is None:
            return _FAULT
        try:
            return next(generator)
        except StopIteration:
            # The grammar always yields the complete root before the generator
            # returns; reaching this mid-walk is an internal inconsistency.
            raise Error('truncated', None)
        except Error as exc:
            self.issues[role] = SideIssue(role, exc.category, exc.offset)
            self.generators[role] = None
            return _FAULT

    def drain(self, role: str) -> None:
        generator = self.generators[role]
        if generator is None:
            return
        try:
            while True:
                next(generator)
        except StopIteration as stopped:
            if isinstance(stopped.value, dict):
                self.summaries[role] = stopped.value
        except Error as exc:
            self.issues[role] = SideIssue(role, exc.category, exc.offset)
            self.generators[role] = None

    # -- observation construction -----------------------------------------
    def _missing(self, role: str) -> Observation:
        return Observation(role=role, exists=False, kind='missing')

    def _observation(self, role: str, event: tuple) -> Observation:
        if event[0] == 'v':
            _marker, kind, start, end, value = event
            kept = value if kind in ('null', 'bool', 'int') else None
            return Observation(role, True, kind, start, end, kept)
        _marker, kind, start = event
        end_event = self._skip_container(role)
        return Observation(role, True, kind, start, end_event[3])

    def _skip_container(self, role: str) -> tuple:
        depth = 1
        while depth:
            event = self.pull(role)
            if event is _FAULT:
                raise _AbortComparison
            if event[0] == 'cs':
                depth += 1
            elif event[0] == 'ce':
                depth -= 1
                if depth == 0:
                    return event
        raise RuntimeError('unreachable')

    def _record(self, path: tuple, steps: tuple, divergence: str,
                left: Observation, right: Observation) -> None:
        self.difference = Difference(path, steps, divergence, left, right)
        raise _FoundDifference(self.difference)

    # -- walk --------------------------------------------------------------
    def run(self) -> CompareResult:
        try:
            left_event = self.pull('left')
            right_event = self.pull('right')
            if left_event is _FAULT or right_event is _FAULT:
                raise _AbortComparison
            self.compare_node(left_event, right_event, (), ())
        except _FoundDifference as found:
            self.difference = found.difference
        except _AbortComparison:
            pass
        for role in ROLES:
            self.drain(role)
        issues = tuple(self.issues[role] for role in ROLES if role in self.issues)
        if issues:
            return CompareResult('invalid', None, issues, dict(self.summaries))
        if self.difference is not None:
            return CompareResult('different', self.difference, (), dict(self.summaries))
        return CompareResult('equal', None, (), dict(self.summaries))

    def compare_node(self, left: tuple, right: tuple, path: tuple,
                      steps: tuple[PathStep, ...]) -> None:
        if left[0] == 'v' and right[0] == 'v':
            self.compare_scalars(left, right, path, steps)
            return
        if left[0] == 'cs' and right[0] == 'cs' and left[1] == right[1]:
            if left[1] == 'array':
                self.compare_array(left, right, path, steps)
            else:
                self.compare_map(left, right, path, steps)
            return
        # Type/container-kind mismatch at this location: resolve both complete
        # value intervals (a container side must be skipped to its close).
        left_obs = self._observation('left', left)
        right_obs = self._observation('right', right)
        self._record(path, steps, 'type', left_obs, right_obs)

    def compare_scalars(self, left: tuple, right: tuple, path: tuple,
                        steps: tuple[PathStep, ...]) -> None:
        _lm, lkind, lstart, lend, lvalue = left
        _rm, rkind, rstart, rend, rvalue = right
        if lkind != rkind:
            self._record(path, steps, 'type',
                         Observation('left', True, lkind, lstart, lend,
                                     lvalue if lkind in ('null', 'bool', 'int') else None),
                         Observation('right', True, rkind, rstart, rend,
                                     rvalue if rkind in ('null', 'bool', 'int') else None))
        if lvalue != rvalue:
            self._record(path, steps, 'value',
                         Observation('left', True, lkind, lstart, lend,
                                     lvalue if lkind in ('null', 'bool', 'int') else None),
                         Observation('right', True, rkind, rstart, rend,
                                     rvalue if rkind in ('null', 'bool', 'int') else None))

    def compare_array(self, left_cs: tuple, right_cs: tuple, path: tuple,
                      steps: tuple[PathStep, ...]) -> None:
        index = 0
        while True:
            left_event = self.pull('left')
            right_event = self.pull('right')
            if left_event is _FAULT or right_event is _FAULT:
                raise _AbortComparison
            left_end = left_event[0] == 'ce'
            right_end = right_event[0] == 'ce'
            if left_end and right_end:
                return
            step = IndexPath(index)
            next_path = path + (index,)
            next_steps = steps + (step,)
            if left_end:
                right_obs = self._observation('right', right_event)
                self._record(next_path, next_steps, 'member',
                             self._missing('left'), right_obs)
            if right_end:
                left_obs = self._observation('left', left_event)
                self._record(next_path, next_steps, 'member',
                             left_obs, self._missing('right'))
            self.compare_node(left_event, right_event, next_path, next_steps)
            index += 1

    def compare_map(self, left_cs: tuple, right_cs: tuple, path: tuple,
                    steps: tuple[PathStep, ...]) -> None:
        while True:
            left_key = self.pull('left')
            right_key = self.pull('right')
            if left_key is _FAULT or right_key is _FAULT:
                raise _AbortComparison
            left_closed = left_key[0] == 'ce'
            right_closed = right_key[0] == 'ce'
            if left_closed and right_closed:
                return
            if left_closed:
                # Right has the next key; left is missing that member.
                _km, raw, text, _ks, _ke = right_key
                value_event = self.pull('right')
                if value_event is _FAULT:
                    raise _AbortComparison
                step = KeyPath(text, raw)
                right_obs = self._observation('right', value_event)
                self._record(path + (text,), steps + (step,), 'member',
                             self._missing('left'), right_obs)
            if right_closed:
                _km, raw, text, _ks, _ke = left_key
                value_event = self.pull('left')
                if value_event is _FAULT:
                    raise _AbortComparison
                step = KeyPath(text, raw)
                left_obs = self._observation('left', value_event)
                self._record(path + (text,), steps + (step,), 'member',
                             left_obs, self._missing('right'))
            l_raw = left_key[1]
            r_raw = right_key[1]
            if l_raw == r_raw:
                left_value = self.pull('left')
                right_value = self.pull('right')
                if left_value is _FAULT or right_value is _FAULT:
                    raise _AbortComparison
                text = left_key[2]
                step = KeyPath(text, l_raw)
                self.compare_node(left_value, right_value,
                                  path + (text,), steps + (step,))
                continue
            if l_raw < r_raw:
                _km, raw, text, _ks, _ke = left_key
                value_event = self.pull('left')
                if value_event is _FAULT:
                    raise _AbortComparison
                step = KeyPath(text, raw)
                left_obs = self._observation('left', value_event)
                self._record(path + (text,), steps + (step,), 'member',
                             left_obs, self._missing('right'))
            _km, raw, text, _ks, _ke = right_key
            value_event = self.pull('right')
            if value_event is _FAULT:
                raise _AbortComparison
            step = KeyPath(text, raw)
            right_obs = self._observation('right', value_event)
            self._record(path + (text,), steps + (step,), 'member',
                         self._missing('left'), right_obs)


def compare(left: Any, right: Any, *, limits: Limits | None = None,
            left_limits: Limits | None = None,
            right_limits: Limits | None = None,
            deadline: float | None = None) -> CompareResult:
    """Compare two CVS1 frame inputs and return a :class:`CompareResult`.

    ``left``/``right`` are independent byte-block iterables (or a single
    bytes-like frame).  Chunk boundaries may differ and either iterable may be
    one-shot.  ``limits`` applies to both sides; ``left_limits`` and
    ``right_limits`` tighten each side independently.  ``deadline`` is an
    optional absolute ``time.monotonic()`` deadline shared by both sides.
    """
    left_limits = left_limits or limits or Limits()
    right_limits = right_limits or limits or Limits()
    left_deadline = _deadline(left_limits, deadline)
    right_deadline = _deadline(right_limits, deadline)
    return Differ(left, right, left_limits, right_limits,
                  left_deadline, right_deadline).run()


def result_to_jsonable(result: CompareResult) -> dict[str, Any]:
    """Convert a result into JSON-safe plain data (raw key bytes as hex)."""
    data: dict[str, Any] = {'status': result.status,
                            'issues': [{'role': i.role, 'category': i.category,
                                        'offset': i.offset} for i in result.issues],
                            'summaries': result.summaries}
    diff = result.difference
    if diff is None:
        data['difference'] = None
        return data

    def obs(item: Observation) -> dict[str, Any]:
        return {'role': item.role, 'exists': item.exists, 'kind': item.kind,
                'span': item.span,
                'value': None if isinstance(item.value, (bytes, bytearray)) else item.value}

    data['difference'] = {
        'path': list(diff.path),
        'steps': [({'type': 'key', 'key': s.key, 'raw_hex': s.raw.hex()}
                   if isinstance(s, KeyPath) else
                   {'type': 'index', 'index': s.index}) for s in diff.steps],
        'divergence': diff.divergence,
        'left': obs(diff.left),
        'right': obs(diff.right),
    }
    return data
