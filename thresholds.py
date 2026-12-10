"""Evaluate live instrument readings on persistent, station-scoped TCP sessions.

Rule delivery happens through one path whose type may change between reloads
(regular file or FIFO).  A SIGHUP accepts a new reload *attempt* without
blocking the TCP accept loop: each attempt has its own reader thread and only
the newest accepted attempt may ever commit.  A FIFO transfer is considered
finished only at EOF, so a complete payload that arrives while the publisher
still holds the write end stays pending.

Sessions keep their sequence for the life of the TCP connection.  A watch
binding is bound to the revision that served it; if any later effective
revision removes the station the binding is permanently revoked, even if the
same station name returns in a subsequent revision.  A new ``watch`` is
required before sampling can continue.

With ``--state-dir DIR`` the gateway additionally serves a persistent,
retryable delivery protocol on the same newline JSON stream: ``submit`` keeps
per-instrument consecutive ids and stores the first decision verbatim,
``next``/``ack`` implement a bounded alert queue with idempotent ack retries,
and ``audit``/``audit_after`` maintain one frozen review snapshot.  All of
that state lives in one atomically replaced document inside DIR, so a forced
termination leaves only complete state and every interrupted request can be
retried with its original payload.  The legacy ``watch``/``sample`` path is
unchanged and legacy ``sample`` never enters the alert queue.

A backfill is a dedicated bulk delivery for the records an instrument kept
while offline.  The connection opens with a ``{"backfill": ...}`` header line;
the gateway answers ``{"backfill": "ready"}`` and the instrument then sends a
single zlib stream of big-endian signed 32-bit samples, halves its write side
on completion and keeps reading for the final reply.  The whole batch is
validated structurally before any state is touched, so every rejection is
all-or-nothing: no sample, id or device registration survives it.  At most one
backfill is accepted at a time; a second request is answered
``backfill_busy`` while the first is still in flight.  The compressed stream
is spooled outside DIR in a bounded file, which keeps the RSS growth small and
keeps the DIR 512 KiB budget entirely for the persistent document.

With ``--standby-state-dir`` and ``--state-route-dir`` the persistent document
can additionally be relocated once, online, from the original disk to an empty
standby disk.  A ``{"relocate": true}`` request copies the document to the new
disk while business requests keep committing to the old one, then atomically
flips a tiny routing document in the control directory so the standby becomes
the single eligible storage.  A forced kill at any phase resumes exactly one
complete result; after the flip a missing standby refuses startup even when
the old disk still looks usable.

With ``--wave-dir`` plus ``--wave-instrument`` and ``--wave-station`` the
gateway additionally keeps a bounded ring of the enabled instrument's raw
accepted sample values at the enabled station, in a directory disjoint from
the business and control disks.  A dedicated ``{"wave": ...}`` connection
freezes and downloads a window ending at a pending alert's sample id; the
frozen evidence is pinned against roll-over and confirmation, only one
download is in flight at a time and a paused reader holds the slot through
real socket back-pressure.  An ordinary ``{"remote_ack": n}`` connection can
close the enabled pair's global head only while the retained 64-point window,
a newer same-station sample and the current rule limit together prove the
station has recovered.
"""
import argparse
import copy
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import select
import signal
import struct
import sys
import tempfile
import time
import zlib
from socketserver import StreamRequestHandler, ThreadingTCPServer
from threading import BoundedSemaphore, Event, Lock, Thread
from types import MappingProxyType

NAME = re.compile(r'[a-z0-9_-]{1,32}')
MAX_LINE = 1024
MAX_RULE_BYTES = 8192
READ_TICK = 0.02

STATE_FILE_NAME = 'state.json'
STATE_TMP_NAME = 'state.tmp'
ROUTE_FILE_NAME = 'route.json'
ROUTE_TMP_NAME = 'route.tmp'
# Per-station case staging file: a desk ack's first durable write lands here
# (fsync, no rename) outside the business lock, then the commit is rechecked
# and published through the ordinary atomic state.json replace.
DESK_ACK_TMP_PREFIX = 'ack-'
MAX_DEVICES = 16
MAX_DESKS = 16
QUEUE_CAPACITY = 64
MAX_ID = (1 << 63) - 1
SIZE_LIMIT = 512 * 1024
# The control directory only ever holds the tiny routing document plus its
# fixed rename temp file; it carries no instrument or alert data.
ROUTE_SIZE_LIMIT = 8 * 1024

# Test-only gate on the standby disk's first durable write.  When the
# environment variable names a directory, a ``hold`` marker inside it parks
# the relocation before the very first standby persist until the marker is
# removed; a ``fail`` marker makes that first write fail explicitly so the
# recoverable relocate_failed path is reachable.  Production never sets it.
STANDBY_HOOK_VAR = 'THRESHOLDS_STANDBY_HOOK'

# Test-only gate on a desk's first in-process case-closing write.  When the
# environment variable names a directory, ``hold-<station>`` parks that
# station's first ``ack_at`` staging write and ``fail-<station>`` makes it
# fail explicitly, exercising the ack_pending/ack_retry paths deterministically.
DESK_HOOK_VAR = 'THRESHOLDS_DESK_HOOK'

# Backfill wire limits: one zlib stream of at most this many compressed bytes,
# expanding to 1..MAX_BACKFILL_SAMPLES big-endian signed 32-bit integers.
MAX_BACKFILL_BYTES = 8_100_000
MAX_BACKFILL_SAMPLES = 2_000_000
BACKFILL_READ_CHUNK = 65536
BACKFILL_DECOMPRESS_LIMIT = MAX_BACKFILL_SAMPLES * 4

# Wave forensics: one enabled (instrument, station) pair keeps at most this
# many of the instrument's most recently accepted sampled values produced at
# that station.  Each value is a signed big-endian 32-bit integer on disk, so
# the live ring is below 8 MiB by itself and a pinned download evidence window
# (same maximum size) keeps the whole wave directory below 24 MiB.
WAVE_WINDOW = 2_000_000
WAVE_REMOTE_WINDOW = 64
WAVE_SEG_SAMPLES = 250_000              # 1 MiB of raw samples per segment
WAVE_INDEX_NAME = 'index.json'
WAVE_INDEX_TMP_NAME = 'index.tmp'
WAVE_SEG_PREFIX = 'seg-'
WAVE_DIR_SIZE_LIMIT = 24 * 1024 * 1024

# Test-only gate on a wave batch's durable write.  When the environment
# variable names a directory, a ``hold`` marker parks the writer after every
# segment byte has been fsynced but before the wave index and the business
# document are published, deterministically recreating "persistent write in
# progress, reply not yet sent" for forced-kill recovery tests.  Production
# never sets it.
WAVE_HOOK_VAR = 'THRESHOLDS_WAVE_HOOK'

_STATEFUL_UNHANDLED = object()


@dataclass(frozen=True)
class Rules:
    version: int
    limits: MappingProxyType


def parse_rules(raw):
    """Validate raw rule bytes against the original format limits."""
    config = json.loads(raw)
    if type(config) is not dict or config.keys() != {'version', 'limits'}:
        raise ValueError('expected version and limits')
    version, limits = config['version'], config['limits']
    if (type(version) is not int or version < 1
            or type(limits) is not dict or not 1 <= len(limits) <= 64):
        raise ValueError('invalid revision or station count')
    if any(not NAME.fullmatch(k) or type(v) is not int or abs(v) > 1000000
           for k, v in limits.items()):
        raise ValueError('invalid station or limit')
    return Rules(version, MappingProxyType(limits))


def load(path):
    """Load the initial rule file (same blocking semantics as the original)."""
    with path.open('rb') as stream:
        raw = stream.read(MAX_RULE_BYTES + 1)
    if len(raw) > MAX_RULE_BYTES:
        raise ValueError('rule file exceeds byte limit')
    return parse_rules(raw)


class ProtocolError(Exception):
    """A business-rule rejection whose wire reply is ``{"error": code}``."""

    __slots__ = ('code',)

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class StorageRecoveryError(Exception):
    """Raised at startup when no single complete storage result can resume."""


class StandbyWriteError(Exception):
    """An explicit failure of the standby disk before it earns write rights."""


class AckPersistError(Exception):
    """An explicit failure of a desk's first case-closing durable write."""


def validate_submit(payload):
    """Validate a ``submit`` inner object against the wire contract."""
    if type(payload) is not dict or set(payload) != {
            'instrument', 'id', 'station', 'value'}:
        raise ValueError(
            'submit requires exactly instrument, id, station and value')
    instrument = payload['instrument']
    station = payload['station']
    number = payload['id']
    value = payload['value']
    if type(instrument) is not str or not NAME.fullmatch(instrument):
        raise ValueError('invalid instrument name')
    if type(station) is not str or not NAME.fullmatch(station):
        raise ValueError('invalid station name')
    if type(number) is not int or not 1 <= number <= MAX_ID:
        raise ValueError('id must be an integer from 1 to 2^63-1')
    if type(value) is not int or abs(value) > 1_000_000:
        raise ValueError('value must be an integer within the sample range')
    return instrument, number, station, value


class InvalidBackfill(Exception):
    """Any structural failure of a backfill; the wire code is fixed."""


def validate_backfill_header(payload):
    """Validate the ``{"backfill": {...}}`` opening line."""
    if type(payload) is not dict or set(payload) != {'backfill'}:
        raise InvalidBackfill()
    header = payload['backfill']
    if type(header) is not dict or set(header) != {
            'instrument', 'station', 'first'}:
        raise InvalidBackfill()
    instrument = header['instrument']
    station = header['station']
    first = header['first']
    if type(instrument) is not str or not NAME.fullmatch(instrument):
        raise InvalidBackfill()
    if type(station) is not str or not NAME.fullmatch(station):
        raise InvalidBackfill()
    if type(first) is not int or not 1 <= first <= MAX_ID:
        raise InvalidBackfill()
    return instrument, station, first


def _decompress_pieces(decompressor, raw):
    """Yield bounded output pieces for one compressed input chunk."""
    view = memoryview(raw)
    while view:
        try:
            piece = decompressor.decompress(view, BACKFILL_READ_CHUNK)
        except zlib.error as exc:
            raise InvalidBackfill() from exc
        if piece:
            yield piece
        tail = decompressor.unconsumed_tail
        if not tail:
            return
        view = view[len(view) - len(tail):]


def iter_backfill_samples(spool):
    """Stream the signed big-endian 32-bit samples out of a spooled zlib file.

    Every structural rule is enforced here so both the validation pass and the
    adjudication pass see exactly the same framing: one complete zlib stream
    with no trailing or concatenated data, a whole number of in-range samples,
    and between one and the sample cap.  Memory stays at a few chunks no matter
    how large the accepted stream is.
    """
    spool.seek(0)
    decompressor = zlib.decompressobj()
    pending = b''
    produced = 0
    count = 0

    while True:
        raw = spool.read(BACKFILL_READ_CHUNK)
        if not raw:
            break
        for piece in _decompress_pieces(decompressor, raw):
            produced += len(piece)
            if produced > BACKFILL_DECOMPRESS_LIMIT:
                raise InvalidBackfill()
            pending += piece
            whole = len(pending) - (len(pending) % 4)
            for index in range(0, whole, 4):
                number = struct.unpack('>i', pending[index:index + 4])[0]
                if abs(number) > 1_000_000:
                    raise InvalidBackfill()
                count += 1
                if count > MAX_BACKFILL_SAMPLES:
                    raise InvalidBackfill()
                yield number
            pending = pending[whole:]

    try:
        tail = decompressor.flush()
    except zlib.error as exc:
        raise InvalidBackfill() from exc
    if produced + len(tail) > BACKFILL_DECOMPRESS_LIMIT:
        raise InvalidBackfill()
    pending += tail
    # Truncated deflate data or bad checksum leaves the stream unclosed; a
    # leftover partial word is an incomplete sample; unused_data means a
    # trailing byte or a second concatenated stream.
    if not decompressor.eof or pending or decompressor.unused_data:
        raise InvalidBackfill()
    if not 1 <= count <= MAX_BACKFILL_SAMPLES:
        raise InvalidBackfill()


def receive_backfill_stream(conn, spool):
    """Read one backfill stream until the client half-closes its write side.

    Compressed bytes are spooled to ``spool`` instead of accumulating in the
    process heap, then structurally validated in one bounded streaming pass.
    Returns the accepted sample count.
    """
    total = 0
    while True:
        chunk = conn.recv(BACKFILL_READ_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_BACKFILL_BYTES:
            raise InvalidBackfill()
        spool.write(chunk)
    if total == 0:
        raise InvalidBackfill()
    spool.flush()
    return sum(1 for _ in iter_backfill_samples(spool))


class WaveStore:
    """Raw-wave forensics for one (instrument, station) pair.

    The store lives in its own directory, separate from the business state
    disk and from any relocation control directory, so its (up to ~16 MiB of)
    sample data never counts against the state-directory budget and never
    moves with a relocation.

    On disk the store is a fixed-size ring of numbered, append-only segment
    files of :data:`WAVE_SEG_SAMPLES` raw signed big-endian 32-bit integers
    each, described by one atomically replaced ``index.json``.  Only accepted
    samples whose station matches the enabled station are ever written; ids
    earlier than enablement, ids rolled out of the window and ids the
    instrument produced at other stations are simply absent and therefore
    behave as coverage gaps.  Segment ids are kept verbatim, so any gap in
    the stored id range is detectable without storing per-sample metadata.

    A download first *freezes* its window: the open segment is rolled so the
    window's bytes are immutable, the covering segments are pinned and an
    evidence descriptor is returned.  Pinned segments are never reclaimed
    until the download ends, which makes the later byte stream independent of
    ring roll-over and of the alert being confirmed.  The freeze is a pure
    index operation (no multi-megabyte copy), so it does not disturb the
    one-second latency budget of other connections.
    """

    def __init__(self, directory, instrument, station):
        self.dir = Path(directory)
        self.instrument = instrument
        self.station = station
        self._lock = Lock()
        # Only one download may be in flight at a time.
        self._download_lock = Lock()
        self.dir.mkdir(parents=True, exist_ok=True)
        self._index = self._load_index()
        # Downloads never survive the connection they run on, so a restart
        # always starts with no pinned evidence.
        self._frozen = []

    # ------------------------------------------------------------- index io

    def _index_path(self):
        return self.dir / WAVE_INDEX_NAME

    def _load_index(self):
        """Recover the durable wave index, discarding every partial file."""
        # Fixed temp names from an interrupted index write are never complete
        # documents and are simply removed; every durable index lives at the
        # final name via an atomic replace.
        try:
            (self.dir / WAVE_INDEX_TMP_NAME).unlink()
        except FileNotFoundError:
            pass
        path = self._index_path()
        if not path.exists():
            return {'segments': []}
        try:
            with path.open('rb') as stream:
                doc = json.loads(stream.read())
            if type(doc) is not dict or type(doc.get('segments')) is not list:
                raise ValueError('corrupt wave index')
            for seg in doc['segments']:
                if (type(seg) is not dict
                        or type(seg.get('g')) is not int
                        or type(seg.get('s')) is not int
                        or type(seg.get('n')) is not int):
                    raise ValueError('corrupt wave index')
        except (OSError, ValueError) as exc:
            raise StorageRecoveryError(f'wave index unreadable: {exc}') from exc
        return doc

    def _write_index_locked(self):
        """Atomically replace index.json; caller holds the wave lock."""
        payload = json.dumps(
            self._index, separators=(',', ':')).encode('utf-8')
        tmp_path = self.dir / WAVE_INDEX_TMP_NAME
        with tmp_path.open('wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, self._index_path())
        dir_fd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _seg_path(self, generation):
        return self.dir / f'{WAVE_SEG_PREFIX}{generation:08d}.dat'

    def _pinned_generations(self):
        return {entry[0] for entry in self._frozen}

    # ------------------------------------------------------------- recovery

    def recover(self, latest_id, latest_station):
        """Reconcile the ring against the business document after a restart.

        ``latest_id`` is the instrument's latest accepted id (or 0 when it has
        none yet) and ``latest_station`` the station that produced it.  The
        business document is the authority on what was accepted, so any wave
        byte above that id belongs to an interrupted batch and is trimmed; the
        atomic index replace ordering guarantees that every index-published
        segment only ever carries accepted ids.  Partial or orphan files left
        by a forced kill (raw bytes durable, index never published) are
        discarded wholesale, and any id they covered simply becomes a gap.
        """
        with self._lock:
            named = {seg['g']: seg for seg in self._index['segments']}
            # Remove every on-disk segment file the durable index does not name.
            for entry in self.dir.glob(f'{WAVE_SEG_PREFIX}*.dat'):
                try:
                    token = entry.name[len(WAVE_SEG_PREFIX):-4]
                    generation = int(token)
                except ValueError:
                    generation = None
                if generation not in named:
                    try:
                        entry.unlink()
                    except FileNotFoundError:
                        pass

            kept = []
            for generation in sorted(named):
                seg = named[generation]
                # A zero-sample tail is left behind when a download rolled the
                # open segment; it carries no evidence and is dropped on
                # recovery so the next batch starts a clean tail.
                if seg['n'] == 0:
                    try:
                        self._seg_path(generation).unlink()
                    except FileNotFoundError:
                        pass
                    continue
                path = self._seg_path(generation)
                try:
                    size = path.stat().st_size
                except FileNotFoundError:
                    # The bytes are gone regardless of how; dropping the
                    # record preserves the no-wrong-bytes invariant and the id
                    # simply reads as a coverage gap.
                    continue
                if size % 4:
                    # A trailing partial word can only come from a kill inside
                    # a raw append the index never published.
                    path.unlink()
                    continue
                count = size // 4
                if count < seg['n']:
                    # A truncated file behind the durable index: unusable.
                    path.unlink()
                    continue
                if count > seg['n']:
                    # Bytes above the indexed count belong to an interrupted
                    # batch: clamp the file back to its durable length.
                    with path.open('r+b') as stream:
                        stream.truncate(seg['n'] * 4)
                        stream.flush()
                        os.fsync(stream.fileno())
                # Trim any ids above the authoritative latest accepted id.
                if seg['s'] > latest_id:
                    path.unlink()
                    continue
                if seg['s'] + seg['n'] - 1 > latest_id:
                    keep = latest_id - seg['s'] + 1
                    with path.open('r+b') as stream:
                        stream.truncate(keep * 4)
                        stream.flush()
                        os.fsync(stream.fileno())
                    seg = dict(seg, n=keep)
                kept.append(seg)
            self._index['segments'] = kept
            self._write_index_locked()

    # ------------------------------------------------------------- ingestion

    def append_matching(self, instrument, station, first, count, iterator):
        """Persist one accepted delivery's values when it belongs to this pair.

        Returns a batch context object whose :meth:`run` publishes the new
        bytes together with the business transition and whose :meth:`rollback`
        removes them on a later persist failure.  A delivery for another
        instrument or station returns ``None`` and touches nothing, which is
        exactly how ids sampled at other stations become coverage gaps.
        """
        if instrument != self.instrument or station != self.station:
            return None
        return _WaveBatch(self, first, iterator, count)

    def make_room_locked(self, count):
        """Evict the oldest non-pinned samples so ``count`` new ones fit.

        Pinned (frozen download) segments are evidence and are never reclaimed.
        They are accounted separately: a download can pin at most the window
        cap, and the live (non-pinned) ring is independently trimmed back to
        the cap so the two together never exceed twice the window — well inside
        the wave-directory budget — regardless of how much data arrives while a
        download is held open.  Done before a batch appends anything and
        durably published on its own, so early roll-out is always legal (an
        evicted id is simply a coverage gap) and a later rollback never has to
        resurrect data.  Caller holds the wave lock.
        """
        segments = self._index['segments']
        pinned = self._pinned_generations()
        live_total = sum(seg['n'] for seg in segments
                         if seg['g'] not in pinned)
        budget = WAVE_WINDOW - count
        changed = False
        while live_total > budget:
            # Evict from the oldest segment that is not pinned evidence.
            candidate = None
            for seg in segments:
                if seg['g'] not in pinned:
                    candidate = seg
                    break
            if candidate is None:
                break
            excess = live_total - budget
            if excess >= candidate['n']:
                try:
                    self._seg_path(candidate['g']).unlink()
                except FileNotFoundError:
                    pass
                live_total -= candidate['n']
                segments.remove(candidate)
            else:
                path = self._seg_path(candidate['g'])
                with path.open('r+b') as stream:
                    stream.seek(excess * 4)
                    tail = stream.read()
                    stream.seek(0)
                    stream.write(tail)
                    stream.truncate((candidate['n'] - excess) * 4)
                    stream.flush()
                    os.fsync(stream.fileno())
                candidate['s'] += excess
                candidate['n'] -= excess
                live_total -= excess
            changed = True
        if changed:
            self._write_index_locked()

    def _open_batch_locked(self, first):
        segments = self._index['segments']
        if segments:
            last = segments[-1]
            expected = last['s'] + last['n']
            if first == expected and last['n'] < WAVE_SEG_SAMPLES:
                return last, self._seg_path(last['g']), 'ab'
            generation = last['g'] + 1
        else:
            generation = 1
        seg = {'g': generation, 's': first, 'n': 0}
        segments.append(seg)
        return seg, self._seg_path(generation), 'wb'

    # ------------------------------------------------------------- coverage

    def covers(self, end_id, count):
        """True when every id in ``end_id-count+1 .. end_id`` is stored.

        The check is purely structural over the durable ring: an id is
        covered iff some segment currently holds exactly that id, so pre-
        enablement ids, rolled-out ids and ids produced at other stations all
        read as missing without any per-sample bookkeeping.
        """
        start = end_id - count + 1
        if start < 1:
            return False
        with self._lock:
            return self._covers_locked(start, end_id)

    def _covers_locked(self, start, end):
        cursor = start
        for seg in self._index['segments']:
            seg_first = seg['s']
            seg_last = seg['s'] + seg['n'] - 1
            if seg_last < cursor:
                continue
            if seg_first > cursor:
                return False
            if seg_last >= end:
                return True
            cursor = seg_last + 1
        return False

    # ------------------------------------------------------------- downloads

    def begin_download(self):
        """Take the single in-flight download slot without blocking."""
        return self._download_lock.acquire(blocking=False)

    def end_download(self):
        """Release the download slot and unpin its evidence generations."""
        with self._lock:
            self._frozen.clear()
            self.make_room_locked(0)
        self._download_lock.release()

    def freeze(self, end_id, count):
        """Pin the evidence window for an in-flight download.

        Returns a descriptor ``(first_id, [(generation, byte_start,
        byte_end), ...])`` whose slices, concatenated, are the ``count`` raw
        values in id order.  Raises :class:`ProtocolError` ``wave_missing``
        when any id of the window is not currently covered.  The caller must
        already hold the single download slot.
        """
        first_id = end_id - count + 1
        if first_id < 1:
            raise ProtocolError('wave_missing')
        with self._lock:
            if not self._covers_locked(first_id, end_id):
                raise ProtocolError('wave_missing')
            # Roll the open segment so every evidence byte belongs to a file
            # that no later append can mutate; the new empty tail segment is
            # what subsequent samples extend.
            segments = self._index['segments']
            tail = segments[-1]
            if tail['n'] >= WAVE_SEG_SAMPLES:
                tail = {'g': tail['g'] + 1, 's': tail['s'] + tail['n'], 'n': 0}
                segments.append(tail)
                self._write_index_locked()
            elif tail['n'] == 0:
                pass
            else:
                rolled = {'g': tail['g'] + 1,
                          's': tail['s'] + tail['n'], 'n': 0}
                segments.append(rolled)
                tail = rolled
                self._write_index_locked()

            pieces = []
            remaining = count
            cursor_end = end_id
            for seg in reversed(segments):
                if remaining == 0:
                    break
                seg_first = seg['s']
                seg_last = seg['s'] + seg['n'] - 1
                # Intersect this segment with the still-needed id range
                # [cursor_end - remaining + 1, cursor_end].
                take_first = max(seg_first, cursor_end - remaining + 1)
                take_last = min(seg_last, cursor_end)
                if take_first > take_last:
                    continue
                byte_start = (take_first - seg_first) * 4
                byte_end = (take_last - seg_first + 1) * 4
                pieces.append((seg['g'], byte_start, byte_end))
                remaining -= take_last - take_first + 1
                cursor_end = take_first - 1
            if remaining:
                raise ProtocolError('wave_missing')
            pieces.reverse()
            self._frozen = [(generation, None, None)
                            for generation, _, _ in pieces]
            return first_id, pieces

    def stream_pieces(self, pieces, write):
        """Send a frozen descriptor's raw bytes through ``write`` in order."""
        for generation, byte_start, byte_end in pieces:
            path = self._seg_path(generation)
            with path.open('rb') as stream:
                stream.seek(byte_start)
                left = byte_end - byte_start
                while left:
                    chunk = stream.read(min(65536, left))
                    if not chunk:
                        raise StorageRecoveryError(
                            'wave evidence disappeared mid-download')
                    write(chunk)
                    left -= len(chunk)

    def directory_bytes(self):
        """Apparent size of every regular file in the wave directory."""
        total = 0
        for entry in self.dir.iterdir():
            if entry.is_file():
                total += entry.stat().st_size
        return total


class _WaveBatch:
    """One accepted delivery's wave write, committed or rolled back as a unit.

    The ring is trimmed (and that trim durably published) before any new byte
    is appended.  The raw segment bytes are then fsynced while holding the
    wave lock, and only afterwards is the wave index published.  The business
    document is written last of all by the caller.  A forced kill can
    therefore leave an unpublished partial segment (discarded on recovery) or
    published wave bytes whose ids never exceed the business document's
    latest accepted id — never an id the business side never accepted.

    On a later business-persist failure :meth:`rollback` reverses exactly the
    files this batch touched, using the pre-batch lengths captured before the
    first write.
    """

    __slots__ = ('store', 'first', 'iterator', 'count', 'touched')

    def __init__(self, store, first, iterator, count):
        self.store = store
        self.first = first
        self.iterator = iterator
        self.count = count
        # generation -> segment length in samples before this batch touched it
        self.touched = {}

    def run(self):
        """Trim the ring, append every value and publish the wave index."""
        store = self.store
        with store._lock:
            # Publish the trim first so a later rollback never has to
            # resurrect evicted samples and the ring never exceeds the cap.
            store.make_room_locked(self.count)
            seg, path, mode = store._open_batch_locked(self.first)
            handle = open(path, mode)
            try:
                for value in self.iterator:
                    if seg['n'] >= WAVE_SEG_SAMPLES:
                        handle.flush()
                        os.fsync(handle.fileno())
                        handle.close()
                        generation = seg['g'] + 1
                        last = store._index['segments'][-1]
                        seg = {'g': generation,
                               's': last['s'] + last['n'], 'n': 0}
                        store._index['segments'].append(seg)
                        path = store._seg_path(generation)
                        handle = open(path, 'wb')
                    if seg['g'] not in self.touched:
                        self.touched[seg['g']] = seg['n']
                    handle.write(struct.pack('>i', value))
                    seg['n'] += 1
                handle.flush()
                os.fsync(handle.fileno())
            finally:
                handle.close()
            # Deterministic forced-kill point for the acceptance recovery
            # test: the raw bytes are durable but the index is not published
            # yet and no business reply has been sent.
            self._kill_gate()
            store._write_index_locked()

    @staticmethod
    def _kill_gate():
        hook = os.environ.get(WAVE_HOOK_VAR)
        if not hook:
            return
        hook_dir = Path(hook)
        hold = hook_dir / 'hold'
        if not hold.exists():
            return
        end = time.monotonic() + 30
        while hold.exists() and time.monotonic() < end:
            time.sleep(0.005)

    def rollback(self):
        """Undo exactly the files this batch created or extended.

        The durable wave index never named this batch (its publish is the last
        wave step and is paired with the business commit), so restoring the
        captured pre-batch file lengths and re-publishing the in-memory view
        with this batch's generations removed returns the ring to its state at
        batch entry; the earlier trim stays durably in force, which is legal.
        """
        store = self.store
        with store._lock:
            for generation, prior_length in self.touched.items():
                path = store._seg_path(generation)
                if prior_length == 0:
                    try:
                        path.unlink()
                    except FileNotFoundError:
                        pass
                else:
                    with path.open('r+b') as stream:
                        stream.truncate(prior_length * 4)
                        stream.flush()
                        os.fsync(stream.fileno())
            surviving = []
            for seg in store._index['segments']:
                prior = self.touched.get(seg['g'])
                if prior is None:
                    surviving.append(seg)
                elif prior > 0:
                    seg['n'] = prior
                    surviving.append(seg)
            store._index['segments'] = surviving
            store._write_index_locked()


class StateStore:
    """Persistent state for the retryable submit/alert/audit protocol.

    The whole document is rewritten atomically (fixed temp file, fsync,
    ``os.replace``, directory fsync) on every state transition.  A forced
    kill can therefore never expose a torn document: after restart the last
    complete state is loaded and the original request can be retried.  The
    in-memory lock makes each check-and-commit sequence atomic across
    connections, which is what makes the final queue slot have exactly one
    winner.

    On disk the state is bounded: at most 16 device records (each keeping
    only its latest accepted reply), at most 64 queued alerts and at most 64
    events in one frozen audit view.

    When ``standby_dir`` and ``route_dir`` are supplied alongside the primary
    directory, the same document can be moved once, online, to the standby
    disk.  The small control directory identifies which disk is eligible to
    carry business state across restarts; the move itself is a background
    copy whose first standby write never blocks a business request.
    """

    def __init__(self, primary_dir, standby_dir=None, route_dir=None,
                 desks=None, wave_dir=None, wave_instrument=None,
                 wave_station=None):
        self.primary_dir = Path(primary_dir)
        # ``dir`` keeps naming the disk that originally owned the service;
        # ``active_dir`` names the one currently eligible to take business.
        self.dir = self.primary_dir
        self.standby_dir = Path(standby_dir) if standby_dir is not None else None
        self.route_dir = Path(route_dir) if route_dir is not None else None
        self._relocation_enabled = self.standby_dir is not None
        # Optional raw-wave forensics for one (instrument, station) pair.  Its
        # directory is disjoint from every business/control directory and its
        # files never move with a relocation.
        self.wave = (WaveStore(wave_dir, wave_instrument, wave_station)
                     if wave_dir is not None else None)
        # The desk roster requested on this command line.  A directory that
        # already carries state owns its own roster, which is reused on every
        # restart; the command line only seeds a brand-new directory.
        self._requested_desks = list(desks or ())
        # One gateway process owns this directory group by contract; the
        # threading lock serializes its connections and the atomic document
        # replace makes restart recovery safe.
        self._lock = Lock()
        # Only one backfill may be in flight at a time, including while an
        # instrument is still streaming (before its write side reaches EOF).
        self._backfill_lock = Lock()
        # A relocation is a single one-way move: this lock serializes the
        # request that starts it with the thread doing the copy.
        self._relocate_lock = Lock()
        self._moving = False
        self._active_role = 'primary'
        # Desk cases whose ack_at has started its first durable write but has
        # not settled yet: station -> offset.  The event stays in the shared
        # queue (and therefore keeps occupying one of the 64 global slots) and
        # every read or repeated confirm against that station answers
        # ack_pending until the case settles.  This state is intentionally
        # in-memory only: a forced kill simply leaves the alert unconfirmed
        # and the identical request retries cleanly after restart.
        self._ack_pending = {}
        # The eligible disk starts as the primary; recovery may repoint both
        # of these at the standby before the first request is served.
        self.active_dir = self.primary_dir
        self.state = self._open_storage()
        if self.wave is not None:
            # Reconcile the wave ring against the authoritative business
            # document before the first sample is collected on this run.
            device = self.state['devices'].get(self.wave.instrument)
            latest_id = device['id'] if device is not None else 0
            latest_station = device['station'] if device is not None else None
            self.wave.recover(latest_id, latest_station)

    # ----------------------------------------------------------- storage open

    def _open_storage(self):
        """Recover the one complete result left by a previous incarnation.

        The control directory decides which disk is eligible.  A route of
        ``standby`` means the relocation already committed: the standby disk
        is the sole business storage and the gateway must refuse to start
        without it even when the primary still holds a usable-looking copy.
        """
        if not self._relocation_enabled:
            self.primary_dir.mkdir(parents=True, exist_ok=True)
            self._remove_state_tmp(self.primary_dir)
            self._remove_desk_tmp(self.primary_dir)
            return self._finalize_roster(self._load(self.primary_dir))

        # Existing entries must be directories before anything is created.
        for directory in (self.primary_dir, self.standby_dir, self.route_dir):
            if directory.exists() and not directory.is_dir():
                raise StorageRecoveryError(f'{directory} is not a directory')
        self._check_directory_separation()

        route_path = self.route_dir / ROUTE_FILE_NAME
        if route_path.exists():
            role = self._read_route(route_path)
            if role not in ('primary', 'standby'):
                raise StorageRecoveryError(
                    f'unknown active disk in {ROUTE_FILE_NAME}')
        else:
            # First ever enable: the service continues on the original disk.
            role = 'primary'

        if role == 'standby':
            # The new disk is the only valid business storage now; the old
            # disk is never consulted and a missing/unreadable standby (or
            # one without its committed document) is a hard startup failure,
            # even if the primary still looks healthy.  The standby directory
            # must not be created here.
            standby_doc = self.standby_dir / STATE_FILE_NAME
            if not standby_doc.exists():
                raise StorageRecoveryError('standby storage is unavailable')
            self._remove_state_tmp(self.standby_dir)
            self._remove_desk_tmp(self.standby_dir)
            state = self._load(self.standby_dir)
            self.active_dir = self.standby_dir
            self._active_role = 'standby'
            return self._finalize_roster(state)

        # Route still names the primary (or this is the first enable).
        if not self.primary_dir.exists():
            raise StorageRecoveryError('primary storage is unavailable')
        self.route_dir.mkdir(parents=True, exist_ok=True)
        self.standby_dir.mkdir(parents=True, exist_ok=True)
        self.primary_dir.mkdir(parents=True, exist_ok=True)
        self._remove_state_tmp(self.primary_dir)
        self._remove_desk_tmp(self.primary_dir)
        state = self._load(self.primary_dir)
        # A previous process may have been killed while moving.  The route
        # is the authority and it still names the primary, so anything on
        # the standby is an uncommitted, superseded copy: discard its fixed
        # temp file and any whole document so the empty-disk precondition
        # holds for a fresh relocation attempt.  A forced kill at any point
        # before the route flip therefore resumes the one complete primary
        # result without operator intervention.
        self._remove_state_tmp(self.standby_dir)
        self._remove_desk_tmp(self.standby_dir)
        standby_doc = self.standby_dir / STATE_FILE_NAME
        if standby_doc.exists():
            standby_doc.unlink()
        if not route_path.exists() and any(self.standby_dir.iterdir()):
            # On the very first arming the new disk must have been empty; an
            # unknown leftover there is a configuration mistake, not a
            # recoverable move artifact.
            raise StorageRecoveryError('standby state directory must be empty')
        self.active_dir = self.primary_dir
        return self._finalize_roster(state)

    def _finalize_roster(self, state):
        """Reuse the persisted desk roster or seed a brand-new directory.

        A directory that has already registered desks owns that roster for
        every later restart, so the command-line ``--desk-station`` list only
        seeds the very first state document.  Seeding is itself a normal
        durable transition and therefore survives an immediate forced kill.
        """
        roster = state.get('desks')
        if not roster and self._requested_desks:
            state['desks'] = list(self._requested_desks)
            self._persist_locked_state(state)
        else:
            state['desks'] = list(roster or ())
        return state

    def _persist_locked_state(self, state):
        """Atomic replace for an explicit state document (startup seeding)."""
        self._write_state_doc(self.active_dir, state)

    def _check_directory_separation(self):
        """The three directories must be distinct and not nested."""
        resolved = [self.primary_dir.resolve(), self.standby_dir.resolve(),
                    self.route_dir.resolve()]
        if len(set(resolved)) != 3:
            raise StorageRecoveryError(
                'the three storage directories must be distinct')
        for outer in resolved:
            for inner in resolved:
                if inner != outer and outer in inner.parents:
                    raise StorageRecoveryError(
                        'storage directories must not contain one another')

    @staticmethod
    def _remove_state_tmp(directory):
        # A process killed mid-write may have left the fixed temp file.
        try:
            (directory / STATE_TMP_NAME).unlink()
        except FileNotFoundError:
            pass

    @staticmethod
    def _remove_desk_tmp(directory):
        # A desk ack staged on its own connection is only ever a partial,
        # uncommitted document: on recovery every case it represented is
        # still unconfirmed, so every staging file is discarded.
        try:
            entries = directory.glob(f'{DESK_ACK_TMP_PREFIX}*')
        except OSError:
            return
        for entry in entries:
            try:
                entry.unlink()
            except FileNotFoundError:
                pass

    def _read_route(self, route_path):
        try:
            with route_path.open('rb') as stream:
                doc = json.loads(stream.read(ROUTE_SIZE_LIMIT + 1))
        except (OSError, ValueError) as exc:
            raise StorageRecoveryError(
                f'unreadable {ROUTE_FILE_NAME}: {exc}') from exc
        if type(doc) is not dict or set(doc) != {'active'}:
            raise StorageRecoveryError(
                f'{ROUTE_FILE_NAME} must contain exactly one active field')
        role = doc['active']
        if role not in ('primary', 'standby'):
            raise StorageRecoveryError(
                f'{ROUTE_FILE_NAME} names an unknown disk')
        return role

    def _write_route(self, role):
        """Atomically publish the eligible disk in the control directory."""
        payload = json.dumps({'active': role},
                             separators=(',', ':')).encode('utf-8')
        if len(payload) > ROUTE_SIZE_LIMIT:
            raise StorageRecoveryError('route document exceeds size limit')
        tmp_path = self.route_dir / ROUTE_TMP_NAME
        with tmp_path.open('wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, self.route_dir / ROUTE_FILE_NAME)
        route_fd = os.open(self.route_dir, os.O_RDONLY)
        try:
            os.fsync(route_fd)
        finally:
            os.close(route_fd)

    def begin_backfill(self):
        """Take the single backfill slot; False means another is in flight."""
        return self._backfill_lock.acquire(blocking=False)

    def end_backfill(self):
        """Release the backfill slot taken by :meth:`begin_backfill`."""
        self._backfill_lock.release()

    def _fresh_state(self):
        return {
            'next_offset': 0,        # offset assigned to the next alert
            'last_acked': 0,        # offset of the most recent successful ack
            'devices': {},          # instrument -> latest accepted record
            'queue': [],            # [{'offset': o, 'event': reply}], head first
            'audit': None,          # None or frozen [reply, ...] in offset order
            'desks': [],            # registered duty-desk station names
            # station -> offset of its most recent successful confirm, driven
            # by either ack_at (this station's desk) or a global ack of one of
            # its alerts; survives restarts for idempotent ack_at retries.
            'last_ack_at': {},
        }

    def _load(self, directory):
        path = directory / STATE_FILE_NAME
        if not path.exists():
            return self._fresh_state()
        with path.open('rb') as stream:
            doc = json.loads(stream.read())
        if type(doc) is not dict:
            raise ValueError('corrupt state document')
        fresh = self._fresh_state()
        for key, default in fresh.items():
            doc.setdefault(key, default)
        if type(doc['devices']) is not dict or type(doc['queue']) is not list \
                or type(doc['next_offset']) is not int \
                or type(doc['last_acked']) is not int:
            raise ValueError('corrupt state document')
        if doc['audit'] is not None and type(doc['audit']) is not list:
            raise ValueError('corrupt audit view')
        if type(doc['desks']) is not list or any(
                type(name) is not str or not NAME.fullmatch(name)
                for name in doc['desks']):
            raise ValueError('corrupt desk roster')
        if type(doc['last_ack_at']) is not dict or any(
                type(name) is not str or not NAME.fullmatch(name)
                or type(number) is not int
                for name, number in doc['last_ack_at'].items()):
            raise ValueError('corrupt desk retry record')
        return doc

    def _persist_locked(self):
        """Atomically replace state.json on the currently eligible disk.

        Caller holds ``self._lock`` so every business transition lands on the
        active disk exactly once, including a transition committed while a
        relocation is copying an earlier snapshot.
        """
        self._write_state_doc(self.active_dir, self.state)

    def _write_state_doc(self, directory, state):
        """Atomically replace ``directory/state.json`` with ``state``."""
        payload = json.dumps(
            state, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
        tmp_path = directory / STATE_TMP_NAME
        with tmp_path.open('wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, directory / STATE_FILE_NAME)
        directory_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    # ------------------------------------------------------------- submit

    def _run_wave_batch(self, instrument, station, first, count, iterator):
        """Run the matching wave write and roll it back on any failure.

        Returns the batch context (or ``None`` when the delivery does not
        belong to the enabled pair).  A failure while writing the raw bytes
        or publishing the wave index is treated like a failed business
        commit: every touched segment is restored so the request stays
        all-or-nothing and the caller can reject it cleanly.
        """
        if self.wave is None:
            return None
        batch = self.wave.append_matching(
            instrument, station, first, count, iterator)
        if batch is None:
            return None
        try:
            batch.run()
        except OSError:
            batch.rollback()
            raise
        return batch

    def submit(self, payload, rules):
        """Adjudicate one submit; return the wire reply dict.

        Business rejections raise :class:`ProtocolError` without touching
        state.  The decision uses the rules snapshot passed by the session;
        retries of the latest accepted id return the stored reply untouched.
        """
        instrument, number, station, value = validate_submit(payload)

        with self._lock:
            devices = self.state['devices']
            device = devices.get(instrument)

            if device is None:
                if len(devices) >= MAX_DEVICES:
                    raise ProtocolError('device_limit')
                if number != 1:
                    raise ProtocolError('gap')
            else:
                last_id = device['id']
                if number == last_id:
                    if device['station'] == station and device['value'] == value:
                        # Cross-connection / post-restart retry of the latest
                        # accepted number: the original answer is immutable.
                        return copy.deepcopy(device['reply'])
                    raise ProtocolError('conflict')
                if number < last_id:
                    raise ProtocolError('expired')
                if number != last_id + 1:
                    raise ProtocolError('gap')

            # A new consecutive number is judged by the threshold active now.
            if station not in rules.limits:
                raise ProtocolError('unknown_station')

            alert = value >= rules.limits[station]
            if alert and len(self.state['queue']) >= QUEUE_CAPACITY:
                # The number and the queue both stay where they were.
                raise ProtocolError('full')

            if alert:
                self.state['next_offset'] += 1
                offset = self.state['next_offset']
            else:
                offset = None

            reply = {
                'instrument': instrument,
                'id': number,
                'station': station,
                'value': value,
                'alert': alert,
                'revision': rules.version,
                'offset': offset,
            }
            devices[instrument] = {
                'id': number,
                'station': station,
                'value': value,
                'reply': reply,
            }
            if alert:
                self.state['queue'].append({'offset': offset, 'event': reply})

            # Forensics first: the raw bytes and wave index are durable before
            # the business document, so an accepted id always has its value
            # recorded and a kill can never publish a value the business side
            # did not accept.  A later persist failure rolls the wave write
            # back so the whole request stays all-or-nothing.
            wave_batch = self._run_wave_batch(
                instrument, station, number, 1, iter((value,)))
            try:
                self._persist_locked()
            except OSError:
                if wave_batch is not None:
                    wave_batch.rollback()
                raise
            return copy.deepcopy(reply)

    # ------------------------------------------------------------- backfill

    def backfill_precheck(self, instrument, first, station, rules):
        """Reject a structurally valid batch without mutating anything.

        Mirrors the submit ordering: the starting number must continue the
        device's latest accepted id (``backfill_stale``), the station must be
        known under the revision captured at commit time (``unknown_station``),
        and registering a new device must stay within the 16-device cap
        (``device_limit``).  It also reserves nothing: the queue capacity is
        re-checked at commit time, once the batch's alert count is known.
        """
        with self._lock:
            devices = self.state['devices']
            device = devices.get(instrument)
            expected = 1 if device is None else device['id'] + 1
            if first != expected:
                raise ProtocolError('backfill_stale')
            if station not in rules.limits:
                raise ProtocolError('unknown_station')
            if device is None and len(devices) >= MAX_DEVICES:
                raise ProtocolError('device_limit')

    def inspect_backfill(self, spool, limit):
        """Stream the spool once to count alerts and remember the last sample.

        A deliverable batch can enqueue no more than the queue capacity, so a
        count alone decides ``full`` and the heavy alert records never need to
        accumulate; this keeps the two-million-sample path flat in memory.
        """
        alert_count = 0
        last_value = None
        for value in iter_backfill_samples(spool):
            last_value = value
            if value >= limit:
                alert_count += 1
        return alert_count, last_value

    def commit_backfill(self, instrument, first, station, spool, count,
                        alert_count, last_value, rules):
        """Adjudicate a validated batch and commit it as one transition.

        The threshold revision is the one passed in, captured by the session
        after the stream EOF.  Every alert is rebuilt in sample order on a
        second bounded streaming pass and given a dense queue offset exactly
        as individual submits would; if the batch needs more free slots than
        the queue has, ``full`` is raised before any id, offset or device
        record moves.
        """
        with self._lock:
            # Re-verify under the commit lock: another connection could have
            # advanced the device, changed the queue depth or filled devices
            # while the adjudication passes were running.
            devices = self.state['devices']
            device = devices.get(instrument)
            expected = 1 if device is None else device['id'] + 1
            if first != expected:
                raise ProtocolError('backfill_stale')
            if station not in rules.limits:
                raise ProtocolError('unknown_station')
            if device is None and len(devices) >= MAX_DEVICES:
                raise ProtocolError('device_limit')
            if alert_count > QUEUE_CAPACITY - len(self.state['queue']):
                raise ProtocolError('full')

            queue = self.state['queue']
            next_offset = self.state['next_offset']
            last_offset = None
            last_position = count - 1
            # The capacity check above bounds this list to the free queue
            # slots, so building it first keeps the durable state untouched
            # until the whole batch is rebuilt and the counts agree.
            new_events = []
            for position, value in enumerate(iter_backfill_samples(spool)):
                if value < rules.limits[station]:
                    continue
                number = first + position
                next_offset += 1
                reply = {
                    'instrument': instrument,
                    'id': number,
                    'station': station,
                    'value': value,
                    'alert': True,
                    'revision': rules.version,
                    'offset': next_offset,
                }
                new_events.append({'offset': next_offset, 'event': reply})
                # The device record stores the last sample's own judgment.
                if position == last_position:
                    last_offset = next_offset
            if len(new_events) != alert_count:
                # The spool is immutable between the two passes, so this is a
                # genuine internal fault rather than a wire-level rejection.
                raise RuntimeError('backfill alert count mismatch')
            queue.extend(new_events)
            self.state['next_offset'] = next_offset

            last_id = first + count - 1
            devices[instrument] = {
                'id': last_id,
                'station': station,
                'value': last_value,
                'reply': {
                    'instrument': instrument,
                    'id': last_id,
                    'station': station,
                    'value': last_value,
                    'alert': last_value >= rules.limits[station],
                    'revision': rules.version,
                    'offset': last_offset,
                },
            }
            # Raw-wave forensics for the enabled pair: a fresh bounded pass
            # over the immutable spool, durable before the business document.
            # A wave or business persist failure rolls the wave write back so
            # the batch rejection stays all-or-nothing.
            spool.seek(0)
            wave_batch = self._run_wave_batch(
                instrument, station, first, count,
                iter_backfill_samples(spool))
            try:
                self._persist_locked()
            except OSError:
                if wave_batch is not None:
                    wave_batch.rollback()
                raise

        return {
            'backfilled': count,
            'last': last_id,
            'alerts': alert_count,
            'revision': rules.version,
        }

    # ----------------------------------------------------------- duty desk

    def _require_desk(self, station):
        """Validate a desk station name and its registration."""
        if type(station) is not str or not NAME.fullmatch(station):
            raise ProtocolError('invalid_desk_request')
        if station not in self.state['desks']:
            raise ProtocolError('unknown_desk')

    @staticmethod
    def _station_head(queue, station):
        """Smallest unconfirmed offset belonging to ``station``, or None."""
        for item in queue:
            if item['event']['station'] == station:
                return item
        return None

    def _pending_head_offset(self):
        """Offset of the global head while any desk case is pending, or None.

        A pending alert stays in the shared queue; only when it reaches the
        global head does it also block the global ``next``/``ack`` entries.
        """
        if not self._ack_pending:
            return None
        queue = self.state['queue']
        if queue and queue[0]['offset'] in self._ack_pending.values():
            return queue[0]['offset']
        return None

    def next_event(self):
        """Return the current global queue head's original reply, or None.

        If that head is a desk case mid-write (``ack_pending`` at its own
        station), the global entry surfaces the same ``ack_pending`` error.
        """
        with self._lock:
            if self._pending_head_offset() is not None:
                raise ProtocolError('ack_pending')
            queue = self.state['queue']
            if not queue:
                return None
            return copy.deepcopy(queue[0]['event'])

    def next_at(self, station):
        """Return this station's smallest unconfirmed alert, or None.

        While one of the station's own case writes is unsettled the read is
        answered ``ack_pending``; alerts queued before the station left the
        threshold rules remain readable until confirmed.
        """
        with self._lock:
            self._require_desk(station)
            if station in self._ack_pending:
                raise ProtocolError('ack_pending')
            head = self._station_head(self.state['queue'], station)
            return None if head is None else copy.deepcopy(head['event'])

    def ack(self, number):
        """Acknowledge the global head identified by ``number``.

        A repeat of the most recent successful global ack is the lost-reply
        retry and is answered identically even after the head has advanced or
        the process restarted; the retry record only advances for confirms
        completed through this global entry.  Every other number is
        ``out_of_order``.  A head whose own desk case is mid-write answers
        ``ack_pending``.
        """
        if type(number) is not int:
            raise ValueError('ack requires a positive integer')
        if number <= 0:
            raise ProtocolError('out_of_order')

        with self._lock:
            if number == self.state['last_acked']:
                return number
            queue = self.state['queue']
            if queue and queue[0]['offset'] == number:
                if number in self._ack_pending.values():
                    raise ProtocolError('ack_pending')
                head = queue.pop(0)
                self.state['last_acked'] = number
                # A global confirm also settles the per-station retry record
                # so the desk's identical request replays this receipt.
                station = head['event']['station']
                if station in self.state['desks']:
                    self.state['last_ack_at'][station] = number
                self._persist_locked()
                return number
            raise ProtocolError('out_of_order')

    # ------------------------------------------------------- wave forensics

    def _find_pending_alert(self, offset):
        """Return the queue item whose global offset is ``offset`` or None."""
        for item in self.state['queue']:
            if item['offset'] == offset:
                return item
        return None

    def wave_alert(self, offset):
        """Resolve a pending wave request to its enabling-pair alert.

        Returns the alert's original submit reply when it is still pending and
        belongs to the enabled (instrument, station) pair; raises
        ``unknown_wave`` otherwise (no such pending alert, or one owned by a
        different instrument/station).
        """
        with self._lock:
            item = self._find_pending_alert(offset)
            if item is None:
                raise ProtocolError('unknown_wave')
            event = item['event']
            if (event['instrument'] != self.wave.instrument
                    or event['station'] != self.wave.station):
                raise ProtocolError('unknown_wave')
            return copy.deepcopy(event)

    def remote_ack(self, offset, rules):
        """Remote case-closing of the global head from the duty connection.

        Only the current global queue head may be confirmed and only when it
        belongs to the enabled (instrument, station) pair; every other number
        keeps the original global ``ack`` error semantics except that a
        different instrument's head reads ``unknown_wave``.  A legal repeat of
        the most recent successful global confirm returns its original receipt
        unchanged.

        Recovery is accepted only when (1) the 64-sample window ending at the
        alert's own id is fully inside the current retained wave coverage,
        (2) the instrument's latest accepted id is later than the alert and
        still maps to the enabled station, and (3) that latest value is below
        the station's current rule limit — a station the current revision no
        longer carries is ``not_recovered`` rather than a rule error.
        """
        if type(offset) is not int or isinstance(offset, bool):
            raise ValueError('remote_ack requires a positive integer')
        if offset <= 0:
            raise ProtocolError('out_of_order')

        with self._lock:
            # Lost-reply retry: the most recent successful global confirm
            # (whether done through ack or remote_ack) always replays.
            if offset == self.state['last_acked']:
                return offset
            queue = self.state['queue']
            if not queue or queue[0]['offset'] != offset:
                # The requested offset is not the current head.  When that
                # head belongs to a different instrument/station the pair has
                # no case here (unknown_wave); every other non-head number
                # keeps the original global ordering error.
                head = queue[0] if queue else None
                if (head is not None
                        and (head['event']['instrument']
                             != self.wave.instrument
                             or head['event']['station']
                             != self.wave.station)):
                    raise ProtocolError('unknown_wave')
                raise ProtocolError('out_of_order')

            head = queue[0]
            event = head['event']
            if (event['instrument'] != self.wave.instrument
                    or event['station'] != self.wave.station):
                raise ProtocolError('unknown_wave')
            if offset in self._ack_pending.values():
                raise ProtocolError('ack_pending')

            alert_id = event['id']
            station = event['station']
            device = self.state['devices'].get(self.wave.instrument)
            # The retained 64-point window ending at the alert id.
            if not self.wave.covers(alert_id, WAVE_REMOTE_WINDOW):
                raise ProtocolError('wave_missing')
            # The instrument must have produced a newer accepted sample that
            # still belongs to the enabled station.
            if device is None or device['id'] <= alert_id \
                    or device['station'] != self.wave.station:
                raise ProtocolError('not_recovered')
            limit = rules.limits.get(station)
            # A rule revision that retired the station cannot prove recovery.
            if limit is None:
                raise ProtocolError('not_recovered')
            if device['value'] >= limit:
                raise ProtocolError('not_recovered')

            # All evidence holds: consume the alert exactly like a global ack.
            queue.pop(0)
            self.state['last_acked'] = offset
            if station in self.state['desks']:
                self.state['last_ack_at'][station] = offset
            self._persist_locked()
            return offset

    def ack_at(self, station, number):
        """Confirm this station's queue head from its own duty desk.

        The two entries consume the same shared queue, so every successful
        confirm removes the alert both globally and from the station view.
        A retry of the station's most recent successful confirm (including one
        completed through the global ``ack`` entry) returns the original
        receipt; every other non-head number is ``out_of_order``.

        The case's first durable write runs on a per-station staging file
        without holding the business lock, so another station can settle its
        own cases and the instruments can refill freed slots while this write
        is in flight.  During that window the station's reads and repeated
        confirms answer ``ack_pending`` and the alert keeps its global slot.
        An explicit write failure that committed nothing answers
        ``ack_retry`` and leaves the alert claimable and re-confirmable.
        """
        if type(number) is not int or isinstance(number, bool):
            raise ProtocolError('invalid_desk_request')
        with self._lock:
            self._require_desk(station)
            # A settled confirm always wins over any later in-flight check.
            if number == self.state['last_ack_at'].get(station):
                return number
            if station in self._ack_pending:
                raise ProtocolError('ack_pending')
            if number <= 0:
                raise ProtocolError('invalid_desk_request')
            if self._moving:
                raise ProtocolError('relocate_busy')
            head = self._station_head(self.state['queue'], station)
            if head is None or head['offset'] != number:
                raise ProtocolError('out_of_order')
            offset = head['offset']
            snapshot = copy.deepcopy(self.state)
            # Mark the case in flight and keep its alert in the shared queue.
            self._ack_pending[station] = offset

        # First durable write, deliberately outside the business lock: only
        # this station's desk is parked; every other station and the global
        # queue keep serving.  The staging file is never renamed, so a forced
        # kill leaves only the untouched committed state.json behind.
        try:
            self._persist_ack_staging(station, snapshot)
        except (AckPersistError, OSError) as exc:
            with self._lock:
                # Only clear the marker if this request still owns it.
                if self._ack_pending.get(station) == offset:
                    del self._ack_pending[station]
            self._discard_ack_staging(station)
            raise ProtocolError('ack_retry') from exc

        try:
            with self._lock:
                # Re-check under the lock: only this station's own settled
                # retry could have changed the picture, and it was handled up
                # front.  Defensively treat a vanished alert as a settled case.
                if number == self.state['last_ack_at'].get(station):
                    self._ack_pending.pop(station, None)
                    return number
                queue = self.state['queue']
                current = self._station_head(queue, station)
                if current is None or current['offset'] != offset:
                    self._ack_pending.pop(station, None)
                    raise ProtocolError('out_of_order')
                queue.pop(queue.index(current))
                self.state['last_ack_at'][station] = offset
                # The atomic replace either lands or raises; a raise means the
                # committed document was never superseded, so nothing took
                # effect and the identical request can be retried.
                self._persist_locked()
                self._ack_pending.pop(station, None)
        except OSError as exc:
            with self._lock:
                if self._ack_pending.get(station) == offset:
                    del self._ack_pending[station]
            raise ProtocolError('ack_retry') from exc
        finally:
            self._discard_ack_staging(station)
        return offset

    def _ack_staging_path(self, station):
        return self.active_dir / f'{DESK_ACK_TMP_PREFIX}{station}.tmp'

    def _discard_ack_staging(self, station):
        try:
            self._ack_staging_path(station).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass

    def _persist_ack_staging(self, station, document):
        """First durable case-closing write on a per-station staging file."""
        # The test gate is consulted on every staging write while a marker is
        # installed, so a hold/fail introduced after earlier writes is still
        # honored; with no marker the write proceeds at once.
        self._desk_first_write_gate(station)
        payload = json.dumps(
            document, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
        staging = self._ack_staging_path(station)
        with staging.open('wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())

    @staticmethod
    def _desk_first_write_gate(station):
        """Test-only gate around a station's case-closing write.

        A ``hold-<station>`` marker parks the write until removed; a
        ``fail-<station>`` marker makes it fail explicitly.  With no hook
        directory or no marker the call returns immediately, so production and
        ungated test traffic never pay any cost beyond an env lookup.
        """
        hook = os.environ.get(DESK_HOOK_VAR)
        if not hook:
            return
        hook_dir = Path(hook)
        hold = hook_dir / f'hold-{station}'
        fail = hook_dir / f'fail-{station}'
        try:
            if fail.exists():
                raise AckPersistError('desk write failed on demand')
            if not hold.exists():
                return
            end = time.monotonic() + 30
            while hold.exists():
                if fail.exists():
                    raise AckPersistError('desk write failed on demand')
                time.sleep(0.005)
                if time.monotonic() >= end:
                    raise AckPersistError('desk write gate timed out')
            if fail.exists():
                raise AckPersistError('desk write failed on demand')
        except OSError as exc:
            if isinstance(exc, AckPersistError):
                raise
            raise AckPersistError(str(exc)) from exc

    # ------------------------------------------------------------- review

    def audit_open(self):
        """Freeze the current pending alerts; a repeat returns the same view."""
        with self._lock:
            if self.state['audit'] is None:
                self.state['audit'] = [
                    copy.deepcopy(item['event']) for item in self.state['queue']]
                self._persist_locked()

    def audit_after(self, number):
        """First frozen event with offset > number, or None at the end."""
        if type(number) is not int or number < 0:
            raise ValueError('audit_after requires a non-negative integer')
        with self._lock:
            view = self.state['audit']
            if view is None:
                raise ProtocolError('audit_closed')
            for event in view:
                if event['offset'] is not None and event['offset'] > number:
                    return copy.deepcopy(event)
            return None

    def audit_close(self):
        """End the review; closing an already closed review is retryable."""
        with self._lock:
            if self.state['audit'] is not None:
                self.state['audit'] = None
                self._persist_locked()

    # ----------------------------------------------------------- relocation

    def storage_status(self):
        """Report only the disk currently eligible to take business state."""
        with self._lock:
            return {'active': self._active_role, 'moving': self._moving}

    def relocate(self):
        """Start the one-way move to the standby disk.

        Returns the terminal reply dict (``{"active": "standby"}`` on
        success or a wire ``{"error": ...}`` document).  The heavy copy runs
        in a background thread so the requesting connection stays free and a
        second request observes ``relocate_busy`` while the move is in flight.
        """
        if not self._relocation_enabled:
            return {'error': 'relocate_unavailable'}

        with self._lock:
            # A completed move is idempotent and must be answerable even while
            # the single relocation slot happens to be held: the repeat
            # returns the original success receipt.
            if self._active_role == 'standby':
                return {'active': 'standby'}
            # A desk case sitting in its first durable write must settle on
            # the current disk before the eligible disk can change.
            if self._ack_pending:
                return {'error': 'relocate_busy'}

        # Non-blocking claim of the single relocation slot.  Acquiring it
        # proves no move is active: a completed move never holds this lock,
        # and the standby check above already handled the idempotent repeat.
        if not self._relocate_lock.acquire(blocking=False):
            return {'error': 'relocate_busy'}
        with self._lock:
            self._moving = True

        thread = Thread(target=self._run_relocation, name='state-relocate',
                        daemon=True)
        thread.start()
        thread.join()
        # ``join`` returning means the worker cleared ``moving`` and released
        # the slot lock, so this read observes only a terminal role.
        with self._lock:
            if self._active_role == 'standby':
                return {'active': 'standby'}
            return {'error': 'relocate_failed'}

    def _run_relocation(self):
        """Copy the document to the standby disk and flip the route once."""
        try:
            self._copy_to_standby()
            copy_failed = False
        except (StandbyWriteError, OSError, ValueError):
            copy_failed = True
        # All state flags settle under the business lock; only the slot lock
        # is released afterwards, so a joined relocate call never observes a
        # stale ``moving`` value.
        with self._lock:
            if not copy_failed:
                # From here on the route is the only authority: make the
                # standby the single eligible disk while business
                # transitions are paused, then resume writes on the new disk.
                if self._flip_route_to_standby():
                    self.dir = self.standby_dir
                    self.active_dir = self.standby_dir
                    self._active_role = 'standby'
                else:
                    # The route could not name the standby; the primary
                    # document was never superseded and a repaired move can
                    # be retried.
                    copy_failed = True
            if copy_failed:
                # An explicit or I/O failure before the standby earned write
                # rights leaves every confirmed state on the primary disk.
                self._active_role = 'primary'
            self._moving = False
        self._relocate_lock.release()

    def _flip_route_to_standby(self):
        """Publish ``standby`` in the control directory; caller holds the lock.

        Returns True only when the route durably names the standby.  If an
        I/O error happens around the atomic replace, the route document is
        re-read: its rename is all-or-nothing so it names either the old
        ``primary`` (rollback, return False) or a complete ``standby``
        (commit, return True) — never a torn value.
        """
        try:
            self._write_route('standby')
            return True
        except OSError:
            route_path = self.route_dir / ROUTE_FILE_NAME
            try:
                on_disk = self._read_route(route_path)
            except (OSError, StorageRecoveryError):
                return False
            return on_disk == 'standby'

    def _copy_to_standby(self):
        """First standby snapshot outside the business lock, then a final
        locked catch-up so every confirmed transition is on the new disk.

        The very first durable standby write goes through the test gate and
        happens while business requests keep committing to the primary disk,
        which is what keeps their loopback latency inside one second.
        """
        with self._lock:
            snapshot = copy.deepcopy(self.state)
        self._persist_document(self.standby_dir, snapshot, first=True)

        with self._lock:
            if self._active_role != 'primary':
                return
            # Catch up anything committed on the primary while the first
            # snapshot was in flight; the lock means no transition can be lost.
            self._persist_document(self.standby_dir, self.state)

    @staticmethod
    def _standby_first_write_gate(directory):
        """Test-only gate around the first durable write to ``directory``.

        A ``hold`` marker in the hook directory parks the relocation here
        (the real deployment never sets the environment variable); removing
        it lets the write proceed.  A ``fail`` marker makes this first write
        fail explicitly, exercising the recoverable ``relocate_failed`` path.
        """
        hook = os.environ.get(STANDBY_HOOK_VAR)
        if not hook:
            return
        hook_dir = Path(hook)
        hold = hook_dir / 'hold'
        fail = hook_dir / 'fail'
        try:
            if fail.exists():
                raise StandbyWriteError('standby write failed on demand')
            end = time.monotonic() + 30
            while hold.exists():
                if fail.exists():
                    raise StandbyWriteError('standby write failed on demand')
                time.sleep(0.005)
                if time.monotonic() >= end:
                    raise StandbyWriteError('standby write gate timed out')
            if fail.exists():
                raise StandbyWriteError('standby write failed on demand')
        except OSError as exc:
            if isinstance(exc, StandbyWriteError):
                raise
            raise StandbyWriteError(str(exc)) from exc

    def _persist_document(self, directory, document, first=False):
        """Atomically write ``document`` into ``directory``'s state.json."""
        if first:
            self._standby_first_write_gate(directory)
        payload = json.dumps(
            document, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
        tmp_path = directory / STATE_TMP_NAME
        try:
            with tmp_path.open('wb') as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp_path, directory / STATE_FILE_NAME)
            directory_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            # A failed attempt must leave the "empty new disk" precondition
            # intact so a repaired disk can be retried directly.
            try:
                tmp_path.unlink()
            except FileNotFoundError:
                pass
            raise


class Attempt:
    """One accepted SIGHUP reload, owned by a single reader thread."""

    __slots__ = ('aid', 'path', 'cancel', 'thread', 'fd')

    def __init__(self, aid, path):
        self.aid = aid
        self.path = path
        self.cancel = Event()
        self.thread = None
        self.fd = -1


class Gateway(ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, rules_path, port, store=None):
        self.path = rules_path
        initial = load(rules_path)

        # Persistent submit/alert/audit state; None keeps the legacy-only
        # gateway exactly as it was before --state-dir was introduced.
        self.store = store
        self._state_lock = Lock()
        self._active = initial
        # attempt 0 is the configuration loaded at startup.
        self._attempt_seq = 0
        self._reload_state = 'ready'      # loading | ready | rejected
        self._reload_error = None
        # station -> version of the most recent effective revision that removed it
        self._removed_revision = {}
        self._attempts = {}

        self.slots = BoundedSemaphore(16)
        super().__init__(('127.0.0.1', port), Session)

    # ------------------------------------------------------------------ reloads

    def handle_sighup(self, signum, frame):
        # Runs in the main thread inside the signal handler: never block here.
        self.accept_reload()

    def refresh(self):
        """Legacy entry point used by the original SIGHUP wiring."""
        return self.accept_reload()

    @property
    def state(self):
        """Legacy ``(active_rules, reload_field)`` view of the gateway."""
        _, reload_field = self.status_field()
        return self._active, reload_field

    def accept_reload(self):
        """Accept a new reload attempt.  Every SIGHUP gets a fresh attempt id."""
        with self._state_lock:
            self._attempt_seq += 1
            attempt = Attempt(self._attempt_seq, self.path)
            self._attempts[attempt.aid] = attempt
            self._reload_state = 'loading'
            self._reload_error = None
            thread = Thread(target=self._run_attempt, args=(attempt,),
                            name=f'rules-reload-{attempt.aid}', daemon=True)
            attempt.thread = thread
            thread.start()
        return attempt.aid

    def current_rules(self):
        # Rules instances are immutable and the reference is swapped atomically.
        return self._active

    def reload_status(self):
        with self._state_lock:
            return {
                'attempt': self._attempt_seq,
                'revision': self._active.version,
                'state': self._reload_state,
            }

    def status_field(self):
        """The legacy ``status`` reply's reload field."""
        with self._state_lock:
            state = self._reload_state
            if state == 'loading':
                return self._active.version, 'loading'
            if state == 'ready':
                return self._active.version, 'ready'
            return self._active.version, (self._reload_error or 'rejected')

    def binding_revoked(self, station, watch_revision):
        """True if an effective revision after the watch removed this station."""
        with self._state_lock:
            removed_at = self._removed_revision.get(station, 0)
        return removed_at > watch_revision

    def _run_attempt(self, attempt):
        try:
            raw = self._read_transfer(attempt)
            if attempt.cancel.is_set():
                return
            candidate = parse_rules(raw)
            self._complete(attempt, rules=candidate)
        except _Cancelled:
            return
        except (ValueError, RecursionError, OSError) as exc:
            # Any failure while reading or validating the candidate rejects
            # this attempt; the last effective rules and bindings stay live.
            self._complete(attempt, error=exc)
        finally:
            self._close_fd(attempt)

    def _read_transfer(self, attempt):
        """Read until the input transfer ends (EOF) or the attempt is superseded.

        A FIFO publisher that has sent a complete JSON document but keeps its
        write end open does not reach EOF, so the candidate stays pending.
        The descriptor is non-blocking and polled so a superseded waiter can
        close its read end promptly.
        """
        fd = os.open(attempt.path, os.O_RDONLY | os.O_NONBLOCK)
        attempt.fd = fd
        payload = bytearray()
        total = 0
        oversized = False

        while True:
            if attempt.cancel.is_set():
                raise _Cancelled()
            readable, _, _ = select.select([fd], [], [], READ_TICK)
            if attempt.cancel.is_set():
                raise _Cancelled()
            if not readable:
                continue
            while True:
                if attempt.cancel.is_set():
                    raise _Cancelled()
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    break
                if not chunk:
                    if oversized or total > MAX_RULE_BYTES:
                        raise ValueError('rule file exceeds byte limit')
                    return bytes(payload)
                total += len(chunk)
                if not oversized:
                    payload.extend(chunk)
                    if len(payload) > MAX_RULE_BYTES:
                        oversized = True
                        payload = bytearray()

    def _close_fd(self, attempt):
        fd = attempt.fd
        if fd != -1:
            attempt.fd = -1
            try:
                os.close(fd)
            except OSError:
                pass

    def _retire_predecessors(self, aid):
        """Cancel and close every still-pending older attempt.

        Joining the reader threads before the successor becomes observable
        guarantees that an exclusive FIFO publisher whose reader we held has
        already lost its last read end: its next write gets EPIPE immediately.
        """
        older = []
        with self._state_lock:
            for candidate in self._attempts.values():
                if candidate.aid < aid:
                    candidate.cancel.set()
                    older.append(candidate)
        for candidate in older:
            if candidate.thread is not None:
                candidate.thread.join(timeout=2.0)
            # The reader closes its own fd in its finally block; close here as
            # a belt-and-braces fallback if the thread already exited.
            self._close_fd(candidate)

    def _complete(self, attempt, rules=None, error=None):
        aid = attempt.aid
        with self._state_lock:
            if aid != self._attempt_seq:
                # A newer SIGHUP was accepted first: this candidate has lost
                # eligibility and can never take effect.
                return

        # Tear down older unfinished inputs before this terminal state is
        # published, so held FIFO publishers observe disconnect right away.
        self._retire_predecessors(aid)

        with self._state_lock:
            if aid != self._attempt_seq:
                # A newer attempt was accepted while we were retiring.
                return

            if error is not None:
                self._reload_state = 'rejected'
                self._reload_error = str(error)
                return

            active = self._active
            if rules.version <= active.version:
                self._reload_state = 'rejected'
                self._reload_error = 'revision must increase'
                return

            removed = set(active.limits) - set(rules.limits)
            self._active = rules
            for station in removed:
                self._removed_revision[station] = rules.version
            self._reload_state = 'ready'
            self._reload_error = None

    # ------------------------------------------------------------- TCP serving

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class _Cancelled(Exception):
    """Raised internally when a waiting attempt is superseded."""


class Session(StreamRequestHandler):
    # Blocking reads keep an established instrument connection alive for as
    # long as the client wants; the gateway still caps concurrent sessions.
    timeout = None
    disable_nagle_algorithm = True

    station = None
    binding_revision = 0
    sequence = 0

    def handle(self):
        while True:
            try:
                raw = self.rfile.readline(MAX_LINE + 1)
                if not raw:
                    return
                # A backfill owns its connection: once the opening line claims
                # the bulk protocol no newline JSON request follows it.
                store = getattr(self.server, 'store', None)
                if store is not None and self._is_backfill_line(raw):
                    self.serve_backfill(raw, store)
                    return
                # A wave download likewise owns its dedicated connection and
                # speaks one JSON line followed by raw big-endian bytes.
                if (store is not None and store.wave is not None
                        and self._is_wave_line(raw)):
                    self.serve_wave(raw, store)
                    return
                if len(raw) > MAX_LINE or not raw.endswith(b'\n'):
                    return
                try:
                    reply = self.evaluate(json.loads(raw))
                except ProtocolError as exc:
                    reply = {'error': exc.code}
                except (ValueError, RecursionError) as exc:
                    reply = {'error': str(exc)}
                self.wfile.write(json.dumps(reply).encode() + b'\n')
            except OSError:
                return

    @staticmethod
    def _is_backfill_line(raw):
        """Recognize a backfill opening line without fully trusting its shape."""
        if len(raw) > MAX_LINE or not raw.endswith(b'\n'):
            # A line that claims backfill but is malformed/oversized must still
            # be rejected as a backfill rather than dropped by the legacy path.
            return b'"backfill"' in raw[:MAX_LINE + 1]
        try:
            request = json.loads(raw)
        except ValueError:
            return False
        return type(request) is dict and 'backfill' in request

    def _send_reply(self, reply):
        self.wfile.write(json.dumps(reply).encode() + b'\n')
        self.wfile.flush()

    def serve_backfill(self, raw, store):
        """Run one bulk backfill on this dedicated connection.

        The sequence is: validate the header, take the single backfill slot
        (``backfill_busy`` otherwise), answer ``ready``, spool and validate the
        compressed stream up to the write-side EOF, and only then adjudicate
        against the revision effective at EOF and commit atomically.  Every
        rejection leaves the durable state untouched.
        """
        try:
            try:
                request = json.loads(raw)
            except ValueError as exc:
                raise InvalidBackfill() from exc
            instrument, station, first = validate_backfill_header(request)

            if not store.begin_backfill():
                self._send_reply({'error': 'backfill_busy'})
                return
            try:
                self._send_reply({'backfill': 'ready'})
                spool = tempfile.SpooledTemporaryFile(max_size=65536)
                try:
                    count = receive_backfill_stream(self.connection, spool)
                    # Numbering stays inside the original submit id range;
                    # this is a structural (invalid_backfill) failure checked
                    # before any business-rule validation.
                    if first > MAX_ID - count + 1:
                        raise InvalidBackfill()
                    # The revision is deliberately captured after the stream
                    # EOF: the batch is judged by the rules then in force.
                    rules = self.server.current_rules()
                    store.backfill_precheck(instrument, first, station, rules)
                    alert_count, last_value = store.inspect_backfill(
                        spool, rules.limits[station])
                    result = store.commit_backfill(
                        instrument, first, station, spool, count,
                        alert_count, last_value, rules)
                finally:
                    spool.close()
                self._send_reply(result)
            finally:
                store.end_backfill()
        except InvalidBackfill:
            self._safe_reply({'error': 'invalid_backfill'})
        except ProtocolError as exc:
            self._safe_reply({'error': exc.code})
        except OSError:
            # The instrument vanished mid-transfer; nothing was committed
            # unless a reply had already been produced.
            pass

    def _safe_reply(self, reply):
        try:
            self._send_reply(reply)
        except OSError:
            pass

    @staticmethod
    def _is_wave_line(raw):
        """Recognize a wave download opening line without trusting its shape."""
        if len(raw) > MAX_LINE or not raw.endswith(b'\n'):
            return b'"wave"' in raw[:MAX_LINE + 1]
        try:
            request = json.loads(raw)
        except ValueError:
            return False
        return type(request) is dict and 'wave' in request

    @staticmethod
    def _validate_wave_request(raw):
        """Validate the ``{"wave": {"offset": n, "count": k}}`` opening line."""
        try:
            request = json.loads(raw)
        except ValueError as exc:
            raise ProtocolError('invalid_wave') from exc
        if type(request) is not dict or set(request) != {'wave'}:
            raise ProtocolError('invalid_wave')
        payload = request['wave']
        if type(payload) is not dict or set(payload) != {'offset', 'count'}:
            raise ProtocolError('invalid_wave')
        offset, count = payload['offset'], payload['count']
        # Booleans are ints in Python but are never legal wire integers.
        if (type(offset) is not int or isinstance(offset, bool)
                or not 1 <= offset <= MAX_ID):
            raise ProtocolError('invalid_wave')
        if (type(count) is not int or isinstance(count, bool)
                or not 1 <= count <= WAVE_WINDOW):
            raise ProtocolError('invalid_wave')
        return offset, count

    def serve_wave(self, raw, store):
        """Serve one forensic wave download on its dedicated connection.

        Only one download may be in flight; the slot is taken before the
        evidence window is frozen and released as soon as the reader goes
        away, so a disconnect frees it immediately.  ``ready`` pins an
        immutable copy of the window: later confirms, roll-over and restarts
        cannot alter the bytes that follow.

        Request legality is established before the single download slot is
        touched, so a malformed, unknown or uncovered request answers its own
        error even while another download is held; only an otherwise legal
        download ever observes ``wave_busy``.
        """
        wave = store.wave
        try:
            offset, count = self._validate_wave_request(raw)
            # Resolve the alert before touching the slot: a missing or foreign
            # alert is unknown_wave regardless of download traffic.
            event = store.wave_alert(offset)
            # Pre-check coverage while no evidence is pinned; freeze()
            # re-checks atomically under the wave lock below.
            if not wave.covers(event['id'], count):
                self._safe_reply({'error': 'wave_missing'})
                return
            if not wave.begin_download():
                self._safe_reply({'error': 'wave_busy'})
                return
            try:
                first_id, pieces = wave.freeze(event['id'], count)
                # Flush the ready line immediately so the reader can observe
                # it (and pause) before the raw body starts streaming.
                self._send_reply(
                    {'wave': 'ready', 'first': first_id, 'count': count})
                # The pinned descriptor is independent of ring roll-over and
                # of the alert being confirmed while the bytes are in flight.
                # Write the body straight to the raw socket (not the buffered
                # wfile) so a paused reader applies real back-pressure and the
                # download slot stays held until the bytes are delivered.
                wave.stream_pieces(pieces, self.connection.sendall)
            finally:
                wave.end_download()
        except ProtocolError as exc:
            self._safe_reply({'error': exc.code})
        except OSError:
            # The reader paused or vanished; its slot is released above and
            # any partially sent download is simply abandoned.
            pass

    @staticmethod
    def _desk_station(payload):
        """Validate the ``{"next_at": STATION}`` inner value's shape."""
        if type(payload) is not str or not NAME.fullmatch(payload):
            raise ProtocolError('invalid_desk_request')
        return payload

    @staticmethod
    def _desk_ack(payload):
        """Validate the ``{"ack_at": {"station", "offset"}}`` inner object."""
        if type(payload) is not dict or set(payload) != {'station', 'offset'}:
            raise ProtocolError('invalid_desk_request')
        station = payload['station']
        number = payload['offset']
        if type(station) is not str or not NAME.fullmatch(station):
            raise ProtocolError('invalid_desk_request')
        # Booleans are ints in Python; they never qualify as offsets.
        if type(number) is not int or isinstance(number, bool) \
                or not 1 <= number <= MAX_ID:
            raise ProtocolError('invalid_desk_request')
        return station, number

    def evaluate_stateful(self, request, rules, store):
        """Dispatch the ``--state-dir`` protocol.

        Returns the ``_STATEFUL_UNHANDLED`` sentinel for requests that belong
        to the legacy watch/sample/status/reload contract.
        """
        keys = request.keys()

        if keys == {'submit'}:
            return store.submit(request['submit'], rules)

        if keys == {'next'}:
            if request['next'] is not True:
                raise ValueError('expected {"next": true}')
            return {'event': store.next_event()}

        if keys == {'ack'}:
            return {'acked': store.ack(request['ack'])}

        if keys == {'remote_ack'}:
            number = request['remote_ack']
            if type(number) is not int or isinstance(number, bool) \
                    or number <= 0:
                raise ValueError('remote_ack requires a positive integer')
            return {'acked': store.remote_ack(number, rules)}

        if keys == {'next_at'}:
            return {'event': store.next_at(
                self._desk_station(request['next_at']))}

        if keys == {'ack_at'}:
            station, number = self._desk_ack(request['ack_at'])
            return {'acked': store.ack_at(station, number)}

        if keys == {'audit'}:
            action = request['audit']
            if action == 'open':
                store.audit_open()
                return {'audit': 'open'}
            if action == 'close':
                store.audit_close()
                return {'audit': 'closed'}
            raise ValueError('audit action must be "open" or "close"')

        if keys == {'audit_after'}:
            return {'event': store.audit_after(request['audit_after'])}

        if keys == {'relocate'}:
            if request['relocate'] is not True:
                raise ValueError('expected {"relocate": true}')
            return store.relocate()

        if keys == {'storage_status'}:
            if request['storage_status'] is not True:
                raise ValueError('expected {"storage_status": true}')
            return store.storage_status()

        return _STATEFUL_UNHANDLED

    def evaluate(self, request):
        server = self.server
        # One immutable revision snapshot for the whole request: the alert
        # decision, station and reported revision always agree.
        rules = server.current_rules()

        if type(request) is not dict:
            raise ValueError('expected an object')

        store = getattr(server, 'store', None)
        if store is not None:
            stateful_reply = self.evaluate_stateful(request, rules, store)
            if stateful_reply is not _STATEFUL_UNHANDLED:
                return stateful_reply

        if request.keys() == {'status'} and request['status'] is True:
            revision, reload = server.status_field()
            return {'revision': revision, 'reload': reload}

        if request.keys() == {'reload_status'} and request['reload_status'] is True:
            return server.reload_status()

        if request.keys() == {'watch'}:
            station = request['watch']
            if type(station) is not str or station not in rules.limits:
                raise ValueError('unknown station')
            self.station = station
            self.binding_revision = rules.version
            return {'watching': station, 'revision': rules.version}

        if (request.keys() != {'sample'}
                or type(request['sample']) is not int
                or abs(request['sample']) > 1000000):
            raise ValueError('expected an integer sample within range')

        station = self.station
        if (station is None
                or station not in rules.limits
                or server.binding_revoked(station, self.binding_revision)):
            raise ValueError('choose a currently configured station')

        self.sequence += 1
        return {
            'alert': request['sample'] >= rules.limits[station],
            'sequence': self.sequence,
            'revision': rules.version,
            'station': station,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('rules', type=Path)
    parser.add_argument('--port', type=int, default=0)
    parser.add_argument('--state-dir', type=Path, default=None,
                        help='enable persistent retryable submit and alert '
                             'delivery in DIR (reusable across restarts)')
    parser.add_argument('--standby-state-dir', type=Path, default=None,
                        help='empty directory on the replacement disk that '
                             'receives the state during a one-way relocation')
    parser.add_argument('--state-route-dir', type=Path, default=None,
                        help='small control directory identifying the disk '
                             'currently eligible to carry business state')
    parser.add_argument('--desk-station', action='append', default=[],
                        metavar='STATION',
                        help='register an independent per-station duty desk '
                             '(repeatable, at most 16 distinct stations); only '
                             'seeds a brand-new --state-dir and is reused from '
                             'the persisted roster on later restarts')
    parser.add_argument('--wave-dir', type=Path, default=None,
                        help='enable raw-wave forensics in DIR for one '
                             'instrument/station pair; disjoint from the '
                             'business and relocation control directories')
    parser.add_argument('--wave-instrument', default=None,
                        help='instrument whose accepted samples the wave '
                             'store records (requires --wave-dir)')
    parser.add_argument('--wave-station', default=None,
                        help='station whose accepted samples the wave store '
                             'records (requires --wave-dir)')
    args = parser.parse_args()

    standby, route = args.standby_state_dir, args.state_route_dir
    if (standby is None) != (route is None):
        parser.error('--standby-state-dir and --state-route-dir must be '
                     'supplied together')
    if standby is not None and args.state_dir is None:
        parser.error('--standby-state-dir and --state-route-dir require '
                     '--state-dir')
    if args.desk_station and args.state_dir is None:
        parser.error('--desk-station requires --state-dir')
    if any(not NAME.fullmatch(name) for name in args.desk_station):
        parser.error('desk stations must match [a-z0-9_-]{1,32}')
    if len(set(args.desk_station)) != len(args.desk_station):
        parser.error('desk stations must be distinct')
    if len(args.desk_station) > MAX_DESKS:
        parser.error(f'at most {MAX_DESKS} desk stations may be registered')

    if args.wave_dir is not None:
        if args.state_dir is None:
            parser.error('--wave-dir requires --state-dir')
        if args.wave_instrument is None or args.wave_station is None:
            parser.error('--wave-dir requires both --wave-instrument and '
                         '--wave-station')
        if not NAME.fullmatch(args.wave_instrument):
            parser.error('wave instrument must match [a-z0-9_-]{1,32}')
        if not NAME.fullmatch(args.wave_station):
            parser.error('wave station must match [a-z0-9_-]{1,32}')
    elif args.wave_instrument is not None or args.wave_station is not None:
        parser.error('--wave-instrument and --wave-station require --wave-dir')

    # The wave directory must be disjoint from the business disk and the
    # relocation control directories; none may contain another.
    if args.wave_dir is not None:
        wave_resolved = args.wave_dir.resolve()
        business_dirs = [args.state_dir.resolve()]
        if standby is not None:
            business_dirs += [standby.resolve(), route.resolve()]
        for other in business_dirs:
            if (other == wave_resolved or other in wave_resolved.parents
                    or wave_resolved in other.parents):
                parser.error('--wave-dir must be disjoint from the state and '
                             'relocation control directories')

    try:
        store = StateStore(args.state_dir, standby_dir=standby,
                           route_dir=route,
                           desks=args.desk_station,
                           wave_dir=args.wave_dir,
                           wave_instrument=args.wave_instrument,
                           wave_station=args.wave_station) \
            if args.state_dir is not None else None
    except (StorageRecoveryError, ValueError) as exc:
        print(f'gateway refused to start: {exc}', file=sys.stderr)
        raise SystemExit(2)
    with Gateway(args.rules, args.port, store=store) as server:
        signal.signal(signal.SIGHUP, server.handle_sighup)
        print(server.server_address[1], flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()
