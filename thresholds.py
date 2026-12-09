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
import tempfile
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
MAX_DEVICES = 16
QUEUE_CAPACITY = 64
MAX_ID = (1 << 63) - 1
SIZE_LIMIT = 512 * 1024

# Backfill wire limits: one zlib stream of at most this many compressed bytes,
# expanding to 1..MAX_BACKFILL_SAMPLES big-endian signed 32-bit integers.
MAX_BACKFILL_BYTES = 8_100_000
MAX_BACKFILL_SAMPLES = 2_000_000
BACKFILL_READ_CHUNK = 65536
BACKFILL_DECOMPRESS_LIMIT = MAX_BACKFILL_SAMPLES * 4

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
    """

    def __init__(self, directory):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        # One gateway process owns a directory by contract; the threading lock
        # serializes its connections and the atomic document replace makes
        # restart recovery safe.
        self._lock = Lock()
        # Only one backfill may be in flight at a time, including while an
        # instrument is still streaming (before its write side reaches EOF).
        self._backfill_lock = Lock()
        # A process killed mid-write may have left the fixed temp file.
        try:
            (self.dir / STATE_TMP_NAME).unlink()
        except FileNotFoundError:
            pass
        self.state = self._load()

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
        }

    def _load(self):
        path = self.dir / STATE_FILE_NAME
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
        return doc

    def _persist_locked(self):
        """Atomically replace state.json; caller holds ``self._lock``."""
        payload = json.dumps(
            self.state, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
        tmp_path = self.dir / STATE_TMP_NAME
        with tmp_path.open('wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, self.dir / STATE_FILE_NAME)
        directory_fd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    # ------------------------------------------------------------- submit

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

            self._persist_locked()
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
            self._persist_locked()

        return {
            'backfilled': count,
            'last': last_id,
            'alerts': alert_count,
            'revision': rules.version,
        }

    # ----------------------------------------------------------- duty desk

    def next_event(self):
        """Return the current queue head's original reply, or None."""
        with self._lock:
            queue = self.state['queue']
            if not queue:
                return None
            return copy.deepcopy(queue[0]['event'])

    def ack(self, number):
        """Acknowledge the head identified by ``number``.

        A repeat of the most recent successful ack is the lost-reply retry
        and is answered identically even after the head has advanced or the
        process restarted.  Every other number is ``out_of_order``.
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
                queue.pop(0)
                self.state['last_acked'] = number
                self._persist_locked()
                return number
            raise ProtocolError('out_of_order')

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
    args = parser.parse_args()

    store = StateStore(args.state_dir) if args.state_dir is not None else None
    with Gateway(args.rules, args.port, store=store) as server:
        signal.signal(signal.SIGHUP, server.handle_sighup)
        print(server.server_address[1], flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()
