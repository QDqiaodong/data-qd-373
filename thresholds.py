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
"""
import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import select
import signal
from socketserver import StreamRequestHandler, ThreadingTCPServer
from threading import BoundedSemaphore, Event, Lock, Thread
from types import MappingProxyType

NAME = re.compile(r'[a-z0-9_-]{1,32}')
MAX_LINE = 1024
MAX_RULE_BYTES = 8192
READ_TICK = 0.02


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

    def __init__(self, rules_path, port):
        self.path = rules_path
        initial = load(rules_path)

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
                if not raw or len(raw) > MAX_LINE or not raw.endswith(b'\n'):
                    return
                try:
                    reply = self.evaluate(json.loads(raw))
                except (ValueError, RecursionError) as exc:
                    reply = {'error': str(exc)}
                self.wfile.write(json.dumps(reply).encode() + b'\n')
            except OSError:
                return

    def evaluate(self, request):
        server = self.server
        # One immutable revision snapshot for the whole request: the alert
        # decision, station and reported revision always agree.
        rules = server.current_rules()

        if type(request) is not dict:
            raise ValueError('expected an object')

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
    args = parser.parse_args()

    with Gateway(args.rules, args.port) as server:
        signal.signal(signal.SIGHUP, server.handle_sighup)
        print(server.server_address[1], flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()
