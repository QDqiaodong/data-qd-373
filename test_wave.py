"""Tests for raw-wave forensics and remote case closing.

The feature is enabled with ``--wave-dir DIR --wave-instrument meter
--wave-station bench`` alongside ``--state-dir``.  These tests drive the real
``thresholds.py`` subprocess over loopback and cover:

* only accepted values of the enabled (instrument, station) pair are recorded,
  including non-alert samples and backfill middle samples, while other
  instruments/stations and rejected deliveries are not;
* the 2,000,000-sample retained ring, coverage gaps and segment roll-over;
* the ``{"wave": ...}`` download protocol: ready + raw big-endian body,
  ``invalid_wave``/``unknown_wave``/``wave_missing``/``wave_busy``, pinned
  evidence surviving confirmation and roll-over, and disconnect release;
* ``remote_ack`` recovery rules, retry receipts and error precedence;
* the 24 MiB wave-directory budget and the 1-second latency while a download
  is paused;
* forced-kill recovery of a backfill whose wave write was durable but whose
  reply was never sent, in both the accepted and rejected outcomes.
"""
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib
from contextlib import contextmanager
from tempfile import TemporaryDirectory

from scenario import install, wait_for_reload
from test_delivery import Conn, submit
from test_backfill import rss_kib

PROJECT = Path(__file__).parent
SERVER = PROJECT / 'thresholds.py'
WAVE_WINDOW = 2_000_000
WAVE_DIR_LIMIT = 24 * 1024 * 1024
HOOK_VAR = 'THRESHOLDS_WAVE_HOOK'


def pack(values):
    return b''.join(struct.pack('>i', v) for v in values)


def compressed(values, level=6):
    return zlib.compress(pack(values), level)


def install_rules(path, version=1, limits=None):
    path.write_text(json.dumps(
        {'version': version,
         'limits': limits if limits is not None else {'bench': 50}}))


class WaveGateway:
    """Gateway process with a state dir and an enabled wave (meter, bench)."""

    def __init__(self, temp, instrument='meter', station='bench',
                 hook=False, limits=None):
        self.temp = Path(temp)
        self.state = self.temp / 'state'
        self.wave = self.temp / 'wave'
        self.rules = self.temp / 'rules.json'
        self.hook = self.temp / 'hook'
        install_rules(self.rules, limits=limits)
        self.instrument = instrument
        self.station = station
        if hook:
            self.hook.mkdir(exist_ok=True)
        self.stderr_path = self.temp / 'server.stderr.log'
        self.proc = None
        self.start()

    def _cmd(self):
        return [sys.executable, '-B', str(SERVER), str(self.rules),
                '--state-dir', str(self.state),
                '--wave-dir', str(self.wave),
                '--wave-instrument', self.instrument,
                '--wave-station', self.station]

    def start(self, expect_success=True, use_hook=True):
        env = dict(os.environ)
        if use_hook and self.hook.exists():
            env[HOOK_VAR] = str(self.hook)
        else:
            env.pop(HOOK_VAR, None)
        self.stderr = self.stderr_path.open('wb')
        self.proc = subprocess.Popen(
            self._cmd(), stdout=subprocess.PIPE, stderr=self.stderr,
            text=True, env=env)
        line = self.proc.stdout.readline()
        if not line:
            self.proc.wait(timeout=5)
            self.stderr.close()
            if expect_success:
                raise RuntimeError(
                    'gateway refused to start: '
                    + self.stderr_path.read_text(errors='replace'))
            return None
        self.port = int(line.strip())
        return self.port

    def client(self):
        return Conn(self.port)

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=10)
        try:
            self.proc.stdout.close()
        except OSError:
            pass
        self.stderr.close()

    def restart(self, limits=None, version=None, use_hook=False):
        self.kill()
        if limits is not None or version is not None:
            install_rules(self.rules,
                          version if version is not None else 1,
                          limits if limits is not None else {'bench': 50})
        self.start(use_hook=use_hook)

    def wave_size(self):
        total = 0
        for entry in self.wave.rglob('*'):
            if entry.is_file():
                total += entry.stat().st_size
        return total

    def state_size(self):
        total = 0
        for entry in self.state.rglob('*'):
            if entry.is_file():
                total += entry.stat().st_size
        return total

    def cleanup(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        for stream in (getattr(self.proc, 'stdout', None), self.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass


@contextmanager
def wave_gateway(**kwargs):
    with TemporaryDirectory() as temp:
        gw = WaveGateway(temp, **kwargs)
        try:
            yield gw
        finally:
            gw.cleanup()


def read_line(conn):
    """Read exactly one newline frame without pulling in the binary body."""
    data = bytearray()
    while not data.endswith(b'\n'):
        chunk = conn.recv(1)
        if not chunk:
            raise EOFError
        data += chunk
    return json.loads(bytes(data))


def recv_exact(conn, n):
    data = bytearray()
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return bytes(data)


def open_wave(port, offset, count, rcvbuf=None):
    """Open a wave download; return (conn, ready dict). Body is left unread."""
    if rcvbuf is None:
        conn = socket.create_connection(('127.0.0.1', port), timeout=10)
    else:
        conn = socket.socket()
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        conn.connect(('127.0.0.1', port))
    conn.settimeout(10)
    conn.sendall(json.dumps(
        {'wave': {'offset': offset, 'count': count}}).encode() + b'\n')
    return conn, read_line(conn)


def deliver_backfill(port, instrument, station, first, blob):
    conn = socket.create_connection(('127.0.0.1', port), timeout=15)
    handle = conn.makefile('rwb')
    handle.write(json.dumps({'backfill': {
        'instrument': instrument, 'station': station, 'first': first,
    }}).encode() + b'\n')
    handle.flush()
    ready = json.loads(handle.readline())
    assert ready == {'backfill': 'ready'}
    conn.sendall(blob)
    conn.shutdown(socket.SHUT_WR)
    reply = json.loads(handle.readline())
    conn.close()
    return reply


class WaveRecordingTests(unittest.TestCase):
    def test_only_enabled_pair_and_accepted_values_are_recorded(self):
        with wave_gateway() as gw:
            c = gw.client()
            # Enabled meter at bench: alert and non-alert samples.
            submit(c, 'meter', 1, value=10)
            submit(c, 'meter', 2, value=60)   # alert offset 1
            # Another instrument and another station are never recorded.
            submit(c, 'other', 1, value=60)
            submit(c, 'meter', 3, station='field', value=60)
            c.close()
            index = json.loads((gw.wave / 'index.json').read_text())
            stored = sum(seg['n'] for seg in index['segments'])
            self.assertEqual(stored, 2)

            # A legal retry of the latest accepted id does not double-collect.
            c = gw.client()
            submit(c, 'meter', 3, station='field', value=60)
            c.close()
            index = json.loads((gw.wave / 'index.json').read_text())
            self.assertEqual(sum(seg['n'] for seg in index['segments']), 2)

    def test_backfill_records_every_matching_sample_in_order(self):
        with wave_gateway() as gw:
            values = [v % 40 for v in range(1, 5001)]
            deliver_backfill(gw.port, 'meter', 'bench', 1,
                             compressed(values))
            # Force one alert at the next id and download the whole batch.
            c = gw.client()
            alert = submit(c, 'meter', 5001, value=99)
            c.close()
            conn, ready = open_wave(gw.port, alert['offset'], 5001)
            self.assertEqual(ready,
                             {'wave': 'ready', 'first': 1, 'count': 5001})
            body = recv_exact(conn, 5001 * 4)
            self.assertEqual(struct.unpack('>5001i', body),
                             tuple(values + [99]))
            conn.close()

    def test_rejected_backfill_leaves_wave_untouched(self):
        with wave_gateway() as gw:
            c = gw.client()
            submit(c, 'meter', 1, value=10)
            c.close()
            before = (gw.wave / 'index.json').read_text()
            # Structurally invalid stream: nothing may be collected.
            reply = deliver_backfill(
                gw.port, 'meter', 'bench', 2, compressed([1, 2, 3])[:-4])
            self.assertEqual(reply, {'error': 'invalid_backfill'})
            self.assertEqual((gw.wave / 'index.json').read_text(), before)
            # Business rejection (stale) likewise leaves the ring untouched.
            reply = deliver_backfill(
                gw.port, 'meter', 'bench', 99, compressed([1]))
            self.assertEqual(reply, {'error': 'backfill_stale'})
            self.assertEqual((gw.wave / 'index.json').read_text(), before)


class WaveDownloadTests(unittest.TestCase):
    def test_ready_shape_and_raw_big_endian_body(self):
        with wave_gateway() as gw:
            c = gw.client()
            values = [11, -22, 33, 44, 55]
            for i, value in enumerate(values, start=1):
                submit(c, 'meter', i, value=value)
            alert = submit(c, 'meter', 6, value=77)
            c.close()
            conn, ready = open_wave(gw.port, alert['offset'], 6)
            self.assertEqual(ready,
                             {'wave': 'ready', 'first': 1, 'count': 6})
            body = recv_exact(conn, 24)
            self.assertEqual(struct.unpack('>6i', body),
                             tuple(values + [77]))
            # The connection closes cleanly after the exact body.
            conn.settimeout(2)
            self.assertEqual(conn.recv(1), b'')
            conn.close()

    def test_invalid_unknown_and_missing(self):
        with wave_gateway() as gw:
            c = gw.client()
            submit(c, 'meter', 1, value=77)  # offset 1
            c.close()

            def raw(line):
                conn = socket.create_connection(('127.0.0.1', gw.port))
                conn.settimeout(5)
                conn.sendall(line)
                reply = read_line(conn)
                conn.close()
                return reply

            self.assertEqual(raw(b'{"wave":{"offset":1}}\n'),
                             {'error': 'invalid_wave'})
            self.assertEqual(raw(b'{"wave":{"offset":1,"count":0}}\n'),
                             {'error': 'invalid_wave'})
            self.assertEqual(raw(b'{"wave":{"offset":1,"count":2000001}}\n'),
                             {'error': 'invalid_wave'})
            self.assertEqual(raw(b'{"wave":{"offset":"1","count":4}}\n'),
                             {'error': 'invalid_wave'})
            self.assertEqual(raw(b'{"wave":{"offset":-1,"count":4}}\n'),
                             {'error': 'invalid_wave'})
            self.assertEqual(raw(b'{"wave":1}\n'),
                             {'error': 'invalid_wave'})
            self.assertEqual(raw(b'{"wave":{"offset":1},"x":1}\n'),
                             {'error': 'invalid_wave'})
            self.assertEqual(raw(b'{"wave":{"offset":1.5,"count":4}}\n'),
                             {'error': 'invalid_wave'})
            self.assertEqual(raw(b'{"wave":{"offset":true,"count":4}}\n'),
                             {'error': 'invalid_wave'})
            # No pending alert with that offset.
            self.assertEqual(raw(b'{"wave":{"offset":99,"count":4}}\n'),
                             {'error': 'unknown_wave'})
            # The window starts before id 1: coverage cannot exist.
            self.assertEqual(raw(b'{"wave":{"offset":1,"count":2}}\n'),
                             {'error': 'wave_missing'})

    def test_other_instrument_alert_is_unknown_wave(self):
        with wave_gateway() as gw:
            c = gw.client()
            other = submit(c, 'other', 1, value=77)  # offset 1
            c.close()
            conn = socket.create_connection(('127.0.0.1', gw.port))
            conn.settimeout(5)
            conn.sendall(json.dumps(
                {'wave': {'offset': other['offset'], 'count': 1}}
            ).encode() + b'\n')
            self.assertEqual(read_line(conn), {'error': 'unknown_wave'})
            conn.close()

    def test_busy_and_disconnect_release(self):
        with wave_gateway() as gw:
            # A maximum-size retained batch so the held body (8 MiB) dwarfs
            # the combined kernel socket buffers and the server blocks.
            values = [5] * (WAVE_WINDOW - 1)
            reply = deliver_backfill(
                gw.port, 'meter', 'bench', 1, compressed(values, 1))
            self.assertEqual(reply['backfilled'], WAVE_WINDOW - 1)
            c = gw.client()
            alert = submit(c, 'meter', WAVE_WINDOW, value=88)
            c.close()

            holder = socket.socket()
            holder.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256)
            holder.connect(('127.0.0.1', gw.port))
            holder.settimeout(15)
            holder.sendall(json.dumps({'wave': {
                'offset': alert['offset'],
                'count': WAVE_WINDOW}}).encode() + b'\n')
            self.assertEqual(read_line(holder)['wave'], 'ready')
            holder.recv(32)  # pause; the 8 MiB body blocks the server
            time.sleep(0.3)

            # Another legal download while one is in flight -> wave_busy.
            conn, ready = open_wave(gw.port, alert['offset'], 8)
            self.assertEqual(ready, {'error': 'wave_busy'})
            conn.close()

            # Illegal requests keep their own error even while the slot is
            # held: only an otherwise legal download is wave_busy.
            def raw(line):
                other = socket.create_connection(('127.0.0.1', gw.port))
                other.settimeout(5)
                other.sendall(line)
                reply = read_line(other)
                other.close()
                return reply

            self.assertEqual(raw(b'{"wave":{"offset":99,"count":8}}\n'),
                             {'error': 'unknown_wave'})
            self.assertEqual(raw(b'{"wave":{"offset":1}}\n'),
                             {'error': 'invalid_wave'})

            # Disconnecting the reader frees the slot immediately.
            holder.close()
            deadline = time.monotonic() + 3
            ready = None
            while time.monotonic() < deadline:
                conn, ready = open_wave(gw.port, alert['offset'], 8)
                conn.close()
                if ready.get('wave') == 'ready':
                    break
                time.sleep(0.02)
            self.assertEqual(ready.get('wave'), 'ready')

    def test_pinned_download_survives_confirm_and_rollover(self):
        with wave_gateway() as gw:
            values = [7] * 1000 + [60, 70]
            reply = deliver_backfill(
                gw.port, 'meter', 'bench', 1, compressed(values))
            self.assertEqual(reply['alerts'], 2)
            # Open the full window for the second alert and hold it while the
            # ring is rolled out underneath it.
            holder = socket.socket()
            holder.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256)
            holder.connect(('127.0.0.1', gw.port))
            holder.settimeout(15)
            holder.sendall(json.dumps(
                {'wave': {'offset': 2, 'count': 1002}}).encode() + b'\n')
            ready = read_line(holder)
            self.assertEqual(ready,
                             {'wave': 'ready', 'first': 1, 'count': 1002})

            # Confirm both alerts through the ordinary global flow and then
            # roll every original byte out with a fresh 2M normal batch.
            c = gw.client()
            self.assertEqual(c.q({'ack': 1}), {'acked': 1})
            self.assertEqual(c.q({'ack': 2}), {'acked': 2})
            c.close()
            roll = [1] * WAVE_WINDOW
            deliver_backfill(gw.port, 'meter', 'bench', 1003,
                             compressed(roll, 1))
            # The old alert is now neither downloadable nor remotely ackable.
            conn, gone = open_wave(gw.port, 2, 8)
            self.assertEqual(gone, {'error': 'unknown_wave'})
            conn.close()

            # Yet the pinned download still delivers its exact original bytes.
            body = recv_exact(holder, 1002 * 4)
            self.assertEqual(struct.unpack('>1002i', body), tuple(values))
            holder.close()
            self.assertLessEqual(gw.wave_size(), WAVE_DIR_LIMIT)

    def test_window_spanning_segment_boundaries(self):
        with wave_gateway() as gw:
            # More samples than one segment (250k) so the ring spans several
            # segment files; request a window that crosses every boundary.
            n = 250_000 * 3 + 123
            values = [k % 40 for k in range(n)]  # all below the 50 limit
            deliver_backfill(gw.port, 'meter', 'bench', 1,
                             compressed(values, 1))
            c = gw.client()
            alert = submit(c, 'meter', n + 1, value=999)
            c.close()
            # A window that starts mid-segment and spans all three segments.
            count = n  # ids 2 .. n+1
            conn, ready = open_wave(gw.port, alert['offset'], count)
            self.assertEqual(ready,
                             {'wave': 'ready', 'first': 2, 'count': count})
            body = recv_exact(conn, count * 4)
            self.assertEqual(struct.unpack('>%di' % count, body),
                             tuple(values[1:] + [999]))
            conn.close()

    def test_other_station_samples_are_coverage_gaps(self):
        with wave_gateway(limits={'bench': 50, 'field': 50}) as gw:
            c = gw.client()
            submit(c, 'meter', 1, value=10)
            # The meter samples at another station: those ids are accepted by
            # the business layer but never enter the bench wave.
            submit(c, 'meter', 2, station='field', value=10)
            submit(c, 'meter', 3, station='field', value=10)
            alert = submit(c, 'meter', 4, value=60)  # bench alert offset 1
            c.close()
            # A window ending at id 4 needs ids 1..4; ids 2,3 are gaps.
            conn, ready = open_wave(gw.port, alert['offset'], 4)
            self.assertEqual(ready, {'error': 'wave_missing'})
            conn.close()
            # Only id 1 and id 4 are actually stored (two values).
            index = json.loads((gw.wave / 'index.json').read_text())
            self.assertEqual(sum(s['n'] for s in index['segments']), 2)


class RemoteAckTests(unittest.TestCase):
    def _seed_alert(self, gw, value=60, limit=50):
        c = gw.client()
        for i in range(1, 65):
            submit(c, 'meter', i, value=10)
        alert = submit(c, 'meter', 65, value=value)
        c.close()
        return alert

    def test_threshold_above_and_below_latest_value(self):
        with wave_gateway() as gw:
            alert = self._seed_alert(gw, value=60)
            c = gw.client()
            # No newer sample yet -> not recovered.
            self.assertEqual(c.q({'remote_ack': alert['offset']}),
                             {'error': 'not_recovered'})
            submit(c, 'meter', 66, value=40)
            # Latest 40 below current limit 50 -> recovered.
            self.assertEqual(c.q({'remote_ack': alert['offset']}),
                             {'acked': alert['offset']})
            # The retry receipt matches the global ack record both ways.
            self.assertEqual(c.q({'remote_ack': alert['offset']}),
                             {'acked': alert['offset']})
            self.assertEqual(c.q({'ack': alert['offset']}),
                             {'acked': alert['offset']})
            c.close()

    def test_limit_below_value_rejects_then_raise_allows(self):
        with wave_gateway() as gw:
            alert = self._seed_alert(gw, value=60)
            c = gw.client()
            submit(c, 'meter', 66, value=40)
            # Lower the limit below the latest value (40 >= 30): reject.
            install(gw.rules, 2, {'bench': 30})
            gw.proc.send_signal(signal.SIGHUP)
            wait_for_reload(c.f, attempt=1, state='ready', revision=2)
            self.assertEqual(c.q({'remote_ack': alert['offset']}),
                             {'error': 'not_recovered'})
            # Raise it above (40 < 41): accept and consume the head.
            install(gw.rules, 3, {'bench': 41})
            gw.proc.send_signal(signal.SIGHUP)
            wait_for_reload(c.f, attempt=2, state='ready', revision=3)
            self.assertEqual(c.q({'remote_ack': alert['offset']}),
                             {'acked': alert['offset']})
            c.close()

    def test_missing_window_is_wave_missing(self):
        with wave_gateway() as gw:
            # An alert whose 64-point window predates wave enablement: fill
            # the ring then roll the alert's window out.
            c = gw.client()
            submit(c, 'meter', 1, value=60)  # offset 1, window needs id -62..1
            c.close()
            c = gw.client()
            self.assertEqual(c.q({'remote_ack': 1}),
                             {'error': 'wave_missing'})
            c.close()

    def test_station_retired_is_not_recovered(self):
        with wave_gateway() as gw:
            alert = self._seed_alert(gw)
            c = gw.client()
            submit(c, 'meter', 66, value=10)
            install(gw.rules, 2, {'otherplace': 50})  # bench removed
            gw.proc.send_signal(signal.SIGHUP)
            wait_for_reload(c.f, attempt=1, state='ready', revision=2)
            self.assertEqual(c.q({'remote_ack': 1}),
                             {'error': 'not_recovered'})
            c.close()

    def test_latest_sample_at_other_station_is_not_recovered(self):
        with wave_gateway(limits={'bench': 50, 'field': 50}) as gw:
            alert = self._seed_alert(gw)
            c = gw.client()
            # The instrument's newest accepted sample moved to another
            # station, so it cannot prove the bench alert recovered.
            submit(c, 'meter', 66, station='field', value=10)
            self.assertEqual(c.q({'remote_ack': alert['offset']}),
                             {'error': 'not_recovered'})
            # A fresh bench sample below the limit then closes the case.
            submit(c, 'meter', 67, station='bench', value=10)
            self.assertEqual(c.q({'remote_ack': alert['offset']}),
                             {'acked': alert['offset']})
            c.close()

    def test_latest_value_at_limit_is_not_recovered(self):
        with wave_gateway() as gw:
            alert = self._seed_alert(gw, value=60)
            c = gw.client()
            # At the limit counts as still alerting (>=), not recovered.
            submit(c, 'meter', 66, value=50)
            self.assertEqual(c.q({'remote_ack': alert['offset']}),
                             {'error': 'not_recovered'})
            submit(c, 'meter', 67, value=49)
            self.assertEqual(c.q({'remote_ack': alert['offset']}),
                             {'acked': alert['offset']})
            c.close()

    def test_head_and_unknown_instrument_rules(self):
        with wave_gateway() as gw:
            c = gw.client()
            # A different instrument owns the global head first.
            other = submit(c, 'other', 1, value=60)  # global offset 1
            alert = submit(c, 'meter', 1, value=60)  # global offset 2
            c.close()
            c = gw.client()
            # While a foreign instrument owns the head, the duty connection
            # cannot touch the queue: both the foreign head and the meter's
            # non-head alert read unknown_wave.
            self.assertEqual(c.q({'remote_ack': other['offset']}),
                             {'error': 'unknown_wave'})
            self.assertEqual(c.q({'remote_ack': alert['offset']}),
                             {'error': 'unknown_wave'})
            # Once the foreign head is cleared on site, meter becomes head; a
            # different, non-pending number keeps the ordering error.
            self.assertEqual(c.q({'ack': other['offset']}),
                             {'acked': other['offset']})
            self.assertEqual(c.q({'remote_ack': 999}),
                             {'error': 'out_of_order'})
            c.close()

    def test_failures_keep_queue_and_retry_after_success(self):
        with wave_gateway() as gw:
            alert = self._seed_alert(gw)
            c = gw.client()
            for _ in range(3):
                self.assertEqual(c.q({'remote_ack': alert['offset']}),
                                 {'error': 'not_recovered'})
            # The alert is still the global head.
            head = c.q({'next': True})['event']
            self.assertEqual(head['offset'], alert['offset'])
            # A newer healthy sample lets it close; field ack_at still works.
            submit(c, 'meter', 66, value=5)
            self.assertEqual(c.q({'remote_ack': alert['offset']}),
                             {'acked': alert['offset']})
            self.assertIsNone(c.q({'next': True})['event'])
            c.close()


class BudgetLatencyRestartTests(unittest.TestCase):
    def test_wave_directory_budget_under_churn(self):
        with wave_gateway() as gw:
            # Four max-size batches (32 MiB of logical samples) through a ring
            # capped at 8 MiB plus at most one pinned 8 MiB evidence window.
            for batch in range(4):
                first = batch * WAVE_WINDOW + 1
                values = [(batch * 7 + k) % 40 for k in range(WAVE_WINDOW)]
                reply = deliver_backfill(
                    gw.port, 'meter', 'bench', first,
                    compressed(values, 1))
                self.assertEqual(reply['backfilled'], WAVE_WINDOW)
                self.assertLessEqual(gw.wave_size(), WAVE_DIR_LIMIT)
            # Pin a maximum window and confirm the budget still holds.
            c = gw.client()
            alert = submit(c, 'meter', 4 * WAVE_WINDOW + 1, value=99)
            c.close()
            conn, ready = open_wave(
                gw.port, alert['offset'], WAVE_WINDOW, rcvbuf=256)
            self.assertEqual(ready['wave'], 'ready')
            conn.recv(32)
            time.sleep(0.2)
            self.assertLessEqual(gw.wave_size(), WAVE_DIR_LIMIT)
            conn.close()
            # The business directory keeps its own much smaller budget.
            self.assertLessEqual(gw.state_size(), 512 * 1024)

    def test_budget_while_pinned_download_and_churning(self):
        """Churn three more max batches while one download stays held."""
        with wave_gateway() as gw:
            # First max batch and an alert so a full window can be pinned.
            values = [7] * (WAVE_WINDOW - 1) + [88]
            first_reply = deliver_backfill(
                gw.port, 'meter', 'bench', 1, compressed(values, 1))
            self.assertEqual(first_reply['alerts'], 1)

            holder = socket.socket()
            holder.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256)
            holder.connect(('127.0.0.1', gw.port))
            holder.settimeout(30)
            holder.sendall(json.dumps({'wave': {
                'offset': 1, 'count': WAVE_WINDOW}}).encode() + b'\n')
            ready = read_line(holder)
            self.assertEqual(ready['first'], 1)
            received = bytearray(holder.recv(65536))  # hold the slot open
            time.sleep(0.2)

            try:
                # Three more max batches churn through while the download is
                # held; the pinned evidence must stay and the directory must
                # never exceed its 24 MiB budget at any point.
                next_first = WAVE_WINDOW + 1
                for batch in range(3):
                    more = [(batch + 3) % 40] * WAVE_WINDOW
                    deliver_backfill(gw.port, 'meter', 'bench', next_first,
                                     compressed(more, 1))
                    next_first += WAVE_WINDOW
                    self.assertLessEqual(gw.wave_size(), WAVE_DIR_LIMIT)
                    # One download remains the only in-flight one.
                    conn, busy = open_wave(gw.port, 1, 4)
                    conn.close()
                    self.assertEqual(busy, {'error': 'wave_busy'})
            finally:
                while len(received) < WAVE_WINDOW * 4:
                    chunk = holder.recv(65536)
                    if not chunk:
                        break
                    received += chunk
                holder.close()
            # The pinned evidence is byte-for-byte the original window.
            self.assertEqual(len(received), WAVE_WINDOW * 4)
            self.assertEqual(
                struct.unpack('>%di' % WAVE_WINDOW, bytes(received)),
                tuple(values))
            self.assertLessEqual(gw.wave_size(), WAVE_DIR_LIMIT)

    def test_latency_budget_while_download_paused(self):
        with wave_gateway() as gw:
            values = [5] * (WAVE_WINDOW - 1)
            deliver_backfill(gw.port, 'meter', 'bench', 1,
                             compressed(values, 1))
            c = gw.client()
            alert = submit(c, 'meter', WAVE_WINDOW, value=88)
            c.close()
            holder = socket.socket()
            holder.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256)
            holder.connect(('127.0.0.1', gw.port))
            holder.settimeout(15)
            holder.sendall(json.dumps({'wave': {
                'offset': alert['offset'],
                'count': WAVE_WINDOW}}).encode() + b'\n')
            read_line(holder)
            holder.recv(32)
            time.sleep(0.3)
            try:
                client = gw.client()
                client.q({'watch': 'bench'})
                for request in (
                        {'sample': 47},
                        {'submit': {'instrument': 'live', 'id': 1,
                                    'station': 'bench', 'value': 1}},
                        {'next': True}):
                    start = time.monotonic()
                    reply = client.q(request)
                    self.assertLess(time.monotonic() - start, 1.0, request)
                    self.assertNotIn('error', reply)
                # A single backfill can also be accepted and answered.
                reply = deliver_backfill(
                    gw.port, 'live2', 'bench', 1, compressed([1, 2]))
                self.assertEqual(reply['backfilled'], 2)
                client.close()
            finally:
                holder.close()

    def test_rss_growth_flat_across_two_max_backfills(self):
        with wave_gateway() as gw:
            blob = compressed([k % 40 for k in range(WAVE_WINDOW)], 1)
            time.sleep(0.2)
            base = rss_kib(gw.proc.pid)
            peak = [base]
            stop = threading.Event()

            def watch():
                while not stop.is_set():
                    peak[0] = max(peak[0], rss_kib(gw.proc.pid))
                    time.sleep(0.005)

            thread = threading.Thread(target=watch, daemon=True)
            thread.start()
            try:
                first = deliver_backfill(gw.port, 'meter', 'bench', 1, blob)
                second = deliver_backfill(
                    gw.port, 'meter', 'bench', WAVE_WINDOW + 1, blob)
            finally:
                stop.set()
                thread.join()
            self.assertEqual(first['backfilled'], WAVE_WINDOW)
            self.assertEqual(second['backfilled'], WAVE_WINDOW)
            self.assertLessEqual(
                rss_kib(gw.proc.pid, 'VmHWM:') - base, 6 * 1024)
            self.assertLessEqual(peak[0] - base, 6 * 1024)


class ForcedKillRecoveryTests(unittest.TestCase):
    def _hold_gate(self, gw):
        (gw.hook / 'hold').touch()

    def _release_gate(self, gw):
        try:
            (gw.hook / 'hold').unlink()
        except FileNotFoundError:
            pass

    def test_kill_after_durable_wave_write_before_reply(self):
        """Kill while the wave bytes are durable but nothing was published.

        The hold gate parks the writer after the raw segment fsync but before
        the wave index replace and the business commit, so the reply is never
        sent.  On restart the batch must be fully unaccepted and its segment
        bytes discarded; the identical retry then collects the exact values.
        """
        with TemporaryDirectory() as temp:
            gw = WaveGateway(temp, hook=True)
            try:
                deliver_backfill(gw.port, 'meter', 'bench', 1,
                                 compressed([1, 2, 3]))
                self._hold_gate(gw)
                # All-normal values so business checks cannot reject (the
                # queue must not fill); ids 4..2003, 2000 samples.
                values = [v % 40 for v in range(2000)]

                conn = socket.create_connection(
                    ('127.0.0.1', gw.port), timeout=10)
                handle = conn.makefile('rwb')
                handle.write(json.dumps({'backfill': {
                    'instrument': 'meter', 'station': 'bench',
                    'first': 4}}).encode() + b'\n')
                handle.flush()
                self.assertEqual(json.loads(handle.readline()),
                                 {'backfill': 'ready'})
                conn.sendall(compressed(values))
                conn.shutdown(socket.SHUT_WR)

                # Wait for the parked durable-but-unpublished write: the raw
                # segment bytes grow while the index still names only the
                # first batch and no reply comes back.
                seg_path = next(gw.wave.glob('seg-*.dat'))
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if seg_path.stat().st_size > 12:
                        break
                    time.sleep(0.01)
                else:
                    self.fail('wave write never reached the hold gate')
                index = json.loads((gw.wave / 'index.json').read_text())
                self.assertEqual(sum(s['n'] for s in index['segments']), 3)
                # No reply while parked: the connection stays silent.
                conn.settimeout(0.5)
                with self.assertRaises(socket.timeout):
                    conn.recv(1)
                gw.kill()
                conn.close()

                # Restart without the gate: the marker is removed so the new
                # process is a normal, unpaused gateway.
                self._release_gate(gw)
                gw.restart()
                # The unanswered batch was never accepted: id 4 redelivers.
                retry = deliver_backfill(
                    gw.port, 'meter', 'bench', 4, compressed(values))
                self.assertEqual(retry['backfilled'], 2000)
                self.assertEqual(retry['last'], 2003)
                c = gw.client()
                alert = submit(c, 'meter', 2004, value=99)
                c.close()
                conn, ready = open_wave(gw.port, alert['offset'], 2001)
                self.assertEqual(ready,
                                 {'wave': 'ready', 'first': 4, 'count': 2001})
                body = recv_exact(conn, 2001 * 4)
                self.assertEqual(struct.unpack('>2001i', body),
                                 tuple(values + [99]))
                conn.close()
            finally:
                self._release_gate(gw)
                gw.cleanup()

    def test_kill_after_commit_keeps_exact_wave(self):
        """A committed batch's wave bytes survive a kill byte-for-byte."""
        with TemporaryDirectory() as temp:
            gw = WaveGateway(temp)
            try:
                values = [(k * 7) % 40 for k in range(4000)]
                reply = deliver_backfill(
                    gw.port, 'meter', 'bench', 1, compressed(values))
                self.assertEqual(reply['last'], 4000)
                gw.kill()
                gw.restart()
                c = gw.client()
                alert = submit(c, 'meter', 4001, value=88)
                c.close()
                conn, ready = open_wave(gw.port, alert['offset'], 4001)
                self.assertEqual(ready,
                                 {'wave': 'ready', 'first': 1, 'count': 4001})
                body = recv_exact(conn, 4001 * 4)
                self.assertEqual(struct.unpack('>4001i', body),
                                 tuple(values + [88]))
                conn.close()
            finally:
                gw.cleanup()

    def test_restart_reconciles_ring_to_business_latest(self):
        with wave_gateway() as gw:
            values = [v % 40 for v in range(1, 3001)]
            deliver_backfill(gw.port, 'meter', 'bench', 1,
                             compressed(values))
            gw.kill()
            gw.restart()
            c = gw.client()
            alert = submit(c, 'meter', 3001, value=88)
            c.close()
            conn, ready = open_wave(gw.port, alert['offset'], 3001)
            self.assertEqual(ready,
                             {'wave': 'ready', 'first': 1, 'count': 3001})
            body = recv_exact(conn, 3001 * 4)
            self.assertEqual(struct.unpack('>3001i', body),
                             tuple(values + [88]))
            conn.close()


class AcceptanceScenarioTests(unittest.TestCase):
    """End-to-end reproduction of the field acceptance procedure."""

    def test_full_forensics_and_remote_closing_procedure(self):
        with wave_gateway() as gw:
            # 1) Backfill 2,000,000 points; the last two trigger alerts.
            normal = [10] * (WAVE_WINDOW - 2)
            values = normal + [60, 70]
            reply = deliver_backfill(
                gw.port, 'meter', 'bench', 1, compressed(values, 1))
            self.assertEqual(
                reply, {'backfilled': WAVE_WINDOW, 'last': WAVE_WINDOW,
                        'alerts': 2, 'revision': 1})
            first_alert, second_alert = 1, 2
            first_alert_id = WAVE_WINDOW - 1      # 1,999,999
            second_alert_id = WAVE_WINDOW         # 2,000,000

            # A corrupted follow-up backfill must not touch the intact window.
            corrupted = compressed([1, 2, 3])[:-4]
            self.assertEqual(
                deliver_backfill(gw.port, 'meter', 'bench',
                                 WAVE_WINDOW + 1, corrupted),
                {'error': 'invalid_backfill'})

            # 2) Open the later alert's full 2M download and pause reading.
            holder = socket.socket()
            holder.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256)
            holder.connect(('127.0.0.1', gw.port))
            holder.settimeout(30)
            holder.sendall(json.dumps({'wave': {
                'offset': second_alert,
                'count': WAVE_WINDOW}}).encode() + b'\n')
            held_ready = read_line(holder)
            self.assertEqual(
                held_ready,
                {'wave': 'ready', 'first': 1, 'count': WAVE_WINDOW})
            # Drain slowly, accumulating every byte (the server blocks once
            # the kernel buffers fill, keeping the download slot held).
            received = bytearray(holder.recv(65536))
            time.sleep(0.3)

            # 3) Submit a normal value while the download is held open.
            c = gw.client()
            normal_id = WAVE_WINDOW + 1
            normal_reply = submit(c, 'meter', normal_id, value=20)
            self.assertIsNone(normal_reply['offset'])

            # 4) While the intact front window is retained, move the current
            # threshold below then above that value: reject then accept.
            install(gw.rules, 2, {'bench': 15})   # 20 >= 15 -> not recovered
            gw.proc.send_signal(signal.SIGHUP)
            wait_for_reload(c.f, attempt=1, state='ready', revision=2)
            self.assertEqual(c.q({'remote_ack': first_alert}),
                             {'error': 'not_recovered'})
            install(gw.rules, 3, {'bench': 25})   # 20 < 25 -> recovered
            gw.proc.send_signal(signal.SIGHUP)
            wait_for_reload(c.f, attempt=2, state='ready', revision=3)
            self.assertEqual(c.q({'remote_ack': first_alert}),
                             {'acked': first_alert})
            # The retry receipt is stable.
            self.assertEqual(c.q({'remote_ack': first_alert}),
                             {'acked': first_alert})
            c.close()

            # 5) Roll the old wave out with another 2M normal samples.
            roll = [5] * WAVE_WINDOW
            roll_reply = deliver_backfill(
                gw.port, 'meter', 'bench', normal_id + 1,
                compressed(roll, 1))
            self.assertEqual(roll_reply['backfilled'], WAVE_WINDOW)

            # 5a) The held download still delivers its exact original bytes.
            while len(received) < WAVE_WINDOW * 4:
                chunk = holder.recv(65536)
                if not chunk:
                    break
                received += chunk
            self.assertEqual(len(received), WAVE_WINDOW * 4)
            self.assertEqual(
                struct.unpack('>%di' % WAVE_WINDOW, bytes(received)),
                tuple(values))
            holder.close()

            # 5b) The later alert can no longer be remotely closed (its
            # window rolled away), yet it remains confirmable on site.
            c = gw.client()
            # It is now the global head.
            head = c.q({'next': True})['event']
            self.assertEqual(head['offset'], second_alert)
            self.assertEqual(c.q({'remote_ack': second_alert}),
                             {'error': 'wave_missing'})
            # On-site ack still closes it.
            self.assertEqual(c.q({'ack': second_alert}),
                             {'acked': second_alert})
            c.close()

            # The wave directory stays inside its 24 MiB budget throughout.
            self.assertLessEqual(gw.wave_size(), WAVE_DIR_LIMIT)


if __name__ == '__main__':
    unittest.main(verbosity=2)
