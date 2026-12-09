"""Tests for the independent per-station duty desks (``next_at``/``ack_at``).

Each registered station gets its own duty desk over the same newline JSON
stream while the global ``next``/``ack`` entry keeps consuming the single
shared alert queue.  These tests drive the real ``thresholds.py`` subprocess
on loopback with ``--state-dir`` and repeatable ``--desk-station`` arguments,
including:

* roster registration, restart reuse and the 16-station/name-format limits;
* per-station head reads, confirms, idempotent retries and error codes;
* the shared-queue semantics across both entries and retry-record ownership;
* the ``ack_pending`` window around a desk's first durable write, including
  the one-second loopback budget for the other desk and the instruments,
  global-slot retention and the freed slot feeding submit/backfill;
* explicit write failure (``ack_retry``), forced kill and restart recovery;
* ``relocate_busy`` while a station case is unsettled.

The first in-process case-closing write of a station is parked or failed
through the ``THRESHOLDS_DESK_HOOK`` environment variable, which only the
test harness sets; production deployments never define it.
"""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time
import unittest
from tempfile import TemporaryDirectory

from test_delivery import Conn, submit
from test_backfill import stream

PROJECT = Path(__file__).parent
SERVER = PROJECT / 'thresholds.py'
HOOK_VAR = 'THRESHOLDS_DESK_HOOK'
SIZE_LIMIT = 512 * 1024


def install_rules(path, version=1, limits=None):
    path.write_text(json.dumps(
        {'version': version, 'limits': limits or {'bench': 50, 'field': 50}}))


class DeskGateway:
    """Gateway process with a persistent state dir and registered desks."""

    def __init__(self, temp, desks=('bench', 'field'), hook=True,
                 limits=None, start=True):
        self.temp = Path(temp)
        self.state = self.temp / 'state'
        self.rules = self.temp / 'rules.json'
        self.hook = self.temp / 'hook'
        install_rules(self.rules, limits=limits)
        self.desks = list(desks)
        self.proc = None
        self.port = None
        self.stderr_path = self.temp / 'server.stderr.log'
        if hook:
            self.hook.mkdir(exist_ok=True)
        if start:
            self.start()

    def _cmd(self):
        cmd = [sys.executable, '-B', str(SERVER), str(self.rules),
               '--state-dir', str(self.state)]
        for desk in self.desks:
            cmd += ['--desk-station', desk]
        return cmd

    def start(self, expect_success=True, use_hook=True):
        env = dict(os.environ)
        if use_hook and self.hook.exists():
            env[HOOK_VAR] = str(self.hook)
        self.stderr = self.stderr_path.open('wb')
        self.proc = subprocess.Popen(
            self._cmd(), stdout=subprocess.PIPE, stderr=self.stderr,
            text=True, env=env)
        line = self.proc.stdout.readline()
        if not line:
            self.proc.wait(timeout=5)
            self.proc.stdout.close()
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

    def hold(self, station):
        self.hook.mkdir(exist_ok=True)
        (self.hook / f'hold-{station}').touch()

    def release(self, station):
        try:
            (self.hook / f'hold-{station}').unlink()
        except FileNotFoundError:
            pass

    def fail(self, station):
        self.hook.mkdir(exist_ok=True)
        (self.hook / f'fail-{station}').touch()

    def unfail(self, station):
        try:
            (self.hook / f'fail-{station}').unlink()
        except FileNotFoundError:
            pass

    def wait_pending(self, client, station, timeout=5):
        """Poll next_at until the station reports its unsettled case."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if client.q({'next_at': station}) == {'error': 'ack_pending'}:
                return
            time.sleep(0.01)
        raise TimeoutError(f'{station} never reached ack_pending')

    def kill(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        if self.proc is not None:
            try:
                self.proc.stdout.close()
            except OSError:
                pass
        self.stderr.close()

    def restart(self, expect_success=True, use_hook=True):
        self.kill()
        return self.start(expect_success=expect_success, use_hook=use_hook)

    def dir_size(self):
        return sum(p.stat().st_size for p in self.state.rglob('*')
                   if p.is_file())

    def state_doc(self):
        return json.loads((self.state / 'state.json').read_text())

    def cleanup(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        for stream_obj in (getattr(self.proc, 'stdout', None),
                           getattr(self, 'stderr', None)):
            try:
                if stream_obj is not None:
                    stream_obj.close()
            except OSError:
                pass


def fill_queue(client, count, station_cycle=('bench', 'field')):
    """Submit ``count`` alerting samples and return their replies in order.

    Two instruments (one per station) keep consecutive ids so the 16-device
    cap never interferes with the 64-alert queue capacity.  The very first
    alert (offset 1) belongs to the first station in the cycle, which the
    acceptance scenarios rely on.
    """
    replies = []
    per_station = {station: 0 for station in station_cycle}
    for k in range(count):
        station = station_cycle[k % len(station_cycle)]
        per_station[station] += 1
        instrument = f'dev-{station}'
        replies.append(submit(client, instrument, per_station[station],
                              station=station, value=50))
    return replies


class DeskRegistrationTests(unittest.TestCase):
    def test_roster_persists_and_is_reused_on_restart(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp, desks=['bench', 'field'])
            try:
                self.assertEqual(gw.state_doc()['desks'], ['bench', 'field'])
                c = gw.client()
                submit(c, 'm', 1, station='bench', value=50)
                c.close()
                gw.kill()
            finally:
                gw.cleanup()
            # Reopen with a different, shorter CLI list: the persisted roster
            # owns the directory and must stay in force.
            gw.desks = ['bench']
            gw.start(use_hook=False)
            try:
                c = gw.client()
                self.assertEqual(c.q({'next_at': 'field'}), {'event': None})
                self.assertEqual(
                    c.q({'next_at': 'bench'})['event']['offset'], 1)
                c.close()
                self.assertEqual(gw.state_doc()['desks'],
                                 ['bench', 'field'])
            finally:
                gw.cleanup()

    def test_no_desk_registered_is_unknown(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp, desks=[])
            try:
                c = gw.client()
                self.assertEqual(c.q({'next_at': 'bench'}),
                                 {'error': 'unknown_desk'})
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                    {'error': 'unknown_desk'})
                c.close()
            finally:
                gw.cleanup()

    def test_cli_rejects_bad_duplicate_and_too_many_desks(self):
        with TemporaryDirectory() as temp:
            base = Path(temp)
            rules = base / 'rules.json'
            install_rules(rules)

            def launch(extra):
                return subprocess.run(
                    [sys.executable, '-B', str(SERVER), str(rules),
                     '--state-dir', str(base / 'state')] + extra,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

            bad = launch(['--desk-station', 'UPPER'])
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn('[a-z0-9_-]', bad.stderr)

            dup = launch(['--desk-station', 'bench', '--desk-station', 'bench'])
            self.assertNotEqual(dup.returncode, 0)
            self.assertIn('distinct', dup.stderr)

            many = launch([f'--desk-station=d{i:02d}' for i in range(17)])
            self.assertNotEqual(many.returncode, 0)
            self.assertIn('at most 16', many.stderr)

            no_state = subprocess.run(
                [sys.executable, '-B', str(SERVER), str(rules),
                 '--desk-station', 'bench'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(no_state.returncode, 0)
            self.assertIn('requires --state-dir', no_state.stderr)


class DeskRequestValidationTests(unittest.TestCase):
    def test_error_codes_for_malformed_requests(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                # Unknown (but well-formed) station vs malformed shape.
                self.assertEqual(c.q({'next_at': 'ghost'}),
                                 {'error': 'unknown_desk'})
                for bad in (123, True, None, ['bench'], {'station': 'bench'}):
                    self.assertEqual(c.q({'next_at': bad}),
                                     {'error': 'invalid_desk_request'}, bad)
                good_station_bad_offset = [
                    {'station': 'bench'},
                    {'station': 'bench', 'offset': '1'},
                    {'station': 'bench', 'offset': 0},
                    {'station': 'bench', 'offset': -1},
                    {'station': 'bench', 'offset': True},
                    {'station': 7, 'offset': 1},
                    {'station': 'BAD', 'offset': 1},
                    {'offset': 1},
                    {'station': 'bench', 'offset': 1, 'extra': 2},
                ]
                for payload in good_station_bad_offset:
                    self.assertEqual(c.q({'ack_at': payload}),
                                     {'error': 'invalid_desk_request'},
                                     payload)
                c.close()
            finally:
                gw.cleanup()


class DeskFlowTests(unittest.TestCase):
    def test_each_desk_sees_only_its_station_head(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                e1 = submit(c, 'm', 1, station='bench', value=50)  # off 1
                e2 = submit(c, 'm', 2, station='field', value=50)  # off 2
                e3 = submit(c, 'm', 3, station='bench', value=50)  # off 3
                self.assertEqual(c.q({'next_at': 'bench'}), {'event': e1})
                self.assertEqual(c.q({'next_at': 'field'}), {'event': e2})
                # Reads never consume.
                self.assertEqual(c.q({'next_at': 'bench'}), {'event': e1})
                # field settles its own head even though bench owns the global
                # head; the global entry still shows bench first.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'field', 'offset': 2}}),
                    {'acked': 2})
                self.assertEqual(c.q({'next': True}), {'event': e1})
                self.assertEqual(c.q({'next_at': 'field'}), {'event': None})
                self.assertEqual(c.q({'next_at': 'bench'}), {'event': e1})
                # bench then works through both of its cases.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                    {'acked': 1})
                self.assertEqual(c.q({'next_at': 'bench'}), {'event': e3})
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 3}}),
                    {'acked': 3})
                self.assertEqual(c.q({'next_at': 'bench'}), {'event': None})
                self.assertEqual(c.q({'next': True}), {'event': None})
                c.close()
                self.assertLessEqual(gw.dir_size(), SIZE_LIMIT)
            finally:
                gw.cleanup()

    def test_ack_at_retry_returns_original_receipt(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                submit(c, 'm', 1, station='bench', value=50)
                submit(c, 'm', 2, station='bench', value=50)
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                    {'acked': 1})
                # The lost-reply retry keeps returning the same receipt after
                # the head has advanced.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                    {'acked': 1})
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 2}}),
                    {'acked': 2})
                # Once superseded by a newer bench confirm, offset 1 is no
                # longer the retry receipt and is out of order.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                    {'error': 'out_of_order'})
                c.close()
            finally:
                gw.cleanup()

    def test_non_head_numbers_are_out_of_order(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                submit(c, 'm', 1, station='bench', value=50)  # off 1
                submit(c, 'm', 2, station='field', value=50)  # off 2
                submit(c, 'm', 3, station='bench', value=50)  # off 3
                # bench's head is 1; confirming 3 first is out of order.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 3}}),
                    {'error': 'out_of_order'})
                # A number belonging to another station is also out of order.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 2}}),
                    {'error': 'out_of_order'})
                # An offset that does not exist at all.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'field', 'offset': 99}}),
                    {'error': 'out_of_order'})
                c.close()
            finally:
                gw.cleanup()

    def test_global_ack_feeds_desk_retry_and_removes_from_both(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                e1 = submit(c, 'm', 1, station='bench', value=50)
                e2 = submit(c, 'm', 2, station='field', value=50)
                # The global entry confirms the shared head (a bench alert).
                self.assertEqual(c.q({'ack': 1}), {'acked': 1})
                # The desk's identical request replays that receipt.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                    {'acked': 1})
                # It is gone from both entries.
                self.assertEqual(c.q({'next_at': 'bench'}), {'event': None})
                self.assertEqual(c.q({'next': True}), {'event': e2})
                # The global ack retry record is owned solely by the global
                # entry: a later desk confirm never advances or clears it, so
                # the original global receipt still replays.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'field', 'offset': 2}}),
                    {'acked': 2})
                self.assertEqual(c.q({'ack': 1}), {'acked': 1})
                # The field desk receipt replays as well.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'field', 'offset': 2}}),
                    {'acked': 2})
                c.close()
            finally:
                gw.cleanup()

    def test_queued_alert_survives_station_leaving_the_rules(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                submit(c, 'm', 1, station='field', value=50)
                install_rules(gw.rules, version=2,
                              limits={'bench': 50})  # field removed
                gw.proc.send_signal(signal.SIGHUP)
                time.sleep(0.3)
                # New field samples are rejected, but the queued alert is
                # still claimable and confirmable at its own desk.
                self.assertEqual(
                    submit(c, 'm', 2, station='field', value=50),
                    {'error': 'unknown_station'})
                self.assertEqual(
                    c.q({'next_at': 'field'})['event']['offset'], 1)
                self.assertEqual(
                    c.q({'ack_at': {'station': 'field', 'offset': 1}}),
                    {'acked': 1})
                self.assertEqual(c.q({'next_at': 'field'}),
                                 {'event': None})
                c.close()
            finally:
                gw.cleanup()


class DeskPendingTests(unittest.TestCase):
    def test_ack_pending_blocks_station_and_global_head_only(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                fill_queue(c, 64)  # queue at the 64-alert capacity
                # The next alert is rejected: no free global slot.
                self.assertEqual(
                    submit(c, 'extra', 1, station='bench', value=50),
                    {'error': 'full'})

                gw.hold('bench')
                parked = gw.client()
                parked.send_only({'ack_at': {'station': 'bench', 'offset': 1}})
                gw.wait_pending(c, 'bench')
                try:
                    # The station's own reads and repeated confirms are parked.
                    self.assertEqual(c.q({'next_at': 'bench'}),
                                     {'error': 'ack_pending'})
                    self.assertEqual(
                        c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                        {'error': 'ack_pending'})
                    # The pending alert is the global head too.
                    self.assertEqual(c.q({'next': True}),
                                     {'error': 'ack_pending'})
                    self.assertEqual(c.q({'ack': 1}),
                                     {'error': 'ack_pending'})
                    # The other desk is fully operational.
                    field_head = c.q({'next_at': 'field'})['event']
                    self.assertEqual(field_head['offset'], 2)
                    self.assertEqual(
                        c.q({'ack_at': {'station': 'field',
                                        'offset': field_head['offset']}}),
                        {'acked': field_head['offset']})
                    # One global slot freed: exactly one new alert is accepted,
                    # after which the queue is full again.
                    refill = submit(c, 'extra', 1, station='bench', value=50)
                    self.assertEqual(refill['offset'], 65)
                    self.assertEqual(
                        submit(c, 'extra2', 1, station='field', value=50),
                        {'error': 'full'})
                finally:
                    gw.release('bench')
                self.assertEqual(json.loads(parked.f.readline()),
                                 {'acked': 1})
                parked.close()
                # The settled confirm removed offset 1 from both entries.
                self.assertEqual(
                    c.q({'next': True})['event']['offset'], 3)
                self.assertEqual(
                    c.q({'next_at': 'bench'})['event']['offset'], 3)
                c.close()
            finally:
                gw.cleanup()

    def test_pending_non_head_does_not_block_global_entry(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                submit(c, 'm', 1, station='bench', value=50)  # off 1 head
                submit(c, 'm', 2, station='field', value=50)  # off 2
                gw.hold('field')
                parked = gw.client()
                parked.send_only({'ack_at': {'station': 'field', 'offset': 2}})
                gw.wait_pending(c, 'field')
                try:
                    # field is parked, but its alert is not the global head.
                    self.assertEqual(c.q({'next_at': 'field'}),
                                     {'error': 'ack_pending'})
                    self.assertEqual(
                        c.q({'next': True})['event']['offset'], 1)
                    self.assertEqual(c.q({'ack': 1}), {'acked': 1})
                    # Now the field alert reaches the global head: the global
                    # entry reports the same pending state.
                    self.assertEqual(c.q({'next': True}),
                                     {'error': 'ack_pending'})
                finally:
                    gw.release('field')
                self.assertEqual(json.loads(parked.f.readline()),
                                 {'acked': 2})
                parked.close()
                self.assertEqual(c.q({'next': True}), {'event': None})
                c.close()
            finally:
                gw.cleanup()

    def test_other_station_and_submit_meet_one_second_budget(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                seed = gw.client()
                submit(seed, 'seed', 1, station='bench', value=50)
                seed.close()  # keep the measured window to four connections

                gw.hold('bench')
                mover = gw.client()
                mover.send_only({'ack_at': {'station': 'bench', 'offset': 1}})
                watcher = gw.client()
                gw.wait_pending(watcher, 'bench')
                try:
                    field_conn = gw.client()
                    submit_conn = gw.client()
                    timings = []

                    def timed(conn, request):
                        start = time.monotonic()
                        reply = conn.q(request)
                        timings.append((request, reply,
                                        time.monotonic() - start))

                    # field needs its own queued alert.
                    submit_conn.q({'submit': {'instrument': 'f', 'id': 1,
                                              'station': 'field', 'value': 50}})
                    threads = [
                        threading.Thread(target=timed, args=(
                            field_conn,
                            {'next_at': 'field'})),
                        threading.Thread(target=timed, args=(
                            field_conn,
                            {'ack_at': {'station': 'field', 'offset': 2}})),
                        threading.Thread(target=timed, args=(
                            submit_conn,
                            {'submit': {'instrument': 'live', 'id': 1,
                                        'station': 'bench', 'value': 1}})),
                    ]
                    for thread in threads:
                        thread.start()
                    for thread in threads:
                        thread.join(timeout=5)
                    self.assertEqual(len(timings), 3)
                    for request, reply, elapsed in timings:
                        self.assertLess(elapsed, 1.0, request)
                        self.assertNotIn('error', reply)
                    field_conn.close()
                    submit_conn.close()
                finally:
                    gw.release('bench')
                self.assertEqual(json.loads(mover.f.readline()),
                                 {'acked': 1})
                mover.close()
                watcher.close()
            finally:
                gw.cleanup()

    def test_explicit_write_failure_is_retryable(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                submit(c, 'm', 1, station='bench', value=50)
                submit(c, 'm', 2, station='field', value=50)
                # The healthy side settles first and must never be undone by
                # the bench failure below.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'field', 'offset': 2}}),
                    {'acked': 2})
                gw.fail('bench')
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                    {'error': 'ack_retry'})
                # Nothing took effect: the alert is still claimable.
                self.assertEqual(
                    c.q({'next_at': 'bench'})['event']['offset'], 1)
                self.assertEqual(c.q({'next': True})['event']['offset'], 1)
                gw.unfail('bench')
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                    {'acked': 1})
                # The healthy side's confirm is intact.
                self.assertEqual(c.q({'next_at': 'field'}),
                                 {'event': None})
                c.close()
            finally:
                gw.cleanup()

    def test_kill_during_pending_then_orderly_recovery(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                submit(c, 'm', 1, station='bench', value=50)
                submit(c, 'm', 2, station='field', value=50)
                # The healthy side's two operations survive the kill.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'field', 'offset': 2}}),
                    {'acked': 2})
                gw.hold('bench')
                parked = gw.client()
                parked.send_only({'ack_at': {'station': 'bench', 'offset': 1}})
                gw.wait_pending(c, 'bench')
                gw.kill()
                parked.close()
                c.close()
                gw.release('bench')

                gw.restart(use_hook=False)
                c = gw.client()
                # The unsettled bench alert is fully unconfirmed.
                self.assertEqual(
                    c.q({'next': True})['event']['offset'], 1)
                self.assertEqual(
                    c.q({'next_at': 'bench'})['event']['offset'], 1)
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                    {'acked': 1})
                # The healthy side's confirm and its retry record survive.
                self.assertEqual(c.q({'next_at': 'field'}),
                                 {'event': None})
                self.assertEqual(
                    c.q({'ack_at': {'station': 'field', 'offset': 2}}),
                    {'acked': 2})
                c.close()
            finally:
                gw.cleanup()

    def test_restart_keeps_retry_records_from_both_entries(self):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                submit(c, 'm', 1, station='bench', value=50)  # off 1
                submit(c, 'm', 2, station='field', value=50)  # off 2
                # bench via the global entry, field via its desk.
                self.assertEqual(c.q({'ack': 1}), {'acked': 1})
                self.assertEqual(
                    c.q({'ack_at': {'station': 'field', 'offset': 2}}),
                    {'acked': 2})
                c.close()
                gw.kill()
                gw.restart(use_hook=False)
                c = gw.client()
                # Both receipts replay after restart, from either entry's
                # record as the contract requires.
                self.assertEqual(c.q({'ack': 1}), {'acked': 1})
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                    {'acked': 1})
                self.assertEqual(
                    c.q({'ack_at': {'station': 'field', 'offset': 2}}),
                    {'acked': 2})
                c.close()
            finally:
                gw.cleanup()

    def test_relocate_busy_while_a_case_is_pending(self):
        with TemporaryDirectory() as temp:
            base = Path(temp)
            for name in ('primary', 'standby', 'route', 'hook'):
                (base / name).mkdir()
            rules = base / 'rules.json'
            install_rules(rules)
            cmd = [sys.executable, '-B', str(SERVER), str(rules),
                   '--state-dir', str(base / 'primary'),
                   '--standby-state-dir', str(base / 'standby'),
                   '--state-route-dir', str(base / 'route'),
                   '--desk-station', 'bench', '--desk-station', 'field']
            env = dict(os.environ)
            env[HOOK_VAR] = str(base / 'hook')
            stderr = (base / 'server.stderr.log').open('wb')
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=stderr, text=True, env=env)
            try:
                port = int(proc.stdout.readline())
                c = Conn(port)
                submit(c, 'm', 1, station='bench', value=50)

                (base / 'hook' / 'hold-bench').touch()
                parked = Conn(port)
                parked.send_only(
                    {'ack_at': {'station': 'bench', 'offset': 1}})
                end = time.monotonic() + 5
                while c.q({'next_at': 'bench'}) != {'error': 'ack_pending'}:
                    if time.monotonic() > end:
                        raise TimeoutError('bench never reached ack_pending')
                    time.sleep(0.01)
                try:
                    self.assertEqual(c.q({'relocate': True}),
                                     {'error': 'relocate_busy'})
                    self.assertEqual(
                        c.q({'storage_status': True}),
                        {'active': 'primary', 'moving': False})
                finally:
                    (base / 'hook' / 'hold-bench').unlink()
                self.assertEqual(json.loads(parked.f.readline()),
                                 {'acked': 1})
                parked.close()
                # Once settled, the move proceeds and the desk state carries
                # over to the standby disk.
                self.assertEqual(c.q({'relocate': True}),
                                 {'active': 'standby'})
                self.assertEqual(
                    c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                    {'acked': 1})
                c.close()
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=5)
                proc.stdout.close()
                stderr.close()

    def test_full_acceptance_sequence_failure_success_and_kill(self):
        """Reproduce the field acceptance procedure end to end."""
        for mode in ('fail', 'success', 'kill'):
            with self.subTest(mode=mode):
                self._run_acceptance(mode)

    def _run_acceptance(self, mode):
        with TemporaryDirectory() as temp:
            gw = DeskGateway(temp)
            try:
                c = gw.client()
                fill_queue(c, 64)
                self.assertEqual(
                    submit(c, 'probe-a', 1, station='bench', value=50),
                    {'error': 'full'})

                if mode == 'fail':
                    # An explicit first-write failure settles at once into
                    # ack_retry: there is no parked window, but the alert is
                    # untouched and the healthy desk still has to operate.
                    gw.fail('bench')
                    self.assertEqual(
                        c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                        {'error': 'ack_retry'})
                    self.assertEqual(
                        c.q({'next_at': 'bench'})['event']['offset'], 1)
                    self.assertEqual(
                        c.q({'next': True})['event']['offset'], 1)
                    gw.unfail('bench')
                else:
                    gw.hold('bench')
                    parked = gw.client()
                    parked.send_only(
                        {'ack_at': {'station': 'bench', 'offset': 1}})
                    gw.wait_pending(c, 'bench')

                if mode != 'fail':
                    # Both entries that can see the bench head are parked.
                    self.assertEqual(c.q({'next': True}),
                                     {'error': 'ack_pending'})
                    self.assertEqual(c.q({'next_at': 'bench'}),
                                     {'error': 'ack_pending'})
                self.assertEqual(
                    submit(c, 'probe-b', 1, station='bench', value=50),
                    {'error': 'full'})

                # The field desk must claim and confirm offset 2 in time.
                start = time.monotonic()
                field_head = c.q({'next_at': 'field'})['event']
                self.assertEqual(field_head['offset'], 2)
                field_reply = c.q(
                    {'ack_at': {'station': 'field', 'offset': 2}})
                self.assertLess(time.monotonic() - start, 1.0)
                self.assertEqual(field_reply, {'acked': 2})

                # The freed slot lets exactly one alert back in, in time.
                start = time.monotonic()
                refill = submit(c, 'refill', 1, station='bench',
                                value=50)
                self.assertLess(time.monotonic() - start, 1.0)
                self.assertEqual(refill['offset'], 65)
                self.assertEqual(
                    submit(c, 'probe-c', 1, station='field', value=50),
                    {'error': 'full'})

                if mode == 'fail':
                    # The original alert is still there and a clean retry now
                    # settles it.
                    self.assertEqual(
                        c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                        {'acked': 1})
                elif mode == 'kill':
                    gw.kill()
                    parked.close()
                    c.close()
                    gw.release('bench')
                    gw.restart(use_hook=False)
                    c = gw.client()
                    # The un-answered bench confirm never took effect.
                    self.assertEqual(
                        c.q({'next': True})['event']['offset'], 1)
                    self.assertEqual(
                        c.q({'ack_at': {'station': 'bench', 'offset': 1}}),
                        {'acked': 1})
                else:
                    gw.release('bench')
                    self.assertEqual(json.loads(parked.f.readline()),
                                     {'acked': 1})
                    parked.close()

                # Post-settlement checks: heads, retries and the new alert.
                # Offset 2 was confirmed, so the field desk's next head is
                # the following field alert (offset 4); its receipt replays.
                self.assertEqual(
                    c.q({'ack_at': {'station': 'field', 'offset': 2}}),
                    {'acked': 2})
                self.assertEqual(
                    c.q({'next_at': 'field'})['event']['offset'], 4)
                head = c.q({'next': True})['event']
                self.assertEqual(head['offset'], 3)
                self.assertEqual(
                    c.q({'next_at': 'bench'})['event']['offset'], 3)
                # The refilled offset-65 alert is queued and durable.
                offsets = [item['offset']
                           for item in gw.state_doc()['queue']]
                self.assertIn(65, offsets)
                gw.release('bench')
                gw.unfail('bench')
                c.close()
            finally:
                gw.cleanup()


if __name__ == '__main__':
    unittest.main(verbosity=2)
