"""Tests for the online one-way relocation of the persistent state disk.

The gateway is launched with ``--state-dir`` (old disk),
``--standby-state-dir`` (empty new disk) and ``--state-route-dir`` (a small
control directory that survives either data disk).  These tests drive the
real subprocess over loopback and cover:

* the ``relocate``/``storage_status`` wire contract and idempotent retries;
* business latency while the first durable standby write is blocked;
* forced kills at every phase and recovery from the control route;
* the rule that a committed standby disk is the sole valid storage;
* the acceptance sequence: an ack and a new alert around the first write,
  disk removal, a backfill completed on the new disk, kill and replay;
* explicit first-write failure leaving the primary in charge.

The first standby write is parked or failed through the
``THRESHOLDS_STANDBY_HOOK`` environment variable, which only the test
harness sets; production deployments never define it.
"""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest
import zlib

from test_delivery import Conn, submit
from test_backfill import stream

PROJECT = Path(__file__).parent
SERVER = PROJECT / 'thresholds.py'
HOOK_VAR = 'THRESHOLDS_STANDBY_HOOK'
ROUTE_LIMIT = 8 * 1024


def install_rules(path, version=1, limits=None):
    path.write_text(json.dumps(
        {'version': version, 'limits': limits or {'bench': 50}}))


class RelocationGateway:
    """Gateway process owning one primary/standby/route directory group."""

    def __init__(self, temp, hook_dir=None, start=True):
        self.temp = Path(temp)
        self.primary = self.temp / 'primary'
        self.standby = self.temp / 'standby'
        self.route = self.temp / 'route'
        self.rules = self.temp / 'rules.json'
        self.hook = self.temp / 'hook' if hook_dir is None else Path(hook_dir)
        self.primary.mkdir()
        self.standby.mkdir()
        self.route.mkdir()
        install_rules(self.rules)
        self.stderr_path = self.temp / 'server.stderr.log'
        self.proc = None
        self.port = None
        if start:
            self.start()

    def _cmd(self):
        return [sys.executable, '-B', str(SERVER), str(self.rules),
                '--state-dir', str(self.primary),
                '--standby-state-dir', str(self.standby),
                '--state-route-dir', str(self.route)]

    def start(self, expect_success=True):
        env = dict(os.environ)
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

    def restart(self, expect_success=True):
        self.kill()
        return self.start(expect_success=expect_success)

    def hold_first_write(self):
        self.hook.mkdir(exist_ok=True)
        (self.hook / 'hold').touch()

    def release_first_write(self):
        try:
            (self.hook / 'hold').unlink()
        except FileNotFoundError:
            pass

    def fail_first_write(self):
        self.hook.mkdir(exist_ok=True)
        (self.hook / 'fail').touch()

    def wait_holding(self, timeout=5):
        """Wait until the relocation thread is parked in the first-write gate."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            # The gate parks before the standby document exists.
            if (self.hook / 'hold').exists() and not (
                    self.standby / 'state.json').exists():
                client = self.client()
                try:
                    if client.q({'storage_status': True})['moving']:
                        return
                finally:
                    client.close()
            time.sleep(0.01)
        raise TimeoutError('relocation never reached the held first write')

    def route_doc(self):
        return json.loads((self.route / 'route.json').read_text())

    def route_size(self):
        return sum(p.stat().st_size for p in self.route.rglob('*')
                   if p.is_file())

    def remove_standby(self):
        shutil.move(str(self.standby), str(self.temp / 'standby-removed'))

    def restore_standby(self):
        shutil.move(str(self.temp / 'standby-removed'), str(self.standby))

    def cleanup(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        for stream in (getattr(self.proc, 'stdout', None),
                       getattr(self, 'stderr', None)):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass


class CliValidationTests(unittest.TestCase):
    def _base(self, temp):
        rules = Path(temp) / 'rules.json'
        install_rules(rules)
        return [sys.executable, '-B', str(SERVER), str(rules)]

    def test_standby_and_route_must_come_together(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as temp:
            base = self._base(temp)
            only_standby = subprocess.run(
                base + ['--state-dir', str(Path(temp) / 's'),
                        '--standby-state-dir', str(Path(temp) / 'sb')],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(only_standby.returncode, 0)
            self.assertIn('must be supplied together', only_standby.stderr)

            only_route = subprocess.run(
                base + ['--state-dir', str(Path(temp) / 's'),
                        '--state-route-dir', str(Path(temp) / 'r')],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(only_route.returncode, 0)
            self.assertIn('must be supplied together', only_route.stderr)

    def test_relocation_requires_state_dir(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as temp:
            proc = subprocess.run(
                self._base(temp) + [
                    '--standby-state-dir', str(Path(temp) / 'sb'),
                    '--state-route-dir', str(Path(temp) / 'r')],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn('require --state-dir', proc.stderr)

    def test_legacy_gateway_has_no_relocation_protocol(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as temp:
            rules = Path(temp) / 'rules.json'
            install_rules(rules)
            proc = subprocess.Popen(
                [sys.executable, '-B', str(SERVER), str(rules)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                port = int(proc.stdout.readline())
                conn = Conn(port)
                # Without --state-dir the relocation verbs are simply not
                # part of the protocol; the legacy gateway answers them with
                # its ordinary request-validation error and keeps serving.
                self.assertIn('error', conn.q({'relocate': True}))
                self.assertIn('error', conn.q({'storage_status': True}))
                conn.q({'watch': 'bench'})
                self.assertEqual(conn.q({'sample': 47})['sequence'], 1)
                conn.close()
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

    def test_state_dir_without_standby_reports_unavailable(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as temp:
            rules = Path(temp) / 'rules.json'
            install_rules(rules)
            state_dir = Path(temp) / 'state'
            proc = subprocess.Popen(
                [sys.executable, '-B', str(SERVER), str(rules),
                 '--state-dir', str(state_dir)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                port = int(proc.stdout.readline())
                conn = Conn(port)
                # Stateful delivery works, but no relocation is armed.
                self.assertEqual(conn.q({'storage_status': True}),
                                 {'active': 'primary', 'moving': False})
                self.assertEqual(conn.q({'relocate': True}),
                                 {'error': 'relocate_unavailable'})
                conn.close()
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()


class RelocationTests(unittest.TestCase):
    def test_storage_status_before_and_after_relocation(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                c = gw.client()
                self.assertEqual(c.q({'storage_status': True}),
                                 {'active': 'primary', 'moving': False})
                self.assertEqual(c.q({'relocate': True}),
                                 {'active': 'standby'})
                self.assertEqual(c.q({'storage_status': True}),
                                 {'active': 'standby', 'moving': False})
                # The completed move is idempotent and returns the same answer.
                self.assertEqual(c.q({'relocate': True}),
                                 {'active': 'standby'})
                self.assertTrue((gw.standby / 'state.json').exists())
                self.assertEqual(gw.route_doc(), {'active': 'standby'})
                self.assertLessEqual(gw.route_size(), ROUTE_LIMIT)
                c.close()
            finally:
                gw.cleanup()

    def test_relocate_carries_all_confirmed_state(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                c = gw.client()
                old_alert = submit(c, 'meter', 1, value=50)
                self.assertEqual(old_alert['offset'], 1)
                self.assertEqual(c.q({'audit': 'open'}), {'audit': 'open'})
                self.assertEqual(c.q({'relocate': True}),
                                 {'active': 'standby'})

                # Every confirmed structure is readable from the new disk.
                self.assertEqual(c.q({'next': True}), {'event': old_alert})
                self.assertEqual(c.q({'audit_after': 0}),
                                 {'event': old_alert})
                new_alert = submit(c, 'meter', 2, value=60)
                self.assertEqual(new_alert['offset'], 2)
                self.assertEqual(c.q({'ack': 1}), {'acked': 1})
                c.close()

                gw.kill()
                gw.restart()
                c = gw.client()
                # Restart resumes from the standby; the old disk is ignored.
                self.assertEqual(c.q({'storage_status': True}),
                                 {'active': 'standby', 'moving': False})
                self.assertEqual(c.q({'next': True})['event'], new_alert)
                self.assertEqual(c.q({'ack': 1}), {'acked': 1})
                self.assertEqual(c.q({'audit_after': 0}),
                                 {'event': old_alert})
                c.close()
            finally:
                gw.cleanup()

    def test_relocate_busy_while_moving(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                gw.hold_first_write()
                mover = gw.client()
                mover.send_only({'relocate': True})
                gw.wait_holding()
                try:
                    other = gw.client()
                    self.assertEqual(other.q({'relocate': True}),
                                     {'error': 'relocate_busy'})
                    status = other.q({'storage_status': True})
                    self.assertEqual(status,
                                     {'active': 'primary', 'moving': True})
                    other.close()
                finally:
                    gw.release_first_write()
                self.assertEqual(json.loads(mover.f.readline()),
                                 {'active': 'standby'})
                mover.close()
            finally:
                gw.cleanup()

    def test_business_latency_during_first_standby_write(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                # One alert exists to be acknowledged; this connection closes
                # before the measured window, which therefore holds exactly
                # four loopback connections: the mover plus three business.
                seed_conn = gw.client()
                submit(seed_conn, 'seed', 1, value=50)  # offset 1
                seed_conn.close()

                gw.hold_first_write()
                mover = gw.client()
                mover.send_only({'relocate': True})
                gw.wait_holding()
                try:
                    sample_conn = gw.client()
                    sample_conn.q({'watch': 'bench'})
                    submit_conn = gw.client()
                    ack_conn = gw.client()
                    timings = []

                    def timed(conn, request):
                        start = time.monotonic()
                        reply = conn.q(request)
                        timings.append((request, reply,
                                        time.monotonic() - start))

                    threads = [
                        threading.Thread(target=timed, args=(
                            sample_conn, {'sample': 47})),
                        threading.Thread(target=timed, args=(
                            submit_conn,
                            {'submit': {'instrument': 'live', 'id': 1,
                                        'station': 'bench', 'value': 50}})),
                        threading.Thread(target=timed, args=(
                            ack_conn, {'ack': 1})),
                    ]
                    for thread in threads:
                        thread.start()
                    for thread in threads:
                        thread.join(timeout=5)
                    for request, reply, elapsed in timings:
                        self.assertLess(elapsed, 1.0, request)
                        self.assertNotIn('error', reply)
                    sample_conn.close()
                    submit_conn.close()
                    ack_conn.close()
                finally:
                    gw.release_first_write()
                self.assertEqual(json.loads(mover.f.readline()),
                                 {'active': 'standby'})
                mover.close()

                # The ack and the alert committed while the write was blocked
                # must both survive onto the standby disk.
                desk = gw.client()
                head = desk.q({'next': True})['event']
                self.assertEqual((head['instrument'], head['offset']),
                                 ('live', 2))
                self.assertEqual(desk.q({'ack': 1}), {'acked': 1})
                desk.close()
            finally:
                gw.cleanup()

    def test_kill_during_first_write_then_retry(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                c = gw.client()
                first = submit(c, 'meter', 1, value=50)
                gw.hold_first_write()
                mover = gw.client()
                mover.send_only({'relocate': True})
                gw.wait_holding()
                # An operation confirmed during the wait is on the primary.
                second = submit(c, 'meter', 2, value=50)
                self.assertEqual(second['offset'], 2)
                gw.kill()
                mover.close()
                c.close()
                # The gate lives outside the data disks and outlives the
                # process; clear it so the post-restart retry can proceed.
                gw.release_first_write()

                # Recovery lands on the only complete result: the primary.
                gw.restart()
                c = gw.client()
                self.assertEqual(c.q({'storage_status': True}),
                                 {'active': 'primary', 'moving': False})
                self.assertEqual(c.q({'next': True})['event'], first)
                self.assertEqual(submit(c, 'meter', 2, value=50), second)
                # The unfinished move left no committed standby document.
                self.assertFalse((gw.standby / 'state.json').exists())
                self.assertEqual(c.q({'relocate': True}),
                                 {'active': 'standby'})
                c.close()
            finally:
                gw.cleanup()

    def test_explicit_first_write_failure_keeps_primary(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                c = gw.client()
                alert = submit(c, 'meter', 1, value=50)
                gw.fail_first_write()
                self.assertEqual(c.q({'relocate': True}),
                                 {'error': 'relocate_failed'})
                self.assertEqual(c.q({'storage_status': True}),
                                 {'active': 'primary', 'moving': False})
                # Business continues on the old disk unchanged.
                self.assertEqual(c.q({'next': True}), {'event': alert})
                self.assertFalse((gw.standby / 'state.json').exists())

                # Repair the new disk and retry directly with the same args.
                (gw.hook / 'fail').unlink()
                self.assertEqual(c.q({'relocate': True}),
                                 {'active': 'standby'})
                gw.kill()
                gw.restart()
                c = gw.client()
                self.assertEqual(c.q({'storage_status': True}),
                                 {'active': 'standby', 'moving': False})
                self.assertEqual(c.q({'next': True}), {'event': alert})
                c.close()
            finally:
                gw.cleanup()

    def test_committed_standby_is_the_sole_valid_storage(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                c = gw.client()
                submit(c, 'meter', 1, value=50)
                self.assertEqual(c.q({'relocate': True}),
                                 {'active': 'standby'})
                c.close()
                gw.kill()

                # New disk gone: startup is refused even though the primary
                # still holds a usable-looking copy.
                gw.remove_standby()
                self.assertIsNone(gw.restart(expect_success=False))
                self.assertIn('standby storage is unavailable',
                              gw.stderr_path.read_text(errors='replace'))

                # Restore the new disk and the gateway starts from it.
                gw.restore_standby()
                gw.restart()
                c = gw.client()
                self.assertEqual(c.q({'storage_status': True}),
                                 {'active': 'standby', 'moving': False})
                self.assertEqual(c.q({'next': True})['event']['offset'], 1)
                c.close()
            finally:
                gw.cleanup()

    def test_startup_without_primary_after_committed_move(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                c = gw.client()
                submit(c, 'meter', 1, value=50)
                self.assertEqual(c.q({'relocate': True}),
                                 {'active': 'standby'})
                c.close()
                gw.kill()
                # The old disk is physically removed before restart.
                shutil.move(str(gw.primary),
                            str(gw.temp / 'primary-removed'))
                gw.restart()
                c = gw.client()
                self.assertEqual(c.q({'storage_status': True})['active'],
                                 'standby')
                self.assertEqual(c.q({'next': True})['event']['offset'], 1)
                c.close()
            finally:
                gw.cleanup()

    def test_nonempty_standby_on_first_enable_is_rejected(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp, start=False)
            (gw.standby / 'leftover').write_text('x')
            self.assertIsNone(gw.start(expect_success=False))
            self.assertIn('standby state directory must be empty',
                          gw.stderr_path.read_text(errors='replace'))

    def test_nested_directories_are_rejected(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            base = Path(temp)
            rules = base / 'rules.json'
            install_rules(rules)
            primary = base / 'primary'
            primary.mkdir()
            nested = primary / 'nested'
            proc = subprocess.run(
                [sys.executable, '-B', str(SERVER), str(rules),
                 '--state-dir', str(primary),
                 '--standby-state-dir', str(nested / 'standby'),
                 '--state-route-dir', str(nested / 'route')],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(proc.returncode, 2)
            self.assertIn('must not contain one another', proc.stderr)

    def test_concurrent_relocate_requests_have_one_winner(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                gw.hold_first_write()
                outcomes = []
                barrier = threading.Barrier(2)

                def request():
                    client = gw.client()
                    barrier.wait()
                    try:
                        outcomes.append(client.q({'relocate': True}))
                    finally:
                        client.close()

                threads = [threading.Thread(target=request) for _ in range(2)]
                for thread in threads:
                    thread.start()
                # Both requests race into the slot claim while the first
                # write is still blocked; exactly one can hold the move.
                gw.wait_holding()
                gw.release_first_write()
                for thread in threads:
                    thread.join(timeout=10)
                self.assertEqual(sorted(outcomes, key=lambda d: str(d)),
                                 sorted([{'active': 'standby'},
                                         {'error': 'relocate_busy'}],
                                        key=lambda d: str(d)))
                # A later request after completion is the idempotent repeat.
                finisher = gw.client()
                self.assertEqual(finisher.q({'relocate': True}),
                                 {'active': 'standby'})
                finisher.close()
            finally:
                gw.cleanup()

    def test_kill_between_first_write_and_route_flip(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                c = gw.client()
                first = submit(c, 'meter', 1, value=50)
                # The hook holds only the first standby write.  After release
                # the catch-up and route flip follow immediately, so a kill
                # here lands nondeterministically on either side of the flip.
                # Both outcomes must resume exactly one complete result.
                gw.hold_first_write()
                mover = gw.client()
                mover.send_only({'relocate': True})
                gw.wait_holding()
                gw.release_first_write()
                deadline = time.monotonic() + 2
                while not (gw.standby / 'state.json').exists() \
                        and time.monotonic() < deadline:
                    time.sleep(0.005)
                self.assertTrue((gw.standby / 'state.json').exists())
                gw.kill()
                mover.close()
                c.close()

                gw.restart()
                c = gw.client()
                status = c.q({'storage_status': True})
                # Either the route flipped (standby) or it never did (primary);
                # both are complete, consistent recovery results.
                self.assertIn(status['active'], ('primary', 'standby'))
                self.assertFalse(status['moving'])
                # The confirmed alert survives on whichever disk won.
                self.assertEqual(c.q({'next': True}), {'event': first})
                # Business resumes and a fresh move still works from here.
                if status['active'] == 'primary':
                    self.assertEqual(c.q({'relocate': True}),
                                     {'active': 'standby'})
                    self.assertEqual(c.q({'storage_status': True})['active'],
                                     'standby')
                else:
                    self.assertEqual(c.q({'relocate': True}),
                                     {'active': 'standby'})
                c.close()
            finally:
                gw.cleanup()

    def test_uncommitted_standby_copy_is_discarded_on_recovery(self):
        import shutil as _shutil
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                c = gw.client()
                first = submit(c, 'meter', 1, value=50)
                c.close()
                gw.kill()

                # Deterministically build the "copy written, route not
                # flipped" state: a standby snapshot taken after the first
                # alert, then the primary advances with a second alert.
                _shutil.copy(gw.primary / 'state.json',
                             gw.standby / 'state.json')
                (gw.route / 'route.json').write_text(
                    json.dumps({'active': 'primary'}))
                gw.restart()
                c = gw.client()
                second = submit(c, 'meter', 2, value=60)
                gw.kill()
                c.close()

                # The standby copy is now stale (it lacks the second alert)
                # while the route still names the primary; recovery discards
                # that uncommitted copy and resumes the complete primary.
                gw.restart()
                c = gw.client()
                self.assertEqual(c.q({'storage_status': True}),
                                 {'active': 'primary', 'moving': False})
                self.assertEqual(c.q({'next': True})['event'], first)
                self.assertEqual(submit(c, 'meter', 2, value=60), second)
                self.assertFalse((gw.standby / 'state.json').exists())
                # The cleaned new disk accepts a fresh relocation attempt.
                self.assertEqual(c.q({'relocate': True}),
                                 {'active': 'standby'})
                self.assertEqual(c.q({'storage_status': True}),
                                 {'active': 'standby', 'moving': False})
                c.close()
            finally:
                gw.cleanup()

    def test_backfill_ready_before_switch_adjudicated_at_eof(self):
        from scenario import install, wait_for_reload
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                # The batch's samples are non-alerting under revision 1
                # (limit 50) but alert once revision 2 lowers it to 40, and
                # the stream only reaches EOF after the disk switch.
                conn = socket.create_connection(('127.0.0.1', gw.port),
                                                timeout=10)
                handle = conn.makefile('rwb')
                handle.write(json.dumps({'backfill': {
                    'instrument': 'bf', 'station': 'bench',
                    'first': 1}}).encode() + b'\n')
                handle.flush()
                self.assertEqual(json.loads(handle.readline()),
                                 {'backfill': 'ready'})
                conn.sendall(stream([40, 40]))  # complete stream, held open

                mover = gw.client()
                self.assertEqual(mover.q({'relocate': True}),
                                 {'active': 'standby'})
                mover.close()

                install(gw.rules, 2, {'bench': 40})
                gw.proc.send_signal(signal.SIGHUP)
                admin = gw.client()
                wait_for_reload(admin.f, attempt=1, state='ready',
                                revision=2)
                admin.close()

                conn.shutdown(socket.SHUT_WR)
                reply = json.loads(handle.readline())
                conn.close()
                # Adjudicated against the revision effective at EOF: both
                # samples alert, and the commit lands on the standby disk.
                self.assertEqual(reply,
                                 {'backfilled': 2, 'last': 2, 'alerts': 2,
                                  'revision': 2})
                gw.kill()
                # Old disk gone; the backfill must recover from the standby.
                shutil.move(str(gw.primary),
                            str(gw.temp / 'primary-removed'))
                gw.restart()
                replay = gw.client()
                head = replay.q({'next': True})['event']
                self.assertEqual((head['instrument'], head['revision'],
                                  head['offset']), ('bf', 2, 1))
                replay.close()
            finally:
                gw.cleanup()

    def test_corrupt_route_refuses_startup(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                c = gw.client()
                submit(c, 'meter', 1, value=50)
                self.assertEqual(c.q({'relocate': True}),
                                 {'active': 'standby'})
                c.close()
                gw.kill()
                (gw.route / 'route.json').write_text('{not json')
                self.assertIsNone(gw.start(expect_success=False))
                self.assertIn('unreadable route.json',
                              gw.stderr_path.read_text(errors='replace'))
            finally:
                gw.cleanup()

    def test_acceptance_sequence_ack_new_alert_backfill_after_switch(self):
        with __import__('tempfile').TemporaryDirectory() as temp:
            gw = RelocationGateway(temp)
            try:
                desk = gw.client()
                # An old alert already queued before the relocation starts.
                old_alert = submit(desk, 'meter', 1, value=50)
                self.assertEqual(old_alert['offset'], 1)
                # Freeze the review view on the old disk so the old alert
                # stays inspectable there even after it is acknowledged.
                self.assertEqual(desk.q({'audit': 'open'}),
                                 {'audit': 'open'})

                # The backfill connection becomes ready before the move and
                # only finishes sending after the move succeeded.
                backfill_conn = socket.create_connection(
                    ('127.0.0.1', gw.port), timeout=10)
                backfill_file = backfill_conn.makefile('rwb')
                backfill_file.write(json.dumps({'backfill': {
                    'instrument': 'bf', 'station': 'bench',
                    'first': 1}}).encode() + b'\n')
                backfill_file.flush()
                self.assertEqual(json.loads(backfill_file.readline()),
                                 {'backfill': 'ready'})

                gw.hold_first_write()
                mover = gw.client()
                mover.send_only({'relocate': True})
                gw.wait_holding()
                try:
                    # Confirm the old alert during the first-write wait.
                    self.assertEqual(desk.q({'ack': 1}), {'acked': 1})
                    # Submit a new alert in the same window.
                    new_alert = submit(desk, 'meter', 2, value=60)
                    self.assertEqual(new_alert['offset'], 2)
                finally:
                    gw.release_first_write()
                self.assertEqual(json.loads(mover.f.readline()),
                                 {'active': 'standby'})
                mover.close()

                # Finish the backfill only after the switch committed.
                values = [1, 50]
                backfill_conn.sendall(stream(values))
                backfill_conn.shutdown(socket.SHUT_WR)
                backfill_reply = json.loads(backfill_file.readline())
                backfill_conn.close()
                self.assertEqual(
                    backfill_reply,
                    {'backfilled': 2, 'last': 2, 'alerts': 1, 'revision': 1})
                # Backfill alert keeps dense ordering after the new alert.
                backfill_alert = desk.q({'next': True})['event']
                self.assertEqual((backfill_alert['instrument'],
                                  backfill_alert['offset']), ('meter', 2))

                # The old disk is removed; the service keeps running on the
                # new disk and then is force-killed immediately.
                shutil.move(str(gw.primary),
                            str(gw.temp / 'primary-removed'))
                gw.kill()
                gw.restart()

                replay = gw.client()
                # New alert then backfill alert, in that order.
                head = replay.q({'next': True})['event']
                self.assertEqual((head['instrument'], head['offset']),
                                 ('meter', 2))
                self.assertEqual(replay.q({'ack': 2}), {'acked': 2})
                head = replay.q({'next': True})['event']
                self.assertEqual((head['instrument'], head['offset']),
                                 ('bf', 3))
                self.assertEqual(replay.q({'ack': 3}), {'acked': 3})
                # The queue is now empty: the old alert stayed confirmed and
                # the two post-switch alerts were read and acknowledged.
                self.assertEqual(replay.q({'next': True}), {'event': None})
                replay.close()

                # The frozen review view on the old disk still shows the
                # alert that was open when that disk was captured, even
                # though it had already been acknowledged in the live queue.
                old_doc = json.loads(
                    (gw.temp / 'primary-removed' / 'state.json').read_text())
                self.assertEqual(
                    [event['offset'] for event in old_doc['audit']], [1])
                desk.close()
            finally:
                gw.cleanup()


if __name__ == '__main__':
    unittest.main(verbosity=2)
