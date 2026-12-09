"""Tests for the persistent retryable submit / alert / audit delivery layer.

These exercise the real ``thresholds.py`` subprocess with ``--state-dir`` over
loopback TCP, including forced kills and restarts.  The legacy watch/sample
contracts stay covered by ``test_thresholds`` and ``test_handover``.
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

PROJECT = Path(__file__).parent
SERVER = PROJECT / 'thresholds.py'
SIZE_LIMIT = 512 * 1024


def install_rules(path, version, limits):
    incoming = path.with_suffix('.next')
    incoming.write_text(json.dumps({'version': version, 'limits': limits}))
    incoming.replace(path)


class Conn:
    def __init__(self, port, timeout=10):
        self.conn = socket.create_connection(('127.0.0.1', port), timeout=timeout)
        self.conn.settimeout(timeout)
        self.f = self.conn.makefile('rwb')

    def q(self, request):
        self.f.write(json.dumps(request).encode() + b'\n')
        self.f.flush()
        line = self.f.readline()
        if not line:
            raise EOFError(repr(request))
        return json.loads(line)

    def send_only(self, request):
        self.f.write(json.dumps(request).encode() + b'\n')
        self.f.flush()

    def close(self):
        try:
            self.conn.close()
        except OSError:
            pass


class GatewayProc:
    def __init__(self, temp, limits=None, version=1, state_name='state',
                 rules_name='rules.json'):
        self.temp = Path(temp)
        self.state_dir = self.temp / state_name
        self.rules_path = self.temp / rules_name
        install_rules(self.rules_path, version,
                      limits if limits is not None else {'bench': 50})
        self.stderr = (self.temp / 'server.stderr.log').open('wb')
        self.proc = subprocess.Popen(
            [sys.executable, '-B', str(SERVER), str(self.rules_path),
             '--state-dir', str(self.state_dir)],
            stdout=subprocess.PIPE, stderr=self.stderr, text=True)
        line = self.proc.stdout.readline()
        if not line:
            self.stderr.close()
            raise RuntimeError('gateway failed to start: '
                               + (self.temp / 'server.stderr.log').read_text(errors='replace'))
        self.port = int(line.strip())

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

    def restart(self, limits=None, version=None):
        """Kill and relaunch against the same state directory."""
        self.kill()
        if limits is not None or version is not None:
            install_rules(self.rules_path,
                          version if version is not None else 1,
                          limits if limits is not None else {'bench': 50})
        self.stderr = (self.temp / 'server.stderr.log').open('wb')
        self.proc = subprocess.Popen(
            [sys.executable, '-B', str(SERVER), str(self.rules_path),
             '--state-dir', str(self.state_dir)],
            stdout=subprocess.PIPE, stderr=self.stderr, text=True)
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError('restart failed: '
                               + (self.temp / 'server.stderr.log').read_text(errors='replace'))
        self.port = int(line.strip())

    def dir_size(self):
        total = 0
        for path in self.state_dir.rglob('*'):
            if path.is_file():
                total += path.stat().st_size
        return total

    def cleanup(self):
        if self.proc.poll() is None:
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
def gateway(**kwargs):
    with TemporaryDirectory() as temp:
        gw = GatewayProc(temp, **kwargs)
        try:
            yield gw
        finally:
            gw.cleanup()


def submit(client, instrument, number, station='bench', value=50):
    return client.q({'submit': {'instrument': instrument, 'id': number,
                                'station': station, 'value': value}})


class DeliveryContractTests(unittest.TestCase):
    def test_reply_shape_offsets_and_dense_numbering(self):
        with gateway() as gw:
            c = gw.client()
            self.assertEqual(submit(c, 'meter', 1, value=47),
                             {'instrument': 'meter', 'id': 1, 'station': 'bench',
                              'value': 47, 'alert': False, 'revision': 1,
                              'offset': None})
            first = submit(c, 'meter', 2, value=50)
            self.assertEqual(first, {'instrument': 'meter', 'id': 2,
                                      'station': 'bench', 'value': 50,
                                      'alert': True, 'revision': 1, 'offset': 1})
            second = submit(c, 'meter', 3, value=51)
            self.assertEqual(second['offset'], 2)
            self.assertTrue(second['alert'])
            c.close()
            self.assertLessEqual(gw.dir_size(), SIZE_LIMIT)

    def test_retry_conflict_expired_gap(self):
        with gateway() as gw:
            c = gw.client()
            original = submit(c, 'meter', 1, value=50)
            self.assertEqual(original['offset'], 1)
            c.close()

            # Retry from a brand-new connection: same latest payload -> answer.
            c2 = gw.client()
            self.assertEqual(submit(c2, 'meter', 1, value=50), original)
            # Same number, changed payload -> conflict.
            self.assertEqual(submit(c2, 'meter', 1, value=51),
                             {'error': 'conflict'})
            # Older than the latest accepted id -> expired.
            submit(c2, 'meter', 2, value=1)  # advance latest to 2
            self.assertEqual(submit(c2, 'meter', 1, value=50),
                             {'error': 'expired'})
            # Skipping the expected id -> gap.
            self.assertEqual(submit(c2, 'meter', 4, value=50),
                             {'error': 'gap'})
            # The expected consecutive id still works.
            r = submit(c2, 'meter', 3, value=1)
            self.assertFalse(r['alert'])
            self.assertIsNone(r['offset'])
            c2.close()

    def test_device_limit_is_sixteen(self):
        with gateway() as gw:
            c = gw.client()
            submit(c, 'meter', 1, value=1)
            for i in range(2, 17):
                r = submit(c, f'dev{i:02d}', 1, value=1)
                self.assertNotIn('error', r, r)
            self.assertEqual(submit(c, 'dev17', 1, value=1),
                             {'error': 'device_limit'})
            c.close()

    def test_unknown_station(self):
        with gateway(limits={'bench': 50}) as gw:
            c = gw.client()
            self.assertEqual(submit(c, 'm', 1, station='missing', value=1),
                             {'error': 'unknown_station'})
            # A valid station still works on the same connection.
            self.assertNotIn('error', submit(c, 'm', 1, value=1))
            c.close()

    def test_queue_full_race_and_non_alert_continues(self):
        with gateway() as gw:
            filler = gw.client()
            for k in range(1, 64):
                r = submit(filler, 'filler', k, value=50)
                self.assertEqual(r['offset'], k, r)

            outcomes = {}
            barrier = threading.Barrier(2)

            def race(name):
                cli = gw.client()
                barrier.wait()
                try:
                    outcomes[name] = submit(cli, name, 1, value=50)
                finally:
                    cli.close()

            t1 = threading.Thread(target=race, args=('racer_a',))
            t2 = threading.Thread(target=race, args=('racer_b',))
            t1.start(); t2.start(); t1.join(); t2.join()
            winners = [r for r in outcomes.values() if 'error' not in r]
            fulls = [r for r in outcomes.values() if r == {'error': 'full'}]
            self.assertEqual(len(winners), 1, outcomes)
            self.assertEqual(len(fulls), 1, outcomes)
            self.assertEqual(winners[0]['offset'], 64)

            # Full queue: alert submissions are rejected without advancing id.
            self.assertEqual(submit(filler, 'filler', 64, value=50),
                             {'error': 'full'})
            # Non-alert submissions still succeed and do not queue.
            r = submit(filler, 'filler', 64, value=1)
            self.assertEqual(r['alert'], False)
            self.assertIsNone(r['offset'])
            self.assertLessEqual(gw.dir_size(), SIZE_LIMIT)
            filler.close()

    def test_next_is_peek_and_ack_order_with_retry(self):
        with gateway() as gw:
            c = gw.client()
            e1 = submit(c, 'a', 1, value=50)
            e2 = submit(c, 'b', 1, value=50)
            self.assertEqual(c.q({'next': True}), {'event': e1})
            self.assertEqual(c.q({'next': True}), {'event': e1})  # no consume
            self.assertEqual(c.q({'ack': 9}), {'error': 'out_of_order'})
            self.assertEqual(c.q({'ack': 1}), {'acked': 1})
            # Lost-reply retry of the most recent successful ack.
            self.assertEqual(c.q({'ack': 1}), {'acked': 1})
            self.assertEqual(c.q({'next': True}), {'event': e2})
            # Ack the next head, after which offset 1 is no longer retryable.
            self.assertEqual(c.q({'ack': 2}), {'acked': 2})
            self.assertEqual(c.q({'ack': 1}), {'error': 'out_of_order'})
            self.assertEqual(c.q({'next': True}), {'event': None})
            c.close()

    def test_audit_freeze_paging_and_close(self):
        with gateway() as gw:
            c = gw.client()
            e1 = submit(c, 'a', 1, value=50)
            e2 = submit(c, 'b', 1, value=50)
            self.assertEqual(c.q({'audit': 'open'}), {'audit': 'open'})
            self.assertEqual(c.q({'audit': 'open'}), {'audit': 'open'})
            self.assertEqual(c.q({'audit_after': 0}), {'event': e1})
            self.assertEqual(c.q({'audit_after': 1}), {'event': e2})
            self.assertEqual(c.q({'audit_after': 2}), {'event': None})
            # Acking the head does not change the frozen view.
            self.assertEqual(c.q({'ack': 1}), {'acked': 1})
            self.assertEqual(c.q({'audit_after': 0}), {'event': e1})
            self.assertEqual(c.q({'audit_after': 1}), {'event': e2})
            self.assertEqual(c.q({'audit': 'close'}), {'audit': 'closed'})
            self.assertEqual(c.q({'audit': 'close'}), {'audit': 'closed'})
            self.assertEqual(c.q({'audit_after': 0}),
                             {'error': 'audit_closed'})
            c.close()

    def test_restart_preserves_submit_ack_and_frozen_view(self):
        with gateway() as gw:
            c = gw.client()
            e1 = submit(c, 'meter', 1, value=50)
            e2 = submit(c, 'meter', 2, value=50)
            self.assertEqual(c.q({'audit': 'open'}), {'audit': 'open'})
            self.assertEqual(c.q({'ack': 1}), {'acked': 1})
            c.close()
            gw.kill()

            # Restart with a higher threshold: the stored judgment is immutable.
            gw.restart(limits={'bench': 60}, version=2)
            c = gw.client()
            self.assertEqual(submit(c, 'meter', 2, value=50), e2)
            self.assertEqual(c.q({'ack': 1}), {'acked': 1})  # last ack retry
            self.assertEqual(c.q({'next': True}), {'event': e2})
            # Frozen view still contains the acked offset 1.
            self.assertEqual(c.q({'audit_after': 0}), {'event': e1})
            self.assertEqual(c.q({'audit_after': 1}), {'event': e2})
            c.close()

    def test_kill_before_ack_reply_then_retry(self):
        with gateway() as gw:
            c = gw.client()
            e1 = submit(c, 'm', 1, value=50)
            e2 = submit(c, 'm', 2, value=50)
            c.close()

            # Send the head ack and kill the process before reading the reply.
            raw = socket.create_connection(('127.0.0.1', gw.port), timeout=5)
            f = raw.makefile('rwb')
            f.write(b'{"ack":1}\n')
            f.flush()
            gw.kill()
            raw.close()

            gw.restart()
            c = gw.client()
            # Whether the ack had committed or not, the identical retry settles it.
            self.assertEqual(c.q({'ack': 1}), {'acked': 1})
            self.assertEqual(c.q({'next': True}), {'event': e2})
            self.assertEqual(c.q({'ack': 2}), {'acked': 2})
            self.assertEqual(c.q({'next': True}), {'event': None})
            c.close()

    def test_churn_keeps_delivery_order_and_size_budget(self):
        with gateway() as gw:
            desk = gw.client()
            worker = gw.client()
            frozen = []
            # Fill the queue and freeze it.
            for k in range(1, 65):
                r = submit(worker, 'seed', k, value=50)
                self.assertEqual(r['offset'], k)
                frozen.append(r)
            self.assertEqual(desk.q({'audit': 'open'}), {'audit': 'open'})
            # Drain the frozen head once so the steady-state round loop has room.
            self.assertEqual(desk.q({'ack': 1}), {'acked': 1})

            expected_head = 2
            churn = 256
            for rnd in range(1, churn + 1):
                sr = submit(worker, 'worker', rnd, value=50)
                self.assertEqual(sr['offset'], 64 + rnd)
                ev = desk.q({'next': True})['event']
                self.assertEqual(ev['offset'], expected_head)
                self.assertEqual(desk.q({'ack': expected_head}),
                                 {'acked': expected_head})
                expected_head += 1
                if rnd % 64 == 0:
                    self.assertLessEqual(gw.dir_size(), SIZE_LIMIT)

            # The frozen initial view is still fully readable.
            n = 0
            seen = []
            while True:
                ev = desk.q({'audit_after': n})['event']
                if ev is None:
                    break
                seen.append(ev)
                n = ev['offset']
            self.assertEqual(seen, frozen)
            self.assertLessEqual(gw.dir_size(), SIZE_LIMIT)
            desk.close()
            worker.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
