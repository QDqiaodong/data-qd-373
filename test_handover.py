"""Regression tests for live rule handover, FIFO waiting and binding revival."""
import errno
import json
import os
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

from scenario import install, query, wait_for_reload

PROJECT = Path(__file__).parent
SERVER = PROJECT / 'thresholds.py'


@contextmanager
def gateway(limits, version=1):
    with TemporaryDirectory() as temp:
        path = Path(temp) / 'rules.json'
        install(path, version, limits)
        proc = subprocess.Popen(
            [sys.executable, '-B', str(SERVER), str(path)],
            stdout=subprocess.PIPE, text=True, cwd=str(PROJECT))
        try:
            port = int(proc.stdout.readline().strip())
            with socket.create_connection(('127.0.0.1', port), timeout=5) as conn, \
                    conn.makefile('rwb') as stream:
                yield proc, path, stream, port
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            try:
                proc.stdout.close()
            except OSError:
                pass


class FifoPublisher:
    """External exclusive publisher: opens the FIFO, writes `half`, holds on."""

    def __init__(self, path, payload):
        self.path = path
        self.payload = payload
        self.wfd = -1
        self.opened = threading.Event()
        self.stop = threading.Event()
        self.error = None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()
        if not self.opened.wait(5):
            raise RuntimeError('FIFO publisher did not open')

    def _run(self):
        try:
            self.wfd = os.open(self.path, os.O_WRONLY)
            os.write(self.wfd, self.payload)
            self.opened.set()
            self.stop.wait(15)
            if self.wfd != -1:
                os.close(self.wfd)
        except OSError as exc:  # pragma: no cover - reported via write_more
            self.error = exc
            self.opened.set()

    def write_more(self, data=b'}'):
        try:
            os.write(self.wfd, data)
        except OSError as exc:
            return exc
        return None

    def close(self):
        self.stop.set()
        self.thread.join(5)


def watch_timing(port):
    t0 = time.monotonic()
    conn = socket.create_connection(('127.0.0.1', port), timeout=5)
    try:
        f = conn.makefile('rwb')
        f.write(json.dumps({'watch': 'bench'}).encode() + b'\n')
        f.flush()
        reply = json.loads(f.readline())
        return reply, time.monotonic() - t0
    finally:
        conn.close()


class HandoverTests(unittest.TestCase):
    def test_initial_reload_status(self):
        with gateway({'bench': 50}) as (proc, path, stream, port):
            self.assertEqual(query(stream, {'reload_status': True}),
                             {'attempt': 0, 'revision': 1, 'state': 'ready'})
            self.assertEqual(query(stream, {'status': True}),
                             {'revision': 1, 'reload': 'ready'})

    def test_fifo_half_wait_keeps_old_rules_then_file_takes_over(self):
        with gateway({'bench': 50}) as (proc, path, stream, port):
            self.assertEqual(query(stream, {'watch': 'bench'}),
                             {'watching': 'bench', 'revision': 1})
            self.assertEqual(query(stream, {'sample': 47})['sequence'], 1)

            os.remove(path)
            os.mkfifo(path)
            proc.send_signal(signal.SIGHUP)
            wait_for_reload(stream, attempt=1, state='loading')

            pub = FifoPublisher(path, b'{"version":2,"limits":{"bench":40}')
            pub.start()
            time.sleep(0.25)
            try:
                t0 = time.monotonic()
                waiting = query(stream, {'sample': 47})
                rtt = time.monotonic() - t0
                self.assertLess(rtt, 1.0)
                self.assertEqual(waiting,
                                 {'alert': False, 'sequence': 2, 'revision': 1, 'station': 'bench'})

                reply, connect_watch = watch_timing(port)
                self.assertLess(connect_watch, 1.0)
                self.assertEqual(reply, {'watching': 'bench', 'revision': 1})

                self.assertEqual(query(stream, {'reload_status': True}),
                                 {'attempt': 1, 'revision': 1, 'state': 'loading'})

                # Same path is now an ordinary file carrying bench=45.
                install(path, 2, {'bench': 45})
                proc.send_signal(signal.SIGHUP)
                wait_for_reload(stream, attempt=2, state='ready', revision=2)

                # The superseded exclusive FIFO publisher is disconnected now.
                disconnect = pub.write_more(b',"x":1}')
                self.assertIsInstance(disconnect, OSError)
                self.assertEqual(disconnect.errno, errno.EPIPE)

                after = query(stream, {'sample': 47})
                self.assertEqual(after,
                                 {'alert': True, 'sequence': 3, 'revision': 2, 'station': 'bench'})
            finally:
                pub.close()

    def test_rejected_successor_does_not_let_old_fifo_apply(self):
        with gateway({'bench': 50}) as (proc, path, stream, port):
            query(stream, {'watch': 'bench'})
            os.remove(path)
            os.mkfifo(path)
            proc.send_signal(signal.SIGHUP)
            wait_for_reload(stream, attempt=1, state='loading')

            pub = FifoPublisher(path, b'{"version":2,"limits":{"bench":40}')
            pub.start()
            time.sleep(0.2)
            try:
                install(path, 2, {'bench': False})  # invalid: bool is not int
                proc.send_signal(signal.SIGHUP)
                wait_for_reload(stream, attempt=2, state='rejected', revision=1)

                disconnect = pub.write_more(b'}')
                self.assertIsInstance(disconnect, OSError)
                self.assertEqual(disconnect.errno, errno.EPIPE)

                # Current rules and sequence are untouched.
                sample = query(stream, {'sample': 50})
                self.assertEqual(sample['revision'], 1)
                self.assertTrue(sample['alert'])
                self.assertEqual(sample['sequence'], 1)

                install(path, 2, {'bench': 45})
                proc.send_signal(signal.SIGHUP)
                wait_for_reload(stream, attempt=3, state='ready', revision=2)
                sample = query(stream, {'sample': 47})
                self.assertEqual(sample['sequence'], 2)
                self.assertTrue(sample['alert'])
            finally:
                pub.close()

    def test_removed_then_restored_requires_rewatch_and_keeps_sequence(self):
        with gateway({'bench': 50, 'keep': 7}) as (proc, path, stream, port):
            self.assertEqual(query(stream, {'watch': 'bench'})['revision'], 1)
            first = query(stream, {'sample': 47})
            self.assertEqual(first['sequence'], 1)
            self.assertFalse(first['alert'])

            install(path, 3, {'other': 10, 'keep': 7})
            proc.send_signal(signal.SIGHUP)
            wait_for_reload(stream, attempt=1, state='ready', revision=3)

            # bench is gone and later comes back; this connection sends no sample
            # during the removal window.
            install(path, 4, {'bench': 50, 'keep': 7})
            proc.send_signal(signal.SIGHUP)
            wait_for_reload(stream, attempt=2, state='ready', revision=4)

            rejected = query(stream, {'sample': 47})
            self.assertEqual(rejected, {'error': 'choose a currently configured station'})

            # Re-binding is required; the per-connection sequence is retained.
            self.assertEqual(query(stream, {'watch': 'bench'}),
                             {'watching': 'bench', 'revision': 4})
            resumed = query(stream, {'sample': 47})
            self.assertEqual(resumed,
                             {'alert': False, 'sequence': 2, 'revision': 4, 'station': 'bench'})
            again = query(stream, {'sample': 50})
            self.assertEqual(again['sequence'], 3)
            self.assertTrue(again['alert'])

    def test_oversized_hot_reload_is_rejected_not_stuck_loading(self):
        with gateway({'bench': 50}) as (proc, path, stream, port):
            query(stream, {'watch': 'bench'})
            # More than 8192 raw bytes on the rule path.
            path.write_bytes(
                b'{"version":2,"limits":{"bench":50},"pad":"' + b'x' * 9000 + b'"}')
            proc.send_signal(signal.SIGHUP)
            r = wait_for_reload(stream, attempt=1, state='rejected', revision=1)
            self.assertEqual(r['state'], 'rejected')
            status = query(stream, {'status': True})
            self.assertEqual(status['revision'], 1)
            self.assertEqual(status['reload'], 'rule file exceeds byte limit')
            sample = query(stream, {'sample': 50})
            self.assertEqual(sample['revision'], 1)
            self.assertTrue(sample['alert'])

    def test_station_present_in_every_revision_keeps_serving(self):
        with gateway({'bench': 50, 'keep': 7}) as (proc, path, stream, port):
            with socket.create_connection(('127.0.0.1', port), timeout=5) as conn, \
                    conn.makefile('rwb') as kf:
                self.assertEqual(query(kf, {'watch': 'keep'}),
                                 {'watching': 'keep', 'revision': 1})
                self.assertEqual(query(kf, {'sample': 7}),
                                 {'alert': True, 'sequence': 1, 'revision': 1, 'station': 'keep'})

                install(path, 2, {'bench': 45, 'keep': 9})
                proc.send_signal(signal.SIGHUP)
                wait_for_reload(stream, attempt=1, state='ready', revision=2)
                # Latest threshold applies, sequence and binding survive.
                self.assertEqual(query(kf, {'sample': 8}),
                                 {'alert': False, 'sequence': 2, 'revision': 2, 'station': 'keep'})
                self.assertEqual(query(kf, {'sample': 9}),
                                 {'alert': True, 'sequence': 3, 'revision': 2, 'station': 'keep'})

                install(path, 3, {'bench': 46, 'keep': 7})
                proc.send_signal(signal.SIGHUP)
                wait_for_reload(stream, attempt=2, state='ready', revision=3)
                self.assertEqual(query(kf, {'sample': 7}),
                                 {'alert': True, 'sequence': 4, 'revision': 3, 'station': 'keep'})


if __name__ == '__main__':
    unittest.main(verbosity=2)
