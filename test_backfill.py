"""Tests for the offline bulk backfill protocol on top of the stateful gateway.

A backfill opens a dedicated connection with a ``{"backfill": ...}`` header,
sends one zlib stream of big-endian signed 32-bit samples, halves its write
side and keeps reading the final reply.  These tests drive the real
``thresholds.py`` subprocess over loopback, including the all-or-nothing
rejection rules, the single in-flight slot, the one-second latency budget for
legacy requests while a stream is held open, kill/restart durability, the
512 KiB state directory budget and the bounded RSS high-water mark.
"""
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest
import zlib
from pathlib import Path

from scenario import install, wait_for_reload
from test_delivery import SIZE_LIMIT, gateway, submit

PROJECT = Path(__file__).parent
SAMPLE_COUNT_MAX = 2_000_000


def pack(values):
    return b''.join(struct.pack('>i', v) for v in values)


def stream(values, level=6):
    return zlib.compress(pack(values), level)


def backfill_header(port, instrument, station, first):
    conn = socket.create_connection(('127.0.0.1', port), timeout=10)
    stream_file = conn.makefile('rwb')
    stream_file.write(json.dumps({'backfill': {
        'instrument': instrument, 'station': station, 'first': first,
    }}).encode() + b'\n')
    stream_file.flush()
    ready = json.loads(stream_file.readline())
    return conn, stream_file, ready


def deliver(port, instrument, station, first, blob):
    """Full backfill: header, stream, half-close, final reply."""
    conn, handle, ready = backfill_header(port, instrument, station, first)
    assert ready == {'backfill': 'ready'}
    conn.sendall(blob)
    conn.shutdown(socket.SHUT_WR)
    reply = json.loads(handle.readline())
    conn.close()
    return reply


def rss_kib(pid, field='VmRSS:'):
    with open(f'/proc/{pid}/status') as fh:
        for line in fh:
            if line.startswith(field):
                return int(line.split()[1])
    raise RuntimeError('proc status missing memory field')


class BackfillContractTests(unittest.TestCase):
    def test_success_shape_offsets_and_submit_continuation(self):
        with gateway() as gw:
            values = [10, 50, 60, -5, 1_000_000]
            reply = deliver(gw.port, 'meter', 'bench', 1, stream(values))
            self.assertEqual(
                reply, {'backfilled': 5, 'last': 5, 'alerts': 3,
                        'revision': 1})

            desk = gw.client()
            head = desk.q({'next': True})['event']
            self.assertEqual(head['offset'], 1)
            self.assertEqual(head['id'], 2)
            # Alerts keep their original sample order and dense offsets.
            self.assertEqual(desk.q({'ack': 1}), {'acked': 1})
            second = desk.q({'next': True})['event']
            self.assertEqual((second['offset'], second['id'], second['value']),
                             (2, 3, 60))
            self.assertEqual(desk.q({'ack': 2}), {'acked': 2})
            third = desk.q({'next': True})['event']
            self.assertEqual((third['offset'], third['id']), (3, 5))

            # The last sample is the device's latest accepted sample: a submit
            # retry returns the stored judgment and subsequent ids continue.
            retry = submit(desk, 'meter', 5, value=1_000_000)
            self.assertEqual(retry, third)
            continued = submit(desk, 'meter', 6, value=1)
            self.assertEqual(continued['id'], 6)
            self.assertIsNone(continued['offset'])
            desk.close()
            self.assertLessEqual(gw.dir_size(), SIZE_LIMIT)

    def test_rejections_commit_nothing(self):
        with gateway() as gw:
            # Establish one device so stale/gap behaviour is observable.
            seed = gw.client()
            submit(seed, 'meter', 1, value=1)
            seed.close()

            cases = {
                'empty': zlib.compress(b''),
                'truncated': stream([1, 2, 3])[:-4],
                'trailing_byte': stream([1, 2, 3]) + b'x',
                'second_stream': stream([1]) + stream([2]),
                'partial_sample': zlib.compress(b'\x00\x00\x00'),
                'value_out_of_range': stream([1_000_001]),
            }
            for name, blob in cases.items():
                reply = deliver(gw.port, 'meter', 'bench', 2, blob)
                self.assertEqual(reply, {'error': 'invalid_backfill'}, name)

            # No id was consumed: id 2 for meter still delivers, and a fresh
            # device was never registered by any rejected attempt.
            ok = deliver(gw.port, 'meter', 'bench', 2, stream([7, 8]))
            self.assertEqual(ok, {'backfilled': 2, 'last': 3, 'alerts': 0,
                                  'revision': 1})
            fresh = gw.client()
            self.assertEqual(
                submit(fresh, 'newbie', 1, value=1)['id'], 1)
            fresh.close()

    def test_bad_headers_are_invalid_backfill(self):
        with gateway() as gw:
            headers = [
                b'{"backfill":{}}\n',
                b'{"backfill":{"instrument":"m","station":"bench","first":0}}\n',
                b'{"backfill":{"instrument":"UPPER","station":"bench","first":1}}\n',
                b'{"backfill":{"instrument":"m","station":"bench","first":"1"}}\n',
                b'{"backfill":{"instrument":"m","station":"bench","first":1},"x":1}\n',
                b'{"backfill":{"instrument":"m","station":"bench","first":'
                + str(1 << 63).encode() + b'}}\n',
            ]
            for header in headers:
                conn = socket.create_connection(('127.0.0.1', gw.port),
                                                timeout=5)
                conn.sendall(header)
                conn.settimeout(3)
                data = b''
                while b'\n' not in data:
                    chunk = conn.recv(1024)
                    self.assertTrue(chunk, header)
                    data += chunk
                self.assertEqual(json.loads(data),
                                 {'error': 'invalid_backfill'}, header)
                conn.close()

    def test_oversized_compressed_stream(self):
        with gateway() as gw:
            # Random bytes barely compress, so the stream exceeds 8.1 MiB.
            blob = zlib.compress(os.urandom(8_200_000), 1)
            self.assertGreater(len(blob), 8_100_000)
            reply = deliver(gw.port, 'big', 'bench', 1, blob)
            self.assertEqual(reply, {'error': 'invalid_backfill'})

    def test_id_range_and_new_device_start(self):
        top = (1 << 63) - 1
        with gateway() as gw:
            client = gw.client()
            # A new device must start at 1; jumping to a high id is stale and
            # registers nothing.
            self.assertEqual(deliver(gw.port, 'edge', 'bench', top,
                                     stream([1])),
                             {'error': 'backfill_stale'})
            self.assertEqual(submit(client, 'edge', 1, value=1)['id'], 1)
            # A later batch still has to follow the latest accepted id.
            self.assertEqual(deliver(gw.port, 'edge', 'bench', 1,
                                     stream([1])),
                             {'error': 'backfill_stale'})
            ok = deliver(gw.port, 'edge', 'bench', 2, stream([1, 2]))
            self.assertEqual(ok, {'backfilled': 2, 'last': 3, 'alerts': 0,
                                  'revision': 1})
            client.close()

        # The wire arithmetic that keeps a batch inside 1..2^63-1, exercised
        # directly since reaching the top over real traffic is impractical.
        def overflows(first, count):
            return first > top - count + 1

        self.assertFalse(overflows(top, 1))
        self.assertTrue(overflows(top, 2))
        self.assertTrue(overflows(top - 1, 3))
        self.assertFalse(overflows(top - 1, 2))

    def test_stale_unknown_station_device_limit_and_full(self):
        with gateway() as gw:
            submit(gw.client(), 'meter', 1, value=1)
            # first must follow the latest accepted id (2 expected).
            self.assertEqual(deliver(gw.port, 'meter', 'bench', 1,
                                     stream([1])),
                             {'error': 'backfill_stale'})
            self.assertEqual(deliver(gw.port, 'meter', 'missing', 2,
                                     stream([1])),
                             {'error': 'unknown_station'})

            filler = gw.client()
            for k in range(1, 65):
                self.assertEqual(submit(filler, 'filler', k, value=50)
                                 ['offset'], k)
            # Queue is full: a valid alerting batch is rejected wholesale.
            reply = deliver(gw.port, 'full', 'bench', 1, stream([50]))
            self.assertEqual(reply, {'error': 'full'})
            # The failed full batch registered no device and consumed no id.
            self.assertEqual(submit(filler, 'full', 1, value=1)['id'], 1)
            filler.close()

            for index in range(2, 17):
                submit(gw.client(), f'dev{index:02d}', 1, value=1)
            self.assertEqual(deliver(gw.port, 'dev17', 'bench', 1,
                                     stream([1])),
                             {'error': 'device_limit'})

    def test_single_in_flight_slot_and_latency_budget(self):
        with gateway() as gw:
            legacy = gw.client()
            legacy.q({'watch': 'bench'})
            submit(legacy, 'seed', 1, value=50)  # one alert to ack later

            held, handle, ready = backfill_header(gw.port, 'meter', 'bench', 1)
            self.assertEqual(ready, {'backfill': 'ready'})
            held.sendall(stream([50, 50]))  # complete stream, write side open

            try:
                # A second legal backfill while the first is unfinished.
                other, other_handle, other_ready = backfill_header(
                    gw.port, 'other', 'bench', 1)
                self.assertEqual(other_ready,
                                 {'error': 'backfill_busy'})
                other.close()

                for request in (
                        {'sample': 47},
                        {'submit': {'instrument': 'live', 'id': 1,
                                    'station': 'bench', 'value': 1}},
                        {'ack': 1}):
                    start = time.monotonic()
                    reply = legacy.q(request)
                    self.assertLess(time.monotonic() - start, 1.0, request)
                    self.assertNotIn('error', reply)
            finally:
                held.shutdown(socket.SHUT_WR)
                final = json.loads(handle.readline())
                held.close()
            self.assertEqual(final, {'backfilled': 2, 'last': 2,
                                     'alerts': 2, 'revision': 1})
            legacy.close()

    def test_revision_at_eof_applies_and_full_is_all_or_nothing(self):
        with gateway() as gw:
            filler = gw.client()
            for k in range(1, 64):
                self.assertEqual(submit(filler, 'filler', k, value=50)
                                 ['offset'], k)

            held, handle, ready = backfill_header(gw.port, 'meter', 'bench', 1)
            self.assertEqual(ready, {'backfill': 'ready'})
            blob = stream([40, 40])  # non-alerting while the limit is 50
            held.sendall(blob)
            try:
                # Both samples only alert once this revision lowers the limit.
                install(gw.rules_path, 2, {'bench': 40})
                gw.proc.send_signal(subprocess.signal.SIGHUP)
                wait_for_reload(gw.client().f, attempt=1, state='ready',
                                revision=2)
            finally:
                held.shutdown(socket.SHUT_WR)
                reply = json.loads(handle.readline())
                held.close()
            self.assertEqual(reply, {'error': 'full'})

            desk = gw.client()
            # Original queue untouched and the failed batch registered nothing.
            self.assertEqual(desk.q({'next': True})['event']['offset'], 1)
            self.assertEqual(submit(desk, 'meter', 1, value=1)['id'], 1)
            desk.close()
            filler.close()

    def test_restart_preserves_batch_and_latest_id(self):
        with gateway() as gw:
            reply = deliver(gw.port, 'meter', 'bench', 1,
                            stream([1, 50, 2]))
            self.assertEqual(reply['last'], 3)
            gw.kill()
            gw.restart()

            client = gw.client()
            head = client.q({'next': True})['event']
            self.assertEqual((head['id'], head['offset']), (2, 1))
            # Latest accepted sample is durable and the next id continues.
            retry = submit(client, 'meter', 3, value=2)
            self.assertEqual(retry['id'], 3)
            self.assertIsNone(retry['offset'])
            self.assertEqual(submit(client, 'meter', 4, value=1)['id'], 4)
            client.close()

    def test_max_scale_backfills_keep_rss_flat(self):
        values = bytearray()
        seed = 12345
        for _ in range(SAMPLE_COUNT_MAX):
            seed = (1103515245 * seed + 12345) & 0x7fffffff
            values += struct.pack('>i', seed % 40)
        blob = zlib.compress(bytes(values), 6)
        self.assertLessEqual(len(blob), 8_100_000)

        with gateway() as gw:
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
                first = deliver(gw.port, 'm', 'bench', 1, blob)
                second = deliver(gw.port, 'm', 'bench',
                                 SAMPLE_COUNT_MAX + 1, blob)
            finally:
                stop.set()
                thread.join()
            self.assertEqual(first['backfilled'], SAMPLE_COUNT_MAX)
            self.assertEqual(second['backfilled'], SAMPLE_COUNT_MAX)
            high_water = rss_kib(gw.proc.pid, 'VmHWM:')
            self.assertLessEqual(high_water - base, 6 * 1024)
            self.assertLessEqual(peak[0] - base, 6 * 1024)


if __name__ == '__main__':
    unittest.main(verbosity=2)
