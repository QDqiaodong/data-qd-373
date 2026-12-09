"""Evaluate live instrument readings on persistent, station-scoped TCP sessions."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import signal
from socketserver import StreamRequestHandler, ThreadingTCPServer
from threading import BoundedSemaphore
from types import MappingProxyType

NAME = re.compile(r'[a-z0-9_-]{1,32}')
MAX_LINE = 1024


@dataclass(frozen=True)
class Rules:
    version: int
    limits: MappingProxyType


def load(path):
    with path.open('rb') as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        raise ValueError('rule file exceeds byte limit')
    config = json.loads(raw)
    if type(config) is not dict or config.keys() != {'version', 'limits'}:
        raise ValueError('expected version and limits')
    version, limits = config['version'], config['limits']
    if type(version) is not int or version < 1 or type(limits) is not dict or not 1 <= len(limits) <= 64:
        raise ValueError('invalid revision or station count')
    if any(not NAME.fullmatch(k) or type(v) is not int or abs(v) > 1000000 for k, v in limits.items()):
        raise ValueError('invalid station or limit')
    return Rules(version, MappingProxyType(limits))


class Gateway(ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, rules, port):
        self.path = rules
        self.state = load(rules), 'ready'
        self.slots = BoundedSemaphore(16)
        super().__init__(('127.0.0.1', port), Session)

    def refresh(self):
        active, _ = self.state
        try:
            proposed = load(self.path)
            if proposed.version <= active.version:
                raise ValueError('revision must increase')
        except (OSError, ValueError, RecursionError) as exc:
            self.state = active, str(exc)
        else:
            self.state = proposed, 'ready'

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


class Session(StreamRequestHandler):
    timeout = 6
    station = None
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
        rules, status = self.server.state
        if type(request) is not dict:
            raise ValueError('expected an object')
        if request.keys() == {'status'} and request['status'] is True:
            return {'revision': rules.version, 'reload': status}
        if request.keys() == {'watch'}:
            station = request['watch']
            if type(station) is not str or station not in rules.limits:
                raise ValueError('unknown station')
            self.station = station
            return {'watching': station, 'revision': rules.version}
        if request.keys() != {'sample'} or type(request['sample']) is not int or abs(request['sample']) > 1000000:
            raise ValueError('expected an integer sample within range')
        if self.station not in rules.limits:
            raise ValueError('choose a currently configured station')
        self.sequence += 1
        return {'alert': request['sample'] >= rules.limits[self.station], 'sequence': self.sequence,
                'revision': rules.version, 'station': self.station}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('rules', type=Path)
    parser.add_argument('--port', type=int, default=0)
    args = parser.parse_args()
    with Gateway(args.rules, args.port) as server:
        signal.signal(signal.SIGHUP, lambda *_: server.refresh())
        print(server.server_address[1], flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()
