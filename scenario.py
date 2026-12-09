"""Local synthetic instrument and atomic rule-file installer."""
from contextlib import contextmanager
import json
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


def install(path, version, limits):
    incoming = path.with_suffix('.next')
    incoming.write_text(json.dumps({'version': version, 'limits': limits}))
    incoming.replace(path)


def query(stream, request):
    stream.write(json.dumps(request).encode() + b'\n')
    stream.flush()
    return json.loads(stream.readline())


def refresh(proc, stream, matches):
    proc.send_signal(signal.SIGHUP)
    end = time.monotonic() + 3
    while time.monotonic() < end:
        result = query(stream, {'status': True})
        if matches(result):
            return result
        time.sleep(0.01)
    raise TimeoutError('no matching reload receipt')


@contextmanager
def station():
    with TemporaryDirectory() as temp:
        path = Path(temp) / 'limits.json'
        install(path, 1, {'bench': 50})
        with subprocess.Popen([sys.executable, '-B', str(Path(__file__).with_name('thresholds.py')), str(path)],
                              stdout=subprocess.PIPE, text=True) as proc:
            try:
                if not select.select([proc.stdout], [], [], 4)[0]:
                    raise TimeoutError('instrument endpoint did not start')
                port = int(proc.stdout.readline())
                with socket.create_connection(('127.0.0.1', port), timeout=4) as conn, conn.makefile('rwb') as stream:
                    yield proc, path, stream
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
