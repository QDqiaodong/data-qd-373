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


def reload_status(stream):
    return query(stream, {'reload_status': True})


def wait_for_reload(stream, attempt=None, state=None, revision=None, timeout=5):
    """Poll ``reload_status`` until the given attempt/state/revision match."""
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        last = reload_status(stream)
        if (attempt is None or last['attempt'] == attempt) \
                and (state is None or last['state'] == state) \
                and (revision is None or last['revision'] == revision):
            return last
        time.sleep(0.01)
    raise TimeoutError(
        f'no reload match attempt={attempt} state={state} revision={revision}: {last}')


def refresh(proc, stream, matches, timeout=5):
    """Send SIGHUP and return the legacy ``status`` receipt when `matches` holds.

    Reloads are accepted asynchronously: the signal first opens a new attempt
    in the ``loading`` state and the attempt reaches ``ready``/``rejected``
    later.  This waits for the attempt triggered by this signal to terminate
    before evaluating the predicate, matching the original helper's meaning.
    """
    try:
        expected = reload_status(stream)['attempt'] + 1
    except (OSError, json.JSONDecodeError):
        expected = None

    proc.send_signal(signal.SIGHUP)
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        current = reload_status(stream)
        if expected is None or current['attempt'] >= expected:
            if current['state'] != 'loading':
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
                if proc.stdout is not None:
                    proc.stdout.close()
