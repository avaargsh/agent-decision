"""Check the freshly built loopback development process, not a fixed port."""
import http.client
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


def smoke(binary):
    with tempfile.TemporaryDirectory(prefix='decision-smoke-') as tmp:
        log = Path(tmp) / 'server.log'
        with log.open('wb') as output:
            child = subprocess.Popen([str(Path(binary).resolve()), '--port', '0'],
                                     stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if child.poll() is not None:
                    raise RuntimeError('development process exited before readiness')
                match = re.search(r'agent-decision dev server on 127\.0\.0\.1:([0-9]{1,5});',
                                  log.read_text(errors='replace'))
                if match:
                    port = int(match[1])
                    if not 1 <= port <= 65535:
                        raise RuntimeError('invalid development listener port')
                    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=1)
                    try:
                        connection.request('GET', '/healthz')
                        response = connection.getresponse()
                        if response.status == 204 and child.poll() is None:
                            return
                    except (OSError, http.client.HTTPException):
                        pass
                    finally:
                        connection.close()
                time.sleep(0.1)
            raise RuntimeError('development process did not become ready')
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=7)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


if __name__ == '__main__':
    try:
        smoke(sys.argv[1])
    except (OSError, RuntimeError, IndexError) as exc:
        sys.exit(str(exc))
    print('DECISION_DEV_SMOKE_PASS')
