"""Exercise the dev smoke with real loopback sockets and fixture processes."""
import http.server
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

SMOKE = Path(__file__).with_name("smoke-dev-server.py")

FIXTURE = '''#!/usr/bin/env python3
import http.server
import sys

if sys.argv[1:] != ['--port', '0']:
    sys.exit(2)
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204 if self.path == '/healthz' else 404)
        self.end_headers()
    def log_message(self, *args):
        pass
server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
print(f'agent-decision dev server on 127.0.0.1:{server.server_port}; fixture', flush=True)
server.serve_forever()
'''


class SmokeTests(unittest.TestCase):
    def run_smoke(self, code):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'fixture'
            binary.write_text(code)
            binary.chmod(0o700)
            return subprocess.run([sys.executable, str(SMOKE), str(binary)],
                                  capture_output=True, timeout=15)

    def test_real_loopback_child(self):
        result = self.run_smoke(FIXTURE)
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_failed_child_rejected_even_with_unrelated_healthy_service(self):
        class Healthy(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(204)
                self.end_headers()
            def log_message(self, *args):
                pass
        with http.server.HTTPServer(('127.0.0.1', 0), Healthy) as other:
            worker = threading.Thread(target=other.serve_forever)
            worker.start()
            try:
                result = self.run_smoke('#!/bin/sh\nexit 1\n')
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b'DECISION_DEV_SMOKE_PASS', result.stdout)
            finally:
                other.shutdown()
                worker.join()


if __name__ == '__main__':
    unittest.main()
