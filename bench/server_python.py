#!/usr/bin/env python3
"""Fair Python 3 stdlib HTTP/1.1 baseline (ThreadingHTTPServer + keep-alive + TCP_NODELAY + hashlib /proof)."""
import hashlib
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PLAIN_BODY = b"Hello, World!"
JSON_BODY = b'{"message":"Hello, World!"}'
HEALTH_BODY = b"ok\n"
NOT_FOUND = b'{"error":"not found"}\n'

seq_lock = threading.Lock()
seq_counter = 0


class BenchHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 2.0

    def setup(self):
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    def log_message(self, format, *args):
        return

    def _send_bytes(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        global seq_counter
        p = self.path
        if p == "/json":
            self._send_bytes(200, "application/json", JSON_BODY)
        elif p == "/plaintext":
            self._send_bytes(200, "text/plain", PLAIN_BODY)
        elif p == "/proof" or p.startswith("/proof?"):
            with seq_lock:
                seq_counter += 1
                s = seq_counter
            raw = f"GET {p} {self.request_version}|{s}".encode("latin1")
            digest = hashlib.sha256(raw).hexdigest()
            body = f'{{"engine":"python-http","sha256":"{digest}","seq":{s}}}\n'.encode("ascii")
            self._send_bytes(200, "application/json", body)
        elif p == "/health":
            self._send_bytes(200, "text/plain", HEALTH_BODY)
        else:
            self._send_bytes(404, "application/json", NOT_FOUND)


class FastThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 4096


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18704
    srv = FastThreadingHTTPServer(("127.0.0.1", port), BenchHandler)
    sys.stderr.write(f"python-http: listening 127.0.0.1:{port}\n")
    sys.stderr.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
