"""Start every service. One ThreadingHTTPServer per product, all on 127.0.0.1.

    py -3 run.py

Set AC_HOST to change the hostname used in generated links (default
127.0.0.1.nip.io, which keeps traffic going through a proxy).
"""

import importlib
import socket
import sys
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import core

APP_MODULES = [
    "hub",
    "pingwire",
    "ravelin",
    "verado",
    "lumen",
    "pixhaven",
    "corvid",
    "sentrywatch",
    "gambitfish",
    "brightpath",
    "payloop",
    "novasynth",
    "tessel",
]


def make_handler(mod):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = getattr(mod, "SERVER", "nginx")
        sys_version = ""

        def log_message(self, *a):
            pass

        def _target(self):
            # http.server rewrites a leading "//" before handlers see it
            # (gh-87389), so read the raw target off the request line.
            try:
                return self.requestline.split(" ")[1]
            except Exception:
                return self.path

        def _run(self, method):
            try:
                length = int(self.headers.get("content-length") or 0)
            except ValueError:
                length = 0
            body = self.rfile.read(length) if length else b""
            headers = {k.lower(): v for k, v in self.headers.items()}
            core.set_request_host(headers.get("host") or core.HOST)
            req = core.Req(method, self._target(), headers, body, self.client_address)
            try:
                resp = core.lab_routes(mod, req) or mod.handle(req)
            except Exception:
                traceback.print_exc()
                resp = core.server_error(mod)
            if resp is None:
                resp = core.not_found(mod)
            try:
                self.send_response(resp.status)
                self.send_header("Content-Type", resp.ctype)
                self.send_header("Content-Length", str(len(resp.body)))
                for k, v in resp.headers:
                    self.send_header(k, v)
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(resp.body)
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                pass

        def do_GET(self):
            self._run("GET")

        def do_HEAD(self):
            self._run("HEAD")

        def do_POST(self):
            self._run("POST")

        def do_PUT(self):
            self._run("PUT")

        def do_PATCH(self):
            self._run("PATCH")

        def do_DELETE(self):
            self._run("DELETE")

        def do_OPTIONS(self):
            self._run("OPTIONS")

    return H


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError,
                            BrokenPipeError, socket.timeout)):
            return
        traceback.print_exc()


def main():
    mods = []
    for name in APP_MODULES:
        m = importlib.import_module("apps." + name)
        core.STATE[m.KEY] = m.seed()
        core.FIXED.setdefault(m.KEY, False)
        core.PORTS[m.KEY] = m.PORT
        mods.append(m)

    for m in mods:
        srv = Server((core.BIND, m.PORT), make_handler(m))
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    print("=" * 66)
    for m in mods:
        print("  %-14s http://%s:%d" % (m.NAME[:14], core.HOST, m.PORT))
    print("=" * 66)
    print("  directory   http://%s:%d" % (core.HOST, core.HUB_PORT))
    print("  password    %s" % core.PASSWORD)
    print("  Ctrl+C to stop")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
