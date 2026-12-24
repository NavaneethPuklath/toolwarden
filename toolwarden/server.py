"""HTTP API. Several worker processes accept on one socket and share state through the store."""
import hashlib
import hmac
import json
import os
import signal
import socketserver
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .gateway import NotFound

MAX_BODY = 64 * 1024


class BadRequest(Exception):
    pass


class Credentials:
    """Maps a bearer token to (role, name). Only SHA-256 hashes of the random tokens are kept."""

    def __init__(self, hashes):
        self.hashes = hashes

    def identify(self, header):
        scheme, _, token = (header or "").partition(" ")
        digest = hashlib.sha256(token.encode()).hexdigest()
        match = None
        for name, known in self.hashes.items():
            if hmac.compare_digest(digest, known):
                match = name
        if scheme != "Bearer" or match is None:
            return None, None
        role, _, name = match.partition(":")
        return role, name


def make_handler(gateway, credentials):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version, sys_version = "ToolWarden", ""
        timeout = 30
        wbufsize = -1
        disable_nagle_algorithm = True

        def log_message(self, *args):
            pass

        def finish(self):
            super().finish()
            gateway.store.close()

        def reply(self, status, body, content_type="application/json"):
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if status >= 400:
                self.close_connection = True  # the request body may be unread
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def body(self):
            length = self.headers.get("Content-Length", "")
            if "Transfer-Encoding" in self.headers or not length.isascii() or not length.isdigit() or int(length) > MAX_BODY:
                raise BadRequest("a Content-Length of at most 64 KiB is required")
            try:
                data = json.loads(self.rfile.read(int(length)))
            except (ValueError, RecursionError):
                raise BadRequest("body is not valid JSON") from None
            if not isinstance(data, dict):
                raise BadRequest("body must be a JSON object")
            return data

        def text(self, data, key, required=True):
            value = data.get(key)
            if not isinstance(value, str) and (required or value is not None):
                raise BadRequest(f"{key} must be a string")
            return value

        def handle_request(self):
            if (self.command, self.path) == ("GET", "/healthz"):
                return self.reply(200, {"status": "ok"})
            role, name = credentials.identify(self.headers.get("Authorization"))
            if role is None:
                return self.reply(401, {"error": "missing or unknown token"})
            route = (role, self.command, self.path)
            try:
                if route == ("agent", "POST", "/v1/call"):
                    data = self.body()
                    result = gateway.call(name, self.text(data, "session"), self.text(data, "tool"),
                                          data.get("args"), self.text(data, "approval_id", required=False))
                    return self.reply({"allow": 200, "approval_required": 202}.get(result["decision"], 403), result)
                # Agents cannot open sessions: a fresh session would shed the labels of the old one.
                if route == ("orchestrator", "POST", "/v1/sessions"):
                    return self.reply(201, {"session": gateway.open_session(self.text(self.body(), "agent"))})
                if route == ("approver", "GET", "/v1/approvals"):
                    return self.reply(200, gateway.pending())
                if route == ("approver", "POST", "/v1/approvals"):
                    data = self.body()
                    if not isinstance(data.get("approve"), bool):
                        raise BadRequest("approve must be true or false")
                    gateway.resolve(self.text(data, "id"), data["approve"])
                    return self.reply(200, {"status": "recorded"})
                if route == ("approver", "GET", "/v1/alerts"):
                    return self.reply(200, gateway.events(alerts_only=True))
                if route == ("approver", "GET", "/metrics"):
                    return self.reply(200, gateway.metrics(), "text/plain; version=0.0.4")
                self.reply(403, {"error": "not available to this role"})
            except BadRequest as e:
                self.reply(400, {"error": str(e)})
            except NotFound as e:
                self.reply(404, {"error": str(e)})
            except Exception as e:  # fail closed: an error is never an allow
                print(f"error: {type(e).__name__}", file=sys.stderr)
                self.reply(500, {"error": "internal error"})

        do_GET = do_POST = handle_request

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def server_bind(self):
        # HTTPServer.server_bind also does a reverse DNS lookup, which can stall startup for many seconds.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def serve(gateway, credentials, host="127.0.0.1", port=8700, workers=1, ready=None):
    """Bind once, then fork workers that all accept on the same socket."""
    server = Server((host, port), make_handler(gateway, credentials))
    server.socket.setblocking(False)  # another worker may win the race to accept
    gateway.store.close()  # SQLite connections must not cross a fork
    children = []
    for _ in range(workers):
        pid = os.fork()
        if pid == 0:
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            try:
                server.serve_forever()
            finally:
                os._exit(1)
        children.append(pid)

    def stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    if ready:
        ready(server.server_port)
    try:
        # If any worker dies, stop them all rather than run at reduced capacity unnoticed.
        os.wait()
        print("a worker exited, shutting down", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        for pid in children:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        server.server_close()
