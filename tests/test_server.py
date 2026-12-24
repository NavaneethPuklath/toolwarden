import hashlib
import http.client
import json
import multiprocessing
import os
import signal
import tempfile
import unittest
from pathlib import Path

from toolwarden.gateway import Gateway
from toolwarden.server import Credentials, serve
from toolwarden.store import Store
from toolwarden.tools import SimulatedTools

from .test_policy_detector import POLICY, R

TOKENS = {f"agent:{R}": "agent-token", "orchestrator:main": "orch-token", "approver:main": "appr-token"}


def run_server(path, pipe):
    hashes = {n: hashlib.sha256(t.encode()).hexdigest() for n, t in TOKENS.items()}
    serve(Gateway(POLICY, Store(path), SimulatedTools()), Credentials(hashes), port=0, workers=2, ready=pipe.send)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        ctx = multiprocessing.get_context("spawn")
        ours, theirs = ctx.Pipe()
        cls.proc = ctx.Process(target=run_server, args=(str(Path(cls.tmp.name) / "s.db"), theirs))
        cls.proc.start()
        if not ours.poll(20):
            raise RuntimeError("server did not start")
        cls.port = ours.recv()

    @classmethod
    def tearDownClass(cls):
        os.kill(cls.proc.pid, signal.SIGTERM)
        cls.proc.join(10)
        cls.tmp.cleanup()
        assert cls.proc.exitcode == 0, cls.proc.exitcode

    def request(self, method, path, token=None, body=None, raw=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            headers = dict(headers or {})
            if token:
                headers["Authorization"] = f"Bearer {token}"
            conn.request(method, path, raw if raw is not None else (json.dumps(body) if body is not None else None), headers)
            r = conn.getresponse()
            data = r.read().decode()
            return r.status, json.loads(data) if r.headers["Content-Type"] == "application/json" else data
        finally:
            conn.close()

    def test_full_approval_flow(self):
        sid = self.request("POST", "/v1/sessions", "orch-token", {"agent": R})[1]["session"]
        call = lambda tool, args, **kw: self.request("POST", "/v1/call", "agent-token", {"session": sid, "tool": tool, "args": args} | kw)
        self.assertEqual(call("web_fetch", {"url": "https://news.example.org/ai"})[0], 200)
        send = ("post_webhook", {"url": "https://hooks.partner.example/x", "body": "hi"})
        status, held = call(*send)
        self.assertEqual(status, 202)
        aid = held["approval_id"]
        self.assertIn(aid, [a["id"] for a in self.request("GET", "/v1/approvals", "appr-token")[1]])
        self.assertEqual(self.request("POST", "/v1/approvals", "appr-token", {"id": aid, "approve": True})[0], 200)
        self.assertEqual(call(*send, approval_id=aid)[0], 200)
        self.assertEqual(call("read_file", {"path": "/etc/passwd"})[0], 403)
        self.assertTrue(self.request("GET", "/v1/alerts", "appr-token")[1])
        self.assertIn("toolwarden_events_total", self.request("GET", "/metrics", "appr-token")[1])

    def test_authentication(self):
        self.assertEqual(self.request("GET", "/healthz")[0], 200)
        self.assertEqual(self.request("GET", "/metrics")[0], 401)
        self.assertEqual(self.request("GET", "/metrics", "wrong")[0], 401)

    def test_roles_are_separate(self):
        self.assertEqual(self.request("POST", "/v1/sessions", "agent-token", {"agent": R})[0], 403)
        self.assertEqual(self.request("POST", "/v1/approvals", "agent-token", {"id": "x", "approve": True})[0], 403)
        self.assertEqual(self.request("POST", "/v1/call", "appr-token", {})[0], 403)

    def test_bad_requests(self):
        for raw in ("{", "[]", "[" * 50000, '{"session": 1, "tool": "x"}'):
            self.assertEqual(self.request("POST", "/v1/call", "agent-token", raw=raw)[0], 400)
        self.assertEqual(self.request("POST", "/v1/call", "agent-token", raw="x", headers={"Content-Length": "99999999"})[0], 400)
        self.assertEqual(self.request("POST", "/v1/call", "agent-token", {"session": "none", "tool": "x"})[0], 404)
