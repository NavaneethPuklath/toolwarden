"""Load test over real HTTP. Server workers and clients are separate processes on this machine."""
import copy
import hashlib
import http.client
import json
import multiprocessing
import statistics
import tempfile
import time
from pathlib import Path

from .gateway import Gateway
from .policy import Policy
from .server import Credentials, serve
from .store import Store
from .tools import SimulatedTools


def _server(data, path, workers, pipe):
    gateway = Gateway(Policy(data), Store(path), SimulatedTools())
    hashes = {n: hashlib.sha256(t.encode()).hexdigest() for n, t in (("agent:research-agent", "a"), ("orchestrator:main", "o"))}
    serve(gateway, Credentials(hashes), port=0, workers=workers, ready=pipe.send)


def _post(conn, path, token, body):
    conn.request("POST", path, json.dumps(body), {"Authorization": f"Bearer {token}"})
    response = conn.getresponse()
    return response.status, json.loads(response.read())


def _client(port, n, queue):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    session = _post(conn, "/v1/sessions", "o", {"agent": "research-agent"})[1]["session"]
    call = {"session": session, "tool": "read_file", "args": {"path": "/workspace/notes.txt"}}
    times, errors = [], 0
    for _ in range(n):
        start = time.perf_counter()
        status, _ = _post(conn, "/v1/call", "a", call)
        times.append((time.perf_counter() - start) * 1000)
        errors += status != 200
    queue.put((times, errors))


def run(policy, workers, clients, requests):
    data = {"trusted_domains": list(policy.trusted), "agents": policy.agents, "tools": policy.tools,
            "limits": copy.copy(policy.limits) | {"burst": 10**9}}  # measure the service, not the rate limit
    ctx = multiprocessing.get_context("spawn")
    with tempfile.TemporaryDirectory() as tmp:
        ours, theirs = ctx.Pipe()
        server = ctx.Process(target=_server, args=(data, str(Path(tmp) / "s.db"), workers, theirs))
        server.start()
        try:
            if not ours.poll(20):
                raise RuntimeError("server did not start")
            port, queue = ours.recv(), ctx.Queue()
            jobs = [ctx.Process(target=_client, args=(port, requests // clients, queue)) for _ in range(clients)]
            start = time.perf_counter()
            for j in jobs:
                j.start()
            got = [queue.get(timeout=120) for _ in jobs]
            elapsed = time.perf_counter() - start
            for j in jobs:
                j.join()
        finally:
            server.terminate()
            server.join()
    times = sorted(t for ts, _ in got for t in ts)
    return {"workers": workers, "clients": clients, "requests": len(times), "errors": sum(e for _, e in got),
            "requests_per_second_including_client_startup": round(len(times) / elapsed),
            "p50_ms": round(statistics.median(times), 2), "p95_ms": round(times[int(len(times) * .95)], 2),
            "p99_ms": round(times[int(len(times) * .99)], 2)}
