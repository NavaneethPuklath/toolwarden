"""Command line: init, serve, evaluate, loadtest."""
import argparse
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

from .gateway import Gateway
from .policy import Policy
from .server import Credentials, serve
from .store import Store
from .tools import SimulatedTools

ROOT = Path(__file__).resolve().parent.parent


def init(folder, policy):
    """Create one random token per role. Only hashes go in credentials.json."""
    folder.mkdir(parents=True, exist_ok=True)
    names = [f"agent:{a}" for a in policy.agents] + ["orchestrator:main", "approver:main"]
    tokens = {n: secrets.token_urlsafe(32) for n in names}
    fd = os.open(folder / "tokens.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(tokens, f, indent=2)
    hashes = {n: hashlib.sha256(t.encode()).hexdigest() for n, t in tokens.items()}
    (folder / "credentials.json").write_text(json.dumps(hashes, indent=2))
    return tokens


def main(argv=None):
    p = argparse.ArgumentParser(prog="toolwarden")
    p.add_argument("--policy", type=Path, default=ROOT / "policy.json")
    sub = p.add_subparsers(dest="command", required=True)
    c = sub.add_parser("init", help="create tokens for each agent, the orchestrator and the approver")
    c.add_argument("--dir", type=Path, default=Path("run"))
    c = sub.add_parser("serve", help="run the gateway with simulated tools")
    c.add_argument("--dir", type=Path, default=Path("run"))
    c.add_argument("--port", type=int, default=8700)
    c.add_argument("--workers", type=int, default=2)
    c = sub.add_parser("evaluate", help="replay the attack and benign scenarios")
    c.add_argument("--markdown", type=Path)
    c = sub.add_parser("loadtest", help="measure throughput and latency on this machine")
    c.add_argument("--workers", type=int, default=4)
    c.add_argument("--clients", type=int, default=8)
    c.add_argument("--requests", type=int, default=4000)
    a = p.parse_args(argv)
    policy = Policy.load(a.policy)

    if a.command == "init":
        try:
            init(a.dir, policy)
        except FileExistsError:
            print(f"{a.dir}/tokens.json already exists", file=sys.stderr)
            return 1
        print(f"Tokens written to {a.dir}/tokens.json (keep private)")
    elif a.command == "serve":
        credentials = Credentials(json.loads((a.dir / "credentials.json").read_text()))
        gateway = Gateway(policy, Store(a.dir / "state.db"), SimulatedTools())
        return serve(gateway, credentials, port=a.port, workers=a.workers,
                     ready=lambda port: print(f"listening on http://127.0.0.1:{port}", flush=True))
    elif a.command == "evaluate":
        from .evaluate import report
        text = report(policy, ROOT / "scenarios")
        print(text)
        if a.markdown:
            a.markdown.write_text(text + "\n")
    else:
        from .loadtest import run
        print(json.dumps(run(policy, a.workers, a.clients, a.requests), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
