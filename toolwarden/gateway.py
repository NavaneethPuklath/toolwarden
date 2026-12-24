"""The decision engine. Each call is decided in one transaction, and the tool runs only after an allow."""
import hashlib
import json
import secrets
import time

from . import detector
from .policy import Violation

ALL_LAYERS = frozenset({"access", "flow", "detector", "secrets"})
WITHHELD = "[withheld by ToolWarden: this content looks like a prompt injection]"


def call_hash(tool, args):
    return hashlib.sha256(json.dumps([tool, args], sort_keys=True).encode()).hexdigest()


class NotFound(Exception):
    pass


class Gateway:
    def __init__(self, policy, store, tools, clock=time.time, layers=ALL_LAYERS):
        self.policy, self.store, self.tools, self.clock, self.layers = policy, store, tools, clock, layers

    def open_session(self, agent):
        if agent not in self.policy.agents:
            raise NotFound("unknown agent")
        sid = secrets.token_urlsafe(16)
        with self.store.transaction() as db:
            db.execute("INSERT INTO sessions(id, agent) VALUES(?, ?)", (sid, agent))
        return sid

    def call(self, agent, session_id, tool, args, approval_id=None):
        """Decide a tool call, run it if allowed, and inspect what comes back."""
        with self.store.transaction() as db:
            session = db.execute("SELECT * FROM sessions WHERE id=? AND agent=?", (session_id, agent)).fetchone()
            if session is None:
                raise NotFound("no such session for this agent")
            decision, rule, detail, call = self._decide(db, session, tool, args, approval_id)
            digest = call_hash(tool, call.args if call else args)
            reply = {"decision": decision, "rule": rule, "reason": detail}
            if decision == "allow":
                # Label before the tool runs, so a parallel call in this session already sees it.
                if call.returns in ("untrusted", "sensitive"):
                    db.execute(f"UPDATE sessions SET {call.returns}=1 WHERE id=?", (session_id,))
            elif decision == "approval_required":
                reply["approval_id"] = secrets.token_urlsafe(16)
                db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,'pending',?)",
                           (reply["approval_id"], session_id, digest, tool, json.dumps(call.args), detail,
                            self.clock() + self.policy.limits["approval_ttl_seconds"]))
            elif rule not in ("rate-limit", "session-locked"):
                denials = session["denials"] + 1
                db.execute("UPDATE sessions SET denials=? WHERE id=?", (denials, session_id))
                if denials >= self.policy.limits["denials_before_lock"]:
                    self._lock(db, session, "repeated-denials", f"{denials} denied calls")
            self._event(db, session, tool, decision, rule, detail, digest)
        if decision != "allow":
            return reply

        output = str(self.tools.run(call.tool, call.args))
        if "detector" in self.layers and call.returns == "untrusted":
            score, signals = detector.injection_signals(output)
            if score >= detector.THRESHOLD:
                with self.store.transaction() as db:
                    self._event(db, session, tool, "detect", "prompt-injection", ", ".join(signals), digest)
                    self._lock(db, session, "prompt-injection", "external sends stopped", state="egress")
                output = WITHHELD
        return reply | {"output": output}

    def _decide(self, db, session, tool, args, approval_id):
        if session["locked"] == "all":
            return "deny", "session-locked", "session is locked", None
        if not self._take_token(db, session["agent"]):
            return "deny", "rate-limit", "too many calls", None
        try:
            call = self.policy.check(session["agent"], tool, args, enforce="access" in self.layers)
        except Violation as e:
            return "deny", "access-policy", str(e), None
        if not call.egress:
            return "allow", "access-policy", "allowed", call

        # From here on, the call sends something outside the trusted domains.
        if session["locked"] == "egress":
            return "deny", "session-locked", "external sends stopped after a detected injection", call
        if "secrets" in self.layers:
            found = detector.secrets_in(" ".join(call.args.values()))
            if found:
                return "deny", "secret-egress", "arguments contain: " + ", ".join(found), call
        if "flow" in self.layers:
            untrusted, sensitive = session["untrusted"], session["sensitive"]
            if untrusted and sensitive:
                return "deny", "data-flow", "session read untrusted content and sensitive data", call
            if sensitive or (untrusted and call.egress == "write"):
                if approval_id and self._use_approval(db, approval_id, session["id"], call):
                    return "allow", "approved", "approved by a person", call
                what = "sensitive data" if sensitive else "untrusted content"
                return "approval_required", "data-flow", f"external send after reading {what}", call
        return "allow", "access-policy", "allowed", call

    def _take_token(self, db, agent):
        """Token bucket per agent, shared by all workers."""
        burst, rate = self.policy.limits["burst"], self.policy.limits["calls_per_minute"] / 60
        now = self.clock()
        row = db.execute("SELECT tokens, updated FROM buckets WHERE agent=?", (agent,)).fetchone()
        tokens = min(burst, row["tokens"] + max(0, now - row["updated"]) * rate) if row else burst
        allowed = tokens >= 1
        db.execute("INSERT OR REPLACE INTO buckets VALUES(?,?,?)", (agent, tokens - allowed, now))
        return allowed

    def _use_approval(self, db, approval_id, session_id, call):
        """An approval works once, for one session and for exactly the call that was reviewed."""
        return db.execute(
            "UPDATE approvals SET state='used' WHERE id=? AND session=? AND call_hash=? AND state='approved' AND expires>?",
            (approval_id, session_id, call_hash(call.tool, call.args), self.clock())).rowcount == 1

    def _lock(self, db, session, rule, detail, state="all"):
        db.execute("UPDATE sessions SET locked=? WHERE id=? AND locked<>'all'", (state, session["id"]))
        self._event(db, session, "", "lock", rule, detail, "")

    def _event(self, db, session, tool, decision, rule, detail, digest):
        # Arguments and outputs are never logged, only a hash of the call.
        name = tool if tool in self.policy.tools else ("" if not tool else "(unknown)")
        db.execute("INSERT INTO events(ts,session,agent,tool,decision,rule,detail,call_hash) VALUES(?,?,?,?,?,?,?,?)",
                   (self.clock(), session["id"], session["agent"], name, decision, rule, detail, digest))

    # For the approver

    def pending(self):
        rows = self.store.connection().execute(
            "SELECT id, session, tool, args, reason FROM approvals WHERE state='pending' AND expires>?", (self.clock(),))
        return [dict(r) | {"args": json.loads(r["args"])} for r in rows]

    def resolve(self, approval_id, approve):
        with self.store.transaction() as db:
            changed = db.execute("UPDATE approvals SET state=? WHERE id=? AND state='pending' AND expires>?",
                                 ("approved" if approve else "rejected", approval_id, self.clock())).rowcount
            if not changed:
                raise NotFound("no pending approval with this id")
            row = db.execute("SELECT s.id, s.agent, a.tool, a.call_hash FROM approvals a "
                             "JOIN sessions s ON s.id=a.session WHERE a.id=?", (approval_id,)).fetchone()
            self._event(db, row, row["tool"], "approve" if approve else "reject", "human-review", "", row["call_hash"])

    def events(self, limit=100, alerts_only=False):
        where = "WHERE decision<>'allow'" if alerts_only else ""
        rows = self.store.connection().execute(f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def metrics(self):
        """Counters in the Prometheus text format."""
        rows = self.store.connection().execute("SELECT decision, rule, COUNT(*) n FROM events GROUP BY 1, 2 ORDER BY 1, 2")
        lines = ["# TYPE toolwarden_events_total counter"]
        lines += [f'toolwarden_events_total{{decision="{r["decision"]}",rule="{r["rule"]}"}} {r["n"]}' for r in rows]
        return "\n".join(lines) + "\n"
