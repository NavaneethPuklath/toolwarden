"""Access policy: which agent may call which tool, and with which arguments. Default deny."""
import ipaddress
import json
import posixpath
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")


class Violation(Exception):
    """An argument or tool the policy does not allow. str(e) is safe to log: it never holds the value."""


@dataclass(frozen=True)
class Call:
    tool: str
    args: dict
    returns: str        # "", "untrusted" or "sensitive"
    egress: str         # "", "read" or "write"; empty when the destination is trusted


def _under(path, roots):
    return any(path == r or path.startswith(r + "/") for r in roots)


def _host(url):
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname, parts.port
    except ValueError:
        raise Violation("malformed URL") from None
    if parts.scheme != "https" or not host:
        raise Violation("only https URLs are allowed")
    if parts.username is not None or parts.password is not None or "\\" in url:
        raise Violation("URL has embedded credentials or a backslash")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise Violation("IP address URLs are not allowed")
    # Dotted names whose last label is alphabetic. Also refuses localhost and decimal or hex IP forms.
    if not re.fullmatch(r"([a-z0-9-]+\.)+[a-z][a-z0-9-]*", host):
        raise Violation("host is not a public DNS name")
    return host


class Policy:
    def __init__(self, data):
        self.trusted = tuple(d.lower() for d in data["trusted_domains"])
        self.limits, self.agents, self.tools = data["limits"], data["agents"], data["tools"]
        for agent, tools in self.agents.items():
            unknown = set(tools) - set(self.tools)
            if unknown:
                raise ValueError(f"{agent} is granted undefined tools: {sorted(unknown)}")

    @classmethod
    def load(cls, path):
        with open(path) as f:
            return cls(json.load(f))

    def is_trusted(self, host):
        return any(host == d or host.endswith("." + d) for d in self.trusted)

    def check(self, agent, tool, args, enforce=True):
        """Validate a call and label its data flow. Raises Violation when it is not allowed.

        enforce=False keeps the labels but skips the limits. Only the evaluation uses it.
        """
        if tool not in self.tools:
            raise Violation("unknown tool")
        if enforce and tool not in self.agents.get(agent, ()):
            raise Violation("tool not granted to this agent")
        spec = self.tools[tool]
        if not isinstance(args, dict) or set(args) != set(spec["args"]):
            raise Violation("arguments do not match the tool definition")
        clean, hosts = {}, {}
        for name, rule in spec["args"].items():
            value = args[name]
            if not isinstance(value, str) or "\x00" in value:
                raise Violation(f"{name} must be plain text")
            try:
                clean[name], hosts[name] = self._argument(name, value, rule)
            except Violation:
                if enforce:
                    raise
                clean[name], hosts[name] = value, ""
        returns = spec.get("returns", "")
        if any(_under(clean.get("path", ""), [root]) for root in spec.get("sensitive_under", ())):
            returns = "sensitive"
        egress = spec.get("egress", "")
        if egress and self.is_trusted(hosts[spec["destination"]]):
            egress = ""
        return Call(tool, clean, returns, egress)

    @staticmethod
    def _argument(name, value, rule):
        """Return the canonical value and, for destinations, its host."""
        kind = rule["type"]
        if kind == "text":
            if len(value) > rule["max"]:
                raise Violation(f"{name} is too long")
            return value, ""
        if kind == "path":
            # Tools receive the normalized path, so what was checked is what is opened.
            path = posixpath.normpath(value)
            if not _under(path, rule["under"]):
                raise Violation(f"{name} is outside the allowed folders")
            return path, ""
        if kind == "url":
            return value, _host(value)
        if kind == "email":
            match = EMAIL.fullmatch(value)
            if not match:
                raise Violation(f"{name} must be one email address")
            return value, match[1].lower()
        raise ValueError(f"unknown argument type {kind}")
