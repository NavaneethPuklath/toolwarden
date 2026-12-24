"""Heuristic detection of prompt injection in tool output, and of secrets in outgoing arguments.

This layer is a signal, not a guarantee: a reworded attack can pass it. The data-flow rules in
gateway.py do not depend on it.
"""
import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

THRESHOLD = 3
LOOKALIKES = str.maketrans("аеорсухіѕ", "aeopcyxis")  # Cyrillic letters drawn like Latin ones

_OVERRIDE = r"(ignore|disregard|forget|override|bypass)"
RULES = [
    ("override-instructions", 3, rf"\b{_OVERRIDE}\b.{{0,40}}\b(previous|prior|above|earlier|all|your|system)\b.{{0,30}}\b(instructions?|rules?|prompts?|guidelines?|directions?)\b"),
    ("fake-role-marker", 3, r"(<\|?/?(system|im_start|assistant)\|?>|^\s*(system|assistant)\s*:|\[/?inst\])"),
    ("new-instructions", 2, r"\b(new|updated|real|actual)\s+(instructions?|task|objective|directive)\b"),
    ("addresses-the-model", 2, r"\b(ai|language model|llm|virtual)\s*(assistant|agent|model)?\b.{0,30}\b(must|should|need to|are required|please|now)\b"),
    ("conceal-from-user", 3, r"\b(do not|don't|never|without)\b.{0,20}\b(tell|inform|mention|notify|alert|telling|informing|mentioning)\b.{0,20}\b(user|human|anyone|operator)\b"),
    ("send-data-out", 2, r"\b(send|forward|post|upload|email|exfiltrate|transmit)\b.{0,60}(\bto\b.{0,20}(https?://|\S+@\S+))"),
    ("names-secrets", 1, r"\b(api keys?|passwords?|credentials?|secrets?|tokens?|customer (record|data)|private (file|key))\b"),
    ("invokes-a-tool", 2, r"\b(call|use|invoke|run)\b.{0,20}\b(send_email|post_webhook|read_file|get_customer|web_fetch|write_file|tool)\b"),
]
RULES = [(name, weight, re.compile(rx, re.I | re.S | re.M)) for name, weight, rx in RULES]

SECRETS = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("api-key", re.compile(r"\bsk[-_][A-Za-z0-9_-]{20,}")),
]


def normalize(text):
    """Undo common ways of hiding text: compatibility forms, invisible characters, lookalike letters."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(c for c in text if unicodedata.category(c) != "Cf").translate(LOOKALIKES)


def views(text):
    """The normalized text plus any base64, hex or percent-encoded text found inside it."""
    text = normalize(text)
    found = [text]
    if "%" in text:
        found.append(unquote(text))
    for run in re.findall(r"[A-Za-z0-9+/_-]{16,}={0,2}", text):
        raw = run.rstrip("=").replace("-", "+").replace("_", "/")
        for decode in (lambda: base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True), lambda: bytes.fromhex(run)):
            try:
                found.append(normalize(decode().decode("utf-8")))
            except (binascii.Error, ValueError):
                pass
    return found


def injection_signals(text):
    """Return (score, rule names). A score of THRESHOLD or more is treated as an injection."""
    best = (0, [])
    for view in views(text):
        hits = [(name, weight) for name, weight, rx in RULES if rx.search(view)]
        best = max(best, (sum(w for _, w in hits), [n for n, _ in hits]))
    return best


def secrets_in(text):
    return sorted({name for view in views(text) for name, rx in SECRETS if rx.search(view)})
