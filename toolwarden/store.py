"""Shared state in SQLite, so every worker process sees the same sessions, limits and approvals."""
import sqlite3
import threading
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, agent TEXT NOT NULL, untrusted INT DEFAULT 0,
  sensitive INT DEFAULT 0, denials INT DEFAULT 0, locked TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS buckets(agent TEXT PRIMARY KEY, tokens REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, session TEXT NOT NULL, call_hash TEXT NOT NULL,
  tool TEXT NOT NULL, args TEXT NOT NULL, reason TEXT NOT NULL, state TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, session TEXT,
  agent TEXT, tool TEXT, decision TEXT NOT NULL, rule TEXT NOT NULL, detail TEXT NOT NULL, call_hash TEXT);
"""


class Store:
    def __init__(self, path):
        self.path, self._local = str(path), threading.local()
        self.connection().executescript(SCHEMA)

    def connection(self):
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            self._local.db = db
        return db

    def close(self):
        """Close this thread's connection."""
        db = getattr(self._local, "db", None)
        if db is not None:
            db.close()
            self._local.db = None

    @contextmanager
    def transaction(self):
        """One writer at a time across all processes, so a check and its update cannot be split."""
        db = self.connection()
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
        except BaseException:
            db.execute("ROLLBACK")
            raise
        db.execute("COMMIT")
