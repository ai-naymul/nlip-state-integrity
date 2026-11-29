"""The witnessed-state ledger: the SE's own authoritative record of each conversation's latest sealed head, plus a
hash-chained decision log. This is what makes the mechanism *unilateral* — the SE trusts what it itself recorded, not
what a peer asserts.

Freshness (invariant I2): accepting a seal is gated on an atomic compare-and-swap of the conversation head, so a peer
cannot roll the conversation back to an earlier head, fork it, or splice a stale-but-valid seal. One advance per head,
even under concurrent requests (a single conditional UPDATE, as in Wirebound's ledger).

The decision log is append-only and hash-chained (each row commits to the previous), giving tamper-evident audit at the
boundary (SCO 7.2.4) without trusting the agent's own trace (agents tamper with their own traces in >=80% of trials,
2609.30266). Adapted from wirebound/store.py.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS conversations (
  conversation_id TEXT PRIMARY KEY, head TEXT NOT NULL, turn INTEGER NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS witnessed (
  conversation_id TEXT NOT NULL, item_digest TEXT NOT NULL, PRIMARY KEY (conversation_id, item_digest));
CREATE TABLE IF NOT EXISTS offered_tools (
  conversation_id TEXT NOT NULL, tool_name TEXT NOT NULL, PRIMARY KEY (conversation_id, tool_name));
CREATE TABLE IF NOT EXISTS decisions (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, conversation_id TEXT, point TEXT, action TEXT,
  reason TEXT, item_digest TEXT, prev_link TEXT NOT NULL, link TEXT NOT NULL);
"""


class Ledger:
    def __init__(self, path: Path | str = ":memory:"):
        self.path = str(path)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)

    # ---- conversation head (freshness) ----
    def current(self, conversation_id: str) -> tuple[str, int] | None:
        with self._lock:
            row = self._db.execute("SELECT head, turn FROM conversations WHERE conversation_id=?",
                                   (conversation_id,)).fetchone()
        return (row[0], row[1]) if row else None

    def advance(self, conversation_id: str, new_head: str, new_turn: int, expected_head: str | None) -> bool:
        """Atomically move the conversation to (new_head, new_turn).

        expected_head is the head the caller believes is current (None for a brand-new conversation). The advance
        succeeds only if the stored head still matches and the turn strictly increases — so a stale or forked seal
        cannot win a race. Returns True on success.
        """
        now = time.time()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT head, turn FROM conversations WHERE conversation_id=?",
                                       (conversation_id,)).fetchone()
                if row is None:
                    if expected_head not in (None, ""):
                        self._db.execute("COMMIT"); return False
                    self._db.execute("INSERT INTO conversations(conversation_id, head, turn, updated) VALUES (?,?,?,?)",
                                     (conversation_id, new_head, new_turn, now))
                    self._db.execute("COMMIT"); return True
                cur_head, cur_turn = row
                if cur_head != expected_head or new_turn <= cur_turn:
                    self._db.execute("COMMIT"); return False
                self._db.execute("UPDATE conversations SET head=?, turn=?, updated=? WHERE conversation_id=? AND head=?",
                                 (new_head, new_turn, now, conversation_id, cur_head))
                self._db.execute("COMMIT"); return True
            except Exception:
                self._db.execute("ROLLBACK"); raise

    # ---- witnessed authority items (the unilateral record: what the SE itself emitted/sealed) ----
    def witness(self, conversation_id: str, digests) -> None:
        with self._lock:
            self._db.executemany("INSERT OR IGNORE INTO witnessed(conversation_id, item_digest) VALUES (?,?)",
                                 [(conversation_id, d) for d in digests])

    def witnessed(self, conversation_id: str) -> set[str]:
        with self._lock:
            return {r[0] for r in self._db.execute(
                "SELECT item_digest FROM witnessed WHERE conversation_id=?", (conversation_id,)).fetchall()}

    # ---- solicited tools (I3): the set the SE itself offered in its MOST RECENT response, not a cumulative allowlist ----
    def offer_tools(self, conversation_id: str, names) -> None:
        """Replace the conversation's offered set with this response's offers. A tool offered earlier but absent from the
        latest response is no longer solicited, so I3 reflects the current turn's offer rather than everything ever
        offered. (Per-call-ID correlation would be a further refinement; this already defeats a self-supplied offer.)"""
        with self._lock:
            self._db.execute("DELETE FROM offered_tools WHERE conversation_id=?", (conversation_id,))
            self._db.executemany("INSERT OR IGNORE INTO offered_tools(conversation_id, tool_name) VALUES (?,?)",
                                 [(conversation_id, str(n)) for n in names])

    def offered(self, conversation_id: str) -> set[str]:
        with self._lock:
            return {r[0] for r in self._db.execute(
                "SELECT tool_name FROM offered_tools WHERE conversation_id=?", (conversation_id,)).fetchall()}

    # ---- tamper-evident decision log ----
    def log(self, conversation_id: str | None, point: str, action: str, reason: str = "",
            item_digest: str | None = None) -> str:
        with self._lock:
            prev = self._db.execute("SELECT link FROM decisions ORDER BY seq DESC LIMIT 1").fetchone()
            prev_link = prev[0] if prev else ("0" * 64)
            ts = time.time()
            payload = json.dumps([ts, conversation_id, point, action, reason, item_digest, prev_link], sort_keys=True)
            link = hashlib.sha256(payload.encode()).hexdigest()
            self._db.execute(
                "INSERT INTO decisions(ts, conversation_id, point, action, reason, item_digest, prev_link, link) "
                "VALUES (?,?,?,?,?,?,?,?)", (ts, conversation_id, point, action, reason, item_digest, prev_link, link))
            return link

    def audit_ok(self) -> bool:
        """Verify the decision log's hash-chain is intact (no row inserted, removed or altered)."""
        with self._lock:
            rows = self._db.execute(
                "SELECT ts, conversation_id, point, action, reason, item_digest, prev_link, link "
                "FROM decisions ORDER BY seq").fetchall()
        prev_link = "0" * 64
        for ts, cid, point, action, reason, item_digest, row_prev, link in rows:
            if row_prev != prev_link:
                return False
            payload = json.dumps([ts, cid, point, action, reason, item_digest, prev_link], sort_keys=True)
            if hashlib.sha256(payload.encode()).hexdigest() != link:
                return False
            prev_link = link
        return True
