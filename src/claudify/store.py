"""SQLite persistence for peers and messages (inbox + outbox)."""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from pathlib import Path

KINDS = ("handoff", "question", "change_request", "answer", "note")
CONTROL_KINDS = ("resolve",)

SCHEMA = """
CREATE TABLE IF NOT EXISTS peers (
    id        TEXT PRIMARY KEY,          -- Ed25519 public key, hex
    name      TEXT NOT NULL,
    host      TEXT,
    port      INTEGER,
    paired_at REAL NOT NULL,
    last_seen REAL
);
CREATE TABLE IF NOT EXISTS messages (
    id          TEXT PRIMARY KEY,
    thread_id   TEXT NOT NULL,
    in_reply_to TEXT,
    direction   TEXT NOT NULL CHECK (direction IN ('in', 'out')),
    peer_id     TEXT NOT NULL REFERENCES peers(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    subject     TEXT NOT NULL,
    body        TEXT NOT NULL,
    refs        TEXT NOT NULL DEFAULT '[]',
    created_at  REAL NOT NULL,
    delivery    TEXT NOT NULL DEFAULT 'delivered',  -- out: pending|delivered
    attempts    INTEGER NOT NULL DEFAULT 0,
    next_try    REAL NOT NULL DEFAULT 0,
    read        INTEGER NOT NULL DEFAULT 0,
    notified    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS threads (
    id       TEXT PRIMARY KEY,
    status   TEXT NOT NULL DEFAULT 'open'          -- open|resolved
);
CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(thread_id, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_outbox ON messages(direction, delivery, next_try);
"""


class Store:
    def __init__(self, path: Path):
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)

    # ------------------------------------------------------------ peers ---
    def add_peer(self, peer_id: str, name: str, host: str | None, port: int | None) -> None:
        self.db.execute(
            """INSERT INTO peers (id, name, host, port, paired_at) VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET name=excluded.name, host=excluded.host, port=excluded.port""",
            (peer_id, name, host, port, time.time()),
        )

    def peer(self, peer_id: str) -> dict | None:
        row = self.db.execute("SELECT * FROM peers WHERE id = ?", (peer_id,)).fetchone()
        return dict(row) if row else None

    def find_peer(self, ref: str) -> dict | None:
        """Look a peer up by name, full id or id prefix (fingerprint-ish)."""
        rows = self.db.execute(
            "SELECT * FROM peers WHERE name = ? OR id = ? OR id LIKE ?", (ref, ref, ref.lower() + "%")
        ).fetchall()
        return dict(rows[0]) if len(rows) == 1 else None

    def peers(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM peers ORDER BY name")]

    def remove_peer(self, peer_id: str) -> None:
        self.db.execute("DELETE FROM peers WHERE id = ?", (peer_id,))

    def touch_peer(self, peer_id: str, host: str | None = None, port: int | None = None) -> None:
        if host and port:
            self.db.execute("UPDATE peers SET last_seen=?, host=?, port=? WHERE id=?", (time.time(), host, port, peer_id))
        else:
            self.db.execute("UPDATE peers SET last_seen=? WHERE id=?", (time.time(), peer_id))

    # --------------------------------------------------------- messages ---
    def add_outgoing(self, peer_id: str, kind: str, subject: str, body: str, refs: list,
                     thread_id: str | None, in_reply_to: str | None) -> dict:
        msg_id = uuid.uuid4().hex
        thread_id = thread_id or msg_id
        self.db.execute(
            """INSERT INTO messages (id, thread_id, in_reply_to, direction, peer_id, kind, subject, body, refs,
                                     created_at, delivery, read, notified)
               VALUES (?, ?, ?, 'out', ?, ?, ?, ?, ?, ?, 'pending', 1, 1)""",
            (msg_id, thread_id, in_reply_to, peer_id, kind, subject, body, json.dumps(refs), time.time()),
        )
        self.db.execute("INSERT OR IGNORE INTO threads (id) VALUES (?)", (thread_id,))
        return self.message(msg_id)

    def add_incoming(self, peer_id: str, payload: dict) -> bool:
        """Store a message received from a peer. Returns False for duplicates."""
        cur = self.db.execute(
            """INSERT OR IGNORE INTO messages (id, thread_id, in_reply_to, direction, peer_id, kind, subject, body,
                                               refs, created_at)
               VALUES (?, ?, ?, 'in', ?, ?, ?, ?, ?, ?)""",
            (payload["id"], payload["thread_id"], payload.get("in_reply_to"), peer_id, payload["kind"],
             payload["subject"], payload["body"], json.dumps(payload.get("refs", [])), payload["created_at"]),
        )
        if cur.rowcount:
            self.db.execute("INSERT OR IGNORE INTO threads (id) VALUES (?)", (payload["thread_id"],))
            if payload["kind"] in CONTROL_KINDS:
                self.set_thread_status(payload["thread_id"], "resolved")
            elif payload["kind"] != "answer":
                self.set_thread_status(payload["thread_id"], "open")
        return bool(cur.rowcount)

    def message(self, msg_id: str) -> dict | None:
        row = self.db.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
        return _msg(row) if row else None

    def thread_owner(self, thread_id: str, peer_id: str) -> bool:
        """True if the thread exists and every message in it is with ``peer_id``."""
        rows = self.db.execute("SELECT DISTINCT peer_id FROM messages WHERE thread_id = ?", (thread_id,)).fetchall()
        return bool(rows) and all(r["peer_id"] == peer_id for r in rows)

    def thread(self, thread_id: str) -> dict | None:
        status = self.db.execute("SELECT status FROM threads WHERE id = ?", (thread_id,)).fetchone()
        if not status:
            return None
        rows = self.db.execute("SELECT * FROM messages WHERE thread_id = ? ORDER BY created_at", (thread_id,))
        return {"thread_id": thread_id, "status": status["status"], "messages": [_msg(r) for r in rows]}

    def set_thread_status(self, thread_id: str, status: str) -> None:
        self.db.execute("UPDATE threads SET status = ? WHERE id = ?", (status, thread_id))

    def inbox(self, unread_only: bool, limit: int = 50) -> list[dict]:
        sql = """SELECT m.*, t.status AS thread_status FROM messages m JOIN threads t ON t.id = m.thread_id
                 WHERE m.direction = 'in'"""
        if unread_only:
            sql += " AND m.read = 0"
        sql += " ORDER BY m.created_at DESC LIMIT ?"
        return [_msg(r) for r in self.db.execute(sql, (limit,))]

    def mark_read(self, msg_ids: list[str]) -> None:
        self.db.executemany("UPDATE messages SET read = 1, notified = 1 WHERE id = ?", [(i,) for i in msg_ids])

    def take_unnotified(self) -> list[dict]:
        rows = [_msg(r) for r in self.db.execute(
            "SELECT * FROM messages WHERE direction='in' AND read=0 AND notified=0 ORDER BY created_at")]
        self.db.executemany("UPDATE messages SET notified = 1 WHERE id = ?", [(m["id"],) for m in rows])
        return rows

    def unread_count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM messages WHERE direction='in' AND read=0").fetchone()[0]

    # ----------------------------------------------------------- outbox ---
    def due_outbox(self) -> list[dict]:
        rows = self.db.execute(
            "SELECT * FROM messages WHERE direction='out' AND delivery='pending' AND next_try <= ? ORDER BY created_at",
            (time.time(),),
        )
        return [_msg(r) for r in rows]

    def mark_delivered(self, msg_id: str) -> None:
        self.db.execute("UPDATE messages SET delivery='delivered' WHERE id=?", (msg_id,))

    def mark_retry(self, msg_id: str) -> None:
        row = self.db.execute("SELECT attempts FROM messages WHERE id=?", (msg_id,)).fetchone()
        attempts = (row["attempts"] if row else 0) + 1
        delay = min(300, 2 ** attempts)
        self.db.execute("UPDATE messages SET attempts=?, next_try=? WHERE id=?", (attempts, time.time() + delay, msg_id))

    def retry_now(self, peer_id: str) -> None:
        self.db.execute("UPDATE messages SET next_try=0 WHERE peer_id=? AND delivery='pending'", (peer_id,))


def _msg(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["refs"] = json.loads(d["refs"])
    for k in ("attempts", "next_try", "notified"):
        d.pop(k, None)
    d["read"] = bool(d["read"])
    return d


def wire_payload(msg: dict) -> dict:
    """The subset of a stored message that is sent to the peer."""
    return {k: msg[k] for k in ("id", "thread_id", "in_reply_to", "kind", "subject", "body", "refs", "created_at")}
