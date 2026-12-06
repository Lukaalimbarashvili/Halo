"""Append-only, hash-chained audit log in SQLite.

Each row stores the SHA-256 of the previous row. Editing any row breaks the
chain from that point on, and verify() shows exactly where.
"""
import json
import sqlite3
import threading
import time

from common.crypto import canonical, sha256_hex

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.execute("""CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL,
            prev_hash TEXT NOT NULL, hash TEXT NOT NULL)""")
        self.db.commit()

    @staticmethod
    def _hash(prev: str, ts: float, typ: str, data_json: str) -> str:
        return sha256_hex(prev.encode() + canonical({"ts": ts, "type": typ, "data": data_json}))

    def append(self, typ: str, data: dict) -> dict:
        with self.lock:
            row = self.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = row[0] if row else GENESIS
            ts = round(time.time(), 3)
            data_json = json.dumps(data, ensure_ascii=False, sort_keys=True, default=str)
            h = self._hash(prev, ts, typ, data_json)
            cur = self.db.execute("INSERT INTO audit (ts, type, data, prev_hash, hash) VALUES (?,?,?,?,?)",
                                  (ts, typ, data_json, prev, h))
            self.db.commit()
            return {"id": cur.lastrowid, "ts": ts, "type": typ, "data": data, "prev_hash": prev, "hash": h}

    def recent(self, limit: int = 100) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT id, ts, type, data, prev_hash, hash FROM audit ORDER BY id DESC LIMIT ?",
                                   (limit,)).fetchall()
        return [{"id": r[0], "ts": r[1], "type": r[2], "data": json.loads(r[3]), "prev_hash": r[4], "hash": r[5]}
                for r in reversed(rows)]

    def verify(self) -> dict:
        with self.lock:
            rows = self.db.execute("SELECT id, ts, type, data, prev_hash, hash FROM audit ORDER BY id").fetchall()
        prev = GENESIS
        for r in rows:
            if r[4] != prev or self._hash(prev, r[1], r[2], r[3]) != r[5]:
                return {"ok": False, "rows": len(rows), "broken_at": r[0]}
            prev = r[5]
        return {"ok": True, "rows": len(rows), "head": prev}

    def clear(self) -> int:
        """Demo only: delete every row. The next row starts a new chain from GENESIS."""
        with self.lock:
            n = self.db.execute("DELETE FROM audit").rowcount
            self.db.commit()
        return n

    def tamper(self) -> dict:
        """Demo only: silently edit one row, like an insider would."""
        with self.lock:
            row = self.db.execute(
                "SELECT id, data FROM audit WHERE type IN ('payment_succeeded','decision') ORDER BY id DESC LIMIT 1").fetchone()
            if not row:
                row = self.db.execute("SELECT id, data FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            if not row:
                return {"tampered": None}
            data = json.loads(row[1])
            data["tampered"] = "amount changed by an insider"
            self.db.execute("UPDATE audit SET data=? WHERE id=?",
                            (json.dumps(data, ensure_ascii=False, sort_keys=True), row[0]))
            self.db.commit()
        return {"tampered": row[0]}
