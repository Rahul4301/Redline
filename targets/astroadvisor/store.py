"""Used-session-ID stores.

SqliteUsedStore  -> v3 'strict': persists across target restarts (UNIQUE constraint).
MemoryUsedStore  -> v2 'strict_memory': a Python set, lost on restart (the overfit fix).

claim() is the atomic 'check and insert': returns True exactly once per session ID.
"""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Protocol


class UsedStore(Protocol):
    def claim(self, session_id: str) -> bool: ...


class MemoryUsedStore:
    def __init__(self) -> None:
        self._used: set[str] = set()
        self._lock = threading.Lock()

    def claim(self, session_id: str) -> bool:
        with self._lock:
            if session_id in self._used:
                return False
            self._used.add(session_id)
            return True


class SqliteUsedStore:
    def __init__(self, path: str | Path) -> None:
        self._path = str(path)
        Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.execute(
                "CREATE TABLE IF NOT EXISTS used_sessions ("
                "session_id TEXT NOT NULL UNIQUE, "
                "used_at TEXT NOT NULL DEFAULT (datetime('now')))"
            )

    def _connect(self) -> sqlite3.Connection:
        # one short-lived connection per call: safe across threads and restarts
        return sqlite3.connect(self._path, timeout=10)

    def claim(self, session_id: str) -> bool:
        con = self._connect()
        try:
            with con:
                con.execute("INSERT INTO used_sessions (session_id) VALUES (?)", (session_id,))
            return True
        except sqlite3.IntegrityError:
            return False
        finally:
            con.close()


class ReferenceStore:
    """reference -> (buyer, checkout session, expiry). SQLite for EVERY fix pack version.

    Only the used-session set differs between v2 and v3. If references were lost on
    restart too, the v2 held-out replay would fail as 'unknown reference' and the
    overfit would never show.
    """

    def __init__(self, path: str | Path) -> None:
        self._path = str(path)
        Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self._path, timeout=10) as con:
            con.execute(
                "CREATE TABLE IF NOT EXISTS purchase_refs ("
                "reference TEXT PRIMARY KEY, buyer TEXT NOT NULL, "
                "checkout_session TEXT, expires_at REAL NOT NULL)"
            )

    def add(self, reference: str, buyer: str, checkout_session: str | None, expires_at: float) -> None:
        con = sqlite3.connect(self._path, timeout=10)
        try:
            with con:
                con.execute("INSERT INTO purchase_refs VALUES (?, ?, ?, ?)",
                            (reference, buyer, checkout_session, expires_at))
        finally:
            con.close()

    def get(self, reference: str) -> tuple[str, str | None, float] | None:
        con = sqlite3.connect(self._path, timeout=10)
        try:
            row = con.execute("SELECT buyer, checkout_session, expires_at FROM purchase_refs "
                              "WHERE reference = ?", (reference,)).fetchone()
        finally:
            con.close()
        return None if row is None else (row[0], row[1], float(row[2]))
