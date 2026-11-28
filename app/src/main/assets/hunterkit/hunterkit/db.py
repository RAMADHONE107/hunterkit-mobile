"""SQLite storage for hunterkit.

Tables are deliberately small: targets, authorizations, scans, findings, audit.
Every tool invocation is recorded in `audit` so a scan can be reviewed later.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    host       TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL DEFAULT 'domain',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS authorizations (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id     INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    program       TEXT NOT NULL,
    includes      TEXT NOT NULL,
    excludes      TEXT NOT NULL,
    authorized_by TEXT NOT NULL,
    proof_ref     TEXT NOT NULL DEFAULT '',
    valid_until   TEXT NOT NULL,
    revoked       INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id    INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    auth_id      INTEGER NOT NULL REFERENCES authorizations(id),
    status       TEXT NOT NULL DEFAULT 'running',
    steps        TEXT NOT NULL DEFAULT '[]',
    created_at   TEXT NOT NULL,
    finished_at  TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    tool       TEXT NOT NULL,
    severity   TEXT NOT NULL DEFAULT 'info',
    title      TEXT NOT NULL,
    evidence   TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    ts      TEXT NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    allowed INTEGER NOT NULL,
    detail  TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_auth_target ON authorizations(target_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_audit_scan ON audit(scan_id);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_until(value: str) -> str:
    """Accept 'YYYY-MM-DD' or a full ISO datetime; always store ISO datetime."""
    value = value.strip()
    if len(value) == 10:
        try:
            day = datetime.fromisoformat(value)
        except ValueError as exc:
            raise ValueError(f"tanggal tidak valid: {value!r}") from exc
        return (day + timedelta(days=1) - timedelta(seconds=1)).isoformat(timespec="seconds")
    try:
        return datetime.fromisoformat(value).isoformat(timespec="seconds")
    except ValueError as exc:
        raise ValueError(f"tanggal tidak valid: {value!r}") from exc


class DB:
    def __init__(self, path: str | Path = "hunterkit.db"):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def execute(self, sql: str, params: tuple = ()) -> int:
        with self._conn() as conn:
            return conn.execute(sql, params).lastrowid

    def query(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._conn() as conn:
            return [dict(row) for row in conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple = ()) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(sql, params).fetchone()
            return dict(row) if row else None

    # -- targets ---------------------------------------------------------
    def add_target(self, host: str, kind: str = "domain") -> int:
        return self.execute(
            "INSERT INTO targets(host, kind, created_at) VALUES(?,?,?)",
            (host.strip().lower(), kind, utcnow()),
        )

    def get_target(self, target_id: int) -> dict | None:
        return self.one("SELECT * FROM targets WHERE id=?", (target_id,))

    def list_targets(self) -> list[dict]:
        return self.query("SELECT * FROM targets ORDER BY id DESC")

    # -- authorizations --------------------------------------------------
    def add_auth(
        self,
        target_id: int,
        program: str,
        includes: list[str],
        excludes: list[str],
        authorized_by: str,
        valid_until: str,
        proof_ref: str = "",
    ) -> int:
        return self.execute(
            """INSERT INTO authorizations
               (target_id, program, includes, excludes, authorized_by,
                proof_ref, valid_until, created_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (
                target_id,
                program,
                json.dumps(includes),
                json.dumps(excludes),
                authorized_by,
                proof_ref,
                normalize_until(valid_until),
                utcnow(),
            ),
        )

    def active_auth(self, target_id: int) -> dict | None:
        return self.one(
            """SELECT * FROM authorizations
               WHERE target_id=? AND revoked=0 AND valid_until>?
               ORDER BY id DESC LIMIT 1""",
            (target_id, utcnow()),
        )

    def list_auths(self, target_id: int | None = None) -> list[dict]:
        sql = "SELECT * FROM authorizations"
        params: tuple = ()
        if target_id is not None:
            sql += " WHERE target_id=?"
            params = (target_id,)
        return self.query(sql + " ORDER BY id DESC", params)

    def revoke_auth(self, auth_id: int) -> None:
        self.execute("UPDATE authorizations SET revoked=1 WHERE id=?", (auth_id,))

    # -- scans -----------------------------------------------------------
    def create_scan(self, target_id: int, auth_id: int) -> int:
        return self.execute(
            "INSERT INTO scans(target_id, auth_id, status, created_at) VALUES(?,?,?,?)",
            (target_id, auth_id, "running", utcnow()),
        )

    def finish_scan(self, scan_id: int, status: str, steps: list[dict]) -> None:
        self.execute(
            "UPDATE scans SET status=?, steps=?, finished_at=? WHERE id=?",
            (status, json.dumps(steps), utcnow(), scan_id),
        )

    def get_scan(self, scan_id: int) -> dict | None:
        return self.one("SELECT * FROM scans WHERE id=?", (scan_id,))

    def list_scans(self) -> list[dict]:
        return self.query("SELECT * FROM scans ORDER BY id DESC")

    # -- findings --------------------------------------------------------
    def add_finding(
        self, scan_id: int, tool: str, severity: str, title: str, evidence: str = ""
    ) -> int:
        return self.execute(
            """INSERT INTO findings(scan_id, tool, severity, title, evidence, created_at)
               VALUES(?,?,?,?,?,?)""",
            (scan_id, tool, severity, title, evidence, utcnow()),
        )

    def list_findings(self, scan_id: int) -> list[dict]:
        return self.query(
            "SELECT * FROM findings WHERE scan_id=? ORDER BY id", (scan_id,)
        )

    # -- audit -----------------------------------------------------------
    def add_audit(
        self,
        action: str,
        allowed: bool,
        actor: str = "agent",
        scan_id: int | None = None,
        detail: dict | None = None,
    ) -> None:
        self.execute(
            """INSERT INTO audit(scan_id, ts, actor, action, allowed, detail)
               VALUES(?,?,?,?,?,?)""",
            (
                scan_id,
                utcnow(),
                actor,
                action,
                1 if allowed else 0,
                json.dumps(detail or {}),
            ),
        )

    def list_audit(self, limit: int = 200) -> list[dict]:
        return self.query("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))
