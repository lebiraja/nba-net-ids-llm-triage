"""SQLite persistence layer for alerts, groups, explanations, and ingest state."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from pathlib import Path

from app.models import Alert, Explanation, Group

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts(
    id TEXT PRIMARY KEY,
    ts_epoch REAL NOT NULL,
    src_ip TEXT NOT NULL,
    dest_ip TEXT NOT NULL,
    signature_id INTEGER NOT NULL,
    group_id TEXT,
    doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_alerts_group ON alerts(group_id);
CREATE TABLE IF NOT EXISTS groups(
    id TEXT PRIMARY KEY,
    position INTEGER NOT NULL,
    doc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS explanations(
    group_id TEXT PRIMARY KEY,
    doc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS state(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def connect(path: str) -> sqlite3.Connection:
    """Open SQLite connection, initialize schema, and configure WAL + busy_timeout."""
    if path != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.executescript(_SCHEMA)
    return conn


def insert_alerts(conn: sqlite3.Connection, alerts: Sequence[Alert]) -> int:
    """Insert alerts with INSERT OR IGNORE and return the number of newly added rows."""
    if not alerts:
        return 0
    rows = [
        (
            a.id,
            a.ts_epoch,
            a.src_ip,
            a.dest_ip,
            a.signature_id,
            None,
            a.model_dump_json(),
        )
        for a in alerts
    ]
    with conn:
        before = conn.total_changes
        conn.executemany(
            "INSERT OR IGNORE INTO alerts(id, ts_epoch, src_ip, dest_ip, signature_id, group_id, doc) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        return conn.total_changes - before


def all_alerts(conn: sqlite3.Connection) -> list[Alert]:
    """Return all stored alerts ordered by timestamp and id."""
    rows = conn.execute(
        "SELECT doc FROM alerts ORDER BY ts_epoch ASC, id ASC"
    ).fetchall()
    return [Alert.model_validate_json(row[0]) for row in rows]


def replace_groups(conn: sqlite3.Connection, groups: Sequence[Group]) -> None:
    """Replace all groups in one transaction and update alerts.group_id."""
    with conn:
        conn.execute("DELETE FROM groups")
        conn.execute("UPDATE alerts SET group_id = NULL")
        if not groups:
            return
        conn.executemany(
            "INSERT INTO groups(id, position, doc) VALUES (?, ?, ?)",
            [(g.id, pos, g.model_dump_json()) for pos, g in enumerate(groups)],
        )
        chunk_size = 500
        for g in groups:
            ids = g.alert_ids
            for idx in range(0, len(ids), chunk_size):
                batch = ids[idx : idx + chunk_size]
                placeholders = ",".join("?" for _ in batch)
                conn.execute(
                    f"UPDATE alerts SET group_id = ? WHERE id IN ({placeholders})",
                    [g.id, *batch],
                )


def list_groups(conn: sqlite3.Connection) -> list[Group]:
    """Return stored groups ordered by rank position."""
    rows = conn.execute("SELECT doc FROM groups ORDER BY position ASC").fetchall()
    return [Group.model_validate_json(row[0]) for row in rows]


def get_group(conn: sqlite3.Connection, group_id: str) -> Group | None:
    """Return one group by id, or None if missing."""
    row = conn.execute(
        "SELECT doc FROM groups WHERE id = ?", (group_id,)
    ).fetchone()
    if row is None:
        return None
    return Group.model_validate_json(row[0])


def group_alerts_sample(
    conn: sqlite3.Connection, group_id: str, limit: int = 20
) -> list[Alert]:
    """Return up to `limit` alerts for `group_id`, oldest first."""
    rows = conn.execute(
        "SELECT doc FROM alerts WHERE group_id = ? ORDER BY ts_epoch ASC, id ASC LIMIT ?",
        (group_id, limit),
    ).fetchall()
    return [Alert.model_validate_json(row[0]) for row in rows]


def save_explanation(conn: sqlite3.Connection, e: Explanation) -> None:
    """Insert or replace the stored explanation for a group."""
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO explanations(group_id, doc) VALUES (?, ?)",
            (e.group_id, e.model_dump_json()),
        )


def get_explanation(conn: sqlite3.Connection, group_id: str) -> Explanation | None:
    """Return the stored explanation for `group_id`, or None."""
    row = conn.execute(
        "SELECT doc FROM explanations WHERE group_id = ?", (group_id,)
    ).fetchone()
    if row is None:
        return None
    return Explanation.model_validate_json(row[0])


def list_explanation_sources(conn: sqlite3.Connection) -> dict[str, str]:
    """Return mapping of group_id -> explanation source for currently stored explanations."""
    rows = conn.execute("SELECT group_id, doc FROM explanations").fetchall()
    out: dict[str, str] = {}
    for row in rows:
        try:
            data = json.loads(row[1])
            src = data.get("source")
            if isinstance(src, str):
                out[row[0]] = src
        except json.JSONDecodeError:
            continue
    return out


def group_alert_epochs(conn: sqlite3.Connection, group_id: str) -> list[float]:
    """Return sorted ts_epoch values for alerts in a group."""
    rows = conn.execute(
        "SELECT ts_epoch FROM alerts WHERE group_id = ? ORDER BY ts_epoch ASC",
        (group_id,),
    ).fetchall()
    return [float(row[0]) for row in rows]


def all_group_alert_epochs(conn: sqlite3.Connection) -> dict[str, list[float]]:
    """Return mapping of group_id -> sorted ts_epoch list for all grouped alerts."""
    rows = conn.execute(
        "SELECT group_id, ts_epoch FROM alerts WHERE group_id IS NOT NULL ORDER BY ts_epoch ASC"
    ).fetchall()
    out: dict[str, list[float]] = {}
    for group_id, epoch in rows:
        out.setdefault(group_id, []).append(float(epoch))
    return out


def get_state(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    """Read a key from the state table, returning `default` if absent."""
    row = conn.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
    return default if row is None else str(row[0])


def set_state(conn: sqlite3.Connection, key: str, value: str) -> None:
    """Persist a key-value pair in the state table."""
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO state(key, value) VALUES (?, ?)",
            (key, value),
        )


def counts(conn: sqlite3.Connection) -> tuple[int, int]:
    """Return (alert_count, group_count)."""
    alert_count = int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
    group_count = int(conn.execute("SELECT COUNT(*) FROM groups").fetchone()[0])
    return alert_count, group_count
