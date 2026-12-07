"""Incremental ingest -> group -> rank pipeline (implemented by T1)."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from app import db, grouping, ingest, ranking
from app.config import Settings


def _parse_int_state(raw: str) -> int:
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


def ingest_once(conn: sqlite3.Connection, settings: Settings) -> int:
    """Ingest new EVE lines and recompute groups if new alerts arrived."""
    offset = _parse_int_state(db.get_state(conn, "eve_offset", "0"))
    alerts, new_offset, new_bad = ingest.read_new(settings.eve_path, offset)

    added = db.insert_alerts(conn, alerts)
    if added > 0:
        stored_alerts = db.all_alerts(conn)
        grouped = grouping.group_alerts(stored_alerts, settings.group_window_s)
        ranked = ranking.rank_groups(grouped, settings.critical_assets)
        db.replace_groups(conn, ranked)

    prev_bad = _parse_int_state(db.get_state(conn, "bad_lines", "0"))
    db.set_state(conn, "bad_lines", str(prev_bad + new_bad))
    db.set_state(conn, "eve_offset", str(new_offset))
    db.set_state(conn, "last_ingest", datetime.now(timezone.utc).isoformat())
    return added
