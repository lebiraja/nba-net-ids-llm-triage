"""Incremental ingest -> group -> rank pipeline (implemented by T1)."""

from __future__ import annotations

import sqlite3

from app.config import Settings


def ingest_once(conn: sqlite3.Connection, settings: Settings) -> int:
    """Ingest new EVE lines and recompute groups if new alerts arrived."""
    raise NotImplementedError
