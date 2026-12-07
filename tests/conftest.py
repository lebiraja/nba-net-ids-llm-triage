"""Shared pytest fixtures for Phase 0 and worker test suites."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from app import db
from app.config import Settings
from app.models import Alert, AppData

_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    """Return isolated Settings using tmp_path, poll_s=0, and no API key."""
    cache_path = tmp_path / "cache" / "demo_cache.json"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text('{"version":1,"entries":{}}', encoding="utf-8")
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        brain_api_key="",
        cache_path=cache_path,
        eval_dir=eval_dir,
        eve_path=tmp_path / "eve.json",
        db_path=tmp_path / "triage.db",
        poll_s=0.0,
    )


@pytest.fixture()
def conn(settings: Settings) -> sqlite3.Connection:
    """Open a fresh SQLite connection for tests."""
    connection = db.connect(str(settings.db_path))
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture()
def make_alert():
    """Factory fixture producing valid Alert objects with sensible defaults."""
    counter = 0

    def _make_alert(**kw: Any) -> Alert:
        nonlocal counter
        counter += 1
        app_kw = kw.pop("app", None)
        if isinstance(app_kw, dict):
            app_data = AppData(**app_kw)
        elif isinstance(app_kw, AppData):
            app_data = app_kw
        else:
            app_data = AppData()

        ts = kw.pop("ts", f"2026-12-08T10:00:{counter % 60:02d}.000000+0000")
        ts_epoch = kw.pop("ts_epoch", datetime.fromisoformat(ts).timestamp())
        alert_id = kw.pop(
            "id",
            hashlib.sha256(f"test-alert-{counter}-{ts}".encode("utf-8")).hexdigest(),
        )
        defaults: dict[str, Any] = {
            "id": alert_id,
            "ts": ts,
            "ts_epoch": ts_epoch,
            "src_ip": "172.31.77.20",
            "src_port": 50000 + counter,
            "dest_ip": "172.31.77.10",
            "dest_port": 8080,
            "proto": "TCP",
            "signature_id": 1000002,
            "signature": "LOCAL path traversal attempt",
            "category": "",
            "severity": 1,
            "flow_id": counter,
            "app": app_data,
        }
        defaults.update(kw)
        return Alert(**defaults)

    return _make_alert


def _extract_dns_query(dns_obj: Any) -> str | None:
    if not isinstance(dns_obj, dict):
        return None
    if isinstance(dns_obj.get("rrname"), str):
        return dns_obj["rrname"]
    for key in ("query", "queries"):
        items = dns_obj.get(key)
        if isinstance(items, list) and items:
            first = items[0]
            if isinstance(first, dict) and isinstance(first.get("rrname"), str):
                return first["rrname"]
    return None


@pytest.fixture()
def demo_alerts() -> list[Alert]:
    """Load real captured alerts from tests/fixtures/eve_demo.jsonl."""
    eve_path = _FIXTURES_DIR / "eve_demo.jsonl"
    alerts: list[Alert] = []
    for raw_line in eve_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        ev = json.loads(line)
        if ev.get("event_type") != "alert":
            continue
        alert_obj = ev["alert"]
        http_obj = ev.get("http") or {}
        app_data = AppData(
            http_url=http_obj.get("url"),
            http_user_agent=http_obj.get("http_user_agent"),
            http_host=http_obj.get("hostname"),
            http_method=http_obj.get("http_method"),
            dns_query=_extract_dns_query(ev.get("dns")),
            payload_printable=ev.get("payload_printable"),
        )
        alerts.append(
            Alert(
                id=hashlib.sha256(line.encode("utf-8")).hexdigest(),
                ts=ev["timestamp"],
                ts_epoch=datetime.fromisoformat(ev["timestamp"]).timestamp(),
                src_ip=ev["src_ip"],
                src_port=ev.get("src_port"),
                dest_ip=ev["dest_ip"],
                dest_port=ev.get("dest_port"),
                proto=ev["proto"],
                signature_id=int(alert_obj["signature_id"]),
                signature=alert_obj["signature"],
                category=alert_obj.get("category") or "",
                severity=int(alert_obj.get("severity", 3)),
                flow_id=ev.get("flow_id"),
                app=app_data,
            )
        )
    return alerts
