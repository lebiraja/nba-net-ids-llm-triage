"""Phase 0 verification tests for configuration, models, database, app, and fixtures."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app import db
from app.config import Settings
from app.main import create_app
from app.models import Action, Explanation, Group, LLMOutput, ScoreBreakdown


def test_settings_from_env(tmp_path: Path) -> None:
    cfg = Settings.from_env(
        {
            "BRAIN_API_KEY": "test-key",
            "LLM_FORCE_CACHE": "1",
            "CACHE_RECORD": "true",
            "EVAL_DIR": str(tmp_path / "eval"),
            "POLL_S": "0",
            "CRITICAL_ASSETS": "172.31.77.10, 172.31.77.11 ",
        }
    )
    assert cfg.brain_api_key == "test-key"
    assert cfg.llm_force_cache is True
    assert cfg.cache_record is True
    assert cfg.eval_dir == tmp_path / "eval"
    assert cfg.poll_s == 0.0
    assert cfg.critical_assets == frozenset({"172.31.77.10", "172.31.77.11"})


def test_db_roundtrip(conn, make_alert) -> None:
    a1 = make_alert(signature_id=1000002, ts_epoch=1000.0)
    a2 = make_alert(signature_id=1000002, ts_epoch=1005.0)
    assert db.insert_alerts(conn, [a1, a2, a1]) == 2
    assert len(db.all_alerts(conn)) == 2

    g = Group(
        id="group-1",
        src_ip=a1.src_ip,
        dest_ip=a1.dest_ip,
        signature_id=a1.signature_id,
        signature=a1.signature,
        category=a1.category,
        severity=1,
        count=2,
        first_seen=a1.ts,
        last_seen=a2.ts,
        first_epoch=a1.ts_epoch,
        last_epoch=a2.ts_epoch,
        dest_ports=[8080],
        alert_ids=[a1.id, a2.id],
        score=60,
        breakdown=ScoreBreakdown(severity=50, volume=6, chain=0, asset=10),
    )
    db.replace_groups(conn, [g])
    assert db.counts(conn) == (2, 1)
    assert db.get_group(conn, "group-1") == g
    assert [a.id for a in db.group_alerts_sample(conn, "group-1")] == [a1.id, a2.id]
    assert db.group_alert_epochs(conn, "group-1") == [1000.0, 1005.0]
    assert db.all_group_alert_epochs(conn) == {"group-1": [1000.0, 1005.0]}

    exp = Explanation(
        group_id="group-1",
        source="cached",
        model="gemini-3.5-flash-lite",
        generated_at="2026-12-08T10:01:00Z",
        alert_count=2,
        output=LLMOutput(
            summary="Path traversal probe against victim HTTP port.",
            likely_attack="Path traversal",
            confidence="high",
            action="investigate",
            action_rationale="Inspect web server logs and verify path normalization.",
            injection_suspected=False,
        ),
        adjusted_from=None,
        injection_flags=[],
        error=None,
    )
    db.save_explanation(conn, exp)
    assert db.get_explanation(conn, "group-1") == exp
    assert db.list_explanation_sources(conn) == {"group-1": "cached"}

    db.set_state(conn, "eve_offset", "512")
    assert db.get_state(conn, "eve_offset") == "512"
    assert db.get_state(conn, "missing", "0") == "0"


def test_health_and_root(settings: Settings) -> None:
    app = create_app(settings)
    with TestClient(app) as client:
        res = client.get("/health")
        assert res.status_code == 200
        assert res.json() == {"status": "ok", "mode": "live", "llm_configured": False}
        assert res.headers["content-security-policy"] == "default-src 'self'"

        root = client.get("/")
        assert root.status_code == 200
        assert "IDS Alert Triage" in root.text


def test_labels_and_cache_files() -> None:
    labels_doc = json.loads(Path("eval/labels.json").read_text(encoding="utf-8"))
    labels = labels_doc["labels"]
    sids = {item["signature_id"] for item in labels}
    assert sids == {1000001, 1000002, 1000003, 1000004, 1000005, 1000006}

    cache_doc = json.loads(Path("cache/demo_cache.json").read_text(encoding="utf-8"))
    assert cache_doc["version"] == 1
    for entry in cache_doc["entries"].values():
        assert entry["model"] and entry["generated_at"]
        assert entry["output"]["summary"] and entry["output"]["action"]
        assert "dest_ip" not in entry["output"]["summary"]


def test_demo_alerts_cover_all_six_sids(demo_alerts) -> None:
    sids = {a.signature_id for a in demo_alerts}
    assert sids == {1000001, 1000002, 1000003, 1000004, 1000005, 1000006}


def test_edge_fixture_contains_required_cases() -> None:
    raw = Path("tests/fixtures/eve_edge.jsonl").read_text(encoding="utf-8")
    lines = raw.splitlines()
    assert len(lines) >= 8
    assert any(len(line.encode("utf-8")) > 65536 for line in lines)
    last_event = json.loads(lines[-1])
    hostname = last_event["http"]["hostname"]
    assert "\x1b[" in hostname
    assert "\u202e" in hostname
    assert "\u200b" in hostname
