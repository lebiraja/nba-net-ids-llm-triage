"""Unit tests for app.pipeline and eval.grouping_eval."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app import db, pipeline
from app.models import GroupingEvalResult
from eval.grouping_eval import evaluate


def _eve_line(ts: str, flow_id: int, sid: int = 1000002) -> str:
    return json.dumps(
        {
            "timestamp": ts,
            "event_type": "alert",
            "src_ip": "172.31.77.20",
            "src_port": 40000 + flow_id,
            "dest_ip": "172.31.77.10",
            "dest_port": 8080,
            "proto": "TCP",
            "flow_id": flow_id,
            "alert": {
                "signature_id": sid,
                "signature": "LOCAL path traversal attempt",
                "severity": 1,
            },
        }
    )


def test_ingest_once_missing_file_and_idempotency(conn, settings) -> None:
    assert pipeline.ingest_once(conn, settings) == 0
    assert db.counts(conn) == (0, 0)
    assert db.get_state(conn, "eve_offset") == "0"
    assert db.get_state(conn, "bad_lines") == "0"

    demo_src = Path(__file__).resolve().parents[1] / "fixtures" / "eve_demo.jsonl"
    settings.eve_path.write_bytes(demo_src.read_bytes())

    added_first = pipeline.ingest_once(conn, settings)
    assert added_first == 145
    assert db.counts(conn) == (145, 6)
    first_groups = db.list_groups(conn)
    first_offset = db.get_state(conn, "eve_offset")
    assert int(first_offset) == settings.eve_path.stat().st_size
    assert db.get_state(conn, "bad_lines") == "0"
    assert db.get_state(conn, "last_ingest") != ""

    # Second run with no new lines is idempotent
    added_second = pipeline.ingest_once(conn, settings)
    assert added_second == 0
    assert db.counts(conn) == (145, 6)
    assert db.list_groups(conn) == first_groups
    assert db.get_state(conn, "eve_offset") == first_offset


def test_ingest_once_appended_lines_extend_group_keeping_id(conn, settings) -> None:
    line1 = _eve_line("2026-12-08T10:00:00.000000+0000", flow_id=1) + "\n"
    settings.eve_path.write_text(line1, encoding="utf-8")

    assert pipeline.ingest_once(conn, settings) == 1
    groups_before = db.list_groups(conn)
    assert len(groups_before) == 1
    gid = groups_before[0].id
    assert groups_before[0].count == 1

    # Append a bad line + a valid alert within group_window_s
    line2 = "{broken json\n" + _eve_line("2026-12-08T10:00:10.000000+0000", flow_id=2) + "\n"
    with settings.eve_path.open("a", encoding="utf-8") as f:
        f.write(line2)

    assert pipeline.ingest_once(conn, settings) == 1
    groups_after = db.list_groups(conn)
    assert len(groups_after) == 1
    assert groups_after[0].id == gid
    assert groups_after[0].count == 2
    assert db.get_state(conn, "bad_lines") == "1"


def test_ingest_once_does_not_save_offset_if_insert_fails(
    conn, settings, monkeypatch
) -> None:
    line1 = _eve_line("2026-12-08T10:00:00.000000+0000", flow_id=1) + "\n"
    settings.eve_path.write_text(line1, encoding="utf-8")

    def _boom(*args, **kwargs):
        raise RuntimeError("db write failed")

    monkeypatch.setattr(db, "insert_alerts", _boom)
    with pytest.raises(RuntimeError, match="db write failed"):
        pipeline.ingest_once(conn, settings)

    assert db.get_state(conn, "eve_offset", "0") == "0"
    assert db.counts(conn) == (0, 0)


def test_grouping_eval_on_demo_fixture() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    eve_path = repo_root / "tests" / "fixtures" / "eve_demo.jsonl"
    labels_path = repo_root / "eval" / "labels.json"

    result = evaluate(eve_path, labels_path, window_s=120)
    parsed = GroupingEvalResult.model_validate(result)
    assert parsed.alerts == 145
    assert parsed.groups == 6
    assert parsed.unlabelled_sids == []
    assert all(entry.ok for entry in parsed.per_sid.values())
