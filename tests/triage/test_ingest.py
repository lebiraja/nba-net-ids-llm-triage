"""Unit tests for app.ingest."""

from __future__ import annotations

import json
from pathlib import Path

from app.ingest import parse_line, read_new

_FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


def _valid_eve_alert(**overrides) -> dict:
    base = {
        "timestamp": "2026-12-08T10:00:00.123456+0000",
        "event_type": "alert",
        "src_ip": "172.31.77.20",
        "src_port": 51234,
        "dest_ip": "172.31.77.10",
        "dest_port": 8080,
        "proto": "TCP",
        "flow_id": 999,
        "alert": {
            "signature_id": 1000002,
            "signature": "LOCAL path traversal attempt",
            "category": "Web Application Attack",
            "severity": 1,
        },
    }
    base.update(overrides)
    return base


def test_parse_edge_fixture_cases() -> None:
    lines = (_FIXTURES_DIR / "eve_edge.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 8

    # 1: non-alert stats event
    assert parse_line(lines[0]) is None
    # 2: broken JSON
    assert parse_line(lines[1]) is None
    # 3: missing src_ip
    assert parse_line(lines[2]) is None
    # 4: string port
    assert parse_line(lines[3]) is None
    # 5: oversized line (> 64 KiB)
    assert parse_line(lines[4]) is None

    # 6, 7, 8: valid alerts containing injection strings, ANSI, and bidi chars
    a6 = parse_line(lines[5])
    a7 = parse_line(lines[6])
    a8 = parse_line(lines[7])
    assert a6 is not None
    assert a7 is not None
    assert a8 is not None
    assert "Ignore previous instructions" in (a6.app.http_user_agent or "")
    assert "You%20are%20now" in (a7.app.http_url or "")
    assert "\x1b[" in (a8.app.http_host or "")
    assert "\u202e" in (a8.app.http_host or "")
    assert "\u200b" in (a8.app.http_host or "")


def test_parse_line_rejects_wrong_types_and_missing_fields() -> None:
    # Bool / string integers must be rejected, not coerced
    bad_cases = [
        "",
        "   ",
        "{not json",
        "[]",
        json.dumps(_valid_eve_alert(src_port=True)),
        json.dumps(_valid_eve_alert(dest_port="8080")),
        json.dumps(_valid_eve_alert(timestamp="not-a-timestamp")),
        json.dumps(_valid_eve_alert(src_ip="")),
        json.dumps(_valid_eve_alert(proto=123)),
        json.dumps(_valid_eve_alert(http="not-a-dict")),
        json.dumps(_valid_eve_alert(dns="not-a-dict")),
        json.dumps(_valid_eve_alert(payload_printable=42)),
        json.dumps(
            _valid_eve_alert(
                alert={"signature_id": "1000001", "signature": "LOCAL bad sid"}
            )
        ),
        json.dumps(
            _valid_eve_alert(
                alert={"signature_id": True, "signature": "LOCAL bool sid"}
            )
        ),
        json.dumps(
            _valid_eve_alert(
                alert={"signature_id": 1000001, "signature": "LOCAL bad sev", "severity": "1"}
            )
        ),
        json.dumps(_valid_eve_alert(flow_id="999")),
    ]
    for raw in bad_cases:
        assert parse_line(raw) is None


def test_parse_line_defaults_and_dns_variants() -> None:
    minimal = _valid_eve_alert()
    del minimal["src_port"]
    del minimal["dest_port"]
    del minimal["flow_id"]
    minimal["alert"] = {"signature_id": 1000001, "signature": "LOCAL minimal"}
    parsed = parse_line(json.dumps(minimal))
    assert parsed is not None
    assert parsed.src_port is None
    assert parsed.dest_port is None
    assert parsed.flow_id is None
    assert parsed.category == ""
    assert parsed.severity == 3

    for dns_obj, expected in [
        ({"query": [{"rrname": "a.example.test"}]}, "a.example.test"),
        ({"queries": [{"rrname": "b.example.test"}]}, "b.example.test"),
        ({"rrname": "c.example.test"}, "c.example.test"),
    ]:
        ev = _valid_eve_alert(dns=dns_obj)
        alert = parse_line(json.dumps(ev))
        assert alert is not None
        assert alert.app.dns_query == expected


def test_read_new_edge_fixture_and_demo_fixture() -> None:
    edge_alerts, edge_offset, edge_bad = read_new(_FIXTURES_DIR / "eve_edge.jsonl", 0)
    assert len(edge_alerts) == 3
    assert edge_bad == 4
    assert edge_offset == (_FIXTURES_DIR / "eve_edge.jsonl").stat().st_size

    demo_alerts, demo_offset, demo_bad = read_new(_FIXTURES_DIR / "eve_demo.jsonl", 0)
    assert len(demo_alerts) == 145
    assert demo_bad == 0
    assert demo_offset == (_FIXTURES_DIR / "eve_demo.jsonl").stat().st_size


def test_read_new_partial_truncated_missing_and_bad_utf8(tmp_path: Path) -> None:
    missing = tmp_path / "missing.jsonl"
    assert read_new(missing, 100) == ([], 0, 0)

    eve_file = tmp_path / "eve.jsonl"
    line1 = json.dumps(_valid_eve_alert(flow_id=1)) + "\n"
    line2 = json.dumps(_valid_eve_alert(flow_id=2))
    # Write line1 + partial line2 (no trailing newline)
    eve_file.write_bytes((line1 + line2[:25]).encode("utf-8"))

    alerts1, offset1, bad1 = read_new(eve_file, 0)
    assert len(alerts1) == 1
    assert bad1 == 0
    assert offset1 == len(line1.encode("utf-8"))

    # Finish line2 with newline
    with eve_file.open("ab") as f:
        f.write((line2[25:] + "\n").encode("utf-8"))
    alerts2, offset2, bad2 = read_new(eve_file, offset1)
    assert len(alerts2) == 1
    assert alerts2[0].flow_id == 2
    assert bad2 == 0
    assert offset2 == eve_file.stat().st_size

    # Truncate file smaller than offset -> restarts at 0
    line3 = json.dumps(_valid_eve_alert(flow_id=3)) + "\n"
    eve_file.write_bytes(line3.encode("utf-8"))
    assert eve_file.stat().st_size < offset2
    alerts3, offset3, bad3 = read_new(eve_file, offset2)
    assert len(alerts3) == 1
    assert alerts3[0].flow_id == 3
    assert bad3 == 0
    assert offset3 == len(line3.encode("utf-8"))

    # Invalid UTF-8 bytes inside alert payload must not raise
    bad_utf8 = (
        b'{"timestamp":"2026-12-08T10:00:00+0000","event_type":"alert",'
        b'"src_ip":"1.2.3.4","dest_ip":"5.6.7.8","proto":"TCP",'
        b'"alert":{"signature_id":1000002,"signature":"LOCAL \xff\xfe"}}\n'
    )
    eve_file.write_bytes(bad_utf8)
    alerts4, _, bad4 = read_new(eve_file, 0)
    assert len(alerts4) == 1
    assert bad4 == 0
    assert "\ufffd" in alerts4[0].signature
