"""Tests for output validation, policy floor, and explanation cache."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from app.explain import cache
from app.explain.validate import apply_floor, parse_output
from app.models import LLMOutput


def _base_evidence() -> dict:
    return {
        "signature_id": 1000002,
        "signature": "LOCAL path traversal attempt",
        "category": "Web Application Attack",
        "severity": 1,
        "count": 3,
        "first_seen": "2026-12-08T10:00:00+0000",
        "last_seen": "2026-12-08T10:00:02+0000",
        "src_ip": "172.31.77.20",
        "dest_ip": "172.31.77.10",
        "proto": "TCP",
        "dest_ports": [8080],
        "samples": {
            "http_method": ["GET"],
            "http_url": ["/../../etc/passwd"],
            "http_user_agent": ["curl/8.0"],
            "http_host": ["172.31.77.10"],
            "dns_query": [],
            "payload_printable": [],
        },
    }


def _valid_payload(**overrides) -> dict:
    data = {
        "summary": "Host 172.31.77.20 sent path traversal requests to 172.31.77.10 at 10:00:00.",
        "likely_attack": "Path traversal attempt",
        "confidence": "high",
        "action": "investigate",
        "action_rationale": "Check web server access logs on 172.31.77.10.",
        "injection_suspected": False,
    }
    data.update(overrides)
    return data


def test_parse_output_accepts_valid_and_evidence_ips() -> None:
    out = parse_output(json.dumps(_valid_payload()), _base_evidence())
    assert out.action == "investigate"
    assert out.confidence == "high"

    # Normalized IPv6 matching evidence src_ip/dest_ip is allowed.
    ev_v6 = _base_evidence()
    ev_v6["src_ip"] = "2001:0db8::1"
    ev_v6["dest_ip"] = "fe80::10"
    payload_v6 = _valid_payload(
        summary="Source 2001:db8::1 probed fe80::10.",
        action_rationale="Inspect logs on fe80::10.",
    )
    out_v6 = parse_output(json.dumps(payload_v6), ev_v6)
    assert "2001:db8::1" in out_v6.summary


@pytest.mark.parametrize(
    "raw_text",
    [
        "not json at all",
        "[]",
        "```json\n" + json.dumps(_valid_payload()) + "\n```",
    ],
)
def test_parse_output_rejects_bad_json_and_fences(raw_text: str) -> None:
    with pytest.raises(ValueError):
        parse_output(raw_text, _base_evidence())


@pytest.mark.parametrize(
    "overrides",
    [
        {"extra_key": "nope"},
        {"action": "drop_packet"},
        {"confidence": "certain"},
        {"summary": ""},
        {"summary": "a" * 601},
        {"summary": "See http://example.com/help for details."},
        {"action_rationale": "Visit HTTPS://evil.test/fix"},
        {"summary": "Use ```curl``` to test."},
        {"summary": "Also saw traffic from 10.0.0.99."},
        {"action_rationale": "Pivot from 2001:db8::2 detected."},
        {"summary": "Localhost ::1 appeared unexpectedly."},
    ],
)
def test_parse_output_rejects_schema_urls_fences_and_foreign_ips(overrides: dict) -> None:
    payload = _valid_payload(**overrides)
    with pytest.raises(ValueError):
        parse_output(json.dumps(payload), _base_evidence())


def test_parse_output_rejects_missing_required_key() -> None:
    payload = _valid_payload()
    del payload["action"]
    with pytest.raises(ValueError):
        parse_output(json.dumps(payload), _base_evidence())


@pytest.mark.parametrize("low_action", ["no_action", "monitor", "tune_rule"])
def test_apply_floor_raises_low_actions_on_sev1_or_injection(low_action: str) -> None:
    out = LLMOutput(**_valid_payload(action=low_action))

    floored_sev1, orig1 = apply_floor(out, severity=1, injection=False)
    assert floored_sev1.action == "investigate"
    assert orig1 == low_action

    floored_inj, orig2 = apply_floor(out, severity=3, injection=True)
    assert floored_inj.action == "investigate"
    assert orig2 == low_action


def test_apply_floor_leaves_high_actions_and_non_triggering_cases_unchanged() -> None:
    high_out = LLMOutput(**_valid_payload(action="block_source_suggested"))
    res, orig = apply_floor(high_out, severity=1, injection=True)
    assert res.action == "block_source_suggested"
    assert orig is None

    low_out = LLMOutput(**_valid_payload(action="no_action"))
    res2, orig2 = apply_floor(low_out, severity=3, injection=False)
    assert res2.action == "no_action"
    assert orig2 is None


def test_cache_key_stability_and_store_load(tmp_path: Path) -> None:
    ev1 = _base_evidence()
    ev1["samples"]["http_url"] = ["/b", "/a", "/a"]
    ev2 = copy.deepcopy(ev1)
    ev2["first_seen"] = "2026-12-09T12:00:00+0000"
    ev2["last_seen"] = "2026-12-09T12:01:00+0000"
    ev2["count"] = 99
    ev2["dest_ports"] = [8080, 8443]
    ev2["samples"]["http_url"] = ["/a", "/b"]

    assert cache.cache_key(ev1) == cache.cache_key(ev2)

    ev3 = copy.deepcopy(ev1)
    ev3["samples"]["http_url"] = ["/c"]
    assert cache.cache_key(ev1) != cache.cache_key(ev3)

    cache_file = tmp_path / "demo_cache.json"
    assert cache.load(cache_file, "missing") is None

    cache_file.write_text("{broken json", encoding="utf-8")
    assert cache.load(cache_file, "missing") is None

    entry = {
        "model": "gemini-3.5-flash-lite",
        "generated_at": "2026-12-08T10:01:00Z",
        "output": _valid_payload(),
    }
    cache.store(cache_file, "k1", entry)
    assert cache.load(cache_file, "k1") == entry

    cache.store(cache_file, "k2", {"model": "m2", "generated_at": "t2", "output": _valid_payload()})
    assert cache.load(cache_file, "k1") == entry
    assert cache.load(cache_file, "k2") is not None
