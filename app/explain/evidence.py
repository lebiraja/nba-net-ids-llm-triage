"""Bounded, allowlisted evidence builder for LLM explanation."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from app.explain.sanitize import clean
from app.models import Alert, Group

MAX_EVIDENCE_CHARS = 4000
MAX_SAMPLES_PER_FIELD = 5
MAX_VALUE_CHARS = 200

SAMPLE_FIELDS: tuple[str, ...] = (
    "http_method",
    "http_url",
    "http_user_agent",
    "http_host",
    "dns_query",
    "payload_printable",
)

# Trim verbose/lowest-signal sample fields first when enforcing the 4000-char JSON budget.
_TRIM_ORDER: tuple[str, ...] = (
    "payload_printable",
    "http_user_agent",
    "http_url",
    "http_host",
    "dns_query",
    "http_method",
)


def _json_len(evidence: dict[str, Any]) -> int:
    return len(json.dumps(evidence))


def _collect_samples(alerts: Sequence[Alert]) -> dict[str, list[str]]:
    samples: dict[str, list[str]] = {field: [] for field in SAMPLE_FIELDS}
    seen: dict[str, set[str]] = {field: set() for field in SAMPLE_FIELDS}

    for alert in alerts:
        for field in SAMPLE_FIELDS:
            if len(samples[field]) >= MAX_SAMPLES_PER_FIELD:
                continue
            raw = getattr(alert.app, field, None)
            if not isinstance(raw, str):
                continue
            cleaned = clean(raw, limit=MAX_VALUE_CHARS)
            if not cleaned or cleaned in seen[field]:
                continue
            seen[field].add(cleaned)
            samples[field].append(cleaned)

    return samples


def build_evidence(group: Group, alerts: Sequence[Alert]) -> dict[str, Any]:
    """Build a sanitized, allowlisted evidence dictionary capped at 4000 JSON chars."""
    proto = clean(alerts[0].proto, limit=32) if alerts else ""
    evidence: dict[str, Any] = {
        "signature_id": int(group.signature_id),
        "signature": clean(group.signature, limit=MAX_VALUE_CHARS),
        "category": clean(group.category, limit=MAX_VALUE_CHARS),
        "severity": int(group.severity),
        "count": int(group.count),
        "first_seen": clean(group.first_seen, limit=64),
        "last_seen": clean(group.last_seen, limit=64),
        "src_ip": clean(group.src_ip, limit=64),
        "dest_ip": clean(group.dest_ip, limit=64),
        "proto": proto,
        "dest_ports": [int(p) for p in group.dest_ports[:20]],
        "samples": _collect_samples(alerts),
    }

    for field in _TRIM_ORDER:
        while _json_len(evidence) > MAX_EVIDENCE_CHARS and evidence["samples"][field]:
            evidence["samples"][field].pop()

    # Safety fallback if metadata alone ever exceeded the budget.
    if _json_len(evidence) > MAX_EVIDENCE_CHARS:
        evidence["dest_ports"] = []
    for key in ("category", "signature"):
        while _json_len(evidence) > MAX_EVIDENCE_CHARS and evidence[key]:
            evidence[key] = evidence[key][:-10]

    return evidence
