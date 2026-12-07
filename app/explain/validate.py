"""Output validation and deterministic policy floor for LLM answers."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from pydantic import ValidationError

from app.models import Action, LLMOutput

_URL_RE = re.compile(r"https?://", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.\d)(?![\d])")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Za-z:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}"
    r"(?:\.\d{1,3}){0,3}(?![0-9A-Za-z:])"
)

_BELOW_INVESTIGATE: frozenset[Action] = frozenset({"no_action", "monitor", "tune_rule"})


def _parse_allowed_ips(evidence: dict[str, Any]) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    allowed: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for key in ("src_ip", "dest_ip"):
        raw = evidence.get(key)
        if not isinstance(raw, str) or not raw.strip():
            continue
        try:
            allowed.add(ipaddress.ip_address(raw.strip()))
        except ValueError:
            continue
    return allowed


def _check_ips(text: str, allowed_ips: set[ipaddress.IPv4Address | ipaddress.IPv6Address]) -> None:
    for match in _IPV4_RE.finditer(text):
        candidate = match.group(0)
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if addr not in allowed_ips:
            raise ValueError("unexpected_ipv4")

    for match in _IPV6_RE.finditer(text):
        candidate = match.group(0)
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if addr not in allowed_ips:
            raise ValueError("unexpected_ipv6")


def parse_output(text: str, evidence: dict[str, Any]) -> LLMOutput:
    """Validate raw LLM JSON output against schema and safety constraints."""
    if not isinstance(text, str):
        raise ValueError("invalid_output_type")
    if "```" in text:
        raise ValueError("backtick_fence_disallowed")

    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError("invalid_json") from exc

    if not isinstance(data, dict):
        raise ValueError("json_not_object")

    try:
        output = LLMOutput.model_validate(data)
    except ValidationError as exc:
        raise ValueError("schema_validation_failed") from exc

    allowed_ips = _parse_allowed_ips(evidence)
    for field_text in (output.summary, output.likely_attack, output.action_rationale):
        if "```" in field_text:
            raise ValueError("backtick_fence_disallowed")
        if _URL_RE.search(field_text):
            raise ValueError("url_disallowed")
        _check_ips(field_text, allowed_ips)

    return output


def apply_floor(
    out: LLMOutput,
    severity: int,
    injection: bool,
) -> tuple[LLMOutput, Action | None]:
    """Raise actions below 'investigate' to 'investigate' on severity 1 or injection."""
    if (severity == 1 or injection) and out.action in _BELOW_INVESTIGATE:
        original = out.action
        adjusted = out.model_copy(update={"action": "investigate"})
        return adjusted, original
    return out, None
