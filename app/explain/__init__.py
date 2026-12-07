"""LLM explanation layer with sanitization, fallback chain, cache, and policy floor."""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from datetime import datetime, timezone

import httpx

from app.config import Settings
from app.explain.cache import cache_key
from app.explain.cache import load as load_cache
from app.explain.cache import store as store_cache
from app.explain.client import LLMError, complete
from app.explain.evidence import build_evidence
from app.explain.prompt import build_messages, generate_nonce
from app.explain.sanitize import detect_injection
from app.explain.validate import apply_floor, parse_output
from app.models import Alert, Explanation, Group, Source

logger = logging.getLogger(__name__)


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _has_configured_key(settings: Settings) -> bool:
    key = settings.brain_api_key.strip()
    return bool(key) and key != "replace-me"


def explain_group(
    group: Group,
    alerts: Sequence[Alert],
    settings: Settings,
    *,
    transport: httpx.BaseTransport | None = None,
) -> Explanation:
    """Explain an alert group via LLM with fallback chain, cache, and policy floor."""
    now_iso = _utc_now_iso()
    injection_flags = detect_injection(alerts)
    injection = bool(injection_flags)
    evidence = build_evidence(group, alerts)
    key = cache_key(evidence)

    last_error: str | None = None
    if _has_configured_key(settings) and not settings.llm_force_cache:
        nonce = generate_nonce()
        messages = build_messages(evidence, nonce)
        attempts: list[tuple[str, Source]] = []
        if settings.brain_model:
            attempts.append((settings.brain_model, "live"))
            attempts.append((settings.brain_model, "live"))
        if settings.brain_fallback_model:
            attempts.append((settings.brain_fallback_model, "fallback_model"))

        for model, source in attempts:
            try:
                raw_text = complete(
                    messages,
                    model=model,
                    settings=settings,
                    transport=transport,
                )
                parsed = parse_output(raw_text, evidence)
                if settings.cache_record:
                    try:
                        store_cache(
                            settings.cache_path,
                            key,
                            {
                                "model": model,
                                "generated_at": now_iso,
                                "output": parsed.model_dump(),
                            },
                        )
                    except Exception as exc:
                        logger.warning("Failed to record explanation cache: %s", type(exc).__name__)
                final_output, adjusted_from = apply_floor(
                    parsed, group.severity, injection
                )
                return Explanation(
                    group_id=group.id,
                    source=source,
                    model=model,
                    generated_at=now_iso,
                    alert_count=group.count,
                    output=final_output,
                    adjusted_from=adjusted_from,
                    injection_flags=injection_flags,
                    error=None,
                )
            except (LLMError, ValueError) as exc:
                last_error = str(exc)[:120]
            except Exception as exc:
                last_error = f"unexpected:{type(exc).__name__}"

    cached_entry: dict | None = None
    try:
        cached_entry = load_cache(settings.cache_path, key)
    except Exception as exc:
        logger.warning("Failed to load explanation cache: %s", type(exc).__name__)
        last_error = last_error or f"cache_read_error:{type(exc).__name__}"

    if cached_entry is not None:
        try:
            cached_out = cached_entry.get("output")
            if not isinstance(cached_out, dict):
                raise ValueError("invalid_cache_entry")
            parsed = parse_output(json.dumps(cached_out), evidence)
            final_output, adjusted_from = apply_floor(
                parsed, group.severity, injection
            )
            cached_model = (
                cached_entry.get("model")
                if isinstance(cached_entry.get("model"), str)
                else None
            )
            cached_ts = (
                cached_entry.get("generated_at")
                if isinstance(cached_entry.get("generated_at"), str)
                and cached_entry.get("generated_at")
                else now_iso
            )
            return Explanation(
                group_id=group.id,
                source="cached",
                model=cached_model,
                generated_at=cached_ts,
                alert_count=group.count,
                output=final_output,
                adjusted_from=adjusted_from,
                injection_flags=injection_flags,
                error=last_error,
            )
        except ValueError as exc:
            last_error = last_error or str(exc)[:120]
        except Exception as exc:
            last_error = last_error or f"cache_error:{type(exc).__name__}"

    if last_error is None:
        if settings.llm_force_cache:
            last_error = "cache_miss"
        elif not _has_configured_key(settings):
            last_error = "no_api_key"
        else:
            last_error = "unavailable"

    return Explanation(
        group_id=group.id,
        source="unavailable",
        model=None,
        generated_at=now_iso,
        alert_count=group.count,
        output=None,
        adjusted_from=None,
        injection_flags=injection_flags,
        error=last_error,
    )
