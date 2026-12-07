"""LLM explanation layer (implemented by T2)."""

from __future__ import annotations

from collections.abc import Sequence

import httpx

from app.config import Settings
from app.models import Alert, Explanation, Group


def explain_group(
    group: Group,
    alerts: Sequence[Alert],
    settings: Settings,
    *,
    transport: httpx.BaseTransport | None = None,
) -> Explanation:
    """Explain an alert group via LLM with fallback and cache."""
    raise NotImplementedError
