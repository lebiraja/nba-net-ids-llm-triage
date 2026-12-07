"""Deterministic alert grouping (implemented by T1)."""

from __future__ import annotations

from collections.abc import Sequence

from app.models import Alert, Group


def group_alerts(alerts: Sequence[Alert], window_s: int) -> list[Group]:
    """Group alerts by (src_ip, dest_ip, signature_id) within `window_s`."""
    raise NotImplementedError
