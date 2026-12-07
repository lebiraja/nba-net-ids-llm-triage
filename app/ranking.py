"""Deterministic incident ranking (implemented by T1)."""

from __future__ import annotations

from collections.abc import Sequence

from app.models import Group


def rank_groups(
    groups: Sequence[Group], critical_assets: frozenset[str]
) -> list[Group]:
    """Score and rank groups without inspecting alert text or LLM output."""
    raise NotImplementedError
