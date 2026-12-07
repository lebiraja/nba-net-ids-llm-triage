"""Deterministic incident ranking (implemented by T1)."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Sequence

from app.models import Group, ScoreBreakdown

_SEVERITY_POINTS: dict[int, int] = {
    1: 50,
    2: 30,
    3: 10,
}


def rank_groups(
    groups: Sequence[Group], critical_assets: frozenset[str]
) -> list[Group]:
    """Score and rank groups without inspecting alert text or LLM output."""
    if not groups:
        return []

    sids_by_src: dict[str, set[int]] = defaultdict(set)
    for group in groups:
        sids_by_src[group.src_ip].add(group.signature_id)

    scored: list[Group] = []
    for group in groups:
        sev_pts = _SEVERITY_POINTS.get(group.severity, 5)
        vol_pts = min(20, round(4 * math.log2(1 + max(0, group.count))))
        distinct_sids = len(sids_by_src[group.src_ip])
        chain_pts = min(20, 5 * max(0, distinct_sids - 1))
        asset_pts = 10 if group.dest_ip in critical_assets else 0

        breakdown = ScoreBreakdown(
            severity=sev_pts,
            volume=vol_pts,
            chain=chain_pts,
            asset=asset_pts,
        )
        total = min(100, sev_pts + vol_pts + chain_pts + asset_pts)
        scored.append(
            group.model_copy(
                update={
                    "score": total,
                    "breakdown": breakdown,
                    "dest_ports": list(group.dest_ports),
                    "alert_ids": list(group.alert_ids),
                }
            )
        )

    scored.sort(key=lambda g: (-g.score, g.severity, -g.last_epoch, g.id))
    return scored
