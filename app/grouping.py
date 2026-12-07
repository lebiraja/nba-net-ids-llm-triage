"""Deterministic alert grouping (implemented by T1)."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

from app.models import Alert, Group


def _build_group(members: list[Alert]) -> Group:
    first = members[0]
    last = members[-1]
    gid_input = f"{first.src_ip}|{first.dest_ip}|{first.signature_id}|{first.id}"
    group_id = hashlib.sha1(gid_input.encode("utf-8")).hexdigest()[:12]
    dest_ports = sorted({a.dest_port for a in members if a.dest_port is not None})[:20]
    return Group(
        id=group_id,
        src_ip=first.src_ip,
        dest_ip=first.dest_ip,
        signature_id=first.signature_id,
        signature=first.signature,
        category=first.category,
        severity=min(a.severity for a in members),
        count=len(members),
        first_seen=first.ts,
        last_seen=last.ts,
        first_epoch=first.ts_epoch,
        last_epoch=last.ts_epoch,
        dest_ports=dest_ports,
        alert_ids=[a.id for a in members],
    )


def group_alerts(alerts: Sequence[Alert], window_s: int) -> list[Group]:
    """Group alerts by (src_ip, dest_ip, signature_id) within `window_s`."""
    if not alerts:
        return []

    unique_by_id: dict[str, Alert] = {}
    for alert in alerts:
        if alert.id not in unique_by_id:
            unique_by_id[alert.id] = alert

    ordered = sorted(unique_by_id.values(), key=lambda a: (a.ts_epoch, a.id))

    open_groups: dict[tuple[str, str, int], list[Alert]] = {}
    buckets: list[list[Alert]] = []

    for alert in ordered:
        key = (alert.src_ip, alert.dest_ip, alert.signature_id)
        current = open_groups.get(key)
        if current is not None and alert.ts_epoch - current[-1].ts_epoch <= window_s:
            current.append(alert)
        else:
            if current is not None:
                buckets.append(current)
            open_groups[key] = [alert]

    buckets.extend(open_groups.values())
    groups = [_build_group(members) for members in buckets]
    groups.sort(key=lambda g: (g.first_epoch, g.id))
    return groups
