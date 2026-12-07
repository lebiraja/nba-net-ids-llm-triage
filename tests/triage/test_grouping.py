"""Unit tests for app.grouping."""

from __future__ import annotations

import hashlib
import random

from app.grouping import group_alerts


def test_group_alerts_empty() -> None:
    assert group_alerts([], 120) == []


def test_demo_alerts_shuffle_invariance_and_six_groups(demo_alerts) -> None:
    baseline = group_alerts(demo_alerts, 120)
    assert len(baseline) == 6
    assert sum(g.count for g in baseline) == 145
    assert {g.signature_id for g in baseline} == {
        1000001,
        1000002,
        1000003,
        1000004,
        1000005,
        1000006,
    }

    rng = random.Random(42)
    for _ in range(5):
        shuffled = list(demo_alerts)
        rng.shuffle(shuffled)
        result = group_alerts(shuffled, 120)
        assert result == baseline


def test_window_boundary_exact_and_over(make_alert) -> None:
    a1 = make_alert(ts="2026-12-08T10:00:00+0000", ts_epoch=1000.0)
    a2 = make_alert(ts="2026-12-08T10:02:00+0000", ts_epoch=1120.0)
    # Exactly window_s apart -> same group
    same = group_alerts([a2, a1], 120)
    assert len(same) == 1
    assert same[0].count == 2
    assert same[0].alert_ids == [a1.id, a2.id]
    expected_id = hashlib.sha1(
        f"{a1.src_ip}|{a1.dest_ip}|{a1.signature_id}|{a1.id}".encode("utf-8")
    ).hexdigest()[:12]
    assert same[0].id == expected_id

    # Just over window_s -> split into two groups
    a3 = make_alert(ts="2026-12-08T10:02:00.001000+0000", ts_epoch=1120.001)
    split = group_alerts([a3, a1], 120)
    assert len(split) == 2
    assert [g.first_epoch for g in split] == [1000.0, 1120.001]

    # Rolling window: t=1000, t=1100, t=1200 with window_s=120 stay in one group
    b1 = make_alert(ts_epoch=1000.0)
    b2 = make_alert(ts_epoch=1100.0)
    b3 = make_alert(ts_epoch=1200.0)
    chained = group_alerts([b3, b1, b2], 120)
    assert len(chained) == 1
    assert chained[0].count == 3


def test_duplicates_dropped_and_ports_capped(make_alert) -> None:
    a1 = make_alert(ts_epoch=1000.0, dest_port=8000, severity=3)
    a2 = make_alert(ts_epoch=1001.0, dest_port=8001, severity=1)
    groups = group_alerts([a1, a1, a2, a1], 120)
    assert len(groups) == 1
    assert groups[0].count == 2
    assert groups[0].severity == 1
    assert groups[0].dest_ports == [8000, 8001]

    many_ports = [
        make_alert(ts_epoch=1000.0 + i, dest_port=2000 + (30 - i))
        for i in range(25)
    ]
    capped = group_alerts(many_ports, 120)
    assert len(capped) == 1
    assert len(capped[0].dest_ports) == 20
    assert capped[0].dest_ports == list(range(2006, 2026))
