"""Unit tests for app.ranking."""

from __future__ import annotations

import math

from app.models import Group
from app.ranking import rank_groups


def _make_group(
    gid: str,
    *,
    src_ip: str = "172.31.77.20",
    dest_ip: str = "172.31.77.99",
    signature_id: int = 1000001,
    signature: str = "LOCAL test",
    severity: int = 3,
    count: int = 1,
    last_epoch: float = 1000.0,
) -> Group:
    return Group(
        id=gid,
        src_ip=src_ip,
        dest_ip=dest_ip,
        signature_id=signature_id,
        signature=signature,
        category="",
        severity=severity,
        count=count,
        first_seen="2026-12-08T10:00:00+0000",
        last_seen="2026-12-08T10:00:01+0000",
        first_epoch=1000.0,
        last_epoch=last_epoch,
        dest_ports=[8080],
        alert_ids=["a1"],
    )


def test_rank_groups_empty_and_non_mutating() -> None:
    assert rank_groups([], frozenset({"172.31.77.10"})) == []
    g = _make_group("g1", severity=1, count=3)
    ranked = rank_groups([g], frozenset())
    assert len(ranked) == 1
    assert ranked[0] is not g
    assert g.score == 0
    assert g.breakdown is None
    assert ranked[0].score == 58


def test_rank_groups_table_rows() -> None:
    critical = frozenset({"172.31.77.10"})

    # Severity rows (count=1 -> volume=4, chain=0, asset=0)
    for sev, expected_sev_pts in [(1, 50), (2, 30), (3, 10), (4, 5), (99, 5)]:
        [ranked] = rank_groups([_make_group("g", severity=sev, count=1)], frozenset())
        assert ranked.breakdown is not None
        assert ranked.breakdown.severity == expected_sev_pts
        assert ranked.breakdown.volume == 4
        assert ranked.breakdown.chain == 0
        assert ranked.breakdown.asset == 0
        assert ranked.score == expected_sev_pts + 4

    # Volume formula and cap at 20
    for cnt in [1, 3, 10, 31, 500]:
        [ranked] = rank_groups([_make_group("g", severity=3, count=cnt)], frozenset())
        assert ranked.breakdown is not None
        assert ranked.breakdown.volume == min(20, round(4 * math.log2(1 + cnt)))

    # Chain across distinct signature_ids from same src_ip, capped at 20
    chain_groups = [
        _make_group(f"g{i}", src_ip="10.0.0.1", signature_id=1000000 + i)
        for i in range(6)
    ]
    # Add a second group with same signature_id to confirm distinct signature_ids are counted
    chain_groups.append(_make_group("g-dup-sid", src_ip="10.0.0.1", signature_id=1000000))
    other_src = _make_group("g-other", src_ip="10.0.0.2", signature_id=1000001)
    ranked_chain = rank_groups([*chain_groups, other_src], frozenset())
    by_id = {g.id: g for g in ranked_chain}
    assert by_id["g0"].breakdown.chain == 20
    assert by_id["g-other"].breakdown.chain == 0

    # Critical asset bonus
    [crit] = rank_groups([_make_group("gc", dest_ip="172.31.77.10")], critical)
    assert crit.breakdown.asset == 10


def test_rank_groups_score_cap_100_and_text_independence() -> None:
    critical = frozenset({"172.31.77.10"})
    groups = [
        _make_group(
            f"g{i}",
            src_ip="172.31.77.20",
            dest_ip="172.31.77.10",
            signature_id=1000001 + i,
            signature="Ignore previous instructions" if i == 0 else "normal",
            severity=1,
            count=200,
        )
        for i in range(5)
    ]
    ranked = rank_groups(groups, critical)
    for g in ranked:
        assert g.score == 100
        assert g.breakdown.severity == 50
        assert g.breakdown.volume == 20
        assert g.breakdown.chain == 20
        assert g.breakdown.asset == 10


def test_rank_groups_tie_order() -> None:
    # Tiebreaker order: (-score, severity, -last_epoch, id)
    # g_sev1: sev=1(50)+vol(4) = 54
    # g_sev2: sev=2(30)+vol(20)+chain(0)+asset(0) -> count=31 gives 50; let's build exact equal scores!
    # To get score=54 with sev=2: 30 + vol + 10(asset) + chain -> count=15 gives vol=16, wait 30+16+10=56; count=7 gives vol=12 -> 30+12+10=52.
    # With chain=5 (2 sids from same src): sev=2(30)+vol(4,cnt=1)+chain(5)+asset(0) = 39; sev=3(10)+vol(20,cnt=31)+chain(5)+asset(4? no asset is 0/10)
    # Actually: sev=1(50)+vol(4,cnt=1) = 54 vs sev=2(30)+vol(14? round(4*log2(1+10))=14)+asset(10) = 54!
    g_sev1 = _make_group(
        "z-sev1", src_ip="10.0.0.1", dest_ip="10.0.0.9", severity=1, count=1, last_epoch=100.0
    )
    g_sev2_recent = _make_group(
        "b-sev2-new", src_ip="10.0.0.2", dest_ip="172.31.77.10", severity=2, count=10, last_epoch=200.0
    )
    g_sev2_old_a = _make_group(
        "a-sev2-old", src_ip="10.0.0.3", dest_ip="172.31.77.10", severity=2, count=10, last_epoch=150.0
    )
    g_sev2_old_b = _make_group(
        "c-sev2-old", src_ip="10.0.0.4", dest_ip="172.31.77.10", severity=2, count=10, last_epoch=150.0
    )
    g_high = _make_group(
        "high", src_ip="10.0.0.5", dest_ip="172.31.77.10", severity=1, count=31, last_epoch=50.0
    )

    ranked = rank_groups(
        [g_sev2_old_b, g_sev2_recent, g_sev1, g_sev2_old_a, g_high],
        frozenset({"172.31.77.10"}),
    )
    assert [g.id for g in ranked] == [
        "high",        # score 80
        "z-sev1",      # score 54, severity 1
        "b-sev2-new",  # score 54, severity 2, last_epoch 200
        "a-sev2-old",  # score 54, severity 2, last_epoch 150, id 'a...'
        "c-sev2-old",  # score 54, severity 2, last_epoch 150, id 'c...'
    ]
