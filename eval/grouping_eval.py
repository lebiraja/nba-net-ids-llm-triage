"""Grouping evaluation script and CLI (implemented by T1)."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

from app.config import Settings
from app.grouping import group_alerts
from app.ingest import read_new
from app.models import GroupingEvalResult


def evaluate(eve_path: Path, labels_path: Path, window_s: int) -> dict[str, Any]:
    """Evaluate deterministic grouping against expected group counts per signature."""
    raw_alerts, _, _ = read_new(eve_path, 0)
    unique_alerts = list({a.id: a for a in raw_alerts}.values())
    groups = group_alerts(unique_alerts, window_s)

    alerts_by_sid = Counter(a.signature_id for a in unique_alerts)
    groups_by_sid = Counter(g.signature_id for g in groups)

    labels_doc = json.loads(labels_path.read_text(encoding="utf-8"))
    labels = labels_doc.get("labels", [])

    per_sid: dict[str, dict[str, Any]] = {}
    labelled_sids: set[int] = set()
    for entry in labels:
        sid = int(entry["signature_id"])
        expected_groups = int(entry["expected_groups"])
        labelled_sids.add(sid)
        sid_alerts = int(alerts_by_sid.get(sid, 0))
        sid_groups = int(groups_by_sid.get(sid, 0))
        per_sid[str(sid)] = {
            "alerts": sid_alerts,
            "groups": sid_groups,
            "expected_groups": expected_groups,
            "ok": sid_groups == expected_groups,
        }

    all_sids = set(alerts_by_sid.keys()) | set(groups_by_sid.keys())
    unlabelled_sids = sorted(all_sids - labelled_sids)

    alert_count = len(unique_alerts)
    group_count = len(groups)
    reduction_ratio = round(alert_count / group_count, 2) if group_count > 0 else 0.0

    validated = GroupingEvalResult(
        window_s=window_s,
        alerts=alert_count,
        groups=group_count,
        reduction_ratio=reduction_ratio,
        per_sid=per_sid,
        unlabelled_sids=unlabelled_sids,
    )
    return validated.model_dump()


def _default_eve_path() -> Path:
    repo_root = Path(__file__).resolve().parent.parent
    candidate = repo_root / "tests" / "fixtures" / "eve_demo.jsonl"
    if candidate.exists():
        return candidate
    return repo_root / "fixtures" / "eve_demo.jsonl"


def _default_eval_dir() -> Path:
    settings = Settings.from_env()
    if settings.eval_dir.exists():
        return settings.eval_dir
    return Path(__file__).resolve().parent


def _format_table(result: dict[str, Any]) -> str:
    lines = [
        (
            f"Grouping Eval (window={result['window_s']}s): "
            f"{result['alerts']} alerts -> {result['groups']} groups "
            f"(reduction {result['reduction_ratio']}x)"
        ),
        "",
        f"{'SID':<10} {'Alerts':>8} {'Groups':>8} {'Expected':>8} {'OK':>6}",
        "-" * 44,
    ]
    for sid, row in result["per_sid"].items():
        status = "PASS" if row["ok"] else "FAIL"
        lines.append(
            f"{sid:<10} {row['alerts']:>8} {row['groups']:>8} {row['expected_groups']:>8} {status:>6}"
        )
    if result["unlabelled_sids"]:
        lines.append(f"\nUnlabelled SIDs: {result['unlabelled_sids']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    settings = Settings.from_env()
    eval_dir = _default_eval_dir()

    parser = argparse.ArgumentParser(description="Evaluate deterministic alert grouping.")
    parser.add_argument(
        "--window",
        type=int,
        default=settings.group_window_s,
        help="Grouping window in seconds",
    )
    parser.add_argument(
        "--eve",
        type=Path,
        default=_default_eve_path(),
        help="Path to EVE JSONL fixture",
    )
    parser.add_argument(
        "--labels",
        type=Path,
        default=eval_dir / "labels.json",
        help="Path to labels.json",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=eval_dir / "results_grouping.json",
        help="Output path for results_grouping.json",
    )
    args = parser.parse_args(argv)

    result = evaluate(args.eve, args.labels, args.window)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(_format_table(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
