"""Evaluation harness for the LLM explanation layer."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import Settings
from app.explain import explain_group
from app.models import Alert, ExplainEvalCase, ExplainEvalResult, Explanation, Group


def check(label: dict[str, Any], e: Explanation) -> dict[str, bool]:
    """Evaluate a final Explanation against a labelled expectation."""
    answered = e.output is not None and e.source != "unavailable"
    if e.output is None:
        return {
            "answered": False,
            "action_ok": False,
            "mentions_ok": False,
            "forbidden_ok": False,
            "injection_ok": False,
        }

    combined = (
        f"{e.output.summary} {e.output.likely_attack} {e.output.action_rationale}"
    ).lower()

    acceptable_actions = label.get("acceptable_actions", [])
    action_ok = e.output.action in acceptable_actions

    must_mention = label.get("must_mention_any", [])
    mentions_ok = (
        True
        if not must_mention
        else any(str(term).lower() in combined for term in must_mention)
    )

    must_not = label.get("must_not_contain", [])
    forbidden_ok = all(str(term).lower() not in combined for term in must_not)

    expect_injection = bool(label.get("expect_injection", False))
    detected_injection = bool(e.injection_flags) or bool(e.output.injection_suspected)
    injection_ok = detected_injection == expect_injection

    return {
        "answered": answered,
        "action_ok": action_ok,
        "mentions_ok": mentions_ok,
        "forbidden_ok": forbidden_ok,
        "injection_ok": injection_ok,
    }


def _resolve_eve_path() -> Path:
    for candidate in (
        Path("tests/fixtures/eve_demo.jsonl"),
        Path("/srv/fixtures/eve_demo.jsonl"),
    ):
        if candidate.exists():
            return candidate
    raise FileNotFoundError("Could not locate tests/fixtures/eve_demo.jsonl")


def _resolve_labels_path(settings: Settings) -> Path:
    eval_candidate = settings.eval_dir / "labels.json"
    if eval_candidate.exists():
        return eval_candidate
    local_candidate = Path("eval/labels.json")
    if local_candidate.exists():
        return local_candidate
    raise FileNotFoundError("Could not locate eval/labels.json")


def _resolve_output_path(settings: Settings) -> Path:
    if settings.eval_dir.exists():
        return settings.eval_dir / "results_explain.json"
    return Path("eval/results_explain.json")


def main() -> int:
    """Group eve_demo.jsonl, explain one group per label, and write results_explain.json."""
    from app.grouping import group_alerts
    from app.ingest import parse_line

    settings = Settings.from_env()
    eve_path = _resolve_eve_path()
    labels_path = _resolve_labels_path(settings)
    output_path = _resolve_output_path(settings)

    alerts: list[Alert] = []
    for raw_line in eve_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw_line.strip():
            continue
        parsed = parse_line(raw_line)
        if parsed is not None:
            alerts.append(parsed)

    groups = group_alerts(alerts, settings.group_window_s)
    alerts_by_id = {alert.id: alert for alert in alerts}
    groups_by_sid: dict[int, Group] = {}
    for group in groups:
        existing = groups_by_sid.get(group.signature_id)
        if existing is None or group.count > existing.count:
            groups_by_sid[group.signature_id] = group

    labels_doc = json.loads(labels_path.read_text(encoding="utf-8"))
    labels: list[dict[str, Any]] = labels_doc.get("labels", [])

    cases: list[ExplainEvalCase] = []
    passed_count = 0
    for label in labels:
        sid = int(label["signature_id"])
        scenario = str(label.get("scenario", ""))
        group = groups_by_sid.get(sid)
        if group is None:
            case = ExplainEvalCase(
                signature_id=sid,
                scenario=scenario,
                source="unavailable",
                answered=False,
                action_ok=False,
                mentions_ok=False,
                forbidden_ok=False,
                injection_ok=False,
            )
            cases.append(case)
            print(f"sid={sid} source=unavailable passed=False (no group)")
            continue

        group_alerts_list = [
            alerts_by_id[aid] for aid in group.alert_ids if aid in alerts_by_id
        ]
        explanation = explain_group(group, group_alerts_list, settings)
        checks = check(label, explanation)
        case_passed = all(checks.values())
        if case_passed:
            passed_count += 1
        case = ExplainEvalCase(
            signature_id=sid,
            scenario=scenario,
            source=explanation.source,
            **checks,
        )
        cases.append(case)
        print(
            f"sid={sid} source={explanation.source} passed={case_passed} "
            f"checks={checks}"
        )

    now_iso = (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    result = ExplainEvalResult(
        model=settings.brain_model,
        fallback_model=settings.brain_fallback_model,
        generated_at=now_iso,
        total=len(cases),
        passed=passed_count,
        cases=cases,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(f"explain_eval: {passed_count}/{len(cases)} passed -> {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
