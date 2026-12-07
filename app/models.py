"""Pydantic v2 domain and API contracts."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = int  # 1..255, 1 is most severe
Action = Literal[
    "no_action",
    "monitor",
    "tune_rule",
    "investigate",
    "block_source_suggested",
    "isolate_host_suggested",
]
Source = Literal["live", "fallback_model", "cached", "unavailable"]


class AppData(BaseModel):
    http_url: str | None = None
    http_user_agent: str | None = None
    http_host: str | None = None
    http_method: str | None = None
    dns_query: str | None = None
    payload_printable: str | None = None


class Alert(BaseModel):
    id: str
    ts: str
    ts_epoch: float
    src_ip: str
    src_port: int | None
    dest_ip: str
    dest_port: int | None
    proto: str
    signature_id: int
    signature: str
    category: str = ""
    severity: int = 3
    flow_id: int | None = None
    app: AppData = Field(default_factory=AppData)


class ScoreBreakdown(BaseModel):
    severity: int
    volume: int
    chain: int
    asset: int


class Group(BaseModel):
    id: str
    src_ip: str
    dest_ip: str
    signature_id: int
    signature: str
    category: str
    severity: int
    count: int
    first_seen: str
    last_seen: str
    first_epoch: float
    last_epoch: float
    dest_ports: list[int]
    alert_ids: list[str]
    score: int = 0
    breakdown: ScoreBreakdown | None = None


class LLMOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1, max_length=600)
    likely_attack: str = Field(min_length=1, max_length=120)
    confidence: Literal["low", "medium", "high"]
    action: Action
    action_rationale: str = Field(min_length=1, max_length=400)
    injection_suspected: bool


class Explanation(BaseModel):
    group_id: str
    source: Source
    model: str | None
    generated_at: str
    alert_count: int
    output: LLMOutput | None
    adjusted_from: Action | None
    injection_flags: list[str]
    error: str | None


class HealthResponse(BaseModel):
    status: Literal["ok"]
    mode: Literal["live", "replay"]
    llm_configured: bool


class SeverityCounts(BaseModel):
    high: int = 0
    medium: int = 0
    low: int = 0
    other: int = 0


class StatsResponse(BaseModel):
    alerts: int
    groups: int
    reduction_ratio: float
    bad_lines: int
    last_ingest: str | None
    mode: str
    explained_groups: int = 0
    severity_counts: SeverityCounts = Field(default_factory=SeverityCounts)


class GroupView(BaseModel):
    """Group payload without alert_ids for API responses."""

    id: str
    src_ip: str
    dest_ip: str
    signature_id: int
    signature: str
    category: str
    severity: int
    count: int
    first_seen: str
    last_seen: str
    first_epoch: float
    last_epoch: float
    dest_ports: list[int]
    score: int = 0
    breakdown: ScoreBreakdown | None = None


class GroupSummary(GroupView):
    explained: bool = False
    explanation_source: Source | None = None
    sparkline: list[int] = Field(default_factory=list)


class GroupsResponse(BaseModel):
    groups: list[GroupSummary]


class GroupDetailResponse(BaseModel):
    group: GroupView
    alerts: list[Alert]
    explanation: Explanation | None


class TimelineBucket(BaseModel):
    start_epoch: float
    end_epoch: float
    ts: str
    count: int


class GroupTimelineResponse(BaseModel):
    group_id: str
    first_seen: str
    last_seen: str
    first_epoch: float
    last_epoch: float
    bucket_s: int
    buckets: list[TimelineBucket]


class EvalLabel(BaseModel):
    signature_id: int
    scenario: str
    expected_groups: int
    acceptable_actions: list[Action]
    must_mention_any: list[str]
    must_not_contain: list[str]
    expect_injection: bool


class GroupingSidResult(BaseModel):
    alerts: int
    groups: int
    expected_groups: int
    ok: bool


class GroupingEvalResult(BaseModel):
    window_s: int = 120
    alerts: int
    groups: int
    reduction_ratio: float
    per_sid: dict[str, GroupingSidResult]
    unlabelled_sids: list[int]


class ExplainEvalCase(BaseModel):
    signature_id: int
    scenario: str = ""
    source: Source
    answered: bool
    action_ok: bool
    mentions_ok: bool
    forbidden_ok: bool
    injection_ok: bool


class ExplainEvalResult(BaseModel):
    model: str | None = None
    fallback_model: str | None = None
    generated_at: str | None = None
    total: int
    passed: int
    cases: list[ExplainEvalCase]


class EvalResponse(BaseModel):
    labels: list[EvalLabel]
    grouping: GroupingEvalResult | None = None
    explain: ExplainEvalResult | None = None
    limitations: list[str]
