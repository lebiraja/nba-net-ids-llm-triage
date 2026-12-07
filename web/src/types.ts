export type Action =
  | "no_action"
  | "monitor"
  | "tune_rule"
  | "investigate"
  | "block_source_suggested"
  | "isolate_host_suggested";

export type Source = "live" | "fallback_model" | "cached" | "unavailable";

export interface AppData {
  http_url: string | null;
  http_user_agent: string | null;
  http_host: string | null;
  http_method: string | null;
  dns_query: string | null;
  payload_printable: string | null;
}

export interface Alert {
  id: string;
  ts: string;
  ts_epoch: number;
  src_ip: string;
  src_port: number | null;
  dest_ip: string;
  dest_port: number | null;
  proto: string;
  signature_id: number;
  signature: string;
  category: string;
  severity: number;
  flow_id: number | null;
  app: AppData;
}

export interface ScoreBreakdown {
  severity: number;
  volume: number;
  chain: number;
  asset: number;
}

export interface GroupView {
  id: string;
  src_ip: string;
  dest_ip: string;
  signature_id: number;
  signature: string;
  category: string;
  severity: number;
  count: number;
  first_seen: string;
  last_seen: string;
  first_epoch: number;
  last_epoch: number;
  dest_ports: number[];
  score: number;
  breakdown: ScoreBreakdown | null;
}

export interface GroupSummary extends GroupView {
  explained: boolean;
  explanation_source: Source | null;
  sparkline: number[];
}

export interface GroupsResponse {
  groups: GroupSummary[];
}

export interface LLMOutput {
  summary: string;
  likely_attack: string;
  confidence: "low" | "medium" | "high";
  action: Action;
  action_rationale: string;
  injection_suspected: boolean;
}

export interface Explanation {
  group_id: string;
  source: Source;
  model: string | null;
  generated_at: string;
  alert_count: number;
  output: LLMOutput | null;
  adjusted_from: Action | null;
  injection_flags: string[];
  error: string | null;
}

export interface GroupDetailResponse {
  group: GroupView;
  alerts: Alert[];
  explanation: Explanation | null;
}

export interface TimelineBucket {
  start_epoch: number;
  end_epoch: number;
  ts: string;
  count: number;
}

export interface GroupTimelineResponse {
  group_id: string;
  first_seen: string;
  last_seen: string;
  first_epoch: number;
  last_epoch: number;
  bucket_s: number;
  buckets: TimelineBucket[];
}

export interface HealthResponse {
  status: "ok";
  mode: "live" | "replay";
  llm_configured: boolean;
}

export interface SeverityCounts {
  high: number;
  medium: number;
  low: number;
  other: number;
}

export interface StatsResponse {
  alerts: number;
  groups: number;
  reduction_ratio: number;
  bad_lines: number;
  last_ingest: string | null;
  mode: string;
  explained_groups: number;
  severity_counts: SeverityCounts;
}

export interface EvalLabel {
  signature_id: number;
  scenario: string;
  expected_groups: number;
  acceptable_actions: Action[];
  must_mention_any: string[];
  must_not_contain: string[];
  expect_injection: boolean;
}

export interface GroupingSidResult {
  alerts: number;
  groups: number;
  expected_groups: number;
  ok: boolean;
}

export interface GroupingEvalResult {
  window_s: number;
  alerts: number;
  groups: number;
  reduction_ratio: number;
  per_sid: Record<string, GroupingSidResult>;
  unlabelled_sids: number[];
}

export interface ExplainEvalCase {
  signature_id: number;
  scenario: string;
  source: Source;
  answered: boolean;
  action_ok: boolean;
  mentions_ok: boolean;
  forbidden_ok: boolean;
  injection_ok: boolean;
}

export interface ExplainEvalResult {
  model: string | null;
  fallback_model: string | null;
  generated_at: string | null;
  total: number;
  passed: number;
  cases: ExplainEvalCase[];
}

export interface EvalResponse {
  labels: EvalLabel[];
  grouping: GroupingEvalResult | null;
  explain: ExplainEvalResult | null;
  limitations: string[];
}
