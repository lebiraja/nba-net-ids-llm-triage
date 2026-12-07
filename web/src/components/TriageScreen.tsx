import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Clock,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import type {
  Alert,
  Explanation,
  GroupDetailResponse,
  GroupSummary,
  GroupTimelineResponse,
  GroupView,
  StatsResponse,
} from "../types";
import {
  actionBadgeClass,
  actionLabel,
  buildTriageHeadline,
  confidenceLabel,
  extractOffendingSamples,
  formatDuration,
  formatExplainError,
  formatInertText,
  formatPortsSummary,
  formatUtcDateTime,
  formatUtcTime,
  severityMeta,
  sourceMeta,
} from "../utils/format";
import { ReductionFunnel } from "./ReductionFunnel";
import { Sparkline } from "./Sparkline";
import { TimelineChart } from "./TimelineChart";

type SeverityFilter = "all" | "high" | "medium" | "low";

interface TriageScreenProps {
  stats: StatsResponse | null;
  groups: GroupSummary[];
  selectedGroupId: string | null;
  onSelectGroup: (groupId: string) => void;
  detail: GroupDetailResponse | null;
  timeline: GroupTimelineResponse | null;
  initialLoading: boolean;
  detailLoading: boolean;
  explainingGroupId: string | null;
  explainError: string | null;
  loadError: string | null;
  isOffline: boolean;
  onRetryLoad: () => void;
  onRequestExplain: (groupId: string, refresh: boolean) => void;
}

function ScoreBar({
  label,
  value,
  max,
  detailText,
}: {
  label: string;
  value: number;
  max: number;
  detailText: string;
}) {
  const pct = max > 0 ? Math.min(100, Math.max(0, Math.round((value / max) * 100))) : 0;
  return (
    <div className="space-y-1">
      <div className="flex items-baseline justify-between gap-2 text-[14px]">
        <span className="font-medium text-slate-800">{label}</span>
        <span className="font-mono tabular-nums font-semibold text-slate-900">
          {value} / {max}
        </span>
      </div>
      <svg
        className="w-full h-2 block"
        viewBox="0 0 100 8"
        preserveAspectRatio="none"
        aria-hidden="true"
      >
        <rect x="0" y="0" width="100" height="8" rx="3" fill="#F1F5F9" />
        {pct > 0 ? (
          <rect x="0" y="0" width={pct} height="8" rx="3" fill="#0F766E" />
        ) : null}
      </svg>
      <p className="text-[13px] text-slate-600">{detailText}</p>
    </div>
  );
}

function AlertSampleCard({
  alert,
  index,
  flaggedFields,
}: {
  alert: Alert;
  index: number;
  flaggedFields: Set<string>;
}) {
  const fields: Array<{ key: string; label: string; value: string | null; mono?: boolean }> = [
    { key: "app.http_method", label: "Method", value: alert.app.http_method, mono: true },
    { key: "app.http_url", label: "URL", value: alert.app.http_url, mono: true },
    { key: "app.http_host", label: "Host", value: alert.app.http_host, mono: true },
    { key: "app.http_user_agent", label: "User-Agent", value: alert.app.http_user_agent, mono: true },
    { key: "app.dns_query", label: "DNS query", value: alert.app.dns_query, mono: true },
    { key: "app.payload_printable", label: "Payload", value: alert.app.payload_printable, mono: true },
  ];

  const nonEmptyFields = fields.filter((f) => f.value !== null && f.value !== "");
  const hasFlaggedField = nonEmptyFields.some(
    (f) => flaggedFields.has(f.key) || flaggedFields.has(f.key.replace(/^app\./, "")),
  );

  return (
    <div
      className={`border rounded-md p-3 ${
        hasFlaggedField
          ? "border-amber-300 bg-amber-50/40"
          : "border-slate-200 bg-slate-50/60"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 text-[13px] text-slate-700 mb-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono tabular-nums font-medium text-slate-600">
            #{index + 1}
          </span>
          <span className="font-mono tabular-nums text-slate-800">
            {formatUtcTime(alert.ts)}
          </span>
          <span className="font-mono text-slate-900">
            {formatInertText(alert.src_ip)}
            {alert.src_port !== null ? `:${alert.src_port}` : ""} →{" "}
            {formatInertText(alert.dest_ip)}
            {alert.dest_port !== null ? `:${alert.dest_port}` : ""}
          </span>
        </div>
        <span className="font-mono text-[13px] text-slate-600">
          {formatInertText(alert.proto)}
        </span>
      </div>

      {nonEmptyFields.length > 0 ? (
        <dl className="grid grid-cols-1 gap-1.5 text-[13px]" dir="ltr">
          {nonEmptyFields.map((field) => {
            const isFlagged =
              flaggedFields.has(field.key) ||
              flaggedFields.has(field.key.replace(/^app\./, ""));
            return (
              <div
                key={field.key}
                className={`flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-3 rounded px-2 py-1 ${
                  isFlagged ? "bg-amber-100/70 border border-amber-300" : "bg-white border border-slate-200/80"
                }`}
              >
                <dt className="shrink-0 w-28 font-medium text-slate-700 flex items-center gap-1.5">
                  <span>{field.label}</span>
                  {isFlagged ? (
                    <span className="inline-block px-1.5 py-0.5 rounded bg-amber-200 text-amber-950 text-[13px] font-semibold leading-none">
                      Flagged
                    </span>
                  ) : null}
                </dt>
                <dd className="font-mono text-slate-900 break-all whitespace-pre-wrap">
                  {formatInertText(field.value ?? "")}
                </dd>
              </div>
            );
          })}
        </dl>
      ) : (
        <p className="text-[13px] text-slate-600">
          Packet metadata only (no HTTP, DNS, or printable payload captured).
        </p>
      )}
    </div>
  );
}

function buildScoreExplanation(group: GroupView): string {
  const bd = group.breakdown;
  if (!bd) {
    return `Deterministic triage score is ${group.score} out of 100 based on severity, volume, cross-rule chain activity, and target criticality.`;
  }
  const sevDesc = severityMeta(group.severity).label;
  const parts: string[] = [
    `${sevDesc} severity (${bd.severity} pts)`,
    `${group.count} ${group.count === 1 ? "alert" : "alerts"} (${bd.volume} pts)`,
  ];
  if (bd.chain > 0) {
    parts.push(`multiple attack signatures from ${formatInertText(group.src_ip)} (${bd.chain} pts)`);
  }
  if (bd.asset > 0) {
    parts.push(`critical asset target ${formatInertText(group.dest_ip)} (${bd.asset} pts)`);
  }
  return `Score ${group.score}/100 comes from ${parts.join(", ")}. Alert text and LLM output never affect this score.`;
}

function InjectionWarningCard({
  explanation,
  alerts,
}: {
  explanation: Explanation;
  alerts: Alert[];
}) {
  const offending = extractOffendingSamples(alerts, explanation.injection_flags);
  const flaggedList =
    explanation.injection_flags.length > 0
      ? explanation.injection_flags.join(", ")
      : "model-flagged untrusted content";

  return (
    <section
      aria-label="Prompt injection warning"
      className="bg-amber-50 border-2 border-amber-400 rounded-lg p-4 space-y-3"
    >
      <div className="flex items-start gap-3">
        <AlertTriangle
          className="w-5 h-5 text-amber-800 shrink-0 mt-0.5"
          aria-hidden="true"
        />
        <div className="space-y-1 min-w-0 flex-1">
          <h3 className="text-[16px] font-semibold text-amber-950">
            Prompt injection attempt detected in untrusted alert data
          </h3>
          <p className="text-[14px] text-amber-900">
            Instruction-like text was found in{" "}
            <span className="font-mono font-medium">{flaggedList}</span>. It was
            isolated inside evidence markers, excluded from scoring, and could
            not alter deterministic triage ranking.
          </p>
          {explanation.adjusted_from && explanation.output ? (
            <p className="text-[14px] font-medium text-amber-950">
              Policy floor applied: model proposed{" "}
              <span className="font-mono">{actionLabel(explanation.adjusted_from)}</span>
              ; enforced minimum action{" "}
              <span className="font-mono">{actionLabel(explanation.output.action)}</span>.
            </p>
          ) : null}
        </div>
      </div>

      {offending.length > 0 ? (
        <div className="space-y-2">
          {offending.map((sample, idx) => (
            <div
              key={`${sample.field}-${idx}`}
              className="bg-white border border-amber-300 rounded-md p-3"
              dir="ltr"
            >
              <div className="text-[13px] font-medium text-amber-900 mb-1">
                Inert offending text ({sample.field}) — displayed as plain text only
              </div>
              <pre className="font-mono text-[13px] text-slate-900 whitespace-pre-wrap break-all m-0">
                {sample.text}
              </pre>
            </div>
          ))}
        </div>
      ) : (
        <p className="text-[13px] text-amber-900 bg-white border border-amber-300 rounded-md px-3 py-2">
          Review the raw alert samples below (rendered strictly as inert text) to inspect the flagged payload.
        </p>
      )}
    </section>
  );
}

export function TriageScreen({
  stats,
  groups,
  selectedGroupId,
  onSelectGroup,
  detail,
  timeline,
  initialLoading,
  detailLoading,
  explainingGroupId,
  explainError,
  loadError,
  isOffline,
  onRetryLoad,
  onRequestExplain,
}: TriageScreenProps) {
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const queueScrollRef = useRef<HTMLDivElement | null>(null);
  const detailScrollRef = useRef<HTMLDivElement | null>(null);

  const filteredGroups = useMemo(() => {
    if (severityFilter === "all") {
      return groups;
    }
    return groups.filter((g) => {
      if (severityFilter === "high") return g.severity === 1;
      if (severityFilter === "medium") return g.severity === 2;
      return g.severity >= 3;
    });
  }, [groups, severityFilter]);

  const rankById = useMemo(() => {
    const map = new Map<string, number>();
    groups.forEach((g, idx) => map.set(g.id, idx + 1));
    return map;
  }, [groups]);

  const activeSummary = useMemo(() => {
    return (
      groups.find((g) => g.id === selectedGroupId) ??
      filteredGroups[0] ??
      groups[0] ??
      null
    );
  }, [groups, filteredGroups, selectedGroupId]);

  useEffect(() => {
    if (detailScrollRef.current) {
      detailScrollRef.current.scrollTop = 0;
    }
  }, [selectedGroupId]);

  if (initialLoading) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-8 text-center space-y-2">
        <p className="text-[16px] font-medium text-slate-900">
          Loading Suricata incident queue...
        </p>
        <p className="text-[14px] text-slate-600">
          Fetching grouped alerts and triage scores from the local database.
        </p>
      </div>
    );
  }

  if (loadError && groups.length === 0 && !stats) {
    return (
      <div className="bg-white border border-red-200 rounded-lg p-8 max-w-2xl mx-auto space-y-4">
        <div className="flex items-start gap-3">
          <AlertTriangle className="w-6 h-6 text-red-700 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="space-y-1">
            <h2 className="text-[18px] font-semibold text-slate-900">
              {isOffline ? "Triage API is unreachable" : "Unable to load triage data"}
            </h2>
            <p className="text-[15px] text-slate-700">
              {loadError} Ensure the app container is running on port 8087 and try again.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onRetryLoad}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-teal-700 text-white text-[14px] font-medium hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700 focus-visible:ring-offset-2 transition-colors duration-150"
        >
          <RefreshCw className="w-4 h-4" aria-hidden="true" />
          Retry connection
        </button>
      </div>
    );
  }

  const headline = buildTriageHeadline(stats, groups);
  const sevCounts = stats?.severity_counts ?? { high: 0, medium: 0, low: 0, other: 0 };
  const lowAndOther = sevCounts.low + sevCounts.other;

  const handleQueueKeyDown = (
    e: React.KeyboardEvent<HTMLButtonElement>,
    idx: number,
  ) => {
    if (e.key === "ArrowDown" && idx + 1 < filteredGroups.length) {
      e.preventDefault();
      onSelectGroup(filteredGroups[idx + 1].id);
    } else if (e.key === "ArrowUp" && idx - 1 >= 0) {
      e.preventDefault();
      onSelectGroup(filteredGroups[idx - 1].id);
    }
  };

  const currentGroup = detail?.group ?? activeSummary;
  const currentExplanation =
    detail && activeSummary && detail.group.id === activeSummary.id
      ? detail.explanation
      : null;
  const currentAlerts =
    detail && activeSummary && detail.group.id === activeSummary.id
      ? detail.alerts
      : [];

  const hasInjectionWarning = Boolean(
    currentExplanation &&
      (currentExplanation.injection_flags.length > 0 ||
        currentExplanation.output?.injection_suspected ||
        currentExplanation.adjusted_from !== null),
  );

  const flaggedFieldSet = new Set(currentExplanation?.injection_flags ?? []);
  const isExplainingCurrent = Boolean(
    activeSummary && explainingGroupId === activeSummary.id,
  );

  return (
    <div
      className={
        groups.length > 0
          ? "space-y-3 lg:flex-1 lg:min-h-0 lg:flex lg:flex-col lg:gap-3 lg:space-y-0"
          : "space-y-3"
      }
    >
      {/* Header reduction sentence + compact funnel */}
      <section
        aria-label="Alert reduction summary"
        className="bg-white border border-slate-200 rounded-lg px-4 py-2.5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 shrink-0"
      >
        <div className="space-y-1 min-w-0 flex-1">
          <p className="text-[15px] font-medium text-slate-900 leading-snug">
            {headline}
          </p>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[13px] text-slate-600">
            <span className="inline-flex items-center gap-1.5">
              <span className="font-medium text-red-800">{sevCounts.high} High</span>
              <span>·</span>
              <span className="font-medium text-amber-800">{sevCounts.medium} Medium</span>
              <span>·</span>
              <span className="font-medium text-slate-700">{lowAndOther} Low</span>
            </span>
            <span>·</span>
            <span className="tabular-nums">
              {stats?.explained_groups ?? 0} of {stats?.groups ?? 0} explained
            </span>
            <span>·</span>
            <span className="tabular-nums">
              {stats?.bad_lines ?? 0} malformed{" "}
              {(stats?.bad_lines ?? 0) === 1 ? "line" : "lines"}
            </span>
            {stats?.last_ingest ? (
              <>
                <span>·</span>
                <span className="inline-flex items-center gap-1 font-mono text-[13px]">
                  <Clock className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
                  Last ingest {formatUtcTime(stats.last_ingest)}
                </span>
              </>
            ) : null}
          </div>
        </div>

        <ReductionFunnel
          alerts={stats?.alerts ?? 0}
          groups={stats?.groups ?? 0}
          reductionRatio={stats?.reduction_ratio ?? 0}
        />
      </section>

      {/* Empty state when zero incidents */}
      {groups.length === 0 ? (
        <section className="bg-white border border-slate-200 rounded-lg p-6 lg:p-8 max-w-3xl space-y-4">
          <div className="flex items-start gap-3">
            <Terminal className="w-6 h-6 text-teal-700 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-2">
              <h2 className="text-[18px] font-semibold text-slate-900">
                Waiting for Suricata alerts
              </h2>
              <p className="text-[15px] text-slate-700">
                The triage database currently contains zero alerts. The dashboard polls
                automatically every 3 seconds and will populate as soon as events are ingested.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2">
            <div className="bg-slate-50 border border-slate-200 rounded-md p-4 space-y-1.5">
              <div className="text-[14px] font-semibold text-slate-900">
                Option 1: Generate isolated lab traffic
              </div>
              <p className="text-[13px] text-slate-600">
                Send benign and attack scenarios across the isolated lab subnet:
              </p>
              <pre className="font-mono text-[13px] text-slate-900 bg-white border border-slate-200 rounded px-2.5 py-1.5 overflow-x-auto">
                docker compose run --rm attacker
              </pre>
            </div>
            <div className="bg-slate-50 border border-slate-200 rounded-md p-4 space-y-1.5">
              <div className="text-[14px] font-semibold text-slate-900">
                Option 2: Start in replay mode
              </div>
              <p className="text-[13px] text-slate-600">
                Load the captured 145-alert demo fixture without running the sensor:
              </p>
              <pre className="font-mono text-[13px] text-slate-900 bg-white border border-slate-200 rounded px-2.5 py-1.5 overflow-x-auto">
                docker compose -f docker-compose.yml -f docker-compose.replay.yml up -d app
              </pre>
            </div>
          </div>
        </section>
      ) : (
        /* Main two-column triage workspace */
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start lg:items-stretch lg:flex-1 lg:min-h-0">
          {/* Left column: Ranked incident queue */}
          <aside
            aria-label="Ranked incident queue"
            className="lg:col-span-5 lg:min-h-0 lg:flex lg:flex-col bg-white border border-slate-200 rounded-lg overflow-hidden"
          >
            <div className="px-4 py-2.5 border-b border-slate-200 space-y-2 shrink-0">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-[16px] font-semibold text-slate-900">
                  Ranked incident queue
                </h2>
                <span className="text-[13px] text-slate-600 tabular-nums">
                  {filteredGroups.length} of {groups.length} shown
                </span>
              </div>

              <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by severity">
                {(
                  [
                    { id: "all", label: `All (${groups.length})` },
                    { id: "high", label: `High (${sevCounts.high})` },
                    { id: "medium", label: `Medium (${sevCounts.medium})` },
                    { id: "low", label: `Low (${lowAndOther})` },
                  ] as const
                ).map((item) => {
                  const active = severityFilter === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setSeverityFilter(item.id)}
                      aria-pressed={active}
                      className={`px-2.5 py-1 rounded text-[13px] font-medium border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700 ${
                        active
                          ? "bg-teal-700 text-white border-teal-700"
                          : "bg-white text-slate-700 border-slate-200 hover:bg-slate-50"
                      }`}
                    >
                      {item.label}
                    </button>
                  );
                })}
              </div>
            </div>

            <div
              ref={queueScrollRef}
              className="divide-y divide-slate-200 max-h-[420px] lg:max-h-none lg:flex-1 lg:min-h-0 overflow-y-auto"
              role="listbox"
              aria-label="Incident groups sorted by rank"
            >
              {filteredGroups.length === 0 ? (
                <div className="p-6 text-center space-y-2">
                  <p className="text-[14px] text-slate-700">
                    No incidents match this severity filter.
                  </p>
                  <button
                    type="button"
                    onClick={() => setSeverityFilter("all")}
                    className="text-[14px] font-medium text-teal-800 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700 rounded"
                  >
                    Show all {groups.length} incidents
                  </button>
                </div>
              ) : (
                filteredGroups.map((grp, idx) => {
                  const isSelected = activeSummary?.id === grp.id;
                  const sev = severityMeta(grp.severity);
                  const srcBadge = sourceMeta(grp.explanation_source);
                  const rankNum = rankById.get(grp.id) ?? idx + 1;

                  return (
                    <button
                      key={grp.id}
                      type="button"
                      role="option"
                      aria-selected={isSelected}
                      onClick={() => onSelectGroup(grp.id)}
                      onKeyDown={(e) => handleQueueKeyDown(e, idx)}
                      className={`w-full text-left px-4 py-3 border-l-4 transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-teal-700 ${
                        isSelected
                          ? "border-l-teal-700 bg-teal-50/50"
                          : "border-l-transparent bg-white hover:bg-slate-50"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2 mb-1.5">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="font-mono tabular-nums text-[13px] font-semibold text-slate-600 shrink-0">
                            #{rankNum}
                          </span>
                          <span
                            className={`inline-flex items-center px-2 py-0.5 rounded border text-[13px] font-medium shrink-0 ${sev.badgeClass}`}
                          >
                            {sev.label}
                          </span>
                          <span className="font-semibold text-[15px] text-slate-900 truncate">
                            {formatInertText(grp.signature)}
                          </span>
                        </div>
                        <span className="font-mono tabular-nums text-[14px] font-semibold text-slate-900 shrink-0">
                          {grp.score} pts
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-2 text-[13px] text-slate-700 mb-2">
                        <span className="font-mono truncate min-w-0">
                          {formatInertText(grp.src_ip)} → {formatInertText(grp.dest_ip)}{" "}
                          <span className="text-slate-600">
                            ({formatPortsSummary(grp.dest_ports, true)})
                          </span>
                        </span>
                        <span className="font-mono text-[13px] text-slate-600 shrink-0">
                          SID {grp.signature_id}
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-3">
                        <div className="flex items-center gap-2 text-[13px]">
                          <span className="font-medium tabular-nums text-slate-900">
                            {grp.count} {grp.count === 1 ? "alert" : "alerts"}
                          </span>
                          <span
                            className={`inline-flex items-center px-2 py-0.5 rounded border text-[13px] font-medium ${srcBadge.badgeClass}`}
                          >
                            {srcBadge.label}
                          </span>
                        </div>

                        <Sparkline
                          bins={grp.sparkline}
                          accentHex={isSelected ? "#0F766E" : sev.accentHex}
                          label={`Activity sparkline for ${grp.signature}`}
                        />
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </aside>

          {/* Right column: Selected incident detail */}
          <section
            ref={detailScrollRef}
            aria-label="Selected incident details"
            className="lg:col-span-7 lg:min-h-0 lg:overflow-y-auto lg:pr-1 space-y-3"
          >
            {currentGroup ? (
              <>
                {/* 1. Incident Summary Header */}
                <div className="bg-white border border-slate-200 rounded-lg p-4">
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="space-y-1.5 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`inline-flex items-center px-2.5 py-0.5 rounded border text-[13px] font-medium ${
                            severityMeta(currentGroup.severity).badgeClass
                          }`}
                        >
                          {severityMeta(currentGroup.severity).code} ·{" "}
                          {severityMeta(currentGroup.severity).label}
                        </span>
                        <span className="font-mono text-[13px] text-slate-700 bg-slate-100 border border-slate-200 rounded px-2 py-0.5">
                          SID {currentGroup.signature_id}
                        </span>
                        <span className="text-[13px] font-medium text-slate-600 tabular-nums">
                          Rank #{rankById.get(currentGroup.id) ?? 1} of {groups.length}
                        </span>
                      </div>
                      <h2 className="text-[20px] font-semibold text-slate-900 break-words">
                        {formatInertText(currentGroup.signature)}
                      </h2>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[14px] text-slate-700">
                        <span className="font-mono font-medium text-slate-900 inline-flex items-center gap-1.5">
                          {formatInertText(currentGroup.src_ip)}
                          <ArrowRight className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
                          {formatInertText(currentGroup.dest_ip)}
                        </span>
                        <span>·</span>
                        <span className="font-mono text-[13px]">
                          {formatPortsSummary(currentGroup.dest_ports)}
                        </span>
                        <span>·</span>
                        <span className="tabular-nums font-medium">
                          {currentGroup.count}{" "}
                          {currentGroup.count === 1 ? "alert" : "alerts"}
                        </span>
                        <span>·</span>
                        <span>
                          Span {formatDuration(currentGroup.first_epoch, currentGroup.last_epoch)}
                        </span>
                      </div>
                    </div>

                    <div className="text-right shrink-0 border-l border-slate-200 pl-4">
                      <div className="text-[36px] leading-none font-semibold text-slate-900 tabular-nums">
                        {currentGroup.score}
                      </div>
                      <div className="text-[13px] font-medium text-slate-600 mt-1">
                        Score / 100
                      </div>
                    </div>
                  </div>
                </div>

                {/* 2. Prompt Injection Warning (when detected) */}
                {hasInjectionWarning && currentExplanation ? (
                  <InjectionWarningCard
                    explanation={currentExplanation}
                    alerts={currentAlerts}
                  />
                ) : null}

                {/* 3. Explanation Card FIRST */}
                <section
                  aria-label="Incident explanation"
                  className="bg-white border border-slate-200 rounded-lg p-4 space-y-3"
                >
                  <div className="flex items-start justify-between gap-3 border-b border-slate-200 pb-3">
                    <div className="space-y-0.5 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-[17px] font-semibold text-slate-900">
                          Incident explanation
                        </h3>
                        <span
                          className={`inline-flex items-center px-2.5 py-0.5 rounded border text-[13px] font-medium ${
                            sourceMeta(currentExplanation?.source ?? null).badgeClass
                          }`}
                        >
                          {sourceMeta(currentExplanation?.source ?? null).label}
                        </span>
                        {currentExplanation?.model ? (
                          <span className="font-mono text-[13px] text-slate-600">
                            {currentExplanation.model}
                          </span>
                        ) : null}
                      </div>
                      <p className="text-[13px] text-slate-600">
                        Advice only, nothing is executed automatically. Rule, severity, and score are deterministic ground truth.
                      </p>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      {!currentExplanation || currentExplanation.source === "unavailable" ? (
                        <button
                          type="button"
                          disabled={isExplainingCurrent}
                          onClick={() => onRequestExplain(currentGroup.id, false)}
                          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md bg-teal-700 text-white text-[14px] font-medium hover:bg-teal-800 disabled:opacity-60 disabled:cursor-not-allowed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700 focus-visible:ring-offset-2 transition-colors duration-150"
                        >
                          <Sparkles className="w-4 h-4" aria-hidden="true" />
                          {isExplainingCurrent
                            ? "Explaining..."
                            : currentExplanation?.source === "unavailable"
                              ? "Retry explanation"
                              : "Explain incident"}
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={isExplainingCurrent}
                          onClick={() => onRequestExplain(currentGroup.id, true)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-white border border-slate-300 text-slate-800 text-[14px] font-medium hover:bg-slate-50 disabled:opacity-60 disabled:cursor-not-allowed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700 focus-visible:ring-offset-2 transition-colors duration-150"
                        >
                          <RefreshCw
                            className={`w-4 h-4 ${isExplainingCurrent ? "animate-spin" : ""}`}
                            aria-hidden="true"
                          />
                          {isExplainingCurrent ? "Refreshing..." : "Refresh"}
                        </button>
                      )}
                    </div>
                  </div>

                  {explainError ? (
                    <div className="bg-red-50 border border-red-200 rounded-md p-3 text-[14px] text-red-900">
                      Failed to request explanation: {explainError}
                    </div>
                  ) : null}

                  {detailLoading && !detail ? (
                    <p className="text-[14px] text-slate-600">
                      Loading stored explanation and alert samples...
                    </p>
                  ) : !currentExplanation ? (
                    <div className="bg-slate-50 border border-slate-200 rounded-md p-4 space-y-2">
                      <p className="text-[15px] text-slate-800">
                        No explanation generated for this incident yet.
                      </p>
                      <p className="text-[14px] text-slate-600">
                        Click <span className="font-medium text-slate-900">Explain incident</span> to
                        summarize up to 5 sanitized sample values per field (with fallback to{" "}
                        <span className="font-mono">cache/demo_cache.json</span> when offline).
                      </p>
                    </div>
                  ) : currentExplanation.source === "unavailable" || !currentExplanation.output ? (
                    <div className="bg-red-50 border border-red-200 rounded-md p-3.5 space-y-1.5">
                      <p className="text-[15px] font-medium text-red-900">
                        Explanation unavailable
                      </p>
                      <p className="text-[14px] text-red-800">
                        {formatExplainError(currentExplanation.error)}
                      </p>
                      <p className="text-[13px] text-red-800">
                        Next step: verify API configuration or cached entries, or use the deterministic score breakdown and raw samples below.
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-4">
                      {currentExplanation.alert_count < currentGroup.count ? (
                        <div className="bg-amber-50 border border-amber-200 rounded-md px-3 py-2 text-[13px] text-amber-900">
                          Generated when this incident had {currentExplanation.alert_count} alerts; it now has{" "}
                          {currentGroup.count}. Click Refresh to update the summary.
                        </div>
                      ) : null}

                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="text-[16px] font-semibold text-slate-900">
                          Likely attack: {formatInertText(currentExplanation.output.likely_attack)}
                        </div>
                        <span className="inline-flex items-center px-2.5 py-0.5 rounded border border-slate-200 bg-slate-50 text-[13px] font-medium text-slate-700">
                          {confidenceLabel(currentExplanation.output.confidence)}
                        </span>
                      </div>

                      <div className="space-y-1">
                        <div className="text-[13px] font-semibold text-slate-700">
                          What happened
                        </div>
                        <p className="text-[15px] text-slate-900 leading-relaxed">
                          {formatInertText(currentExplanation.output.summary)}
                        </p>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 bg-slate-50 border border-slate-200 rounded-md p-3.5">
                        <div className="md:col-span-5 space-y-1.5">
                          <div className="text-[13px] font-semibold text-slate-700">
                            Suggested action
                          </div>
                          <div>
                            <span
                              className={`inline-flex items-center px-2.5 py-1 rounded border text-[14px] font-semibold ${actionBadgeClass(
                                currentExplanation.output.action,
                              )}`}
                            >
                              {actionLabel(currentExplanation.output.action)}
                            </span>
                          </div>
                          {currentExplanation.adjusted_from ? (
                            <p className="text-[13px] text-amber-900 font-medium">
                              Raised by policy floor from{" "}
                              <span className="font-mono">
                                {actionLabel(currentExplanation.adjusted_from)}
                              </span>
                            </p>
                          ) : null}
                        </div>
                        <div className="md:col-span-7 space-y-1">
                          <div className="text-[13px] font-semibold text-slate-700">
                            Why it matters
                          </div>
                          <p className="text-[14px] text-slate-800 leading-relaxed">
                            {formatInertText(currentExplanation.output.action_rationale)}
                          </p>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 text-[13px] text-slate-600 pt-1">
                        <span className="inline-flex items-center gap-1.5">
                          <ShieldCheck className="w-4 h-4 text-teal-700" aria-hidden="true" />
                          Advice only, nothing is executed
                        </span>
                        <span className="font-mono">
                          Generated {formatUtcDateTime(currentExplanation.generated_at)}
                        </span>
                      </div>
                    </div>
                  )}
                </section>

                {/* 4. Why it ranks here (Score Breakdown) */}
                <section
                  aria-label="Why it ranks here"
                  className="bg-white border border-slate-200 rounded-lg p-4 space-y-3"
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <h3 className="text-[17px] font-semibold text-slate-900">
                      Why it ranks here
                    </h3>
                    <span className="font-mono text-[14px] font-semibold text-slate-900 tabular-nums">
                      Total {currentGroup.score} / 100
                    </span>
                  </div>

                  <p className="text-[14px] text-slate-700">
                    {buildScoreExplanation(currentGroup)}
                  </p>

                  {currentGroup.breakdown ? (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-1">
                      <ScoreBar
                        label="Rule severity"
                        value={currentGroup.breakdown.severity}
                        max={50}
                        detailText={`Severity ${currentGroup.severity} (${severityMeta(currentGroup.severity).label}): 1→50, 2→30, 3→10`}
                      />
                      <ScoreBar
                        label="Alert volume"
                        value={currentGroup.breakdown.volume}
                        max={20}
                        detailText={`${currentGroup.count} alerts: min(20, round(4 × log2(1 + ${currentGroup.count})))`}
                      />
                      <ScoreBar
                        label="Source attack chain"
                        value={currentGroup.breakdown.chain}
                        max={20}
                        detailText="Distinct rules from source IP: min(20, 5 × (n − 1))"
                      />
                      <ScoreBar
                        label="Target criticality"
                        value={currentGroup.breakdown.asset}
                        max={10}
                        detailText={
                          currentGroup.breakdown.asset > 0
                            ? `${formatInertText(currentGroup.dest_ip)} is in CRITICAL_ASSETS (+10)`
                            : `${formatInertText(currentGroup.dest_ip)} is not a listed critical asset`
                        }
                      />
                    </div>
                  ) : null}
                </section>

                {/* 5. Timeline */}
                <section
                  aria-label="Alert timeline"
                  className="bg-white border border-slate-200 rounded-lg p-4 space-y-2.5"
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <h3 className="text-[17px] font-semibold text-slate-900">
                      Alert timeline
                    </h3>
                    <span className="font-mono text-[13px] text-slate-600">
                      {formatUtcTime(currentGroup.first_seen)} –{" "}
                      {formatUtcTime(currentGroup.last_seen)}
                    </span>
                  </div>
                  <TimelineChart
                    timeline={
                      timeline && timeline.group_id === currentGroup.id
                        ? timeline
                        : null
                    }
                    sparkline={activeSummary?.sparkline ?? []}
                    firstEpoch={currentGroup.first_epoch}
                    lastEpoch={currentGroup.last_epoch}
                    loading={detailLoading}
                  />
                </section>

                {/* 6. Raw Alert Samples */}
                <section
                  aria-label="Raw alert samples"
                  className="bg-white border border-slate-200 rounded-lg p-4 space-y-2.5"
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <h3 className="text-[17px] font-semibold text-slate-900">
                      Raw alert samples
                    </h3>
                    <span className="text-[13px] text-slate-600 tabular-nums">
                      Showing {currentAlerts.length} of {currentGroup.count}{" "}
                      {currentGroup.count === 1 ? "alert" : "alerts"} (oldest first)
                    </span>
                  </div>
                  <p className="text-[13px] text-slate-600">
                    All sender fields below are untrusted wire data rendered strictly as inert text.
                  </p>

                  {currentAlerts.length === 0 ? (
                    <p className="text-[14px] text-slate-600">
                      {detailLoading
                        ? "Loading sample alerts..."
                        : "No sample alerts recorded for this group."}
                    </p>
                  ) : (
                    <div className="space-y-2.5">
                      {currentAlerts.map((alert, idx) => (
                        <AlertSampleCard
                          key={alert.id}
                          alert={alert}
                          index={idx}
                          flaggedFields={flaggedFieldSet}
                        />
                      ))}
                    </div>
                  )}
                </section>
              </>
            ) : null}
          </section>
        </div>
      )}
    </div>
  );
}
