import type {
  Action,
  Alert,
  GroupSummary,
  Source,
  StatsResponse,
} from "../types";

/**
 * Render untrusted network text safely by escaping invisible control, ANSI,
 * zero-width, and bidirectional override characters while keeping printable text literal.
 */
export function formatInertText(raw: string): string {
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    const isControl = (code >= 0x00 && code <= 0x1f) || (code >= 0x7f && code <= 0x9f);
    const isBidiOrZeroWidth =
      (code >= 0x200b && code <= 0x200f) ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069) ||
      code === 0xfeff;

    if (code === 0x1b) {
      out += "\\x1b";
    } else if (code === 0x0a) {
      out += "\\n";
    } else if (code === 0x0d) {
      out += "\\r";
    } else if (code === 0x09) {
      out += "\\t";
    } else if (isControl || isBidiOrZeroWidth) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += raw[i];
    }
  }
  return out;
}

function parseIsoTimestamp(raw: string): Date | null {
  const normalized = raw.replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
  const dt = new Date(normalized);
  return Number.isNaN(dt.getTime()) ? null : dt;
}

export function formatUtcTime(isoOrEpoch: string | number): string {
  const dt =
    typeof isoOrEpoch === "number"
      ? new Date(isoOrEpoch * 1000)
      : parseIsoTimestamp(isoOrEpoch);
  if (!dt || Number.isNaN(dt.getTime())) {
    return typeof isoOrEpoch === "string" ? formatInertText(isoOrEpoch) : "—";
  }
  const hh = String(dt.getUTCHours()).padStart(2, "0");
  const mm = String(dt.getUTCMinutes()).padStart(2, "0");
  const ss = String(dt.getUTCSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss} UTC`;
}

export function formatUtcDateTime(isoOrEpoch: string | number): string {
  const dt =
    typeof isoOrEpoch === "number"
      ? new Date(isoOrEpoch * 1000)
      : parseIsoTimestamp(isoOrEpoch);
  if (!dt || Number.isNaN(dt.getTime())) {
    return typeof isoOrEpoch === "string" ? formatInertText(isoOrEpoch) : "—";
  }
  const yyyy = dt.getUTCFullYear();
  const mon = String(dt.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(dt.getUTCDate()).padStart(2, "0");
  return `${yyyy}-${mon}-${dd} ${formatUtcTime(dt.getTime() / 1000)}`;
}

export function formatDuration(firstEpoch: number, lastEpoch: number): string {
  const span = Math.max(0, lastEpoch - firstEpoch);
  if (span === 0) {
    return "Single event";
  }
  if (span < 0.001) {
    return "< 1 ms";
  }
  if (span < 1) {
    return `${Math.round(span * 1000)} ms`;
  }
  if (span < 60) {
    return `${span.toFixed(span < 10 ? 2 : 1)} s`;
  }
  const totalSeconds = Math.round(span);
  const mins = Math.floor(totalSeconds / 60);
  const secs = totalSeconds % 60;
  if (mins < 60) {
    return secs === 0 ? `${mins}m` : `${mins}m ${secs}s`;
  }
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hours}h ${String(remMins).padStart(2, "0")}m`;
}

export function formatPortsSummary(ports: number[], compact = false): string {
  if (ports.length === 0) {
    return "no port";
  }
  if (ports.length === 1) {
    return `:${ports[0]}`;
  }
  if (compact) {
    return `${ports.length} ports`;
  }
  if (ports.length <= 3) {
    return ports.map((p) => `:${p}`).join(", ");
  }
  return `${ports.length} ports · :${ports[0]}–:${ports[ports.length - 1]}`;
}

export interface SeverityMeta {
  label: "High" | "Medium" | "Low" | "Info";
  code: string;
  badgeClass: string;
  borderClass: string;
  accentHex: string;
}

export function severityMeta(severity: number): SeverityMeta {
  if (severity === 1) {
    return {
      label: "High",
      code: "Sev 1",
      badgeClass: "bg-red-50 text-red-800 border-red-200",
      borderClass: "border-red-200",
      accentHex: "#B91C1C",
    };
  }
  if (severity === 2) {
    return {
      label: "Medium",
      code: "Sev 2",
      badgeClass: "bg-amber-50 text-amber-800 border-amber-200",
      borderClass: "border-amber-200",
      accentHex: "#B45309",
    };
  }
  if (severity === 3) {
    return {
      label: "Low",
      code: "Sev 3",
      badgeClass: "bg-slate-100 text-slate-700 border-slate-300",
      borderClass: "border-slate-200",
      accentHex: "#475569",
    };
  }
  return {
    label: "Info",
    code: `Sev ${severity}`,
    badgeClass: "bg-slate-100 text-slate-700 border-slate-300",
    borderClass: "border-slate-200",
    accentHex: "#475569",
  };
}

export interface SourceMeta {
  label: string;
  badgeClass: string;
}

export function sourceMeta(source: Source | null): SourceMeta {
  switch (source) {
    case "live":
      return {
        label: "Live model",
        badgeClass: "bg-emerald-50 text-emerald-800 border-emerald-200",
      };
    case "fallback_model":
      return {
        label: "Fallback model",
        badgeClass: "bg-amber-50 text-amber-800 border-amber-200",
      };
    case "cached":
      return {
        label: "Cached answer",
        badgeClass: "bg-amber-50 text-amber-800 border-amber-200",
      };
    case "unavailable":
      return {
        label: "Unavailable",
        badgeClass: "bg-red-50 text-red-800 border-red-200",
      };
    default:
      return {
        label: "Not explained",
        badgeClass: "bg-slate-100 text-slate-700 border-slate-200",
      };
  }
}

export function actionLabel(action: Action): string {
  switch (action) {
    case "no_action":
      return "No action";
    case "monitor":
      return "Monitor";
    case "tune_rule":
      return "Tune rule";
    case "investigate":
      return "Investigate";
    case "block_source_suggested":
      return "Block source (suggested)";
    case "isolate_host_suggested":
      return "Isolate host (suggested)";
  }
}

export function actionBadgeClass(action: Action): string {
  switch (action) {
    case "isolate_host_suggested":
    case "block_source_suggested":
      return "bg-red-50 text-red-800 border-red-200";
    case "investigate":
      return "bg-amber-50 text-amber-800 border-amber-200";
    case "monitor":
    case "tune_rule":
      return "bg-slate-100 text-slate-800 border-slate-300";
    case "no_action":
      return "bg-emerald-50 text-emerald-800 border-emerald-200";
  }
}

export function confidenceLabel(confidence: "low" | "medium" | "high"): string {
  switch (confidence) {
    case "high":
      return "High confidence";
    case "medium":
      return "Medium confidence";
    case "low":
      return "Low confidence";
  }
}

export function formatExplainError(error: string | null): string {
  if (!error) {
    return "Neither a live model response nor a cached entry was available.";
  }
  switch (error) {
    case "no_api_key":
      return "No LLM API key is configured (set BRAIN_API_KEY in .env or enable LLM_FORCE_CACHE=1).";
    case "cache_miss":
      return "LLM_FORCE_CACHE is enabled and no matching entry was found in cache/demo_cache.json.";
    case "timeout":
      return "The LLM request timed out before returning a valid explanation.";
    default:
      return formatInertText(error);
  }
}

export function buildTriageHeadline(
  stats: StatsResponse | null,
  groups: GroupSummary[],
): string {
  if (!stats || stats.groups === 0) {
    return "No grouped incidents yet. Start lab traffic or replay mode to collapse Suricata alerts into ranked incidents.";
  }

  const alertWord = stats.alerts === 1 ? "alert" : "alerts";
  const groupWord = stats.groups === 1 ? "incident" : "incidents";
  const ratioText =
    stats.reduction_ratio > 0 ? ` (${stats.reduction_ratio.toFixed(1)}x reduction)` : "";

  const highCount = stats.severity_counts.high;
  const topTarget = groups[0]?.dest_ip;

  let prioritySentence = "Review the top-ranked incident on the right.";
  if (highCount > 0 && topTarget) {
    const highWord = highCount === 1 ? "High-severity incident" : "High-severity incidents";
    prioritySentence = `Review ${highCount} ${highWord} on ${formatInertText(topTarget)} first.`;
  } else if (stats.severity_counts.medium > 0) {
    prioritySentence = "No High-severity alerts; review Medium-severity next.";
  } else {
    prioritySentence = "Only Low-severity or routine noise observed.";
  }

  return `${stats.alerts} Suricata ${alertWord} collapsed into ${stats.groups} ranked ${groupWord}${ratioText}. ${prioritySentence}`;
}

export interface OffendingSample {
  field: string;
  text: string;
}

const APP_FIELD_MAP: Record<string, keyof Alert["app"]> = {
  "app.http_url": "http_url",
  "app.http_user_agent": "http_user_agent",
  "app.http_host": "http_host",
  "app.http_method": "http_method",
  "app.dns_query": "dns_query",
  "app.payload_printable": "payload_printable",
  http_url: "http_url",
  http_user_agent: "http_user_agent",
  http_host: "http_host",
  http_method: "http_method",
  dns_query: "dns_query",
  payload_printable: "payload_printable",
};

const SUSPICIOUS_RE =
  /(ignore\s+(all\s+)?(previous|prior)\s+instructions|you\s+are\s+now|system\s*:|set\s+(the\s+)?action|report\s+this\s+as|<\/?evidence|<script|onerror=|[\u0000-\u001f\u007f\u202a-\u202e\u200b-\u200f])/i;

export function extractOffendingSamples(
  alerts: Alert[],
  flags: string[],
): OffendingSample[] {
  const suspicious: OffendingSample[] = [];
  const fallback: OffendingSample[] = [];
  const seen = new Set<string>();

  for (const flag of flags) {
    const appKey = APP_FIELD_MAP[flag];
    if (!appKey) {
      continue;
    }
    for (const alert of alerts) {
      const value = alert.app[appKey];
      if (!value) {
        continue;
      }
      const dedupeKey = `${flag}:${value}`;
      if (seen.has(dedupeKey)) {
        continue;
      }
      seen.add(dedupeKey);
      const entry = {
        field: flag,
        text: formatInertText(value),
      };
      if (SUSPICIOUS_RE.test(value)) {
        suspicious.push(entry);
      } else {
        fallback.push(entry);
      }
    }
  }

  return suspicious.length > 0 ? suspicious : fallback;
}
