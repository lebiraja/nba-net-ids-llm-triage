import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  History,
  RefreshCw,
  ShieldAlert,
  WifiOff,
} from "lucide-react";
import {
  ApiError,
  explainGroup,
  fetchEval,
  fetchGroupDetail,
  fetchGroups,
  fetchGroupTimeline,
  fetchHealth,
  fetchStats,
} from "./api";
import { EvaluationScreen } from "./components/EvaluationScreen";
import { HowItWorksScreen } from "./components/HowItWorksScreen";
import { TriageScreen } from "./components/TriageScreen";
import type {
  EvalResponse,
  GroupDetailResponse,
  GroupSummary,
  GroupTimelineResponse,
  HealthResponse,
  StatsResponse,
} from "./types";
import { formatUtcTime } from "./utils/format";

type TabId = "triage" | "evaluation" | "how-it-works";

const POLL_INTERVAL_MS = 3000;

function readTabFromHash(): TabId {
  if (typeof window === "undefined") {
    return "triage";
  }
  const hash = window.location.hash.replace(/^#/, "");
  if (hash === "evaluation") return "evaluation";
  if (hash === "how-it-works") return "how-it-works";
  return "triage";
}

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>(readTabFromHash);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [groups, setGroups] = useState<GroupSummary[]>([]);
  const [selectedGroupId, setSelectedGroupId] = useState<string | null>(null);
  const [detail, setDetail] = useState<GroupDetailResponse | null>(null);
  const [timeline, setTimeline] = useState<GroupTimelineResponse | null>(null);

  const [initialLoading, setInitialLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [explainingGroupId, setExplainingGroupId] = useState<string | null>(null);
  const [explainError, setExplainError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [isOffline, setIsOffline] = useState(false);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);

  const [evalData, setEvalData] = useState<EvalResponse | null>(null);
  const [evalLoading, setEvalLoading] = useState(false);
  const [evalError, setEvalError] = useState<string | null>(null);

  const selectedGroupIdRef = useRef<string | null>(selectedGroupId);
  selectedGroupIdRef.current = selectedGroupId;

  const detailRequestSeq = useRef(0);

  const navigateTab = useCallback((tab: TabId) => {
    setActiveTab(tab);
    if (typeof window !== "undefined") {
      const nextHash = `#${tab}`;
      if (window.location.hash !== nextHash) {
        window.history.replaceState(null, "", nextHash);
      }
    }
  }, []);

  useEffect(() => {
    const onHashChange = () => setActiveTab(readTabFromHash());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const loadGroupDetails = useCallback(
    async (groupId: string, showLoader: boolean, signal?: AbortSignal) => {
      const seq = ++detailRequestSeq.current;
      if (showLoader) {
        setDetailLoading(true);
      }
      try {
        const [detailRes, timelineRes] = await Promise.all([
          fetchGroupDetail(groupId, signal),
          fetchGroupTimeline(groupId, signal),
        ]);
        if (detailRequestSeq.current !== seq) {
          return;
        }
        setDetail(detailRes);
        setTimeline(timelineRes);
        setDetailLoading(false);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        if (detailRequestSeq.current !== seq) {
          return;
        }
        setDetailLoading(false);
      }
    },
    [],
  );

  const syncDashboard = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const [healthRes, statsRes, groupsRes] = await Promise.all([
          fetchHealth(signal),
          fetchStats(signal),
          fetchGroups(signal),
        ]);

        setHealth(healthRes);
        setStats(statsRes);
        setGroups(groupsRes.groups);
        setIsOffline(false);
        setLoadError(null);
        setLastSyncedAt(new Date().toISOString());
        setInitialLoading(false);

        const nextList = groupsRes.groups;
        const currentSelected = selectedGroupIdRef.current;
        const stillExists =
          currentSelected !== null &&
          nextList.some((g) => g.id === currentSelected);

        const resolvedId = stillExists
          ? currentSelected
          : (nextList[0]?.id ?? null);

        if (resolvedId !== currentSelected) {
          setSelectedGroupId(resolvedId);
          setExplainError(null);
        }

        if (resolvedId) {
          await loadGroupDetails(resolvedId, !stillExists, signal);
        } else {
          setDetail(null);
          setTimeline(null);
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setInitialLoading(false);
        if (err instanceof ApiError) {
          setIsOffline(err.isNetworkError);
          setLoadError(err.message);
        } else {
          setIsOffline(true);
          setLoadError("Unexpected error communicating with triage server.");
        }
      }
    },
    [loadGroupDetails],
  );

  const loadEvalData = useCallback(async (signal?: AbortSignal) => {
    setEvalLoading(true);
    setEvalError(null);
    try {
      const data = await fetchEval(signal);
      setEvalData(data);
      setEvalLoading(false);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return;
      }
      setEvalLoading(false);
      setEvalError(
        err instanceof Error ? err.message : "Failed to load evaluation data.",
      );
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void syncDashboard(controller.signal);

    const timer = window.setInterval(() => {
      void syncDashboard();
    }, POLL_INTERVAL_MS);

    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [syncDashboard]);

  useEffect(() => {
    if (activeTab !== "evaluation") {
      return;
    }
    const controller = new AbortController();
    void loadEvalData(controller.signal);
    return () => controller.abort();
  }, [activeTab, loadEvalData]);

  const handleSelectGroup = useCallback(
    (groupId: string) => {
      if (groupId === selectedGroupIdRef.current && detail?.group.id === groupId) {
        return;
      }
      setSelectedGroupId(groupId);
      setExplainError(null);
      void loadGroupDetails(groupId, true);
    },
    [detail?.group.id, loadGroupDetails],
  );

  const handleRequestExplain = useCallback(
    async (groupId: string, refresh: boolean) => {
      setExplainingGroupId(groupId);
      setExplainError(null);
      try {
        const explanation = await explainGroup(groupId, refresh);
        const explained =
          explanation.source === "live" ||
          explanation.source === "fallback_model" ||
          explanation.source === "cached";

        setGroups((prev) =>
          prev.map((item) =>
            item.id === groupId
              ? {
                  ...item,
                  explained,
                  explanation_source: explanation.source,
                }
              : item,
          ),
        );

        setDetail((prev) =>
          prev && prev.group.id === groupId
            ? { ...prev, explanation }
            : prev,
        );

        // Refresh stats so explained_groups count stays exact.
        void fetchStats()
          .then((nextStats) => setStats(nextStats))
          .catch(() => {});
      } catch (err) {
        setExplainError(
          err instanceof Error ? err.message : "Failed to generate explanation.",
        );
      } finally {
        setExplainingGroupId(null);
      }
    },
    [],
  );

  const mode = health?.mode ?? (stats?.mode === "replay" ? "replay" : "live");
  const isReplay = mode === "replay";
  const isTriageSplitLayout =
    activeTab === "triage" && !initialLoading && groups.length > 0;

  return (
    <div
      className={`min-h-screen bg-slate-50 text-slate-900 flex flex-col ${
        isTriageSplitLayout ? "lg:h-screen lg:overflow-hidden" : ""
      }`}
    >
      {/* Top navigation & status bar */}
      <header className="bg-white border-b border-slate-200 sticky top-0 z-20 shrink-0">
        <div className="max-w-[1520px] mx-auto px-4 lg:px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-md bg-teal-50 border border-teal-200 flex items-center justify-center shrink-0">
              <ShieldAlert className="w-5 h-5 text-teal-700" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h1 className="text-[17px] font-semibold text-slate-900 leading-tight truncate">
                IDS Alert Triage
              </h1>
              <p className="text-[13px] text-slate-600 leading-tight hidden sm:block truncate">
                Suricata alert grouping, deterministic ranking, and advisory explanations
              </p>
            </div>
          </div>

          <nav
            aria-label="Primary views"
            className="flex items-center gap-1"
          >
            {(
              [
                { id: "triage", label: "Triage" },
                { id: "evaluation", label: "Evaluation" },
                { id: "how-it-works", label: "How it works" },
              ] as const
            ).map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  aria-current={active ? "page" : undefined}
                  onClick={() => navigateTab(tab.id)}
                  className={`px-3.5 py-2 rounded-md text-[15px] font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700 ${
                    active
                      ? "bg-teal-50 text-teal-800 border border-teal-200"
                      : "text-slate-700 border border-transparent hover:bg-slate-100"
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </nav>

          <div className="hidden md:flex items-center gap-2 shrink-0">
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded border text-[13px] font-medium ${
                isReplay
                  ? "bg-amber-50 text-amber-800 border-amber-200"
                  : "bg-emerald-50 text-emerald-800 border-emerald-200"
              }`}
            >
              {isReplay ? (
                <History className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <Activity className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              {isReplay ? "Replay mode" : "Live ingest"}
            </span>

            {health ? (
              <span
                className={`inline-flex items-center px-2.5 py-1 rounded border text-[13px] font-medium ${
                  health.llm_configured
                    ? "bg-emerald-50 text-emerald-800 border-emerald-200"
                    : "bg-slate-100 text-slate-700 border-slate-200"
                }`}
              >
                {health.llm_configured ? "LLM configured" : "Cache / offline LLM"}
              </span>
            ) : null}

            <button
              type="button"
              onClick={() => {
                void syncDashboard();
                if (activeTab === "evaluation") {
                  void loadEvalData();
                }
              }}
              aria-label="Refresh dashboard data"
              title={
                lastSyncedAt
                  ? `Last synced ${formatUtcTime(lastSyncedAt)}`
                  : "Refresh now"
              }
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-slate-200 bg-white text-[13px] font-medium text-slate-700 hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span className="font-mono tabular-nums">
                {lastSyncedAt
                  ? formatUtcTime(lastSyncedAt).replace(" UTC", "")
                  : "Sync"}
              </span>
            </button>
          </div>
        </div>
      </header>

      {/* Honest replay mode banner */}
      {isReplay ? (
        <div
          role="status"
          className="bg-amber-50 border-b border-amber-200 text-amber-950 shrink-0"
        >
          <div className="max-w-[1520px] mx-auto px-4 lg:px-6 py-1.5 text-[13px] flex flex-wrap items-center gap-2">
            <History className="w-4 h-4 text-amber-800 shrink-0" aria-hidden="true" />
            <span>
              <strong className="font-semibold">Replay mode active:</strong>{" "}
              displaying pre-captured lab events from{" "}
              <span className="font-mono">eve_demo.jsonl</span>, not live network traffic.
            </span>
          </div>
        </div>
      ) : null}

      {/* Offline / polling error banner */}
      {isOffline && (stats || groups.length > 0) ? (
        <div
          role="alert"
          className="bg-red-50 border-b border-red-200 text-red-950 shrink-0"
        >
          <div className="max-w-[1520px] mx-auto px-4 lg:px-6 py-1.5 text-[13px] flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <WifiOff className="w-4 h-4 text-red-700 shrink-0" aria-hidden="true" />
              <span>
                Connection to triage server lost — showing last known state
                {lastSyncedAt ? ` (synced ${formatUtcTime(lastSyncedAt)})` : ""}.
              </span>
            </div>
            <button
              type="button"
              onClick={() => void syncDashboard()}
              className="px-3 py-1 rounded border border-red-300 bg-white text-red-900 text-[13px] font-medium hover:bg-red-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-700"
            >
              Reconnect now
            </button>
          </div>
        </div>
      ) : null}

      {/* Main view */}
      <main
        className={`flex-1 max-w-[1520px] w-full mx-auto px-4 lg:px-6 ${
          isTriageSplitLayout
            ? "py-3 lg:min-h-0 lg:flex lg:flex-col"
            : "py-4"
        }`}
      >
        {activeTab === "triage" ? (
          <TriageScreen
            stats={stats}
            groups={groups}
            selectedGroupId={selectedGroupId}
            onSelectGroup={handleSelectGroup}
            detail={detail}
            timeline={timeline}
            initialLoading={initialLoading}
            detailLoading={detailLoading}
            explainingGroupId={explainingGroupId}
            explainError={explainError}
            loadError={loadError}
            isOffline={isOffline}
            onRetryLoad={() => void syncDashboard()}
            onRequestExplain={(id, refresh) => void handleRequestExplain(id, refresh)}
          />
        ) : null}

        {activeTab === "evaluation" ? (
          <EvaluationScreen
            evalData={evalData}
            loading={evalLoading}
            error={evalError}
            onRetry={() => void loadEvalData()}
          />
        ) : null}

        {activeTab === "how-it-works" ? <HowItWorksScreen /> : null}
      </main>
    </div>
  );
}

export default App;
