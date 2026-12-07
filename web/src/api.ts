import type {
  EvalResponse,
  Explanation,
  GroupDetailResponse,
  GroupsResponse,
  GroupTimelineResponse,
  HealthResponse,
  StatsResponse,
} from "./types";

export class ApiError extends Error {
  readonly status: number | null;
  readonly isNetworkError: boolean;

  constructor(message: string, status: number | null = null, isNetworkError = false) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.isNetworkError = isNetworkError;
  }
}

async function requestJson<T>(
  url: string,
  init: RequestInit = {},
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(url, init);
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw err;
    }
    throw new ApiError("Unable to reach the triage server.", null, true);
  }

  if (!response.ok) {
    let detail = `Server returned HTTP ${response.status}`;
    try {
      const payload = (await response.json()) as { detail?: string };
      if (typeof payload.detail === "string" && payload.detail.trim()) {
        detail = payload.detail;
      }
    } catch {
      // Ignore JSON parsing failures on error bodies.
    }
    throw new ApiError(detail, response.status, false);
  }

  return (await response.json()) as T;
}

export function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/health", { signal });
}

export function fetchStats(signal?: AbortSignal): Promise<StatsResponse> {
  return requestJson<StatsResponse>("/api/stats", { signal });
}

export function fetchGroups(signal?: AbortSignal): Promise<GroupsResponse> {
  return requestJson<GroupsResponse>("/api/groups", { signal });
}

export function fetchGroupDetail(
  groupId: string,
  signal?: AbortSignal,
): Promise<GroupDetailResponse> {
  return requestJson<GroupDetailResponse>(
    `/api/groups/${encodeURIComponent(groupId)}`,
    { signal },
  );
}

export function fetchGroupTimeline(
  groupId: string,
  signal?: AbortSignal,
): Promise<GroupTimelineResponse> {
  return requestJson<GroupTimelineResponse>(
    `/api/groups/${encodeURIComponent(groupId)}/timeline`,
    { signal },
  );
}

export function explainGroup(
  groupId: string,
  refresh = false,
): Promise<Explanation> {
  return requestJson<Explanation>(
    `/api/groups/${encodeURIComponent(groupId)}/explain?refresh=${refresh ? "true" : "false"}`,
    {
      method: "POST",
      headers: {
        "X-Requested-With": "triage-ui",
      },
    },
  );
}

export function fetchEval(signal?: AbortSignal): Promise<EvalResponse> {
  return requestJson<EvalResponse>("/api/eval", { signal });
}
