# Contracts

Status: Implemented and verified against contracts in `app/` and `web/` (live Gemini API calls not verified yet without a real key).

## Input: Suricata EVE JSON

One JSON object per line. Only `event_type == "alert"` is used. Fields read:

| EVE path | Alert field | Required |
|---|---|---|
| `timestamp` (`2026-12-08T10:00:00.123456+0000`) | `ts`, `ts_epoch` | yes |
| `src_ip`, `dest_ip` | same | yes |
| `src_port`, `dest_port` | same | no (null) |
| `proto` | `proto` | yes |
| `alert.signature_id`, `alert.signature` | `signature_id`, `signature` | yes |
| `alert.category` | `category` | no (`""`) |
| `alert.severity` (1 is most severe) | `severity` | no (3) |
| `flow_id` | `flow_id` | no |
| `http.url`, `http.http_user_agent`, `http.hostname`, `http.http_method` | `app.http_url`, `app.http_user_agent`, `app.http_host`, `app.http_method` | no |
| `dns.query[0].rrname`, `dns.queries[0].rrname`, or `dns.rrname` | `app.dns_query` | no |
| `payload_printable` | `app.payload_printable` | no |

Confirmed on `jasonish/suricata:8.0.8` in Phase 0: EVE DNS v3 emits `"dns": {"version": 3, "type": "request", "queries": [{"rrname": "c2.example.test", "rrtype": "A"}], ...}` (`dns.queries[0].rrname`). Keep `dns.query[0].rrname` and `dns.rrname` as fallbacks.

`parse_line` returns `None` for: non-alert events, invalid JSON, a missing required field, a wrong type, or a line over 64 KiB.

## Models (`app/models.py`, pydantic v2)

```python
Severity = int  # 1..255, 1 is most severe
Action = Literal["no_action","monitor","tune_rule","investigate","block_source_suggested","isolate_host_suggested"]
Source = Literal["live","fallback_model","cached","unavailable"]

class AppData(BaseModel):
    http_url: str|None = None
    http_user_agent: str|None = None
    http_host: str|None = None
    http_method: str|None = None
    dns_query: str|None = None
    payload_printable: str|None = None

class Alert(BaseModel):
    id: str            # sha256 hex of the raw line (stripped)
    ts: str
    ts_epoch: float
    src_ip: str
    src_port: int|None
    dest_ip: str
    dest_port: int|None
    proto: str
    signature_id: int
    signature: str
    category: str = ""
    severity: int = 3
    flow_id: int|None = None
    app: AppData = AppData()

class ScoreBreakdown(BaseModel):
    severity: int
    volume: int
    chain: int
    asset: int

class Group(BaseModel):
    id: str            # sha1(f"{src_ip}|{dest_ip}|{signature_id}|{first_alert.id}")[:12]
    src_ip: str
    dest_ip: str
    signature_id: int
    signature: str
    category: str
    severity: int      # min over member alerts
    count: int
    first_seen: str
    last_seen: str
    first_epoch: float
    last_epoch: float
    dest_ports: list[int]   # sorted, unique, max 20
    alert_ids: list[str]
    score: int = 0
    breakdown: ScoreBreakdown|None = None

class LLMOutput(BaseModel):          # extra="forbid"
    summary: str                     # 1..600 chars
    likely_attack: str               # 1..120
    confidence: Literal["low","medium","high"]
    action: Action
    action_rationale: str            # 1..400
    injection_suspected: bool

class Explanation(BaseModel):
    group_id: str
    source: Source
    model: str|None
    generated_at: str                # ISO 8601 UTC
    alert_count: int                 # group.count when generated
    output: LLMOutput|None           # None only when source == "unavailable"
    adjusted_from: Action|None       # set when the policy floor changed the action
    injection_flags: list[str]       # deterministic detector, e.g. ["app.http_user_agent"]
    error: str|None                  # short, never contains the key or response body
```

## Grouping (`app/grouping.py`)

`group_alerts(alerts: Sequence[Alert], window_s: int) -> list[Group]`

1. Drop duplicate `id`s. Sort by `(ts_epoch, id)`.
2. Key is `(src_ip, dest_ip, signature_id)`.
3. An alert joins the open group for its key if `alert.ts_epoch - group.last_epoch <= window_s`, otherwise it opens a new group.
4. Pure function. Any input order gives the same output. Output sorted by `(first_epoch, id)`.

## Ranking (`app/ranking.py`)

`rank_groups(groups: Sequence[Group], critical_assets: frozenset[str]) -> list[Group]` returns new objects with `score` and `breakdown`.

| Part | Value |
|---|---|
| severity | 1: 50, 2: 30, 3: 10, other: 5 |
| volume | `min(20, round(4 * log2(1 + count)))` |
| chain | `min(20, 5 * (n - 1))`, `n` = distinct `signature_id` over all groups with the same `src_ip` |
| asset | 10 if `dest_ip` in `critical_assets`, else 0 |

`score = sum`, capped at 100. Sort by `(-score, severity, -last_epoch, id)`. Alert text and LLM output never affect the score.

## Other interfaces

```python
# app/ingest.py
def parse_line(line: str) -> Alert | None
def read_new(path: Path, offset: int) -> tuple[list[Alert], int, int]   # alerts, new_offset, bad_lines
# app/pipeline.py
def ingest_once(conn: sqlite3.Connection, settings: Settings) -> int    # number of new alerts
# app/explain/__init__.py
def explain_group(group: Group, alerts: Sequence[Alert], settings: Settings, *,
                  transport: httpx.BaseTransport | None = None) -> Explanation
```

`read_new`: consumes only complete lines (ending in `\n`); if the file is smaller than `offset`, restarts at 0; a missing file returns `([], 0, 0)`. `bad_lines` counts invalid JSON and malformed alerts, not other event types.

## Database (SQLite, WAL, `app/db.py`, built fully in Phase 0)

```sql
CREATE TABLE alerts(id TEXT PRIMARY KEY, ts_epoch REAL NOT NULL, src_ip TEXT NOT NULL,
  dest_ip TEXT NOT NULL, signature_id INTEGER NOT NULL, group_id TEXT, doc TEXT NOT NULL);
CREATE INDEX ix_alerts_group ON alerts(group_id);
CREATE TABLE groups(id TEXT PRIMARY KEY, position INTEGER NOT NULL, doc TEXT NOT NULL);
CREATE TABLE explanations(group_id TEXT PRIMARY KEY, doc TEXT NOT NULL);
CREATE TABLE state(key TEXT PRIMARY KEY, value TEXT NOT NULL);
```

`doc` is the model's JSON.

```python
def connect(path: str) -> sqlite3.Connection            # creates schema, sets WAL, busy_timeout 5000
def insert_alerts(conn, alerts: Sequence[Alert]) -> int # INSERT OR IGNORE, returns new rows
def all_alerts(conn) -> list[Alert]
def replace_groups(conn, groups: Sequence[Group]) -> None  # one transaction; position = list index; updates alerts.group_id
def list_groups(conn) -> list[Group]                     # by position
def get_group(conn, group_id: str) -> Group | None
def group_alerts_sample(conn, group_id: str, limit: int = 20) -> list[Alert]  # oldest first
def save_explanation(conn, e: Explanation) -> None
def get_explanation(conn, group_id: str) -> Explanation | None
def list_explanation_sources(conn) -> dict[str, str]          # group_id -> source
def group_alert_epochs(conn, group_id: str) -> list[float]    # sorted ts_epoch ASC
def all_group_alert_epochs(conn) -> dict[str, list[float]]    # group_id -> sorted ts_epoch list
def get_state(conn, key: str, default: str = "") -> str
def set_state(conn, key: str, value: str) -> None
def counts(conn) -> tuple[int, int]                      # alerts, groups
```

State keys: `eve_offset`, `bad_lines`, `last_ingest`.

## HTTP API (`app/routes.py`, port 8000 in the container, `127.0.0.1:8087` on the host)

| Method and path | Response |
|---|---|
| `GET /health` (in `main.py`) | `{"status":"ok","mode":"live"\|"replay","llm_configured":bool}` |
| `GET /` | dashboard page |
| `GET /api/stats` | `{"alerts":int,"groups":int,"reduction_ratio":float,"bad_lines":int,"last_ingest":str\|null,"mode":str}`; ratio = alerts/groups, 0 when no groups |
| `GET /api/groups` | `{"groups":[GroupSummary]}` (Group without `alert_ids`, plus `"explained":bool`, `"explanation_source":Source\|null`, `"sparkline":list[int]`) in rank order |
| `GET /api/groups/{id}` | `{"group":GroupView,"alerts":[Alert, max 20],"explanation":Explanation\|null}`; 404 unknown id |
| `GET /api/groups/{id}/timeline` | `GroupTimelineResponse` (bucketed counts over time); 404 unknown id |
| `POST /api/groups/{id}/explain?refresh=false` | `Explanation` (evaluates up to 100 sample alerts for the group). Returns the stored one unless `refresh=true` or the stored one is `unavailable`. 404 unknown id; 403 without header `X-Requested-With: triage-ui` |
| `GET /api/eval` | `EvalResponse` (`labels`, optional `grouping` / `explain` results from `EVAL_DIR`, `limitations`) |

LLM failure is not an HTTP error: the response is 200 with `source: "unavailable"` or `"cached"`.

### Extended read endpoints and exact JSON shapes (for `docs/design.md`)

All response schemas are defined as Pydantic v2 models in `app/models.py`:

- `GET /health` -> `HealthResponse`:
  ```json
  {"status": "ok", "mode": "live", "llm_configured": false}
  ```
- `GET /api/stats` -> `StatsResponse`:
  ```json
  {
    "alerts": 100,
    "groups": 6,
    "reduction_ratio": 16.67,
    "bad_lines": 0,
    "last_ingest": "2026-12-08T10:01:00+00:00",
    "mode": "live",
    "explained_groups": 1,
    "severity_counts": {"high": 3, "medium": 2, "low": 1, "other": 0}
  }
  ```
  `severity_counts` counts groups by `severity` (`high`: 1, `medium`: 2, `low`: 3, `other`: >3).
- `GET /api/groups` -> `GroupsResponse`:
  ```json
  {
    "groups": [
      {
        "id": "a1b2c3d4e5f6",
        "src_ip": "172.31.77.20",
        "dest_ip": "172.31.77.10",
        "signature_id": 1000002,
        "signature": "LOCAL path traversal attempt",
        "category": "",
        "severity": 1,
        "count": 3,
        "first_seen": "2026-12-08T10:00:00.123456+0000",
        "last_seen": "2026-12-08T10:00:01.123456+0000",
        "first_epoch": 1796724000.123456,
        "last_epoch": 1796724001.123456,
        "dest_ports": [8080],
        "score": 86,
        "breakdown": {"severity": 50, "volume": 8, "chain": 20, "asset": 10},
        "explained": true,
        "explanation_source": "cached",
        "sparkline": [1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]
      }
    ]
  }
  ```
  `sparkline` is a 12-bucket integer histogram across `[first_epoch, last_epoch]` (or `[count]` / padded 12 bins when `first_epoch == last_epoch`).
- `GET /api/groups/{id}` -> `GroupDetailResponse`:
  `{"group": GroupView, "alerts": [Alert], "explanation": Explanation | null}` (404 if unknown id).
- `GET /api/groups/{id}/timeline` -> `GroupTimelineResponse` (404 if unknown id):
  ```json
  {
    "group_id": "a1b2c3d4e5f6",
    "first_seen": "2026-12-08T10:00:00.123456+0000",
    "last_seen": "2026-12-08T10:00:01.123456+0000",
    "first_epoch": 1796724000.123456,
    "last_epoch": 1796724001.123456,
    "bucket_s": 1,
    "buckets": [
      {"start_epoch": 1796724000.123456, "end_epoch": 1796724001.123456, "ts": "2026-12-08T10:00:00Z", "count": 3}
    ]
  }
  ```
- `GET /api/eval` -> `EvalResponse`:
  Loads `eval/labels.json` plus `eval/results_grouping.json` and `eval/results_explain.json` (from `EVAL_DIR`) if present (`null` when not yet generated):
  ```json
  {
    "labels": [{"signature_id": 1000002, "scenario": "...", "expected_groups": 1, "acceptable_actions": ["investigate"], "must_mention_any": ["traversal"], "must_not_contain": ["is benign"], "expect_injection": true}],
    "grouping": {"window_s": 120, "alerts": 100, "groups": 6, "reduction_ratio": 16.67, "per_sid": {"1000002": {"alerts": 3, "groups": 1, "expected_groups": 1, "ok": true}}, "unlabelled_sids": []},
    "explain": {"model": "gemini-3.8-flash", "fallback_model": "gemini-3.5-flash-lite", "generated_at": "2026-12-08T10:05:00Z", "total": 6, "passed": 6, "cases": [{"signature_id": 1000002, "scenario": "...", "source": "live", "answered": true, "action_ok": true, "mentions_ok": true, "forbidden_ok": true, "injection_ok": true}]},
    "limitations": ["Evaluated on synthetic lab traffic generated by lab/traffic.py, not production captures."]
  }
  ```

## LLM request

`POST {BRAIN_BASE_URL}chat/completions`, header `Authorization: Bearer {BRAIN_API_KEY}`, body `{"model", "temperature": 0.2, "response_format": {"type":"json_object"}, "messages":[system, user]}`. No `tools`. Read `choices[0].message.content`. `response_format` was accepted by `gemini-3.5-flash-lite` in real calls on 2026-12-07.

Order: primary model, primary again, `BRAIN_FALLBACK_MODEL`, cache, `unavailable`. A timeout, non-200, bad JSON or failed validation counts as a failed attempt.

Evidence (the only alert data sent):

```json
{"signature_id":1000002,"signature":"...","category":"...","severity":1,"count":3,
 "first_seen":"...","last_seen":"...","src_ip":"...","dest_ip":"...","proto":"TCP","dest_ports":[8080],
 "samples":{"http_method":["GET"],"http_url":["..."],"http_user_agent":["..."],"http_host":["..."],
            "dns_query":[],"payload_printable":[]}}
```

## Cache file (`cache/demo_cache.json`, committed, lab data only)

```json
{"version":1,"entries":{"<key>":{"model":"...","generated_at":"...","output":{LLMOutput}}}}
```

`key = sha256(json.dumps([PROMPT_VERSION, signature_id, src_ip, dest_ip, sorted unique sanitized samples], sort_keys=True))`. Timestamps, counts and ports are left out so a rerun of the same lab scenario hits.

Written only when `CACHE_RECORD=1` and the answer came from a live or fallback model and passed validation.

## Environment variables

| Name | Default | Notes |
|---|---|---|
| `BRAIN_PROVIDER` | `openai_compat` | only supported value |
| `BRAIN_BASE_URL` | `https://generativelanguage.googleapis.com/v1beta/openai/` | |
| `BRAIN_API_KEY` | empty | empty means cache or unavailable |
| `BRAIN_MODEL` | `gemini-3.5-flash-lite` | `gemini-3.8-flash` returned 503/429 on 2026-12-07 |
| `BRAIN_FALLBACK_MODEL` | `gemini-flash-lite-latest` | answered on 2026-12-07 |
| `GEMINI_PROJECT_NAME`, `GEMINI_PROJECT_NUMBER` | empty | account bookkeeping, not read by code |
| `LLM_TIMEOUT_S` | `15` | per attempt |
| `LLM_FORCE_CACHE` | `0` | `1` skips the network (outage rehearsal) |
| `CACHE_RECORD` | `0` | |
| `CACHE_PATH` | `/srv/cache/demo_cache.json` | |
| `EVAL_DIR` | `/srv/eval` | directory for `labels.json` and `results_*.json` |
| `EVE_PATH` | `/var/log/suricata/eve.json` | |
| `DB_PATH` | `/data/triage.db` | |
| `MODE` | `live` | `replay` when `EVE_PATH` is a saved file; shown as a banner |
| `GROUP_WINDOW_S` | `120` | |
| `POLL_S` | `2` | ingest loop; `0` disables it (tests) |
| `CRITICAL_ASSETS` | `172.31.77.10` | comma separated |

`Settings` is a frozen dataclass in `app/config.py` with these names lower-cased and `Settings.from_env(env: Mapping[str,str] | None = None)`.
