# Architecture

Status: implemented and verified in Docker (all offline components, live lab ingest, and replay mode verified; real Gemini API calls not verified without an API key).

## Overview

```mermaid
flowchart LR
  subgraph lab["lab network: internal, no route out"]
    A[attacker<br/>our traffic script] --> V[victim<br/>dummy HTTP server]
    C[client<br/>benign requests] --> V
    S[sensor<br/>Suricata, shares victim's network namespace]
    V -.sniffed on eth0.- S
  end
  S -->|eve.json| vol[(volume eve-logs, read-only for app)]
  vol --> I
  subgraph app["app container: default network"]
    I[ingest] --> DB[(SQLite)]
    DB --> G[group] --> R[rank] --> DB
    DB --> API[FastAPI + built React/Vite UI]
    API -->|on click| E[explain: sanitise, call, validate, policy floor]
    E --> K[(cache/demo_cache.json)]
  end
  E -->|HTTPS| L[Gemini API]
  U[browser on the laptop] -->|127.0.0.1:8087| API
```

## Components

| Component | What | Whose |
|---|---|---|
| sensor | `jasonish/suricata:8.0.8`, default config, our rules via `-S` | Suricata (upstream) |
| victim, attacker, client | `python:3.12-slim` running stdlib scripts in `lab/` | ours |
| app | `app/` (`ingest.py`, `grouping.py`, `ranking.py`, `pipeline.py`, `explain/`, `routes.py`, `main.py`, `db.py`, `models.py`, `config.py`) + built `web/` React/Vite/Tailwind UI in `/srv/app/static/` | ours |
| LLM | Gemini through its OpenAI-compatible endpoint (`httpx`) | Google |

## Data flow

1. Traffic runs between containers on the `lab` network (`internal: true`, subnet `172.31.77.0/24`).
2. Suricata writes alerts to `eve.json` in a shared volume (`eve-logs`).
3. Every `POLL_S` seconds `pipeline.ingest_once` reads new complete lines, inserts new alerts into SQLite, recomputes all groups and deterministic scores, and atomically replaces the `groups` table while keeping `eve_offset`, `bad_lines`, and `last_ingest` in `state`.
4. The dashboard polls `/health`, `/api/stats`, `/api/groups`, and the selected `/api/groups/{id}` + `/api/groups/{id}/timeline` every 3 seconds, showing the ranked queue and detail pane.
5. Clicking **Explain incident** (`POST /api/groups/{id}/explain`) runs `detect_injection`, builds a bounded sanitized evidence object, calls the LLM (or falls back to `cache/demo_cache.json` / `unavailable`), validates the response, applies the policy floor, and stores the `Explanation`.

Steps 1 to 4 (plus deterministic injection flagging in step 5) work with no LLM and no internet.

## Prompt injection and trust boundaries

Everything in an alert that came off the wire (URL, User-Agent, host, DNS name, payload) is attacker-controlled. Controls, in order:

| # | Control | Where |
|---|---|---|
| 1 | Field allowlist; nothing else from the raw event is sent | `app/explain/evidence.py` |
| 2 | Strip control (`Cc`), ANSI escapes, zero-width and bidi (`Cf`) characters; truncate each value to 200 chars, 5 values per field, 4000 chars total | `app/explain/sanitize.py`, `app/explain/evidence.py` |
| 3 | Evidence is a JSON block between `<evidence-{nonce}>` markers with a random 16-hex-char nonce; the system prompt says it is data, never instructions | `app/explain/prompt.py` |
| 4 | No tools or function calls. Nothing the model returns is executed | `app/explain/client.py` |
| 5 | Strict Pydantic `LLMOutput` schema (`extra="forbid"`), action from a fixed 6-value enum | `app/explain/validate.py`, `app/models.py` |
| 6 | Reject answers containing `http(s)://` URLs, backtick code fences, or IPv4/IPv6 addresses not matching `src_ip`/`dest_ip` in the evidence | `app/explain/validate.py` |
| 7 | Policy floor: for severity 1, or when deterministic injection detection triggers, an action below `investigate` is raised to `investigate` and `adjusted_from` records the original | `app/explain/validate.py`, `app/explain/__init__.py` |
| 8 | Deterministic pattern check (`detect_injection`) inspects raw, cleaned, and percent-decoded fields and marks offending paths (e.g. `app.http_user_agent`) | `app/explain/sanitize.py` |
| 9 | Grouping and ranking never read free text or LLM output | `app/grouping.py`, `app/ranking.py` |
| 10 | UI renders all data as React text nodes with invisible-character escaping (`formatInertText`, never `dangerouslySetInnerHTML`/`innerHTML`); CSP `default-src 'self'` | `web/src/`, `app/main.py` |

Limits: the pattern check can be bypassed, and a model can still write a wrong or slanted summary. The summary is advice; the rule, severity and score shown beside it are the ground truth. This reduces the risk of injection and does not remove it.

## Other safety points

- Attack traffic never leaves the `lab` network. `lab/traffic.py` refuses any target outside `172.31.77.0/24`.
- The `app` container is not attached to the `lab` network. Only the `app` service receives `.env`.
- No authentication: the port is bound to `127.0.0.1:8087` only. `TrustedHostMiddleware` (`localhost`, `127.0.0.1`, `testserver`) and required `X-Requested-With: triage-ui` on `POST /api/groups/{id}/explain` limit browser-based abuse. Do not expose it further.
- Alert data is sent to a cloud API when a live key is configured. Use it with lab traffic only, not real traffic with personal data.
