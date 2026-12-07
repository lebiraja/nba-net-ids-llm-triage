# Architecture

Status: planned, not built.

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
    DB --> API[FastAPI + static dashboard]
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
| app | ingest, grouping, ranking, explanation, API, dashboard | ours |
| LLM | Gemini through its OpenAI-compatible endpoint | Google |

## Data flow

1. Traffic runs between containers on the `lab` network (`internal: true`, subnet `172.31.77.0/24`).
2. Suricata writes alerts to `eve.json` in a shared volume.
3. Every `POLL_S` seconds `ingest_once` reads new complete lines, stores alerts, recomputes all groups and scores, and replaces the groups table.
4. The dashboard polls `/api/groups` and shows the ranked list.
5. Clicking "Explain" builds a bounded, sanitised evidence object, asks the LLM, validates the answer and stores it.

Steps 1 to 4 work with no LLM and no internet.

## Prompt injection and trust boundaries

Everything in an alert that came off the wire (URL, User-Agent, host, DNS name, payload) is attacker-controlled. Controls, in order:

| # | Control | Where |
|---|---|---|
| 1 | Field allowlist; nothing else from the raw event is sent | `explain/evidence.py` |
| 2 | Strip control, ANSI, zero-width and bidi characters; truncate each value to 200 chars, 5 values per field, 4000 chars total | `explain/sanitize.py` |
| 3 | Evidence is a JSON block between markers with a random nonce; the system prompt says it is data, never instructions | `explain/prompt.py` |
| 4 | No tools or function calls. Nothing the model returns is executed | `explain/client.py` |
| 5 | Strict schema, extra keys rejected, action from a fixed list | `explain/validate.py` |
| 6 | Reject answers containing URLs, code fences, or IP addresses not in the evidence | `explain/validate.py` |
| 7 | Policy floor: for severity 1, or when injection is detected, an action below `investigate` is raised to `investigate` and the original is shown | `explain/validate.py` |
| 8 | Deterministic pattern check marks fields that look like instructions | `explain/sanitize.py` |
| 9 | Grouping and ranking never read free text or LLM output | `grouping.py`, `ranking.py` |
| 10 | UI inserts all data with `textContent`; CSP `default-src 'self'` | `static/` |

Limits: the pattern check can be bypassed, and a model can still write a wrong or slanted summary. The summary is advice; the rule, severity and score shown beside it are the ground truth. This reduces the risk of injection and does not remove it.

## Other safety points

- Attack traffic never leaves the `lab` network. The attack script refuses any target outside `172.31.77.0/24`.
- The app is not attached to the lab network. Only the app container receives `.env`.
- No authentication: the port is bound to `127.0.0.1` only. `TrustedHostMiddleware` and a required request header limit browser-based abuse. Do not expose it further.
- Alert data is sent to a cloud API. Use it with lab traffic only, not real traffic with personal data.
