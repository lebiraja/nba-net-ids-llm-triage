# Intrusion alerts explained by an LLM

A teaching lab that captures Suricata alerts in an isolated Docker network, groups and ranks them deterministically, and optionally explains each incident with an LLM behind strict prompt-injection guardrails.

**Status: built and tested end to end in the Docker lab, including real Gemini calls (2026-12-07).** See [STATUS.md](STATUS.md) and [PLAN.md](PLAN.md).

## Problem

An intrusion detection system raises many repetitive alerts with terse rule names. A learner cannot easily tell which matter or what to do next.

## What it does

1. Runs `jasonish/suricata:8.0.8` inside an `internal: true` Docker bridge network (`172.31.77.0/24`) with six local rules (`lab/local.rules`) and synthetic `client`/`attacker` scripts (`lab/traffic.py`).
2. Ingests `eve.json` incrementally, groups alerts by `(src_ip, dest_ip, signature_id)` within `GROUP_WINDOW_S` (default `120` s), and ranks incidents with a fixed, transparent 0–100 score (`severity + volume + chain + asset`).
3. On click (`POST /api/groups/{id}/explain`), runs deterministic prompt-injection detection (`detect_injection`), builds a sanitized allowlisted evidence JSON object (`<= 4000` chars), and calls the configured LLM with a primary -> primary -> fallback -> `cache/demo_cache.json` -> `unavailable` chain. The model only advises; nothing is executed.
4. Serves a React 18 + TypeScript + Vite + Tailwind dashboard (`web/`, built into `/srv/app/static`) on `http://localhost:8087` with **Triage**, **Evaluation**, and **How it works** screens and **Replay mode**.

Alert content is written by whoever sent the traffic, so the design treats it as hostile input ([controls](docs/architecture.md#prompt-injection-and-trust-boundaries)).

## Measured results (2026-12-07, our own lab traffic)

- Grouping: 145 alerts in the captured fixture become 6 incidents (24.2x), as labelled.
- Explanation checks with real calls (`gemini-3.5-flash-lite`, fallback `gemini-flash-lite-latest`), four runs of 6 incidents: 6/6, 6/6, 3/6, 6/6. The 3/6 run had three incidents left unanswered by free-tier rate limits (HTTP 429), not wrong answers.
- The checks are keyword and action checks against our own labels (`eval/labels.json`, not yet reviewed by a person who knows IDS alerts). They do not prove every sentence is correct: one live answer named the wrong address for the DNS server, and one cached summary printed field names instead of addresses and was regenerated.
- `cache/demo_cache.json` holds 6 real model answers, read before committing. With `LLM_FORCE_CACHE=1` all 6 incidents answer from it and are labelled "Cached answer".
- `gemini-3.8-flash` returned 503/429 on almost every call that day, so it is not the default.

![Triage screen](docs/screenshots/triage-1366x768.png)

## Ours and upstream

| Upstream | Ours |
|---|---|
| Suricata (detection engine), `jasonish/suricata:8.0.8`, the Gemini API | lab traffic and rules, ingest, grouping, ranking, explanation layer, FastAPI routes, React dashboard, evaluation harness, lab manual |

Similar projects exist; see [docs/upstream-notes.md](docs/upstream-notes.md).

## Quick start

### Live isolated lab

```bash
cp .env.example .env                    # optional unless adding BRAIN_API_KEY
docker compose up -d --build --wait     # starts app, victim, sensor and waits until healthy
docker compose run --rm client          # 60 benign GET /healthz requests
docker compose run --rm attacker        # port scan, traversal (with injected UA), SQLi, brute force, DNS C2
# open http://localhost:8087
```

Without a real `BRAIN_API_KEY` all 6 incidents populate, deterministic injection flagging still marks `app.http_user_agent` on the path traversal incident (`sid:1000002`), and **Explain incident** answers from the labelled cache, or shows `Unavailable` when there is no cached entry.

### Replay mode (no sensor required)

```bash
docker compose -f docker-compose.yml -f docker-compose.replay.yml up -d --build --wait app
# open http://localhost:8087
```

When finished, stop and remove volumes with:

```bash
docker compose down -v
```

## Tests and evaluation

```bash
docker compose run --rm --no-deps --build app pytest -q
docker run --rm -v "$PWD/web:/src:ro" node:22-alpine sh -c "cp -r /src /tmp/w && cd /tmp/w && rm -rf node_modules dist && npm ci && npm test && npm run build"
docker compose run --rm --no-deps app python -m eval.grouping_eval
```

Measured deterministic grouping evaluation (`tests/fixtures/eve_demo.jsonl`, `window_s=120`): **145 alerts -> 6 groups (24.17x reduction)**, 6/6 SIDs matching `eval/labels.json`.


Alert data is sent to a cloud LLM when a key is configured and **Explain incident** is clicked. Use lab traffic only. Run the traffic scripts only inside this lab.

## Documents

[Index](docs/README.md)

## Team

Faculty in charge: `<to fill>` · Students: `<to fill>` · Dates: `<to fill>`
