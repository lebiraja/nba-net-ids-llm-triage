# Intrusion alerts explained by an LLM

A teaching lab that groups Suricata alerts, ranks them, and explains each group with a suggested action.

**Status: planned, not built yet.** See [PLAN.md](PLAN.md).

## Problem

An intrusion detection system raises many repetitive alerts with short rule names. A learner cannot easily tell which matter or what to do next.

## What it will do

1. Run Suricata against traffic generated inside an isolated Docker network.
2. Group related alerts and rank the groups with fixed, testable rules.
3. On request, ask an LLM to explain a group and suggest an action. It only advises; nothing is executed.
4. Show this on a small web dashboard.

Alert content is written by whoever sent the traffic, so the design treats it as hostile input ([controls](docs/architecture.md#prompt-injection-and-trust-boundaries)).

## Ours and upstream

| Upstream | Ours |
|---|---|
| Suricata (detection engine), the container image, the Gemini API | lab traffic and rules, ingest, grouping, ranking, explanation layer, dashboard, evaluation, lab manual |

Similar projects exist; see [docs/upstream-notes.md](docs/upstream-notes.md).

## Quick start (planned, not built yet)

```bash
cp .env.example .env          # add your API key
docker compose up -d --build
docker compose run --rm client
docker compose run --rm attacker
# open http://localhost:8087
```

Alert data is sent to a cloud LLM. Use lab traffic only. Run the traffic scripts only inside this lab.

## Documents

[Index](docs/README.md)

## Team

Faculty in charge: `<to fill>` · Students: `<to fill>` · Dates: `<to fill>`
