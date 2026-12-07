# Status

## 2026-12-07: Phase 0

- Built Phase 0 scaffold: `docker-compose.yml`, `docker-compose.replay.yml`, multi-stage `Dockerfile`, `app/` (`config.py`, `models.py`, `db.py`, `main.py`, and module stubs), `web/` React/Vite/Tailwind/ECharts scaffold with `package-lock.json`, `lab/` (`local.rules`, `victim.py`, `traffic.py`), `eval/labels.json`, `cache/demo_cache.json`, `tests/conftest.py`, `tests/fixtures/eve_edge.jsonl`, and `tests/test_phase0.py`.
- Extended `docs/API.md` and `app/models.py` with exact read schemas (`StatsResponse`, `GroupsResponse`, `GroupDetailResponse`, `GroupTimelineResponse`, `EvalResponse`).
- Verified real Docker lab run: `app`, `victim`, and `sensor` (`jasonish/suricata:8.0.8`, `suricatasc -c uptime` healthy, `eve.json` readable as `1000:1000`); `client` and `attacker` generated 145 alerts across all 6 SIDs (`1000001`..`1000006`) and Suricata 8 EVE DNS v3 (`dns.queries[0].rrname`). Captured to `tests/fixtures/eve_demo.jsonl`.
- LLM API call not executed in Phase 0 (left to `ids-explain` / integration).
- Next: parallel workers `ids-triage`, `ids-explain`, and `ids-ui` in [docs/worker-tasks.md](docs/worker-tasks.md).
