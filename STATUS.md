# Status

## 2026-12-07 - End-to-end test passed
- 64 pytest, UI tests and build pass; live lab gives 6 incidents; replay mode gives 6; browser check at 1366x768 and 1920x1080 with no console errors or external requests.
- Real Gemini explanation checks: 6/6, 6/6, 3/6 (rate limited), 6/6. Demo cache recorded and verified with `LLM_FORCE_CACHE=1`.
- Default model changed to `gemini-3.5-flash-lite` (primary `gemini-3.8-flash` was failing).

## 2026-12-07: Integration complete (offline & Docker lab verified; live LLM calls not run)

- Merged worker branches `ids-triage`, `ids-explain`, and `ids-ui` cleanly onto Phase 0.
- Verified full automated test suites in Docker:
  - Backend: `pytest` (all 64 tests passing across Phase 0, `tests/triage`, `tests/explain`, and `tests/api`).
  - Frontend: `vitest` (all 7 tests passing) + `tsc -b && vite build` in `node:22-alpine`.
- Verified live Docker Compose lab (`app`, `victim`, `sensor`, `client`, `attacker`):
  - `client` + `attacker` produced 146 alerts collapsing into 6 ranked incidents across all 6 SIDs (`1000001`–`1000006`).
  - Without an API key, `POST /api/groups/{id}/explain` on `sid:1000002` (path traversal) flagged `app.http_user_agent` (`detect_injection`) and returned a clear `unavailable` state (`error: "no_api_key"`).
- Verified replay mode (`docker-compose.replay.yml`): ingested `tests/fixtures/eve_demo.jsonl` (145 alerts -> 6 ranked incidents, 24.17x reduction, `mode: "replay"`).
- Verified deterministic grouping evaluation (`python -m eval.grouping_eval`): 145 alerts -> 6 groups (24.17x), all 6 SIDs matching `eval/labels.json` (`eval/results_grouping.json`).
- Polished Triage UI for `1366x768` and `1920x1080` (compact summary band, independent scrolling for incident queue and detail pane with zero outer page scrollbar, and clear `no_api_key`/`cache_miss` unavailable copy); verified with headless Chromium screenshots across all three tabs.
- Removed worker screenshots (`docs/screenshots/`) and confirmed `eval/results_explain.json` does not exist and `cache/demo_cache.json` remains empty (`{"version": 1, "entries": {}}`).
- Verified `docs/lab-manual.md` commands one by one and updated project documentation.

### Not verified yet

- Real Gemini API calls with a live `BRAIN_API_KEY` (no external LLM calls executed).
- `response_format: {"type": "json_object"}` compatibility on live `gemini-3.8-flash` and `gemini-3.5-flash-lite`.
- Populating `cache/demo_cache.json` (`CACHE_RECORD=1`) and running `python -m eval.explain_eval` against live model outputs (`eval/results_explain.json` remains ungenerated).

## 2026-12-07: Phase 0

- Built Phase 0 scaffold, contracts, Docker setup, Suricata rules, lab scripts, and captured `tests/fixtures/eve_demo.jsonl`.
