# Handover

## 2026-12-07 23:40 - built and tested end to end

Working: live lab, replay mode, real Gemini calls, offline cache. Rules that bite: free-tier Gemini rate-limits quickly, so click Explain sparingly before the demo or set `LLM_FORCE_CACHE=1` in `.env`; recreate `sensor` whenever `victim` is recreated; `.env` changes need `docker compose up -d`.

## Rules that bite

1. Public repo: no secrets, personal data, or college and people names.
2. Never print or commit `.env`. Only the `app` service gets it.
3. Attack traffic only inside the `lab` network (`internal: true`).
4. Alert text is hostile everywhere: prompts, UI (`textContent` only), logs.
5. The LLM advises. No code path may act on its answer.
6. Do not commit Suricata config, upstream rules or `upstream/`.
7. Recreating `victim` requires recreating `sensor`.
8. Nothing is "working" until it has been run; cached answers are always labelled.
9. Grouping and ranking never depend on the LLM or free text.

## 2026-12-07

Planning done. Start with Phase 0 in [docs/worker-tasks.md](docs/worker-tasks.md). Unverified and to settle first: rules fire on `jasonish/suricata:8.0.8`, `eve.json` ownership, sensor healthcheck, shape of the `dns` object, `response_format` on both Gemini models.
