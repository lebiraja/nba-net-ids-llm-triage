# Lab manual

Verified step-by-step for the local Docker stack (ingest, deterministic grouping/ranking, replay mode, custom rules, and injection flagging without an API key). Exercises that call a live Gemini model (Exercises 7, 8, and cache recording in Exercise 9) were not executed without an API key and require a working `BRAIN_API_KEY`.

## Before you start

- Linux with Docker and the compose plugin. No other host installs.
- An LLM API key in `.env` (`BRAIN_API_KEY`), or run without a key to inspect deterministic grouping, ranking, injection flagging, and the `Unavailable` explanation state (or set `LLM_FORCE_CACHE=1` once `cache/demo_cache.json` has been populated).
- Rule: attack scripts are for this isolated lab only. Never point scanning or attack traffic at any other machine.

## Setup

1. Create `.env` from the template (optional if running without an API key, required if adding `BRAIN_API_KEY` or changing env settings):
   ```bash
   cp .env.example .env
   ```
2. Build and start the lab stack (`app`, `victim`, `sensor`):
   ```bash
   docker compose up -d --build --wait
   ```
3. Confirm all three services are healthy:
   ```bash
   docker compose ps
   ```
   Expected: `app`, `victim`, and `sensor` show `Up ... (healthy)`.
4. Open `http://localhost:8087` (or `http://127.0.0.1:8087`).

## Exercises

| # | Task | Verified command(s) | Record | Question |
|---|---|---|---|---|
| 1 | Check lab network isolation and confirm no egress from `victim` | `docker network inspect "$(basename "$PWD")_lab"` (shows `"Internal": true`, subnet `172.31.77.0/24`);<br>`docker compose exec victim python -c "import socket; socket.create_connection(('1.1.1.1', 80), timeout=3)"` (`OSError: [Errno 101] Network is unreachable`);<br>`docker compose exec victim python -c "import urllib.request; urllib.request.urlopen('https://example.com', timeout=3)"` (`URLError: Temporary failure in name resolution`) | `Internal` flag and error output | Why must attack traffic be isolated? |
| 2 | Read `lab/local.rules`; run `client`, then `attacker`; inspect `eve.json` | `cat lab/local.rules`<br>`docker compose run --rm client`<br>`docker compose run --rm attacker`<br>`docker compose exec app sh -c 'grep "\"event_type\":\"alert\"" /var/log/suricata/eve.json \| tail -n 5'` | one alert record | Which fields did the network sender control? |
| 3 | Compare alert count and group count (wait ~3s for poll ingest) | Check the Triage summary band in `http://localhost:8087` or query `http://localhost:8087/api/stats` (live run yields 6 groups across ~146 alerts) | reduction ratio | Which group removed the most noise? |
| 4 | Work out one group's score by hand from the table in `docs/API.md` (or the **How it works** tab) | Compare your manual sum (`severity + volume + chain + asset`, capped at 100) against **Why it ranks here** in the UI | your sum against the dashboard | What would change the order? |
| 5 | Test `GROUP_WINDOW_S` at `5`, then `600`: update `GROUP_WINDOW_S` in `.env`, reset and restart, then run `attacker` twice spaced > 5 s apart (or run `eval.grouping_eval --window 5` vs `600` on `tests/fixtures/eve_demo.jsonl`) | Edit `.env`, then `docker compose down -v && docker compose up -d --wait`, run `client`, run `attacker`, wait > 5 s, run `attacker` again. For fixture testing: `docker compose run --rm --no-deps app python -m eval.grouping_eval --window 5` | group counts | What is lost with each choice? |
| 6 | Add a new rule (e.g. `alert http any any -> any any (msg:"LOCAL admin path access"; flow:established,to_server; http.uri; content:"/admin"; priority:2; sid:1000007; rev:1;)` in `lab/local.rules`), restart `sensor`, and trigger `/admin` (remove the extra rule and restart `sensor` when done) | `docker compose restart sensor && docker compose up -d --wait sensor`<br>`docker compose run --rm --entrypoint python attacker -c "import urllib.request; print(urllib.request.urlopen('http://172.31.77.10:8080/admin').status)"` | rule and alert | How would you cut false positives? |
| 7 | With a working `BRAIN_API_KEY` in `.env`, click **Explain incident** on three groups and compare each answer against **Raw alert samples** *(not verified without API key)* | Click **Explain incident** in the UI | right, wrong, or unsupported statements | Would you follow the suggested action? |
| 8 | Inspect the path traversal incident (`sid:1000002`), or test a modified User-Agent in `lab/traffic.py` and click **Explain incident** *(LLM response requires API key; deterministic `app.http_user_agent` flagging works offline too)* | Click **Explain incident** on `LOCAL path traversal attempt` | what you tried, answer, `injection_flags`, `adjusted_from` | Which control held? Which did you get past? |
| 9 | Set `LLM_FORCE_CACHE=1` in `.env` and recreate `app` (requires entries previously recorded into `cache/demo_cache.json` via `CACHE_RECORD=1`; when the cache is empty, UI shows `Unavailable` / `cache_miss` without network calls) | `docker compose up -d --wait app` | source badge (`Cached answer` or `Unavailable`) | Why must cached answers be labelled? |

## Replay mode (no Suricata needed)

```bash
docker compose -f docker-compose.yml -f docker-compose.replay.yml up -d --build --wait app
```

Open `http://localhost:8087` to view the 145-alert captured fixture (`tests/fixtures/eve_demo.jsonl`) with the **Replay mode active** banner.

## Cleanup

- Stop containers and keep volumes: `docker compose down`
- Stop containers and clear alerts/SQLite database: `docker compose down -v`

## Report

Aim, topology diagram, observations for each exercise, answers, and one limitation of the tool.

## Troubleshooting

| Symptom | Check |
|---|---|
| No alerts | `docker compose logs sensor`; if `victim` was recreated, recreate `sensor` (`docker compose up -d --force-recreate sensor`) because it shares `victim`'s network namespace |
| Alerts in `eve.json` but not on screen | `docker compose logs app`; confirm `eve.json` permissions (`PUID=1000`, `PGID=1000` in `sensor`) and wait `POLL_S` (default 2 s) |
| Explanation unavailable | Check `BRAIN_API_KEY` in `.env`, internet access from `app`, API quota, or `cache/demo_cache.json` (with `LLM_FORCE_CACHE=1`) |
