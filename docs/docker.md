# Docker

Status: verified end-to-end (`app`, `victim`, `sensor`, `client`, `attacker`, replay mode, pytest suite, and Vite/Vitest UI build all verified; live Gemini API calls not verified without a key).

## Services

| Service | Image | Network | Notes |
|---|---|---|---|
| `app` | built from multi-stage `./Dockerfile` (`node:22-alpine` builds `web/`, `python:3.12-slim` runtime) | default | port `127.0.0.1:8087:8000`, user `1000:1000`, volumes `eve-logs:/var/log/suricata:ro`, `app-data:/data`, `./cache:/srv/cache`, `./eval:/srv/eval` (so evaluation results persist); env file `.env` |
| `victim` | `python:3.12-slim` | `lab` at `172.31.77.10` | `python /lab/victim.py`, `./lab:/lab:ro` |
| `sensor` | `jasonish/suricata:8.0.8` | `network_mode: "service:victim"` | `-i eth0 -S /lab/local.rules -k none`, caps `NET_ADMIN`, `NET_RAW`, `SYS_NICE`, `PUID=1000`, `PGID=1000`, volumes `eve-logs:/var/log/suricata`, `./lab:/lab:ro` |
| `attacker` | `python:3.12-slim` | `lab` at `172.31.77.20` | profile `traffic`, `./lab:/lab:ro`, command `python /lab/traffic.py attack` |
| `client` | `python:3.12-slim` | `lab` at `172.31.77.30` | profile `traffic`, `./lab:/lab:ro`, command `python /lab/traffic.py benign` |

Networks: `lab` has `internal: true` and `ipam` subnet `172.31.77.0/24`.

`env_file` is written as `- path: .env` with `required: false`, so tests run in a git worktree that has no `.env`. Note that `docker compose` reads `.env` for `app` environment settings (`BRAIN_API_KEY`, `GROUP_WINDOW_S`, `LLM_FORCE_CACHE`, etc.); update `.env` (or pass `-e` to `docker compose run`) when changing runtime settings. Do not set a top-level `name:`.

`-k none` turns off checksum validation, which offloading on virtual interfaces would otherwise break.

## Healthchecks

| Service | Check |
|---|---|
| `app` | `python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"` |
| `victim` | same pattern against `:8080/` (not `/healthz`, which a rule matches) |
| `sensor` | `suricatasc -c uptime` (`eve.json` created owned by `1000:1000` and readable by `app`) |

`sensor` depends on `victim` healthy. `app` does not depend on `sensor`, so it starts standalone in replay mode.

## Images

| Image | Role |
|---|---|
| `jasonish/suricata:8.0.8` | Suricata IDS sensor |
| `python:3.12-slim` | Python runtime for `app`, `victim`, `attacker`, `client` |
| `node:22-alpine` | Multi-stage frontend build and Vitest test runner |
| `mcr.microsoft.com/playwright:v1.55.0-noble` | Headless Chromium UI verification (optional dev/QA) |

Pull required images before the visit so the demo needs no downloads.

## Commands

```bash
docker compose up -d --build --wait               # start app, victim, sensor and wait until healthy
docker compose run --rm client                    # benign traffic (60 GET /healthz)
docker compose run --rm attacker                  # attack scenarios (5 rules)
docker compose run --rm --no-deps --build app pytest -q
docker run --rm -v "$PWD/web:/src:ro" node:22-alpine sh -c "cp -r /src /tmp/w && cd /tmp/w && rm -rf node_modules dist && npm ci && npm test && npm run build"
docker compose run --rm --no-deps app python -m eval.grouping_eval
docker compose down                               # keeps volumes
docker compose down -v                            # deletes alerts and the database
```

Replay mode (no lab needed):

```bash
docker compose -f docker-compose.yml -f docker-compose.replay.yml up -d --build --wait app
```

The override sets `EVE_PATH=/srv/fixtures/eve_demo.jsonl`, `MODE=replay`, and `DB_PATH=/data/replay.db` (separate from `/data/triage.db`).

If `victim` is recreated, recreate `sensor` too (`docker compose up -d --force-recreate sensor`): it holds the old network namespace.
