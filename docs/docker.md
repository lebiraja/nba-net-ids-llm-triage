# Docker

Status: verified in Phase 0 (`app`, `victim`, `sensor`, `client`, `attacker` ran end-to-end; all 6 rules fired).

## Services

| Service | Image | Network | Notes |
|---|---|---|---|
| `app` | built from multi-stage `./Dockerfile` (`node:22-alpine` builds `web/`, `python:3.12-slim` runtime) | default | port `127.0.0.1:8087:8000`, user `1000:1000`, volumes `eve-logs:/var/log/suricata:ro`, `app-data:/data`, `./cache:/srv/cache`, `./eval:/srv/eval` (so evaluation results persist); env file `.env` |
| `victim` | `python:3.12-slim` | `lab` at `172.31.77.10` | `python /lab/victim.py`, `./lab:/lab:ro` |
| `sensor` | `jasonish/suricata:8.0.8` | `network_mode: "service:victim"` | `-i eth0 -S /lab/local.rules -k none`, caps `NET_ADMIN`, `NET_RAW`, `SYS_NICE`, `PUID=1000`, `PGID=1000`, volumes `eve-logs:/var/log/suricata`, `./lab:/lab:ro` |
| `attacker` | `python:3.12-slim` | `lab` at `172.31.77.20` | profile `traffic`, `./lab:/lab:ro`, command `python /lab/traffic.py attack` |
| `client` | `python:3.12-slim` | `lab` at `172.31.77.30` | profile `traffic`, `./lab:/lab:ro`, command `python /lab/traffic.py benign` |

Networks: `lab` has `internal: true` and `ipam` subnet `172.31.77.0/24`.

`env_file` is written as `- path: .env` with `required: false`, so tests run in a git worktree that has no `.env`. Do not set a top-level `name:`.

`-k none` turns off checksum validation, which offloading on virtual interfaces would otherwise break.

## Healthchecks

| Service | Check |
|---|---|
| app | `python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"` |
| victim | same pattern against `:8080/` (not `/healthz`, which a rule matches) |
| sensor | `suricatasc -c uptime` (verified healthy in Phase 0 on `jasonish/suricata:8.0.8`; `eve.json` created owned by `1000:1000` and readable by `app`) |

`sensor` depends on `victim` healthy. `app` does not depend on the sensor, so it still starts in replay mode.

## Images

| Image | Check on 2026-12-07 |
|---|---|
| `jasonish/suricata:8.0.8` | pulled and verified in Phase 0 |
| `python:3.12-slim` | present in local image cache |
| `node:22-alpine` | present in local image cache (multi-stage UI build) |

Pull both before the visit so the demo needs no downloads.

## Commands

```bash
docker compose up -d --build                      # app, victim, sensor
docker compose run --rm client                    # benign traffic
docker compose run --rm attacker                  # attack scenarios
docker compose run --rm --no-deps --build app pytest
docker compose down                               # keeps volumes
docker compose down -v                            # deletes alerts and the database
```

Replay mode (no lab needed): `docker compose -f docker-compose.yml -f docker-compose.replay.yml up -d app`. The override sets `EVE_PATH=/srv/fixtures/eve_demo.jsonl`, `MODE=replay`, and a separate `DB_PATH`.

If `victim` is recreated, recreate `sensor` too: it holds the old network namespace.
