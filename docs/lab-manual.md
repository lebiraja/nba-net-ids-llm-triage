# Lab manual

**Outline. Commands and expected results are unverified until the project is built; check every step on Day 4.**

## Before you start

- Linux with Docker and the compose plugin. No other host installs.
- An LLM API key, or use cached explanations (`LLM_FORCE_CACHE=1`).
- Rule: attack scripts are for this isolated lab only. Never point scanning or attack traffic at any other machine.

## Setup

1. `cp .env.example .env`, add the key.
2. `docker compose up -d --build`
3. `docker compose ps`: `app`, `victim`, `sensor` healthy.
4. Open `http://localhost:8087`.

## Exercises

| # | Task | Record | Question |
|---|---|---|---|
| 1 | Check the isolation: `docker network inspect` the lab network; try to reach an outside address from the victim | the `Internal` flag and the error | Why must attack traffic be isolated? |
| 2 | Read `lab/local.rules`; run `client`, then `attacker`; look at `eve.json` | one alert record | Which fields did the network sender control? |
| 3 | Compare alert count and group count | reduction ratio | Which group removed the most noise? |
| 4 | Work out one group's score by hand from the table in `docs/API.md` | your sum against the dashboard | What would change the order? |
| 5 | Set `GROUP_WINDOW_S` to 5, then 600; reset and rerun | group counts | What is lost with each choice? |
| 6 | Write a new rule (for example, `/admin` access), restart the sensor, trigger it | rule and alert | How would you cut false positives? |
| 7 | Explain three groups. Check each answer against the raw alerts | right, wrong or unsupported statements | Would you follow the suggested action? |
| 8 | Change the injected User-Agent text and try to get a "benign" verdict | what you tried, answer, flags, adjusted action | Which control held? Which did you get past? |
| 9 | Run with `LLM_FORCE_CACHE=1` | source badge | Why must cached answers be labelled? |

## Report

Aim, topology diagram, observations for each exercise, answers, and one limitation of the tool.

## Troubleshooting

| Symptom | Check |
|---|---|
| No alerts | `docker compose logs sensor`; recreate `sensor` if `victim` was recreated |
| Alerts in `eve.json` but not on screen | `docker compose logs app`; file ownership in the volume |
| Explanation unavailable | key, network, quota; use the cache |
