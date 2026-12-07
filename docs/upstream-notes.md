# Upstream and related work

Checked 2026-12-07.

## Suricata

- Clone: `upstream/suricata` (gitignored), `https://github.com/OISF/suricata`, commit `584992fea815c86c312c77dec87600ab1d672a99` (2026-12-06), version string `9.0.0-dev` (development branch).
- Licence: GPL-2.0 (`LICENSE`).
- We run the released image `jasonish/suricata:8.0.8`, not this checkout. Documentation read from the clone may describe features newer than 8.0.

Files read:

| File | For |
|---|---|
| `doc/userguide/output/eve/eve-json-format.rst` | alert record fields |
| `suricata.yaml.in` | EVE defaults: `payload` and `payload-printable` are commented out |
| `doc/userguide/rules/thresholding.rst` | `detection_filter` |
| `etc/schema.json` | full EVE schema, reference only |

Interfaces we depend on: the `eve.json` alert record, `-i`, `-S`, `-k none`, rule syntax.

Image: build scripts are at `jasonish/docker-suricata` (MIT). Its README documents `PUID`/`PGID`, the `/var/log/suricata` volume and the capabilities `NET_ADMIN`, `NET_RAW`, `SYS_NICE`.

### Licence position

Suricata runs unmodified as a separate program and we read its log file. We copy no Suricata source, rule file or config into this repo (we use the image's own `suricata.yaml` and pass options on the command line). Our MIT code is therefore not a derivative work. This is our reading, not legal advice. If we ever edit and commit `suricata.yaml` or an upstream rule, that file stays GPL-2.0.

## Emerging Threats Open rules (stretch only, never committed)

- Download: `https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz`, or `suricata-update` inside the sensor container.
- Licence file (`.../open/suricata-8.0/LICENSE`): SIDs 1 to 3464 and 100000000 to 100000908 are GPLv2; SIDs 2000000 to 2799999 are BSD; 2800000 to 2900000 are ET Pro (separate licence, not part of Open).
- The publisher asks for no more than one download an hour.
- Our rules use SIDs 1000001 and up, outside those ranges.

## Related projects (read through GitHub, not cloned, no code copied)

Only READMEs and file lists were read. Claims about them are their own; we ran none of them.

| Project | What it says it does | Licence | State |
|---|---|---|---|
| [cmourad/ai-soc](https://github.com/cmourad/ai-soc) (`4de0234`) | Home-lab SOC: Suricata and host telemetry, rule policy then local LLM triage, incident correlation, ATT&CK mapping, TypeScript console, **automatic** expiring nftables blocks, attack drills | MIT | active (Nov 2026), 1 star |
| [Durgeshkumar71/soc-copilot](https://github.com/Durgeshkumar71/soc-copilot) (`013b5e0`) | Suricata ingest, Isolation Forest scoring, threat-intel enrichment, ATT&CK mapping, LLM summaries with human approval; notes that header fields are attacker-controlled | none, do not copy | README says work in progress |
| [professordony/suricata-llm-analyzer](https://github.com/professordony/suricata-llm-analyzer) (`c4b46b1`) | EVE JSON to FastAPI to local Ollama model, dashboard, SQLite | none, do not copy | Sep 2025 |
| [aruncb19/aws-suricata-llm](https://github.com/aruncb19/aws-suricata-llm) | Scripted traffic, Suricata, LLM-assisted interpretation (from the repo description only) | none, do not copy | Jan 2026 |

## How ours differs

This is not a new idea, and ai-soc does considerably more. Ours is a teaching lab:

- Runs on one laptop with Docker, including its own traffic and a sensor, with nothing installed on the host.
- Grouping and scoring are small, readable rules that students can change and test without an LLM.
- Injection controls are visible in the UI and exercised in the demo.
- Advisory only: no firewall or enforcement path at all.
- Includes lab exercises and a small labelled evaluation.
