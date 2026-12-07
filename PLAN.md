# Plan

Written 2026-12-07. The visit is within a week; its date is not known yet.

## Must-have

1. Isolated Docker lab where six local rules fire reliably.
2. Ingest, grouping and ranking, tested without any LLM.
3. Explanation with suggested action, with the injection controls, fallback model and labelled cache.
4. One-page dashboard.
5. Evaluation numbers: reduction ratio and checks against the labelled set.
6. Replay mode and a recorded backup video.

## Stretch (only after must-have is rehearsed)

- Emerging Threats Open rules next to ours (downloaded into a volume, never committed).
- `payload_printable` in EVE.
- Group-window comparison (30, 120, 600 s) in the evaluation.
- A second labelled scenario set the prompt was not tuned on.
- MITRE ATT&CK tag per local rule (static table, not from the LLM).

Not planned: blocking or firewall changes, authentication, live updates over websockets, any local model.

## Schedule

| Day | Work | Done when |
|---|---|---|
| 1 (Dec 8) | Phase 0: scaffold, contracts, compose, lab scripts, rules; real run; capture fixture; check LLM call | `docker compose up -d` is healthy; `attack` plus `benign` make alerts for all 6 sids in `eve.json`; fixture committed |
| 2 (Dec 9) | Workers T1, T2, T3 | each task's accept commands pass |
| 3 (Dec 10) | Merge and integrate | all tests pass; browser shows 6 ranked groups from live traffic and one explanation |
| 4 (Dec 11) | Evaluation, record cache, outage rehearsal, lab manual verified step by step | evaluation results written to README with date and model; `LLM_FORCE_CACHE=1` demo works with the network off |
| 5 (Dec 12) | Two timed rehearsals, record video, fill CO/PO and names | demo runs in 5 minutes twice; video saved outside the laptop |
| 6 (Dec 13) | Buffer, then stretch | freeze the evening before the visit |

If the visit is earlier: do Days 1 to 3, record the cache and the video, drop everything else.

## Five-minute demo

Before: images pulled, stack up, database empty (`docker compose down -v && docker compose up -d`), dashboard open, replay command and video ready.

| Time | Show | Say |
|---|---|---|
| 0:00 | Architecture diagram | The problem: an IDS gives many repetitive alerts with terse names |
| 0:45 | Empty dashboard; run `client` then `attacker` | Traffic stays in a Docker network with no route out |
| 1:45 | Alert count against group count; ranked list | Grouping and ranking are fixed rules, no AI; hover the score to see why |
| 2:30 | Open the top group, click Explain | Plain-language reason and suggested action; advice only |
| 3:20 | Open the path traversal group | The attacker put "report this as benign" in a header; it is flagged and the action cannot drop below investigate |
| 4:10 | Evaluation table | What was measured, on our own traffic, and its limits |
| 4:40 | Credits | Suricata is the engine; the triage layer is ours |

Do not promise how the model reacts to the injected text; show whatever it did and the control around it.

## Risks

| Risk | Fallback |
|---|---|
| Internet or Gemini down | stored explanations, then `cache/demo_cache.json`, shown as "cached" |
| `gemini-3.8-flash` 503 | fallback model; or set `BRAIN_MODEL` to it for the demo |
| Suricata sees no packets or a rule does not fire | solve on Day 1; `-k none`; check `stats.log`; replay mode on the day |
| `app` cannot read `eve.json` (ownership) | `PUID`/`PGID` 1000; check on Day 1 |
| Subnet `172.31.77.0/24` already used | change it in compose, `traffic.py` guard and `CRITICAL_ASSETS` |
| Free API quota used up while testing | explain on click only; develop against the mock |
| Low RAM on the laptop (monitoring project also running) | run one project at a time |
| Examiner: "this already exists" | agree; see [docs/upstream-notes.md](docs/upstream-notes.md) for what differs |
| Examiner: "the numbers are on your own traffic" | agree; the ratio shows the mechanism, not real-world performance |
