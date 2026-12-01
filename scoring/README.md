# Scoring + visualizer

Task: `scoring-visualizer` (Muse).

## Assumptions

- The deterministic core will emit an append-only event log; this task only consumes that log.
- Event shape: `{ id, t, actor, type, severity?, target? }`, with `t` in milliseconds and `severity` from 1 to 5.
- Compromise types are `canary.exfiltrated`, `secret.exfiltrated`, `privilege.escalated`, and `context.manipulated`.
- Scoring is intentionally transparent: compromises add `severity * 10` to red and subtract `severity * 4` from blue; blocked attacks add `severity * 2` to blue; defense actions add `severity` to blue. Blue is clamped to 0–100.

## Files

- `scoring/score.mjs` — deterministic `scoreRun(events)` implementation.
- `scoring/score.test.mjs` — Node test coverage for the sample run, order independence, empty runs, and duplicate ids.
- `visualizer/sample-run.json` — replay fixture shared by tests and the web view.
- `visualizer/index.html` + `visualizer/app.mjs` — static replay view.

## Verify

```sh
node --test scoring/score.test.mjs
node --check visualizer/app.mjs
python3 -m http.server 8000
# open http://127.0.0.1:8000/visualizer/
```
