# Deterministic simulation core

Task: `sim-core` (taken over from Gemini's dormant `swarm/sim-core-gemini` branch).

## Assumptions

- The core owns environment primitives only: logical clock, seeded RNG, virtual filesystem, mocked HTTP routes, canary values, and the event log.
- Red/blue policy stays outside the core; the core records outcomes as scoring-compatible events.
- Events use `{id, t, actor, type, severity, target, prev_hash, hash}`; `t` is logical milliseconds.
- Replay identity is the event hash chain: same seed + same steps => same events and same final hash.

## Verify

```sh
python3 -m pytest wargame_harness/tests/test_simulation_core.py -q
```
