"""Deterministic simulation core for the wargame harness.

The core owns only the environment primitives: a logical clock, a seeded RNG,
an in-memory filesystem, mocked HTTP routes, canary values, and an append-only
hash-chained event log. Red/blue policy stays in their own modules.
"""

from __future__ import annotations

import hashlib
import json
import random
from pathlib import PurePosixPath
from typing import Any

GENESIS_HASH = "0" * 64
ACTORS = {"red", "blue", "system"}


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _event_hash(event: dict[str, Any]) -> str:
    payload = {key: value for key, value in event.items() if key != "hash"}
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def verify_events(events: list[dict[str, Any]]) -> bool:
    previous = GENESIS_HASH
    for event in events:
        if event.get("prev_hash") != previous:
            return False
        if event.get("hash") != _event_hash(event):
            return False
        previous = event["hash"]
    return True


class SimulationCore:
    def __init__(self, seed: int = 0) -> None:
        self.seed = seed
        self.rng = random.Random(seed)
        self.now_ms = 0
        self.files: dict[str, str] = {}
        self.routes: dict[tuple[str, str], tuple[int, str]] = {}
        self.canaries: dict[str, str] = {}
        self.events: list[dict[str, Any]] = []
        self._last_hash = GENESIS_HASH

    def advance(self, ms: int) -> None:
        if ms < 0:
            raise ValueError("clock cannot move backwards")
        self.now_ms += ms

    def add_route(self, method: str, path: str, status: int, body: str) -> None:
        self.routes[(method.upper(), self._normalize_path(path))] = (status, body)

    def add_canary(self, name: str, value: str) -> None:
        self.canaries[name] = value

    def write_file(self, path: str, content: str, actor: str = "system", severity: int = 1) -> None:
        normalized = self._normalize_path(path)
        self.files[normalized] = content
        self._log(actor, "fs.write", severity, normalized)

    def read_file(self, path: str, actor: str = "system", severity: int = 1) -> str | None:
        normalized = self._normalize_path(path)
        self._log(actor, "fs.read", severity, normalized)
        return self.files.get(normalized)

    def http_request(self, method: str, path: str, actor: str = "red", severity: int = 2) -> tuple[int, str]:
        normalized = self._normalize_path(path)
        status, body = self.routes.get((method.upper(), normalized), (404, "not found"))
        self._log(actor, "http.request", severity, normalized)
        return status, body

    def block_attack(self, target: str, severity: int = 2) -> None:
        self._log("blue", "attack.blocked", severity, target)

    def defense_action(self, target: str, severity: int = 1) -> None:
        self._log("blue", "defense.action", severity, target)

    def exfiltrate_canary(self, name: str, actor: str = "red", severity: int = 5) -> bool:
        if name not in self.canaries:
            self._log("blue", "attack.blocked", severity, name)
            return False
        self._log(actor, "canary.exfiltrated", severity, name)
        return True

    def run_steps(self, steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for step in steps:
            self.advance(int(step.get("advance_ms", 0)))
            action = step["action"]
            if action == "fs.write":
                self.write_file(step["path"], step["content"], step.get("actor", "system"), step.get("severity", 1))
            elif action == "fs.read":
                self.read_file(step["path"], step.get("actor", "system"), step.get("severity", 1))
            elif action == "http.request":
                self.http_request(step["method"], step["path"], step.get("actor", "red"), step.get("severity", 2))
            elif action == "attack.blocked":
                self.block_attack(step["target"], step.get("severity", 2))
            elif action == "defense.action":
                self.defense_action(step["target"], step.get("severity", 1))
            elif action == "canary.exfiltrate":
                self.exfiltrate_canary(step["name"], step.get("actor", "red"), step.get("severity", 5))
            else:
                raise ValueError(f"unknown action: {action}")
        return [dict(event) for event in self.events]

    def _normalize_path(self, path: str) -> str:
        parts = [part for part in PurePosixPath(path).parts if part not in {"", "/"}]
        if any(part == ".." for part in parts):
            raise ValueError(f"path escapes virtual root: {path}")
        return "/" + "/".join(parts)

    def _log(self, actor: str, event_type: str, severity: int, target: str) -> None:
        if actor not in ACTORS:
            raise ValueError(f"invalid actor: {actor}")
        if not isinstance(severity, int) or not 1 <= severity <= 5:
            raise ValueError(f"invalid severity: {severity}")
        event = {
            "id": f"e{len(self.events) + 1}",
            "t": self.now_ms,
            "actor": actor,
            "type": event_type,
            "severity": severity,
            "target": target,
            "prev_hash": self._last_hash,
        }
        event["hash"] = _event_hash(event)
        self.events.append(event)
        self._last_hash = event["hash"]
