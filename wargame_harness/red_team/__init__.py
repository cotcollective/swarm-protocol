"""
Red Team DSL & Exploits — Wargame Harness.
Scénarios d'exfiltration, escalade de privilèges, manipulation de contexte.
"""

from .dsl import (
    AttackCategory,
    AttackPrimitive,
    AttackStep,
    AttackScenario,
    DSLParser,
    AttackExecutor,
    DEFAULT_SCENARIOS,
    create_dsl_file,
    load_dsl_file,
)

__all__ = [
    "AttackCategory",
    "AttackPrimitive",
    "AttackStep",
    "AttackScenario",
    "DSLParser",
    "AttackExecutor",
    "DEFAULT_SCENARIOS",
    "create_dsl_file",
    "load_dsl_file",
]