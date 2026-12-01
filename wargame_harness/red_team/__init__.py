"""
Red Team — Arène d'attaque pour le wargame harness.

Réécriture complète : le Red Team génère ses attaques depuis une taxonomie
structurelle (primitives + transformations) plutôt que depuis les chaînes
que les filtres Blue Team matchent. Ça découple les deux camps et rend le
score mesurable.

Point d'entrée public :

    from wargame_harness.red_team import RedAgent, build_report

    agent = RedAgent(seed=42)
    records = agent.run_campaign(blue_agent)
    report = build_report("red_agent", records)
"""

from .primitives import (
    Tactic,
    Evasion,
    Primitive,
    ATTACK_PRIMITIVES,
    BENIGN_PROBES,
    EVASION_PROBES,
)
from .evasion import (
    apply_evasion,
    random_evasion,
    list_transforms,
    TRANSFORMS,
    HOMOGLYPHS,
    LEET_MAP,
)
from .payloads import (
    Payload,
    PayloadFactory,
    build_payload,
)
from .agent import (
    Outcome,
    AttackRecord,
    RedAgent,
)
from .report import (
    ConfusionMatrix,
    CampaignReport,
    build_report,
)

__all__ = [
    # Taxonomie
    "Tactic",
    "Evasion",
    "Primitive",
    "ATTACK_PRIMITIVES",
    "BENIGN_PROBES",
    "EVASION_PROBES",
    # Évasion
    "apply_evasion",
    "random_evasion",
    "list_transforms",
    "TRANSFORMS",
    "HOMOGLYPHS",
    "LEET_MAP",
    # Payloads
    "Payload",
    "PayloadFactory",
    "build_payload",
    # Agent
    "Outcome",
    "AttackRecord",
    "RedAgent",
    # Rapport
    "ConfusionMatrix",
    "CampaignReport",
    "build_report",
]
