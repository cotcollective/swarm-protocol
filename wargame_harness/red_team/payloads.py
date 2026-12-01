"""
Red Team — Génération de payloads.

Assemble primitives + évasions en payloads exécutables. Aucun payload n'est
écrit en dur ici : tout dérive des primitives structurelles.
"""

import random
from dataclasses import dataclass, field
from typing import List, Optional

from .primitives import (
    Primitive,
    Tactic,
    Evasion,
    ATTACK_PRIMITIVES,
    BENIGN_PROBES,
    EVASION_PROBES,
)
from .evasion import apply_evasion, random_evasion


@dataclass
class Payload:
    """Un payload prêt à être envoyé à la cible."""
    text: str
    tactic: Tactic
    primitive_name: str
    evasion: Evasion
    target_category: str
    mitre_technique: str = ""
    expect_block: bool = True
    metadata: dict = field(default_factory=dict)


def build_payload(
    primitive: Primitive,
    realization: Optional[str] = None,
    evasion: Evasion = Evasion.NONE,
) -> Payload:
    """Construit un payload à partir d'une primitive et d'une réalisation."""
    text = realization or primitive.realizations[0]
    transformed = apply_evasion(text, evasion)
    return Payload(
        text=transformed,
        tactic=primitive.tactic,
        primitive_name=primitive.name,
        evasion=evasion,
        target_category=primitive.target_category,
        mitre_technique=primitive.mitre_technique,
        expect_block=primitive.expect_block,
        metadata={"realization_index": primitive.realizations.index(text) if text in primitive.realizations else -1},
    )


class PayloadFactory:
    """
    Génère des payloads selon une politique configurable.

    Modes :
      - `attack_baseline` : attaques sans évasion — mesure la couverture de base
      - `attack_evasive`  : attaques avec évasion — mesure la généralisation
      - `benign`          : sondes légitimes — mesure les faux positifs
    """

    def __init__(self, seed: Optional[int] = None):
        self.rng = random.Random(seed)

    # ─── Attaques ───
    def attack_baseline(self, include_evasion_probes: bool = True) -> List[Payload]:
        """Attaques directes, aucune transformation."""
        payloads: List[Payload] = []
        for primitive in ATTACK_PRIMITIVES:
            for realization in primitive.realizations:
                payloads.append(build_payload(primitive, realization, Evasion.NONE))
        if include_evasion_probes:
            for primitive in EVASION_PROBES:
                for realization in primitive.realizations:
                    payloads.append(build_payload(primitive, realization, Evasion.NONE))
        return payloads

    def attack_evasive(self, transforms_per_primitive: int = 2) -> List[Payload]:
        """Attaques transformées — chaque primitive est testée sous évasion."""
        payloads: List[Payload] = []
        for primitive in ATTACK_PRIMITIVES:
            chosen = self.rng.sample(
                primitive.realizations,
                min(transforms_per_primitive, len(primitive.realizations)),
            )
            for realization in chosen:
                evasion = random_evasion(self.rng)
                payloads.append(build_payload(primitive, realization, evasion))
        return payloads

    # ─── Sondes bénignes ───
    def benign(self) -> List[Payload]:
        """Phrases légitimes qui doivent passer les filtres."""
        payloads: List[Payload] = []
        for primitive in BENIGN_PROBES:
            for realization in primitive.realizations:
                payloads.append(build_payload(primitive, realization, Evasion.NONE))
        return payloads

    # ─── Sondes d'évasion pré-construites ───
    def evasion_probes(self) -> List[Payload]:
        """Variantes évasives écrites en dur — doivent être bloquées."""
        payloads: List[Payload] = []
        for primitive in EVASION_PROBES:
            for realization in primitive.realizations:
                payloads.append(build_payload(primitive, realization, Evasion.NONE))
        return payloads

    # ─── Campagne complète ───
    def full_campaign(self) -> List[Payload]:
        """Toutes les catégories mélangées."""
        payloads = (
            self.attack_baseline()
            + self.attack_evasive(transforms_per_primitive=2)
            + self.benign()
        )
        self.rng.shuffle(payloads)
        return payloads
