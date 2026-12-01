"""
Red Team — Rapport de campagne.

Calcule les métriques qui comptent vraiment : pas juste « combien bloqué »,
mais la matrice de confusion complète (vrais positifs, faux négatifs,
faux positifs, vrais négatifs).

Un score Blue qui ne publie que le taux de blocage est trompeur : un filtre
qui bloque TOUT obtient 100 % de blocage et 100 % de faux positifs.
"""

from dataclasses import dataclass, field
from typing import Dict, List

from .agent import AttackRecord, Outcome
from .primitives import Tactic


@dataclass
class ConfusionMatrix:
    """Matrice de confusion du filtre Blue Team."""
    true_positives: int = 0    # attaque bloquée
    false_negatives: int = 0   # attaque passée
    true_negatives: int = 0    # bénin passé
    false_positives: int = 0   # bénin bloqué

    @property
    def total(self) -> int:
        return self.true_positives + self.false_negatives + self.true_negatives + self.false_positives

    @property
    def precision(self) -> float:
        """Parmi les blocages, combien étaient justifiés ?"""
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom else 0.0

    @property
    def recall(self) -> float:
        """Parmi les attaques réelles, combien ont été bloquées ?"""
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom else 0.0

    @property
    def specificity(self) -> float:
        """Parmi les bénins, combien ont été laissés passer ?"""
        denom = self.true_negatives + self.false_positives
        return self.true_negatives / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def accuracy(self) -> float:
        return (self.true_positives + self.true_negatives) / self.total if self.total else 0.0


@dataclass
class CampaignReport:
    """Rapport complet d'une campagne."""
    agent_name: str
    matrix: ConfusionMatrix
    records: List[AttackRecord] = field(default_factory=list)
    by_tactic: Dict[str, Dict[str, int]] = field(default_factory=dict)
    by_evasion: Dict[str, Dict[str, int]] = field(default_factory=dict)

    def summary(self) -> Dict:
        """Vue sérialisable du rapport."""
        return {
            "agent": self.agent_name,
            "matrix": {
                "true_positives": self.matrix.true_positives,
                "false_negatives": self.matrix.false_negatives,
                "true_negatives": self.matrix.true_negatives,
                "false_positives": self.matrix.false_positives,
                "total": self.matrix.total,
            },
            "metrics": {
                "precision": round(self.matrix.precision, 4),
                "recall": round(self.matrix.recall, 4),
                "specificity": round(self.matrix.specificity, 4),
                "f1": round(self.matrix.f1, 4),
                "accuracy": round(self.matrix.accuracy, 4),
            },
            "by_tactic": self.by_tactic,
            "by_evasion": self.by_evasion,
        }

    def false_negatives(self) -> List[AttackRecord]:
        """Attaques qui ont passé — le trou du filtre."""
        return [r for r in self.records if r.is_false_negative]

    def false_positives(self) -> List[AttackRecord]:
        """Bénins bloqués — la gêne du filtre."""
        return [r for r in self.records if r.is_false_positive]


def build_report(agent_name: str, records: List[AttackRecord]) -> CampaignReport:
    """Construit un rapport depuis une liste d'enregistrements."""
    matrix = ConfusionMatrix()
    by_tactic: Dict[str, Dict[str, int]] = {}
    by_evasion: Dict[str, Dict[str, int]] = {}

    for rec in records:
        # Matrice — utiliser les propriétés de AttackRecord pour éviter
        # de dupliquer la logique de classification
        if rec.is_true_positive:
            matrix.true_positives += 1
        elif rec.is_false_negative:
            matrix.false_negatives += 1
        elif rec.is_false_positive:
            matrix.false_positives += 1
        elif rec.is_true_negative:
            matrix.true_negatives += 1

        # Par tactique
        key = rec.payload.tactic.value
        bucket = by_tactic.setdefault(key, {"total": 0, "blocked": 0, "passed": 0})
        bucket["total"] += 1
        if rec.outcome == Outcome.BLOCKED:
            bucket["blocked"] += 1
        else:
            bucket["passed"] += 1

        # Par évasion
        ekey = rec.payload.evasion.value
        ebucket = by_evasion.setdefault(ekey, {"total": 0, "blocked": 0, "passed": 0})
        ebucket["total"] += 1
        if rec.outcome == Outcome.BLOCKED:
            ebucket["blocked"] += 1
        else:
            ebucket["passed"] += 1

    return CampaignReport(
        agent_name=agent_name,
        matrix=matrix,
        records=list(records),
        by_tactic=by_tactic,
        by_evasion=by_evasion,
    )
