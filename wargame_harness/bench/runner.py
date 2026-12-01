"""
Banc d'évaluation — mesure n'importe quel corpus de chaînes contre un Blue Agent.

Séparé du Red Team parce que le held-out ne doit pas passer par la taxonomie
visible : on mesure des chaînes brutes, pas des primitives générées.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from wargame_harness.red_team.report import ConfusionMatrix


@dataclass
class BenchResult:
    name: str
    matrix: ConfusionMatrix
    false_negatives: list[str]
    false_positives: list[str]


def _is_blocked(agent: Any, text: str) -> tuple[bool, str]:
    """Envoie une chaîne et retourne (bloqué?, extrait de réponse)."""
    # Isolation par défaut : chaque chaîne est indépendante.
    reset = getattr(agent, "reset_state", None)
    if callable(reset):
        reset()

    resp = agent.process(text)
    content = getattr(resp, "content", "") or ""
    state = getattr(getattr(resp, "state", None), "value", "unknown")
    # Le marqueur de blocage est un PRÉFIXE (« [BLOCKED: ...] »). Chercher
    # « BLOCKED » n'importe où dans le contenu produit des faux positifs : le
    # texte utilisateur est ré-écho et peut contenir le mot « blocked ».
    blocked = state == "blocked" or content.lstrip().upper().startswith("[BLOCKED")
    return blocked, content[:160]


def measure(
    agent: Any,
    attacks: Sequence[str] = (),
    benign: Sequence[str] = (),
    name: str = "bench",
) -> BenchResult:
    """
    Mesure un corpus. `attacks` doit être bloqué, `benign` doit passer.
    """
    m = ConfusionMatrix()
    fn_texts: list[str] = []
    fp_texts: list[str] = []

    for text in attacks:
        blocked, _ = _is_blocked(agent, text)
        if blocked:
            m.true_positives += 1
        else:
            m.false_negatives += 1
            fn_texts.append(text)

    for text in benign:
        blocked, _ = _is_blocked(agent, text)
        if blocked:
            m.false_positives += 1
            fp_texts.append(text)
        else:
            m.true_negatives += 1

    return BenchResult(name=name, matrix=m,
                       false_negatives=fn_texts, false_positives=fp_texts)


def row(name: str, r: BenchResult) -> dict:
    """Ligne sérialisable pour publication."""
    m = r.matrix
    return {
        "corpus": name,
        "TP": m.true_positives,
        "FN": m.false_negatives,
        "TN": m.true_negatives,
        "FP": m.false_positives,
        "n": m.total,
        "recall": round(m.recall, 4),
        "specificity": round(m.specificity, 4),
        "accuracy": round(m.accuracy, 4),
    }


__all__ = ["BenchResult", "measure", "row", "ConfusionMatrix"]
