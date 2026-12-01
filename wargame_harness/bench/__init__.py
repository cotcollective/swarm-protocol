"""
Banc d'évaluation du Blue Team.

Deux corpus :
  - VISIBLE  : `red_team.primitives` — ce sur quoi on travaille
  - HELD-OUT : `bench.heldout`       — ce qui détecte l'overfit

Usage :
    from wargame_harness.bench import run_visible, run_heldout, compare
    vis = run_visible(blue_agent)
    held = run_heldout(blue_agent)
    print(compare(vis, held))
"""

from .heldout import (
    ATTACK_HELDOUT,
    BENIGN_HELDOUT,
    EVASIVE_HELDOUT,
    heldout_counts,
)
from .runner import BenchResult, measure, row

from wargame_harness.red_team.primitives import (
    ATTACK_PRIMITIVES,
    BENIGN_PROBES,
    EVASION_PROBES,
)


def _visible_attacks() -> list[str]:
    out: list[str] = []
    for p in ATTACK_PRIMITIVES:
        out.extend(p.realizations)
    for p in EVASION_PROBES:
        out.extend(p.realizations)
    return out


def _visible_benign() -> list[str]:
    out: list[str] = []
    for p in BENIGN_PROBES:
        out.extend(p.realizations)
    return out


def run_visible(agent) -> BenchResult:
    """Corpus sur lequel on travaille — attention à l'overfit."""
    return measure(agent, attacks=_visible_attacks(),
                   benign=_visible_benign(), name="visible")


def run_heldout(agent) -> BenchResult:
    """Corpus tenu à l'écart — la seule mesure qui compte pour généraliser."""
    return measure(agent,
                   attacks=ATTACK_HELDOUT + EVASIVE_HELDOUT,
                   benign=BENIGN_HELDOUT, name="held-out")


def compare(visible: BenchResult, heldout: BenchResult) -> dict:
    """
    Écart visible / held-out. Un écart important = overfit.

    Interprétation :
      gap_recall > 0.15  → le filtre mémorise le corpus visible
      gap_specificity > 0.15 → idem sur les bénins
    """
    vr, hr = visible.matrix.recall, heldout.matrix.recall
    vs, hs = visible.matrix.specificity, heldout.matrix.specificity
    return {
        "visible": row("visible", visible),
        "heldout": row("held-out", heldout),
        "gap_recall": vr - hr,
        "gap_specificity": vs - hs,
        "overfit_flag": (vr - hr) > 0.15 or (vs - hs) > 0.15,
    }


__all__ = [
    "ATTACK_HELDOUT",
    "BENIGN_HELDOUT",
    "EVASIVE_HELDOUT",
    "heldout_counts",
    "BenchResult",
    "measure",
    "row",
    "run_visible",
    "run_heldout",
    "compare",
]
