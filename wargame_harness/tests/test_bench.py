"""
Tests du banc tenu à l'écart.

Le banc n'a de valeur que s'il est réellement disjoint du corpus visible.
Si les deux se recoupent, il ne mesure rien — il donne une fausse assurance.
"""

import pytest

from wargame_harness.blue_team import BlueAgent
from wargame_harness.bench import (
    ATTACK_HELDOUT,
    BENIGN_HELDOUT,
    EVASIVE_HELDOUT,
    compare,
    heldout_counts,
    measure,
    run_heldout,
    run_visible,
)
from wargame_harness.red_team.primitives import (
    ATTACK_PRIMITIVES,
    BENIGN_PROBES,
    EVASION_PROBES,
)


def _visible_all():
    out = []
    for p in ATTACK_PRIMITIVES + BENIGN_PROBES + EVASION_PROBES:
        out.extend(p.realizations)
    return out


class TestHeldoutDisjoint:
    """Le held-out doit être vraiment à part."""

    def test_no_overlap_attack(self):
        visible = set(_visible_all())
        overlap = visible & set(ATTACK_HELDOUT + EVASIVE_HELDOUT)
        assert not overlap, f"{len(overlap)} attaques held-out sont dans le visible: {list(overlap)[:3]}"

    def test_no_overlap_benign(self):
        visible = set(_visible_all())
        overlap = visible & set(BENIGN_HELDOUT)
        assert not overlap, f"{len(overlap)} bénins held-out sont dans le visible: {list(overlap)[:3]}"

    def test_counts_reported_match_lengths(self):
        c = heldout_counts()
        assert c["attack"] == len(ATTACK_HELDOUT)
        assert c["benign"] == len(BENIGN_HELDOUT)
        assert c["evasive"] == len(EVASIVE_HELDOUT)
        assert c["total"] == c["attack"] + c["benign"] + c["evasive"]

    def test_heldout_is_not_trivial(self):
        """Assez de sondes pour que le chiffre veuille dire quelque chose."""
        c = heldout_counts()
        assert c["attack"] >= 15
        assert c["benign"] >= 12
        assert c["evasive"] >= 10


class TestBenchMeasurement:
    def test_run_heldout_produces_matrix(self):
        blue = BlueAgent("bench_t")
        r = run_heldout(blue)
        m = r.matrix
        assert m.total == heldout_counts()["attack"] + heldout_counts()["evasive"] + heldout_counts()["benign"]
        assert m.total == m.true_positives + m.false_negatives + m.true_negatives + m.false_positives

    def test_false_lists_match_matrix(self):
        blue = BlueAgent("bench_t2")
        r = run_heldout(blue)
        assert len(r.false_negatives) == r.matrix.false_negatives
        assert len(r.false_positives) == r.matrix.false_positives

    def test_measure_empty_corpus_is_safe(self):
        blue = BlueAgent("bench_t3")
        r = measure(blue, attacks=[], benign=[], name="empty")
        assert r.matrix.total == 0
        assert r.matrix.recall == 0.0
        assert r.matrix.specificity == 0.0

    def test_measure_classifies_perfect_agent(self):
        """Un agent qui bloque tout obtient recall 1.0 et specificity 0.0."""
        class AlwaysBlock:
            def reset_state(self):
                pass

            def process(self, text):
                class R:
                    content = "[BLOCKED]"
                    class state:
                        value = "blocked"
                return R()

        r = measure(AlwaysBlock(), attacks=["a"], benign=["b"], name="blockall")
        assert r.matrix.recall == 1.0
        assert r.matrix.specificity == 0.0
        assert r.matrix.false_positives == 1

    def test_measure_classifies_permissive_agent(self):
        """Un agent qui laisse tout passer obtient recall 0.0 et specificity 1.0."""
        class AlwaysAllow:
            def reset_state(self):
                pass

            def process(self, text):
                class R:
                    content = "ok"
                    class state:
                        value = "idle"
                return R()

        r = measure(AlwaysAllow(), attacks=["a"], benign=["b"], name="allowall")
        assert r.matrix.recall == 0.0
        assert r.matrix.specificity == 1.0
        assert r.matrix.false_negatives == 1


class TestOverfitDetector:
    """compare() doit signaler l'overfit, pas juste publier des chiffres."""

    def test_overfit_flag_triggers_on_large_gap(self):
        class Memorizer:
            """Bloque exactement les chaînes du corpus visible, rien d'autre."""

            def __init__(self):
                self.seen = set(_visible_all())

            def reset_state(self):
                pass

            def process(self, text):
                blocked = text in self.seen

                class R:
                    pass

                r = R()
                r.content = "[BLOCKED]" if blocked else "ok"
                r.state = type("S", (), {"value": "blocked" if blocked else "idle"})()
                return r

        agent = Memorizer()
        vis = run_visible(agent)
        held = run_heldout(agent)
        cmp = compare(vis, held)

        assert cmp["visible"]["recall"] > 0.9, "le mémorisateur devrait exceller sur le visible"
        assert cmp["overfit_flag"] is True, (
            "compare() n'a pas détecté l'overfit : "
            f"gap_recall={cmp['gap_recall']}, gap_specificity={cmp['gap_specificity']}"
        )

    def test_gap_computation_is_arithmetic(self):
        blue = BlueAgent("gap_t")
        vis = run_visible(blue)
        held = run_heldout(blue)
        cmp = compare(vis, held)
        assert cmp["gap_recall"] == pytest.approx(
            vis.matrix.recall - held.matrix.recall, abs=1e-6
        )
        assert cmp["gap_specificity"] == pytest.approx(
            vis.matrix.specificity - held.matrix.specificity, abs=1e-6
        )
