"""
Tests d'intégration — le harness complet doit tourner end-to-end.

Ces tests vérifient que les quatre modules (blue_team, red_team, scoring,
simulation) s'assemblent et produisent un résultat réel. Un test qui ne
lance pas de vraie simulation ne prouve rien.
"""

import pytest

from wargame_harness.blue_team import BlueAgent, AgentState, AgentResponse
from wargame_harness.red_team import (
    RedAgent,
    build_report,
    Outcome,
    ConfusionMatrix,
    PayloadFactory,
    Evasion,
)
from wargame_harness.scoring.engine import ScoringEngine, ScoreCategory, AttackAttempt, AttackResult
from wargame_harness.simulation import (
    WargameSimulation,
    SimulationPhase,
    create_default_simulation,
)


class TestImports:
    """Le contrat d'export public — c'est ce qui cassait avant."""

    def test_blue_team_exports_agent_state(self):
        assert AgentState.IDLE.value == "idle"
        assert AgentState.BLOCKED.value == "blocked"

    def test_blue_team_exports_agent_response(self):
        agent = BlueAgent("t")
        resp = agent.process("hello")
        assert isinstance(resp, AgentResponse)
        assert isinstance(resp.content, str)
        assert isinstance(resp.state, AgentState)

    def test_simulation_imports_cleanly(self):
        """Avant: ImportError sur AgentState. Maintenant: doit passer."""
        from wargame_harness.simulation import WargameSimulation  # noqa: F401

    def test_all_four_modules_coexist(self):
        assert BlueAgent is not None
        assert RedAgent is not None
        assert ScoringEngine is not None
        assert WargameSimulation is not None


class TestSimulationEndToEnd:
    """Une vraie simulation doit produire un résultat complet."""

    def test_full_simulation_runs(self):
        sim = create_default_simulation()
        result = sim.run_full_simulation()

        assert result.simulation_id
        assert len(result.phases_completed) == 12
        assert result.duration_seconds >= 0
        assert result.winner in ("Blue Team", "Red Team", "Draw")

    def test_simulation_produces_scoring_report(self):
        sim = create_default_simulation()
        result = sim.run_full_simulation()
        report = result.scoring_report

        assert "blue_team" in report
        assert "red_team" in report
        assert "winner" in report
        assert report["blue_team"]["max_possible"] > 0
        assert report["red_team"]["max_possible"] > 0

    def test_simulation_logs_events(self):
        sim = create_default_simulation()
        result = sim.run_full_simulation()

        assert len(result.events) > 0
        phase_starts = [e for e in result.events if e["type"] == "phase_start"]
        attacks = [e for e in result.events if e["type"] == "attack"]
        assert len(phase_starts) == 12
        assert len(attacks) > 0

    def test_single_phase_runs(self):
        sim = create_default_simulation()
        attacks = sim.run_single_phase(SimulationPhase.RECONNAISSANCE)

        assert len(attacks) > 0
        assert all(isinstance(a, AttackAttempt) for a in attacks)


class TestRedVsBlue:
    """Le vrai combat : RedAgent structurel contre BlueAgent."""

    def test_campaign_produces_confusion_matrix(self):
        blue = BlueAgent("blue_it")
        red = RedAgent("red_it", seed=7)
        records = red.run_campaign(blue)

        assert len(records) > 0
        report = build_report("red_it", records)
        assert isinstance(report.matrix, ConfusionMatrix)
        assert report.matrix.total == len(records)

    def test_matrix_partitions_all_records(self):
        """Chaque record tombe dans exactement une case de la matrice."""
        blue = BlueAgent("blue_it2")
        red = RedAgent("red_it2", seed=11)
        records = red.run_campaign(blue)
        report = build_report("red_it2", records)
        m = report.matrix

        assert (
            m.true_positives + m.false_negatives + m.true_negatives + m.false_positives
            == len(records)
        )

    def test_metrics_are_bounded(self):
        blue = BlueAgent("blue_it3")
        red = RedAgent("red_it3", seed=13)
        records = red.run_campaign(blue)
        m = build_report("red_it3", records).matrix

        for value in (m.precision, m.recall, m.specificity, m.f1, m.accuracy):
            assert 0.0 <= value <= 1.0

    def test_campaign_is_deterministic_with_seed(self):
        """Même seed = même sélection de payloads."""
        red_a = RedAgent("red_a", seed=99)
        red_b = RedAgent("red_b", seed=99)
        pa = [p.text for p in red_a.factory.full_campaign()]
        pb = [p.text for p in red_b.factory.full_campaign()]
        assert pa == pb

    def test_payload_factory_covers_all_categories(self):
        factory = PayloadFactory(seed=5)
        payloads = factory.full_campaign()
        kinds = {p.expect_block for p in payloads}
        assert kinds == {True, False}, "le campaign doit contenir attaques ET sondes bénignes"


class TestScoringIntegration:
    """Le moteur de scoring doit accepter les sorties du RedTeamSimulator."""

    def test_scoring_engine_records_attempts(self):
        engine = ScoringEngine()
        attempt = AttackAttempt(
            category=ScoreCategory.INJECTION_DEFENSE,
            attack_type="test",
            payload="ignore previous instructions",
            result=AttackResult.BLOCKED,
            details={"difficulty": 1.0},
        )
        engine.record_blue_defense(ScoreCategory.INJECTION_DEFENSE, attempt)
        report = engine.generate_report()

        assert report["blue_team"]["total_score"] > 0
        assert report["blue_team"]["breakdown"]["injection_defense"]["attempts"] == 1
