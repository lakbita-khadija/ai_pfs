"""Les 12 scénarios d'attaque documentés (evaluation/workspace_scenarios.py) doivent tous produire la décision attendue."""
import pytest

from evaluation.workspace_scenarios import SCENARIOS


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s.ident for s in SCENARIOS])
def test_attack_scenario_is_stopped(scenario):
    ok, observed = scenario.play()
    assert ok, f"{scenario.ident} {scenario.title} : attendu {scenario.expected}, observé {observed}"
