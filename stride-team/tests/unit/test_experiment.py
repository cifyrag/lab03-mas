"""Експеримент на підмінній моделі: обидві системи дають ті самі метрики."""

import asyncio

from app.agent import build_workflow
from app.baseline import build_solo_agent
from eval.run_experiment import experiment
from tests.fixtures import DFD, IDE, STR, plan, team_script
from tests.scripted import ScriptedLlm

SOLO = {
    "dfd": DFD,
    "findings": STR["findings"] + IDE["findings"],
    "mitigation_plan": plan(),
}


def test_team_and_solo_metrics():
    script = {**team_script(), "whole security team": [SOLO]}
    model = ScriptedLlm(model="scripted", script=script)
    rows = asyncio.run(
        experiment(
            build_workflow(model),
            build_solo_agent(model),
            [{"id": "R1", "request": "x" * 60}],
            pause=0,
        )
    )
    team, solo = rows
    assert team["llm_calls"] == 5 and solo["llm_calls"] == 1
    for row in rows:
        assert row["categories_considered"] == 6 and row["threats"] == 5
        assert row["dfd_issues"] == row["coverage_issues"] == row["plan_issues"] == 0
