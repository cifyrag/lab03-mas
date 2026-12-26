"""Тести оркестрації графа на підмінній моделі."""

import asyncio

from app.agent import build_workflow
from app.nodes import MAX_ROUNDS
from run_cli import run_once
from tests.fixtures import (
    APPROVE,
    DFD,
    DFD_M,
    IDE_M,
    LEAD_M,
    MIT_M,
    REQUEST,
    REVISE,
    STR,
    STR_M,
    plan,
    team_script,
)
from tests.scripted import ScriptedLlm


def run(script, request=REQUEST):
    model = ScriptedLlm(model="scripted", script=script)
    return asyncio.run(run_once(build_workflow(model), request)), model


def test_approved_on_first_round():
    result, model = run(team_script())
    state = result["state"]
    assert state["stop_reason"] == "approved" and state["rounds"] == 1
    assert "## Покриття STRIDE" in state["report"]
    assert sorted(model.calls) == sorted([DFD_M, STR_M, IDE_M, MIT_M, LEAD_M])
    assert model.calls[0] == DFD_M and model.calls[-2:] == [MIT_M, LEAD_M]


def test_finders_run_in_parallel_and_join():
    result, _ = run(team_script())
    nodes = [s["node"] for s in result["trace"]]
    join = nodes.index("finders@1")
    assert nodes.index("finder_str@1") < join and nodes.index("finder_ide@1") < join


def test_revise_loop_then_approve():
    result, model = run(team_script(mit=[plan(), plan()], lead=[REVISE, APPROVE]))
    assert result["state"]["rounds"] == 2
    assert model.calls.count(MIT_M) == 2
    assert result["state"]["stop_reason"] == "approved"


def test_loop_is_bounded():
    result, model = run(team_script(lead=[REVISE]))
    assert result["state"]["stop_reason"] == "max_rounds"
    assert model.calls.count(LEAD_M) == MAX_ROUNDS


def test_code_overrides_lead_when_mitigation_missing():
    result, model = run(team_script(mit=[plan(["S-1"]), plan()], lead=[APPROVE]))
    assert model.calls.count(MIT_M) == 2
    assert (
        result["state"]["rounds"] == 2 and result["state"]["stop_reason"] == "approved"
    )


def test_bad_dfd_goes_back_without_finders():
    bad = {**DFD, "flows": [{**DFD["flows"][0], "target": "N9"}, DFD["flows"][1]]}
    result, model = run(team_script(dfd=[bad, DFD]))
    assert model.calls[:2] == [DFD_M, DFD_M]
    assert result["state"]["stop_reason"] == "approved"


def test_missing_category_sends_finders_back():
    partial = {"findings": STR["findings"][:2]}
    result, model = run(team_script(str_=[partial, STR]))
    assert model.calls.count(STR_M) == 2 and model.calls.count(IDE_M) == 2
    assert result["state"]["coverage_issues"] == []
    assert len(result["state"]["coverage"]) == 6


def test_short_request_is_rejected_without_llm():
    model = ScriptedLlm(model="scripted", script={})
    result = asyncio.run(run_once(build_workflow(model), "логін"))
    assert model.calls == []
    assert any("Запит відхилено" in s["text"] for s in result["trace"])
