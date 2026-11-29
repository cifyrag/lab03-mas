"""Тести меж і повідомлень, додані після мутаційного тестування app/nodes.py."""

from types import SimpleNamespace

from app.nodes import (
    MAX_DFD_ATTEMPTS,
    MAX_FIND_ATTEMPTS,
    MAX_ROUNDS,
    dfd_check,
    dfd_issues,
    gate,
    merge_findings,
    merge_threats,
    plan_issues,
)
from tests.fixtures import DFD, IDE, IDS, STR, finding, plan


def make_dfd(elements: int, flows: int) -> dict:
    kinds = ["external_entity", "process"] + ["data_store"] * (elements - 2)
    nodes = [{"id": f"N{i}", "name": "n", "kind": k} for i, k in enumerate(kinds, 1)]
    links = [
        {"id": f"F{i}", "source": "N1", "target": "N2", "data": "x"}
        for i in range(1, flows + 1)
    ]
    return {"elements": nodes, "flows": links}


def ctx(**state) -> SimpleNamespace:
    return SimpleNamespace(state=dict(state))


def test_dfd_size_limits_are_inclusive():
    assert dfd_issues(make_dfd(3, 2)) == []
    assert dfd_issues(make_dfd(12, 20)) == []
    assert dfd_issues(make_dfd(13, 2)) == ["Потрібно 3-12 елементів, отримано 13."]
    assert dfd_issues(make_dfd(3, 21)) == ["Потрібно 2-20 потоків, отримано 21."]
    assert dfd_issues(make_dfd(3, 1)) == ["Потрібно 2-20 потоків, отримано 1."]


def test_dfd_duplicate_flows_and_no_external_entity():
    dfd = make_dfd(3, 2)
    dfd["flows"][1]["id"] = "F1"
    dfd["elements"][0]["kind"] = "data_store"
    assert dfd_issues(dfd) == [
        "Немає жодної зовнішньої сутності (external_entity).",
        "Повторювані id потоків.",
    ]


def test_dfd_unknown_source_message():
    dfd = make_dfd(3, 2)
    dfd["flows"][0]["source"] = "N9"
    assert dfd_issues(dfd) == ["Потік F1: source N9 не існує."]


def test_dfd_check_retries_then_gives_up():
    state = ctx()
    bad = make_dfd(2, 2)
    first = dfd_check(state, bad)
    assert first.actions.route == "fix"
    assert state.state["dfd_feedback"].startswith("Виправ DFD: Потрібно 3-12")
    for _ in range(MAX_DFD_ATTEMPTS - 1):
        last = dfd_check(state, bad)
    assert last.actions.route == "ok"
    assert state.state["dfd_issues"] == ["Потрібно 3-12 елементів, отримано 2."]


def test_merge_keeps_category_and_rejects_duplicates():
    findings = [*STR["findings"], *IDE["findings"], finding("Spoofing", ("S-1", "N1"))]
    threats, issues = merge_findings(findings, DFD)
    assert [t["category"] for t in threats][:2] == ["Spoofing", "Tampering"]
    assert issues == []

    duplicate = finding("Spoofing", ("S-1", "N1"), ("S-1", "N2"))
    threats, issues = merge_findings([duplicate], DFD)
    assert [t["id"] for t in threats] == ["S-1"]
    assert "Spoofing: некоректний або повторюваний id 'S-1'." in issues


def test_merge_threats_retries_then_saves_register():
    state = ctx(dfd=DFD)
    joined = {"finder_str": STR, "finder_ide": {"findings": []}}
    assert merge_threats(state, joined).actions.route == "retry"
    assert state.state["finder_feedback"].startswith("Виправ: Не розглянуто")
    for _ in range(MAX_FIND_ATTEMPTS - 1):
        last = merge_threats(state, joined)
    assert last.actions.route == "ok"
    assert state.state["coverage"] == {
        "Spoofing": True,
        "Tampering": True,
        "Repudiation": False,
    }

    state = ctx(dfd=DFD)
    event = merge_threats(state, {"finder_str": STR, "finder_ide": IDE})
    assert event.actions.route == "ok" and state.state["coverage_issues"] == []


def test_plan_issue_messages():
    threats = [{"id": i} for i in IDS]
    empty = plan()
    empty["mitigations"][0]["control"] = "  "
    assert plan_issues(threats, empty) == ["Порожній контрзахід для: S-1."]
    assert plan_issues(threats, plan(IDS[1:] + ["X-2", "X-1"])) == [
        "Немає контрзаходу для: S-1.",
        "Контрзахід до неіснуючих загроз: X-1, X-2.",
    ]


def test_gate_routes():
    threats = '[{"id": "S-1"}]'
    approve = {"decision": "APPROVE", "comments": []}

    state = ctx(threats=threats, mitigation_plan=plan(["S-1"]))
    assert gate(state, approve).actions.route == "publish"
    assert state.state["stop_reason"] == "approved"

    state = ctx(threats=threats, mitigation_plan=plan([]))
    event = gate(state, {"decision": "APPROVE", "comments": ["уточни"]})
    assert event.actions.route == "revise"
    assert state.state["mitigation_feedback"] == "Немає контрзаходу для: S-1.; уточни"

    state = ctx(threats=threats, mitigation_plan=plan([]), rounds=MAX_ROUNDS - 1)
    assert gate(state, approve).actions.route == "publish"
    assert state.state["stop_reason"] == "max_rounds"


def test_merge_continues_after_gaps_and_bad_threats():
    findings = [
        finding("Spoofing", ("T-9", "N1"), ("S-1", "N1")),
        finding("Information Disclosure", ("I-1", "N99"), ("I-2", "N3")),
        finding("Elevation of Privilege", ("E-1", "N2")),
    ]
    threats, issues = merge_findings(findings, DFD)
    assert [t["id"] for t in threats] == ["S-1", "I-2", "E-1"]
    assert issues[0] == (
        "Не розглянуто категорії: Tampering, Repudiation, Denial of Service."
    )


def test_gate_publishes_on_third_round():
    state = ctx(threats='[{"id": "S-1"}]', mitigation_plan=plan([]))
    verdict = {"decision": "REVISE", "comments": []}
    routes = [gate(state, verdict).actions.route for _ in range(MAX_ROUNDS)]
    assert routes == ["revise", "revise", "publish"]
    assert state.state["plan_issues"] == ["Немає контрзаходу для: S-1."]
