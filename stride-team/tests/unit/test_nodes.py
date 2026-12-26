"""Модульні тести детермінованих функцій."""

import json

from app.nodes import dfd_issues, merge_findings, plan_issues, render_report
from tests.fixtures import DFD, IDE, IDS, STR, finding, plan


def test_dfd_valid():
    assert dfd_issues(DFD) == []


def test_dfd_unknown_target_and_no_process():
    bad = {
        "elements": [
            {"id": "N1", "name": "a", "kind": "external_entity"},
            {"id": "N1", "name": "b", "kind": "data_store"},
            {"id": "N3", "name": "c", "kind": "data_store"},
        ],
        "flows": [
            {
                "id": "F1",
                "source": "N1",
                "target": "N7",
                "data": "x",
                "crosses_boundary": False,
            },
            {
                "id": "F2",
                "source": "N3",
                "target": "N3",
                "data": "x",
                "crosses_boundary": False,
            },
        ],
    }
    issues = " ".join(dfd_issues(bad))
    assert "N7" in issues and "Повторювані id елементів: N1" in issues
    assert "process" in issues and "сам із собою" in issues


def test_merge_all_categories():
    threats, issues = merge_findings(STR["findings"] + IDE["findings"], DFD)
    assert issues == [] and [t["id"] for t in threats] == IDS


def test_merge_reports_missing_and_bad_threats():
    findings = [
        finding("Spoofing", ("T-9", "N1")),
        finding("Tampering", ("T-1", "N99")),
        finding("Repudiation"),
    ]
    threats, issues = merge_findings(findings, DFD)
    text = " ".join(issues)
    assert threats == []
    assert "Information Disclosure" in text and "'T-9'" in text and "N99" in text
    assert "Repudiation: категорія застосовна, але загроз немає" in text


def test_plan_issues():
    threats = [{"id": i} for i in IDS]
    assert plan_issues(threats, plan()) == []
    issues = " ".join(plan_issues(threats, plan(["S-1", "X-1"])))
    assert "T-1" in issues and "X-1" in issues


def test_report_without_decision_for_blind_review():
    threats, _ = merge_findings(STR["findings"] + IDE["findings"], DFD)
    state = {
        "dfd": DFD,
        "threats": json.dumps(threats),
        "coverage": {"Spoofing": True},
        "mitigation_plan": plan(["S-1"]),
        "verdict": {"decision": "APPROVE"},
    }
    full, blind = render_report(state), render_report(state, with_decision=False)
    assert "## Рішення" in full and "## Рішення" not in blind
    assert "Repudiation: не розглянуто" in blind and "**контрзаходу немає**" in blind
