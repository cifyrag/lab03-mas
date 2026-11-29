"""Базова лінія: один агент виконує роботу всієї команди за один виклик."""

import json

from google.adk import Agent
from google.adk.models.base_llm import BaseLlm
from pydantic import BaseModel, Field

from .agents import LANGUAGE
from .nodes import dfd_issues, merge_findings, plan_issues
from .schemas import CategoryFinding, Dfd, MitigationPlan


class SoloResult(BaseModel):
    dfd: Dfd
    findings: list[CategoryFinding] = Field(
        description="Exactly one entry per STRIDE category"
    )
    mitigation_plan: MitigationPlan


def build_solo_agent(model: BaseLlm | str) -> Agent:
    return Agent(
        name="solo",
        model=model,
        instruction=f"""You are a whole security team in one person. For the system description:
1) draw ONE data flow diagram with 3-12 elements (external_entity, process, data_store;
   ids N1, N2, ...) and 2-20 flows (ids F1, F2, ...), mark flows that cross a trust boundary;
2) for each of the 6 STRIDE categories (Spoofing, Tampering, Repudiation, Information
   Disclosure, Denial of Service, Elevation of Privilege) decide if it applies, give a
   one-sentence reason and list 1-3 threats that target an element or flow id;
   threat id = first letter of the category, a dash and a number: S-1, T-1, ...;
3) write exactly one concrete mitigation for every threat id, priority high for
   threats on flows that cross a trust boundary.
{LANGUAGE}""",
        output_schema=SoloResult,
        output_key="solo",
    )


def solo_to_state(solo: dict) -> dict:
    """Приводить відповідь одного агента до того самого стану, що й у команди."""
    dfd = solo.get("dfd") or {}
    findings = solo.get("findings") or []
    threats, coverage_issues = merge_findings(findings, dfd)
    plan = solo.get("mitigation_plan") or {}
    return {
        "dfd": dfd,
        "threats": json.dumps(threats, ensure_ascii=False),
        "coverage": {f.get("category"): bool(f.get("applicable")) for f in findings},
        "mitigation_plan": plan,
        "dfd_issues": dfd_issues(dfd),
        "coverage_issues": coverage_issues,
        "plan_issues": plan_issues(threats, plan),
        "rounds": 1,
        "stop_reason": "single call",
    }
