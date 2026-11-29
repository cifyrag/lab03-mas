"""Контракти даних між агентами: кожен агент повертає JSON за схемою."""

from typing import Literal

from pydantic import BaseModel, Field

Category = Literal[
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
]
STRIDE: tuple[str, ...] = (
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
)
PREFIX = {c: c[0] for c in STRIDE}


class Element(BaseModel):
    id: str = Field(description="Element id: N1, N2, ...")
    name: str = Field(description="Short name of the element")
    kind: Literal["external_entity", "process", "data_store"]


class Flow(BaseModel):
    id: str = Field(description="Flow id: F1, F2, ...")
    source: str = Field(description="Id of the element the data comes from")
    target: str = Field(description="Id of the element the data goes to")
    data: str = Field(description="What data moves along the flow")
    crosses_boundary: bool = Field(
        description="True if the flow crosses a trust boundary"
    )


class Dfd(BaseModel):
    elements: list[Element] = Field(
        description="3-12 elements of the data flow diagram"
    )
    flows: list[Flow] = Field(description="2-20 data flows between the elements")
    trust_boundaries: list[str] = Field(
        description="Trust boundaries, e.g. 'Internet / backend'"
    )
    assumptions: list[str] = Field(description="Facts not stated in the request")


class Threat(BaseModel):
    id: str = Field(description="Category letter, dash, number: S-1, T-2, I-1, ...")
    category: Category
    target: str = Field(
        description="Id of the DFD element or flow under attack: N2 or F3"
    )
    description: str = Field(description="How the attack works against this target")


class CategoryFinding(BaseModel):
    category: Category
    applicable: bool = Field(
        description="False only if no element of the DFD is exposed"
    )
    reason: str = Field(
        description="One sentence: why the category applies or does not"
    )
    threats: list[Threat] = Field(description="0-3 threats; empty if not applicable")


class Findings(BaseModel):
    findings: list[CategoryFinding] = Field(
        description="Exactly one entry per assigned category"
    )


class Mitigation(BaseModel):
    threat_id: str = Field(description="Id of the threat this control mitigates")
    control: str = Field(
        description="Concrete control: mechanism and where it is applied"
    )
    priority: Literal["high", "medium", "low"]


class MitigationPlan(BaseModel):
    mitigations: list[Mitigation] = Field(
        description="Exactly one mitigation per threat"
    )


class Verdict(BaseModel):
    decision: Literal["APPROVE", "REVISE"]
    comments: list[str] = Field(
        description="Specific changes the mitigation planner must make"
    )
