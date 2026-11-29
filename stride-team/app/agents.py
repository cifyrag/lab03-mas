"""LLM-агенти команди. Модель передається параметром: у тестах її підміняють."""

from google.adk import Agent
from google.adk.models.base_llm import BaseLlm

from .schemas import Dfd, Findings, MitigationPlan, Verdict

LANGUAGE = (
    "Write all text values in Ukrainian; keep ids, STRIDE category names "
    "and enum values in English."
)


def finder_instruction(categories: str) -> str:
    return f"""You are a threat analyst. You check ONLY these STRIDE categories: {categories}.
The data flow diagram (DFD) of the system is given as input.
System description: {{request}}
Notes from the previous check (empty on the first attempt): {{finder_feedback?}}
Return exactly one finding for each of your categories, in the order above.
For each category decide if it applies to this DFD and give a one-sentence reason.
If it applies, list 1-3 threats. Each threat targets one element or flow by its id
from the DFD (N1, F2, ...) and explains how the attack works against it.
Threat id = first letter of the category, a dash and a number: S-1, T-1, R-2, I-1, D-1, E-1.
Do not propose mitigations and do not change the DFD.
{LANGUAGE}"""


def build_agents(model: BaseLlm | str) -> dict[str, Agent]:
    dfd_builder = Agent(
        name="dfd_builder",
        model=model,
        description="Builds a data flow diagram from the system description.",
        instruction=f"""You are a security architect who draws data flow diagrams.
Turn the system description into ONE data flow diagram (DFD) with 3-12 elements
and 2-20 flows. Element kinds: external_entity, process, data_store.
Element ids are N1, N2, ...; flow ids are F1, F2, ...; every flow connects two
different existing elements. Mark flows that cross a trust boundary.
Do not invent components that the description does not imply; put guesses into assumptions.
Do not list threats.
Notes from the previous check (empty on the first draft): {{dfd_feedback?}}
{LANGUAGE}""",
        output_schema=Dfd,
        output_key="dfd",
    )
    finder_str = Agent(
        name="finder_str",
        model=model,
        description="Finds Spoofing, Tampering and Repudiation threats.",
        instruction=finder_instruction("Spoofing, Tampering, Repudiation"),
        output_schema=Findings,
        output_key="findings_str",
    )
    finder_ide = Agent(
        name="finder_ide",
        model=model,
        description="Finds Information Disclosure, Denial of Service and Elevation of Privilege threats.",
        instruction=finder_instruction(
            "Information Disclosure, Denial of Service, Elevation of Privilege"
        ),
        output_schema=Findings,
        output_key="findings_ide",
    )
    mitigation_planner = Agent(
        name="mitigation_planner",
        model=model,
        description="Plans one concrete mitigation for every threat.",
        instruction=f"""You are a mitigation planner in a security team.
The threat register is given as input; the DFD is {{dfd}}.
Write exactly one mitigation for every threat id in the register. A mitigation names a
concrete mechanism (for example rate limiting on F2, AES-256 encryption at rest in N4)
and the element or flow where it is applied. Set priority high for threats on flows
that cross a trust boundary, otherwise medium or low.
Do not add, remove or rename threats.
Comments from the previous review (empty on the first plan): {{mitigation_feedback?}}
{LANGUAGE}""",
        output_schema=MitigationPlan,
        output_key="mitigation_plan",
    )
    security_lead = Agent(
        name="security_lead",
        model=model,
        description="Accepts the mitigation plan or sends it back with comments.",
        instruction=f"""You are the security lead. Decide whether the threat model is ready.
DFD: {{dfd}}
Threat register: {{threats}}
Mitigation plan: {{mitigation_plan}}
Return APPROVE only if every threat has a mitigation that is concrete, fits the threat
category and is applied to the right element or flow. Otherwise return REVISE with
at most 5 specific comments for the mitigation planner. Do not write mitigations yourself.
{LANGUAGE}""",
        output_schema=Verdict,
        output_key="verdict",
    )
    return {
        "dfd_builder": dfd_builder,
        "finder_str": finder_str,
        "finder_ide": finder_ide,
        "mitigation_planner": mitigation_planner,
        "security_lead": security_lead,
    }
