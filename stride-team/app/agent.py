"""Мультиагентна система «Модель загроз STRIDE» на графі ADK 2.x."""

import os

from google.adk import Workflow
from google.adk.apps import App
from google.adk.models import Gemini
from google.adk.models.base_llm import BaseLlm
from google.adk.workflow import JoinNode
from google.genai import types

from .agents import build_agents
from .nodes import dfd_check, gate, intake, merge_threats, publish, reject

MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")


def gemini(model: str = MODEL) -> Gemini:
    return Gemini(model=model, retry_options=types.HttpRetryOptions(attempts=5))


def build_workflow(model: BaseLlm | str) -> Workflow:
    a = build_agents(model)
    finders = JoinNode(name="finders")
    return Workflow(
        name="stride_team",
        max_concurrency=2,
        edges=[
            ("START", intake),
            (intake, {"ok": a["dfd_builder"], "reject": reject}),
            (a["dfd_builder"], dfd_check),
            (
                dfd_check,
                {"ok": (a["finder_str"], a["finder_ide"]), "fix": a["dfd_builder"]},
            ),
            (a["finder_str"], finders),
            (a["finder_ide"], finders),
            (finders, merge_threats),
            (
                merge_threats,
                {
                    "ok": a["mitigation_planner"],
                    "retry": (a["finder_str"], a["finder_ide"]),
                },
            ),
            (a["mitigation_planner"], a["security_lead"], gate),
            (gate, {"revise": a["mitigation_planner"], "publish": publish}),
        ],
    )


root_agent = build_workflow(gemini())

app = App(root_agent=root_agent, name="app")
