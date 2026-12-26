"""Експеримент: команда агентів проти одного агента на тих самих запитах.

uv run --env-file .env python -m eval.run_experiment -> eval/results.csv, eval/raw/
"""

import asyncio
import csv
import json
from pathlib import Path

from app.baseline import solo_to_state
from app.nodes import render_report
from app.schemas import STRIDE
from run_cli import run_once

HERE = Path(__file__).parent


def metrics(state: dict, result: dict) -> dict:
    """Детерміновані ознаки якості результату + вартість."""
    dfd = state.get("dfd") or {}
    threats = json.loads(state.get("threats") or "[]")
    coverage = state.get("coverage") or {}
    return {
        "elements": len(dfd.get("elements") or []),
        "flows": len(dfd.get("flows") or []),
        "dfd_issues": len(state.get("dfd_issues") or []),
        "categories_considered": sum(1 for c in STRIDE if c in coverage),
        "categories_applicable": sum(1 for c in STRIDE if coverage.get(c)),
        "threats": len(threats),
        "coverage_issues": len(state.get("coverage_issues") or []),
        "plan_issues": len(state.get("plan_issues") or []),
        "rounds": state.get("rounds", 1),
        "stop_reason": state.get("stop_reason", "single call"),
        "llm_calls": sum(result["llm_calls"].values()),
        "tokens": sum(result["tokens"].values()),
        "seconds": result["seconds"],
    }


async def experiment(
    team, solo, requests: list[dict], pause: float = 5.0, raw: Path | None = None
) -> list[dict]:
    rows = []
    for item in requests:
        for system, agent in (("team", team), ("solo", solo)):
            result = await run_once(agent, item["request"])
            state = result["state"]
            if system == "solo":
                state = solo_to_state(state.get("solo") or {})
            rows.append({"id": item["id"], "system": system, **metrics(state, result)})
            if raw:
                raw.mkdir(parents=True, exist_ok=True)
                stem = f"{item['id']}_{system}"
                (raw / f"{stem}_trace.json").write_text(
                    json.dumps(result, ensure_ascii=False, indent=2, default=str),
                    encoding="utf-8",
                )
                (raw / f"{stem}_report.md").write_text(
                    render_report(state, with_decision=False), encoding="utf-8"
                )
            await asyncio.sleep(pause)
    return rows


def main() -> None:
    from app.agent import build_workflow, gemini
    from app.baseline import build_solo_agent

    model = gemini()
    requests = json.loads((HERE / "requests.json").read_text(encoding="utf-8"))
    rows = asyncio.run(
        experiment(
            build_workflow(model), build_solo_agent(model), requests, raw=HERE / "raw"
        )
    )
    with open(HERE / "results.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    for row in rows:
        print(row)


if __name__ == "__main__":
    main()
