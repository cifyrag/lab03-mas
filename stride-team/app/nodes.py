"""Детерміновані вузли графа: перевірки і маршрутизація без LLM."""

import json
import re

from google.adk import Context, Event

from .schemas import PREFIX, STRIDE

MAX_DFD_ATTEMPTS = 2
MAX_FIND_ATTEMPTS = 2
MAX_ROUNDS = 3
MIN_REQUEST_CHARS = 40
MAX_REQUEST_CHARS = 3000
THREAT_ID = re.compile(r"^([STRIDE])-\d+$")


def as_text(node_input) -> str:
    """Перше повідомлення графа надходить як types.Content, а не рядок."""
    if hasattr(node_input, "parts"):
        return "".join(p.text or "" for p in node_input.parts or [])
    return str(node_input or "")


def intake(ctx: Context, node_input) -> Event:
    """Перевіряє опис системи і готує стан."""
    text = as_text(node_input).strip()
    ctx.state["dfd_attempts"] = 0
    ctx.state["find_attempts"] = 0
    ctx.state["rounds"] = 0
    ctx.state["dfd_feedback"] = ""
    ctx.state["finder_feedback"] = ""
    ctx.state["mitigation_feedback"] = ""
    ctx.state["dfd_issues"] = []
    ctx.state["coverage_issues"] = []
    ctx.state["plan_issues"] = []
    if len(text) < MIN_REQUEST_CHARS:
        return Event(
            route="reject",
            output="Опишіть систему: користувачі, компоненти, дані, зовнішні сервіси.",
        )
    if len(text) > MAX_REQUEST_CHARS:
        return Event(
            route="reject",
            output=f"Опис довший за {MAX_REQUEST_CHARS} символів; скоротіть його.",
        )
    ctx.state["request"] = text
    return Event(route="ok", output=text)


def dfd_issues(dfd: dict) -> list[str]:
    """Структурні вимоги до DFD, які перевіряє код, а не модель."""
    issues = []
    elements = dfd.get("elements") or []
    flows = dfd.get("flows") or []
    ids = [e.get("id") for e in elements]
    if not 3 <= len(elements) <= 12:
        issues.append(f"Потрібно 3-12 елементів, отримано {len(elements)}.")
    if not 2 <= len(flows) <= 20:
        issues.append(f"Потрібно 2-20 потоків, отримано {len(flows)}.")
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        issues.append(f"Повторювані id елементів: {', '.join(duplicates)}.")
    kinds = {e.get("kind") for e in elements}
    if "process" not in kinds:
        issues.append("Немає жодного процесу (process).")
    if "external_entity" not in kinds:
        issues.append("Немає жодної зовнішньої сутності (external_entity).")
    flow_ids = [f.get("id") for f in flows]
    if len(set(flow_ids)) != len(flow_ids):
        issues.append("Повторювані id потоків.")
    known = set(ids)
    for f in flows:
        for end in ("source", "target"):
            if f.get(end) not in known:
                issues.append(f"Потік {f.get('id')}: {end} {f.get(end)} не існує.")
        if f.get("source") == f.get("target"):
            issues.append(f"Потік {f.get('id')} з'єднує елемент сам із собою.")
    return issues


def dfd_check(ctx: Context, node_input) -> Event:
    """Guardrail після dfd_builder: невалідну DFD повертаємо без витрат на пошук загроз."""
    ctx.state["dfd_attempts"] = ctx.state.get("dfd_attempts", 0) + 1
    issues = dfd_issues(node_input or {})
    if issues and ctx.state["dfd_attempts"] < MAX_DFD_ATTEMPTS:
        ctx.state["dfd_feedback"] = "Виправ DFD: " + " ".join(issues)
        return Event(route="fix", output=issues)
    ctx.state["dfd_issues"] = issues
    return Event(route="ok", output=node_input)


def merge_findings(findings: list[dict], dfd: dict) -> tuple[list[dict], list[str]]:
    """Об'єднує висновки шукачів у реєстр загроз і перевіряє покриття STRIDE."""
    issues = []
    by_category = {f.get("category"): f for f in findings}
    missing = [c for c in STRIDE if c not in by_category]
    if missing:
        issues.append("Не розглянуто категорії: " + ", ".join(missing) + ".")
    known = {e.get("id") for e in dfd.get("elements") or []}
    known |= {f.get("id") for f in dfd.get("flows") or []}
    threats, seen = [], set()
    for category in STRIDE:
        finding = by_category.get(category)
        if not finding:
            continue
        items = finding.get("threats") or []
        if finding.get("applicable") and not items:
            issues.append(f"{category}: категорія застосовна, але загроз немає.")
        for t in items:
            tid = t.get("id", "")
            match = THREAT_ID.match(tid)
            if not match or match.group(1) != PREFIX[category] or tid in seen:
                issues.append(f"{category}: некоректний або повторюваний id {tid!r}.")
                continue
            if t.get("target") not in known:
                issues.append(f"{tid}: ціль {t.get('target')} відсутня в DFD.")
                continue
            seen.add(tid)
            threats.append({**t, "category": category})
    return threats, issues


def merge_threats(ctx: Context, node_input) -> Event:
    """Після JoinNode: реєстр загроз; без усіх 6 категорій шукачі працюють ще раз."""
    ctx.state["find_attempts"] = ctx.state.get("find_attempts", 0) + 1
    joined = node_input or {}
    findings = []
    for name in ("finder_str", "finder_ide"):
        findings += (joined.get(name) or {}).get("findings") or []
    threats, issues = merge_findings(findings, ctx.state.get("dfd") or {})
    if issues and ctx.state["find_attempts"] < MAX_FIND_ATTEMPTS:
        ctx.state["finder_feedback"] = "Виправ: " + " ".join(issues)
        return Event(route="retry", output=issues)
    ctx.state["coverage"] = {
        f.get("category"): bool(f.get("applicable")) for f in findings
    }
    ctx.state["coverage_issues"] = issues
    ctx.state["threats"] = json.dumps(threats, ensure_ascii=False)
    return Event(route="ok", output=threats)


def plan_issues(threats: list[dict], plan: dict) -> list[str]:
    """Кожна загроза має рівно один контрзахід; зайвих id немає."""
    ids = [t["id"] for t in threats]
    covered = [m.get("threat_id") for m in plan.get("mitigations") or []]
    issues = []
    missing = [i for i in ids if i not in covered]
    if missing:
        issues.append("Немає контрзаходу для: " + ", ".join(missing) + ".")
    unknown = sorted({c for c in covered if c not in ids})
    if unknown:
        issues.append("Контрзахід до неіснуючих загроз: " + ", ".join(unknown) + ".")
    empty = [
        m.get("threat_id")
        for m in plan.get("mitigations") or []
        if not str(m.get("control", "")).strip()
    ]
    if empty:
        issues.append("Порожній контрзахід для: " + ", ".join(empty) + ".")
    return issues


def gate(ctx: Context, node_input) -> Event:
    """Рішення керівника + перевірка плану кодом + ліміт ітерацій -> куди йти далі."""
    ctx.state["rounds"] = ctx.state.get("rounds", 0) + 1
    verdict = node_input or {}
    threats = json.loads(ctx.state.get("threats") or "[]")
    issues = plan_issues(threats, ctx.state.get("mitigation_plan") or {})
    ctx.state["plan_issues"] = issues
    if verdict.get("decision") == "APPROVE" and not issues:
        ctx.state["stop_reason"] = "approved"
        return Event(route="publish", output=verdict)
    if ctx.state["rounds"] >= MAX_ROUNDS:
        ctx.state["stop_reason"] = "max_rounds"
        return Event(route="publish", output=verdict)
    ctx.state["mitigation_feedback"] = "; ".join(
        issues + list(verdict.get("comments") or [])
    )
    return Event(route="revise", output=verdict)


def render_report(state: dict, with_decision: bool = True) -> str:
    """Збирає підсумковий Markdown зі стану сесії."""
    dfd = state.get("dfd") or {}
    threats = state.get("threats") or "[]"
    threats = json.loads(threats) if isinstance(threats, str) else threats
    plan = {
        m.get("threat_id"): m
        for m in (state.get("mitigation_plan") or {}).get("mitigations") or []
    }
    coverage = state.get("coverage") or {}
    lines = [
        "# Модель загроз STRIDE",
        "",
        "## DFD",
        "",
        "| Id | Елемент | Тип |",
        "|---|---|---|",
    ]
    lines += [
        f"| {e.get('id')} | {e.get('name')} | {e.get('kind')} |"
        for e in dfd.get("elements", [])
    ]
    lines += ["", "| Id | Звідки → куди | Дані | Межа довіри |", "|---|---|---|---|"]
    lines += [
        f"| {f.get('id')} | {f.get('source')} → {f.get('target')} | {f.get('data')} | "
        f"{'так' if f.get('crosses_boundary') else 'ні'} |"
        for f in dfd.get("flows", [])
    ]
    if dfd.get("trust_boundaries"):
        lines += ["", "Межі довіри: " + "; ".join(dfd["trust_boundaries"]) + "."]
    lines += ["", "## Покриття STRIDE", ""]
    for c in STRIDE:
        count = sum(1 for t in threats if t["category"] == c)
        status = (
            "не розглянуто"
            if c not in coverage
            else ("застосовна" if coverage[c] else "не застосовна")
        )
        lines.append(f"- {c}: {status}, загроз {count}")
    lines += ["", "## Загрози і контрзаходи", ""]
    for t in threats:
        m = plan.get(t["id"])
        control = (
            f"{m.get('control')} (пріоритет {m.get('priority')})"
            if m
            else "**контрзаходу немає**"
        )
        lines.append(f"- **{t['id']}** [{t['target']}] {t['description']} → {control}")
    if dfd.get("assumptions"):
        lines += ["", "## Припущення", "", *[f"- {a}" for a in dfd["assumptions"]]]
    problems = (
        (state.get("dfd_issues") or [])
        + (state.get("coverage_issues") or [])
        + (state.get("plan_issues") or [])
    )
    if problems:
        lines += ["", "## Порушення, знайдені кодом", "", *[f"- {p}" for p in problems]]
    if with_decision:
        verdict = state.get("verdict") or {}
        lines += [
            "",
            "## Рішення",
            "",
            f"{verdict.get('decision', '?')} після {state.get('rounds', 0)} раундів "
            f"(причина зупинки: {state.get('stop_reason', '?')}).",
        ]
        if verdict.get("decision") != "APPROVE" and verdict.get("comments"):
            lines += [
                "",
                "Невиконані зауваження:",
                *[f"- {c}" for c in verdict["comments"]],
            ]
    return "\n".join(lines)


def publish(ctx: Context, node_input) -> Event:
    report = render_report(ctx.state.to_dict())
    ctx.state["report"] = report
    return Event(message=report, output=report)


def reject(ctx: Context, node_input) -> Event:
    return Event(message=f"Запит відхилено: {node_input}", output=None)
