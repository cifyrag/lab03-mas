"""Сліпа оцінка: перемішує звіти обох систем без назви системи і рядка «Рішення».

uv run python -m eval.make_blind -> eval/blind/01.md ... 10.md, eval/blind_key.json
"""

import json
import random
from pathlib import Path

HERE = Path(__file__).parent


def main(seed: int = 2026) -> None:
    requests = {
        r["id"]: r["request"]
        for r in json.loads((HERE / "requests.json").read_text(encoding="utf-8"))
    }
    reports = sorted((HERE / "raw").glob("*_report.md"))
    random.Random(seed).shuffle(reports)
    out = HERE / "blind"
    out.mkdir(exist_ok=True)
    key = {}
    for n, path in enumerate(reports, 1):
        request_id, system = path.stem.split("_")[:2]
        name = f"{n:02d}.md"
        header = f"**Запит {request_id}:** {requests[request_id]}\n\n"
        (out / name).write_text(
            header + path.read_text(encoding="utf-8"), encoding="utf-8"
        )
        key[name] = {"id": request_id, "system": system}
    (HERE / "blind_key.json").write_text(json.dumps(key, indent=2), encoding="utf-8")
    print(f"{len(key)} reports -> {out}")


if __name__ == "__main__":
    main()
