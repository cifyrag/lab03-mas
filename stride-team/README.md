# stride-team

Мультиагентна система на графі Google ADK 2.x: за текстовим описом програмної системи будує
модель загроз STRIDE (DFD, загрози за 6 категоріями, контрзаходи). Створено командою
`agents-cli create stride-team --prototype --yes` (agents-cli 1.16.0).

## Структура

```
stride-team/
├── app/
│   ├── agent.py        # граф Workflow: build_workflow(model), root_agent, app
│   ├── schemas.py      # контракти даних між агентами (Pydantic)
│   ├── agents.py       # 5 LLM-агентів: build_agents(model)
│   ├── nodes.py        # детерміновані вузли і звіт
│   └── baseline.py     # базова лінія: один агент
├── eval/               # запити, експеримент, сліпа оцінка, результати
├── results/            # граф, трасування, журнали тестів і експерименту
├── tests/
│   ├── scripted.py     # підмінна модель ScriptedLlm
│   ├── fixtures.py     # готові відповіді агентів
│   └── unit/           # тести без звернень до API
└── run_cli.py          # запуск з термінала зі звітом і трасуванням
```

## Запуск

```bash
cp .env.example .env            # вставити GEMINI_API_KEY
agents-cli install
uv run pytest -q tests/unit     # тести без API
agents-cli playground           # http://127.0.0.1:8080
uv run --env-file .env python run_cli.py "опис системи" --mode team   # або --mode solo
uv run --env-file .env python -m eval.run_experiment
uv run python -m eval.make_blind
agents-cli lint
```

Стандартний запуск `uv run --frozen pytest -q` охоплює лише tests/unit.
Для окремої перевірки сервера зі справжньою моделлю потрібні локальний ключ
і явний запуск `RUN_LIVE_ADK=1 uv run --env-file .env pytest tests/integration`.
