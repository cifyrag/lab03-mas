"""Готові відповіді агентів для тестів."""

DFD_M = "You are a security architect"
STR_M = "categories: Spoofing, Tampering, Repudiation"
IDE_M = "categories: Information Disclosure"
MIT_M = "You are a mitigation planner"
LEAD_M = "You are the security lead"

REQUEST = (
    "Студент завантажує ZIP з лабораторною через веб-форму, файл зберігається "
    "в об'єктному сховищі, викладач ставить оцінку в журналі."
)

DFD = {
    "elements": [
        {"id": "N1", "name": "Студент", "kind": "external_entity"},
        {"id": "N2", "name": "Веб-застосунок", "kind": "process"},
        {"id": "N3", "name": "Сховище файлів", "kind": "data_store"},
    ],
    "flows": [
        {
            "id": "F1",
            "source": "N1",
            "target": "N2",
            "data": "ZIP",
            "crosses_boundary": True,
        },
        {
            "id": "F2",
            "source": "N2",
            "target": "N3",
            "data": "ZIP",
            "crosses_boundary": False,
        },
    ],
    "trust_boundaries": ["Інтернет / сервер"],
    "assumptions": [],
}


def finding(category, *threats, applicable=True):
    return {
        "category": category,
        "applicable": applicable,
        "reason": "причина",
        "threats": [
            {"id": tid, "category": category, "target": target, "description": "опис"}
            for tid, target in threats
        ],
    }


STR = {
    "findings": [
        finding("Spoofing", ("S-1", "N1")),
        finding("Tampering", ("T-1", "F1")),
        finding("Repudiation", applicable=False),
    ]
}
IDE = {
    "findings": [
        finding("Information Disclosure", ("I-1", "N3")),
        finding("Denial of Service", ("D-1", "F1")),
        finding("Elevation of Privilege", ("E-1", "N2")),
    ]
}
IDS = ["S-1", "T-1", "I-1", "D-1", "E-1"]


def plan(ids=IDS):
    return {
        "mitigations": [
            {"threat_id": i, "control": "контрзахід", "priority": "high"} for i in ids
        ]
    }


APPROVE = {"decision": "APPROVE", "comments": []}
REVISE = {"decision": "REVISE", "comments": ["конкретизуй контрзахід для D-1"]}


def team_script(dfd=None, str_=None, ide=None, mit=None, lead=None):
    return {
        DFD_M: dfd or [DFD],
        STR_M: str_ or [STR],
        IDE_M: ide or [IDE],
        MIT_M: mit or [plan()],
        LEAD_M: lead or [APPROVE],
    }
