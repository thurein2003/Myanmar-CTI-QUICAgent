"""Verify and evaluate the simple Sigma selections used by this project."""
import re
from uuid import UUID

from tools.common import read

RULES = {
    "detection/sigma/file_event_win_startup_systemin.yml": (
        "file_event", "attack.persistence", "T1547.001", {"E10", "E18"}
    ),
    "detection/sigma/proc_creation_win_startup_shortcut_script.yml": (
        "process_creation", "attack.execution", "T1059.001", {"E10", "E19"}
    ),
}
MODIFIERS = {"contains": lambda field, value: value in field, "endswith": str.endswith}


def load_rule(path):
    # JSON is the YAML 1.2 subset used by these two rules for dependency-free parsing.
    rule = read(path)
    UUID(rule["id"])
    if (rule["status"] != "experimental" or rule["logsource"]["product"] != "windows"
            or not rule["title"] or not rule["references"] or not rule["falsepositives"]):
        raise ValueError(f"Invalid Sigma metadata in {path.name}")
    detection = rule["detection"]
    if set(detection) != {"condition", "selection"} or detection["condition"] != "selection":
        raise ValueError(f"Unexpected Sigma condition in {path.name}")
    if not detection["selection"]:
        raise ValueError(f"Empty Sigma selection in {path.name}")
    for selector, value in detection["selection"].items():
        if (not re.fullmatch(r"[A-Za-z]+(?:\|contains|\|endswith)", selector)
                or not isinstance(value, str) or not value
                or any(symbol in value for symbol in ("*", "?"))):
            raise ValueError(f"Unsupported Sigma selection in {path.name}")
    return rule


def matches(rule, category, event):
    if category != rule["logsource"]["category"]:
        return False
    for selector, value in rule["detection"]["selection"].items():
        field, modifier = selector.split("|")
        candidate = event.get(field)
        if not isinstance(candidate, str) or not MODIFIERS[modifier](candidate.casefold(), value.casefold()):
            return False
    return True


def validate_rules(root, software):
    mapped = {row["technique_id"]: set(row["evidence_ids"]) for row in software}
    seen = set()
    for name, (category, tactic, technique, required) in RULES.items():
        rule = load_rule(root / name)
        if (rule["id"] in seen or rule["logsource"]["category"] != category
                or set(rule["tags"]) != {tactic, "attack." + technique.lower()}
                or not required <= mapped[technique]):
            raise ValueError(f"Invalid tactic or evidence for Sigma rule {name}")
        seen.add(rule["id"])
    return len(seen)
