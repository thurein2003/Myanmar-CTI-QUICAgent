"""Build a preliminary ATT&CK Navigator 4.5 layer."""
from collections import defaultdict

from tools.common import dump


def layer(version, mappings):
    entries = defaultdict(list)
    for row in mappings:
        entries[row["technique_id"], row["tactic"]].append(row)
    return {
        "name": "MM-CTI-001 | Preliminary Myanmar public-source research",
        "domain": "enterprise-attack",
        "description": "Independent Phase 01 mapping. Human review pending. Unofficial ATT&CK mapping.",
        "versions": {"attack": version.split(".")[0], "navigator": "5.3.2", "layer": "4.5"},
        "metadata": [{"name": "Audited Enterprise release", "value": version}],
        "techniques": [
            {
                "techniqueID": technique, "tactic": tactic, "enabled": True,
                "color": "#6a9fb5",
                "comment": "\n".join(
                    f"{row['id']} {row['subject']} [{row['scope']}] "
                    f"({', '.join(row['evidence_ids'])})" for row in rows
                ),
            }
            for (technique, tactic), rows in sorted(entries.items())
        ],
    }


def generate(root, version, mappings):
    result = layer(version, mappings)
    dump(root / "mitre/navigator_layer.json", result)
    return result
