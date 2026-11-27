"""Validate mappings against the pinned release and verified evidence."""
from tools.audit_attack import attack_id
from tools.common import dump, read, table
from tools.retrieve_attack import active

SCOPES = {
    "delivery_artifact", "designed_delivery_flow",
    "vendor_technical_analysis", "vendor_dynamic_observation",
}


def validate(rows, objects, evidence, audit):
    techniques = {attack_id(obj): obj for obj in objects.values()
                  if obj["type"] == "attack-pattern" and active(obj)}
    procedures = {}
    for obj in objects.values():
        if obj["type"] == "relationship" and obj["relationship_type"] == "uses" and active(obj):
            source = objects.get(obj["source_ref"], {})
            if source.get("type") in {"malware", "tool", "intrusion-set", "campaign"} and active(source):
                procedures[obj["target_ref"]] = procedures.get(obj["target_ref"], 0) + 1
    seen = set()
    results = []
    linked_pairs = {
        (row.get("endpoints", {}).get("source_ref", {}).get("name"),
         row.get("endpoints", {}).get("target_ref", {}).get("attack_id"))
        for row in audit["candidates"] if not row["deprecated"] and not row["revoked"]
    }
    for row in rows:
        technique = techniques.get(row["technique_id"])
        if not technique or row["alternative_id"] not in techniques:
            raise ValueError(f"Invalid active ATT&CK technique in {row['id']}")
        tactics = {phase["phase_name"] for phase in technique["kill_chain_phases"]}
        if row["tactic"] not in tactics or row["id"] in seen or row["scope"] not in SCOPES:
            raise ValueError(f"Invalid mapping tactic, scope or duplicate ID in {row['id']}")
        if not row.get("evidence_ids") or any(
            key not in evidence or evidence[key]["verification"] != "VERIFIED_AGAINST_SOURCE"
            or evidence[key]["contradictory_evidence"]
            or evidence[key]["subject"] != row["subject"]
            for key in row["evidence_ids"]
        ):
            raise ValueError(f"Missing, contested or unverified mapping evidence in {row['id']}")
        seen.add(row["id"])
        covered = (row["subject"], row["technique_id"]) in linked_pairs
        results.append({
            **row, "technique_name": technique["name"],
            "subtechnique_id": row["technique_id"] if technique.get("x_mitre_is_subtechnique") else "",
            "source_references": sorted({evidence[key]["source_url"] for key in row["evidence_ids"]}),
            "existing_coverage_status": "TARGET_PROCEDURE_FOUND" if covered else "TECHNIQUE_COVERED",
            "existing_active_uses_relationships": procedures.get(technique["id"], 0),
        })
    return results


def generate(root, objects, evidence, audit):
    rows = validate(read(root / "config/reviewed_mappings.json"), objects, evidence, audit)
    dump(root / "mitre/technique_mapping.json", rows)
    table(root / "mitre/technique_mapping.csv", rows, list(rows[0]))
    return rows
