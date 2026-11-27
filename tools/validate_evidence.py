"""Bind manually reviewed observations to verified source metadata."""
from datetime import date

from tools.common import dump, read, sha, table

TYPES = {
    "PUBLIC_PRIMARY_OBSERVATION", "INDEPENDENT_CORROBORATION", "SECONDARY_REPORTING",
    "RESEARCHER_ASSESSMENT", "AI_GENERATED_HYPOTHESIS", "INSUFFICIENT_EVIDENCE",
}
NAMED = ("mustang panda", "honeymyte", "luminousmoth")


def validate_evidence(rows):
    registry = {row["id"]: row for row in rows}
    if len(registry) != len(rows):
        raise ValueError("Duplicate evidence ID")
    for row in rows:
        if (row["type"] not in TYPES or not row["locator"] or not row["claim"]
                or not row["paraphrase"] or not row["limitations"]
                or row["confidence"] not in {"high", "moderate", "low"}
                or row["reviewer_status"] != "PENDING_HUMAN_REVIEW"):
            raise ValueError(f"Invalid evidence record {row['id']}")
        references = row["contradictory_evidence"]
        if row["id"] in references or any(ref not in registry for ref in references):
            raise ValueError(f"Invalid contradictory evidence reference for {row['id']}")
        if references and row["verification"] == "VERIFIED_AGAINST_SOURCE":
            raise ValueError(f"Unresolved contradiction for {row['id']}")
        if (row["verification"] == "VERIFIED_AGAINST_SOURCE"
                and row["type"] in {"AI_GENERATED_HYPOTHESIS", "INSUFFICIENT_EVIDENCE"}):
            raise ValueError(f"Unsupported observation {row['id']}")
        if any(name in row["claim"].casefold() for name in NAMED):
            raise ValueError(f"Named attribution requires separate source and human review for {row['id']}")
    return registry


def generate(root, sources):
    curated = read(root / "config/reviewed_evidence.json")
    fingerprints = read(root / "config/reviewed_source_fingerprints.json")
    rows = []
    for item in curated:
        source = sources[item["source_id"]]
        date.fromisoformat(source["published"])
        verification = "UNVERIFIED"
        if source["retrieval_status"] == "VERIFIED":
            if source.get("article_sha256") and source["article_sha256"] == fingerprints.get(source["id"]):
                verification = "VERIFIED_AGAINST_SOURCE"
            else:
                verification = "PARTIALLY_VERIFIED"
        if item["contradictory_evidence"]:
            verification = "CONTRADICTED"
        if item["type"] in {"AI_GENERATED_HYPOTHESIS", "INSUFFICIENT_EVIDENCE"}:
            verification = "UNVERIFIED"
        rows.append({
            **item, "source_url": source["url"], "source_publication_date": source["published"],
            "source_quality": source["reliability"], "independence": source["independence"],
            "verification": verification,
        })
    registry = validate_evidence(rows)
    export = root / "evidence"
    dump(export / "evidence_registry.json", rows)
    table(export / "evidence_matrix.csv", rows, list(rows[0]))
    dump(export / "evidence_manifest.json", {"count": len(rows), "sha256": {
        name: sha((export / name).read_bytes()) for name in ("evidence_registry.json", "evidence_matrix.csv")
    }})
    return registry
