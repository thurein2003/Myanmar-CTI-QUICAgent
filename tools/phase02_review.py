"""Validate claim provenance and render the Phase 02 coverage, family and mapping registers."""
from collections import Counter
import re

from tools.audit_attack import audit, attack_id, canonical
from tools.common import config, dump, read, table, write
from tools.generate_navigator import layer
from tools.phase02_inputs import SOURCES, technique_index
from tools.retrieve_attack import active

CLAIM_TYPES = {
    "INDEPENDENT_STATIC", "INDEPENDENT_RUNTIME", "CONDITIONED_RUNTIME", "SUPPLEMENTAL_STATIC",
    "DOCUMENTED_DISCREPANCY", "PRIMARY_ADJACENT", "PRIMARY_ATTRIBUTED",
    "DEPENDENT_REPORTING", "UNSUPPORTED_INFERENCE",
}
FAMILY = {"CONFIRMED", "PROBABLE", "POSSIBLE", "UNRESOLVED", "CONTRADICTED"}
OUTCOMES = {
    "ACCEPTED_FOR_DRAFT", "REVISED", "CAMPAIGN_ONLY", "DELIVERY_COMPONENT_ONLY",
    "INSUFFICIENT_EVIDENCE", "REJECTED",
}
UNIT42 = {
    "id": "S15",
    "url": "https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/",
    "title": "QUIC and Covert: Novel HTTP/3-Powered RATs Target Southeast Asian Governments",
    "primary": True, "category": "primary_research",
}


def evidence_index(baseline, additions, sources, pins):
    evidence = {row["id"]: row for row in baseline}
    for row in additions:
        key = row["source_id"]
        source = sources[key]
        classification = row["classification"]
        if (not re.fullmatch(r"E\d{2}", row["id"]) or row["id"] in evidence
                or classification not in CLAIM_TYPES or not row["locator"] or not row["claim"]
                or not row["limitations"] or row["verification"] != "VERIFIED_AGAINST_SOURCE"):
            raise ValueError(f"Evidence row fails validation: {row['id']}")
        if source["article_sha256"] != pins[key]:
            raise ValueError(f"Article text changed for {key}; review and update the Phase 02 evidence pin")
        if classification in {"INDEPENDENT_STATIC", "INDEPENDENT_RUNTIME", "CONDITIONED_RUNTIME",
                              "SUPPLEMENTAL_STATIC", "DEPENDENT_REPORTING"} and key != "S04":
            raise ValueError(f"Source independence is misclassified: {row['id']}")
        if classification in {"INDEPENDENT_RUNTIME", "CONDITIONED_RUNTIME"} and row["subject"] != "QUICAgent":
            raise ValueError(f"Runtime was limited to the implant: {row['id']}")
        evidence[row["id"]] = {**row, "source_url": source["url"]}
    return evidence


def validate_family(family, evidence):
    if family["classification"] not in FAMILY:
        raise ValueError("Invalid family confidence")
    for row in family["rows"]:
        if (row["confidence"] not in FAMILY or not row["evidence_ids"]
                or not all(key in evidence for key in row["evidence_ids"])):
            raise ValueError(f"Unverified family claim: {row['question']}")
    anchors = [row["confidence"] for row in family["rows"] if row["question"] == "Shared malware family"]
    if anchors != [family["classification"]]:
        raise ValueError("Family assessment conflicts with the shared-family evidence")


def current_coverage(root, objects, release, review):
    phase1 = read(root / "mitre/coverage_audit.json")
    prior = read(root / "data/processed/attack_release.json")
    options = config(root)
    options["related_terms"] += review["related_terms"]
    citations = [*read(root / "sources/source_registry.json"), UNIT42]
    result = audit(objects, options, citations, release["version"])
    # Lexical hits are leads. A positive result requires review before package regeneration.
    if result["candidates"]:
        raise ValueError("Refreshed ATT&CK search returned candidate records requiring review")
    result.update(
        sha256=release["sha256"], release_commit=release["commit"], reference_urls=[
            cite["url"] for cite in citations if cite["category"] != "official_reference"
        ], confirmed_existing_matches=0, unresolved_references=len(release["unresolved_references"]),
    )
    dump(root / "mitre/phase02_coverage_audit.json", result)
    terms = ", ".join(result["terms"] + result["related_terms"])
    methods = "\n".join(f"- {method}" for method in result["methods"])
    refs = "\n".join(f"- [{cite['id']}]({cite['url']})" for cite in citations
                      if cite["category"] != "official_reference")
    write(root / "mitre/phase02_coverage_audit.md", f"""# Phase 02 Enterprise coverage audit

Enterprise {release['version']} | {len(objects):,} STIX objects | 0 unresolved references
SHA-256 `{release['sha256']}`

The full search returned **{result['coverage_status']}** and zero confirmed existing ATT&CK matches. Search leads included {terms}. Trojan.Dedok is a vendor protection label, while GriefLure component names and Unit 42’s regional RATs are bounded identity leads. No alias was accepted.

{methods}

## Research reference URLs checked

{refs}

The checked snapshot includes active, deprecated and revoked records, citation URLs, descriptions, procedures, and all STIX relationship endpoints. The public catalog cannot establish the disposition of unpublished work.
""")
    write(root / "mitre/coverage_changes.md", f"""# Phase 01 to Phase 02 coverage changes

| Property | Phase 01 | Phase 02 |
| --- | --- | --- |
| Stable Enterprise release | {prior['version']} | {release['version']} |
| Audited STIX objects | {phase1['objects_searched']:,} | {len(objects):,} |
| Candidate count | {len(phase1['candidates'])} | {len(result['candidates'])} |
| Checksum | `{prior['sha256']}` | `{release['sha256']}` |

The Phase 02 search also covered GriefLure components and the PerfectPioneer/KUKURAT comparison leads. The Phase 01 release and findings remain available in their original files. See [the refreshed release record](../data/processed/phase02_attack_release.json).
""")
    return result


def mapping_review(prior, curated, objects, evidence):
    review = {row["id"]: row for row in curated}
    if len(review) != len(curated) or set(review) != {row["id"] for row in prior}:
        raise ValueError("Review must account for every Phase 01 mapping exactly once")
    techniques = technique_index(objects)
    sources = {canonical(evidence[key]["source_url"]) for key in ("E05", "E13", "E18")}
    results = []
    for old in prior:
        row = review[old["id"]]
        primary = techniques[old["technique_id"]]
        alternative = techniques[old["alternative_id"]]
        tactics = [phase["phase_name"] for phase in primary["kill_chain_phases"]]
        software = (old["subject"] == "QUICAgent" and row["outcome"] in
                    {"ACCEPTED_FOR_DRAFT", "REVISED"})
        keys = row["evidence_ids"]
        if (old["tactic"] not in tactics or row["outcome"] not in OUTCOMES
                or row["software_eligible"] is not software or bool(row["procedure"]) is not software
                or row["human_review_status"] != "PENDING" or not keys
                or not set(old["evidence_ids"]).intersection(keys)
                or any(key not in evidence or evidence[key]["verification"] != "VERIFIED_AGAINST_SOURCE"
                       for key in keys)):
            raise ValueError(f"Invalid tactic, scope or evidence for {old['id']}")
        admissible = [evidence[key] for key in keys if evidence[key]["subject"] == old["subject"]
                      and evidence[key].get("classification") not in
                      {"DOCUMENTED_DISCREPANCY", "UNSUPPORTED_INFERENCE", "DEPENDENT_REPORTING"}]
        if not admissible:
            raise ValueError(f"No direct supporting evidence for {old['id']}")
        overlaps = []
        for rel in objects.values():
            if (rel.get("relationship_type") != "uses" or rel["target_ref"] != primary["id"]):
                continue
            parent = objects[rel["source_ref"]]
            if parent["type"] not in {"malware", "tool"}:
                continue
            references = rel.get("external_references", []) + parent.get("external_references", [])
            if any(ref.get("url") and canonical(ref["url"]) in sources for ref in references):
                overlaps.append({"software": attack_id(parent), "relationship": rel["id"],
                                 "active": active(rel) and active(parent)})
        results.append({
            **row, "subject": old["subject"], "technique_id": old["technique_id"],
            "technique_name": primary["name"], "tactic": old["tactic"], "all_tactics": tactics,
            "official_reference": f"https://attack.mitre.org/techniques/{old['technique_id'].replace('.', '/')}/",
            "alternative_id": old["alternative_id"], "alternative_name": alternative["name"],
            "existing_procedures_with_same_sources": overlaps,
        })
    return results


def render_reviews(root, review, evidence, mappings, release):
    new_evidence = [evidence[row["id"]] for row in review["evidence"]]
    dump(root / "evidence/phase02_evidence_registry.json", list(evidence.values()))
    table(root / "evidence/source_independence_matrix.csv", new_evidence, list(new_evidence[0]))
    family = review["family"]["rows"]
    table(root / "evidence/family_identity_matrix.csv", family, list(family[0]))
    table(root / "mitre/phase02_mapping_review.csv", mappings, list(mappings[0]))
    software = [row for row in mappings if row["software_eligible"]]
    dump(root / "mitre/validated_technique_mapping.json", software)
    nav = layer(release["version"], software)
    nav.update(name="MM-CTI-001 | Phase 02 reviewed software mappings",
               description="Independent software mapping review. Human approval pending.")
    dump(root / "mitre/validated_navigator_layer.json", nav)
    details = "\n\n".join(
        f"### {row['id']} · {row['technique_id']} {row['technique_name']}\n\n"
        f"**{row['outcome']}** | {row['subject']} | {row['tactic']} | {row['scope']} | "
        f"{row['confidence']} confidence | Human review pending\n\n"
        f"{row['definition']} {row['review']} Evidence {', '.join(row['evidence_ids'])}. "
        f"Alternative {row['alternative_id']} {row['alternative_name']}. Existing procedures citing "
        f"the same source: {len(row['existing_procedures_with_same_sources'])}. "
        f"[Official technique]({row['official_reference']})"
        for row in mappings
    )
    write(root / "mitre/phase02_mapping_review.md", f"""# Phase 02 technique mapping review

The ten Phase 01 mappings were checked against the official Enterprise {release['version']} STIX definitions, tactic phases and software-side procedure references. The validated software layer includes eligible revised mappings. Human approval is pending for each candidate.

{details}
""")
    family_table = "\n".join(
        f"| {row['question']} | {row['confidence']} | {row['observed']} | "
        f"{row['limitation']} | {', '.join(row['evidence_ids'])} |"
        for row in family
    )
    write(root / "intelligence/quicagent_grieflure_comparison.md", f"""# QUICAgent and GriefLure comparison

| Question | Assessment | Public evidence | Limitation | IDs |
| --- | --- | --- | --- | --- |
{family_table}

Seqrite’s follow-up describes a similar delivery chain using a pair of split files. The earlier GriefLure write-up names a different second fragment and describes an additional DLL stage. The comparison supports a shared pattern at the delivery layer and leaves the exact relationship unresolved. E04, E13, E23, E25.
""")
    summary = Counter(row["outcome"] for row in mappings)
    return software, summary
