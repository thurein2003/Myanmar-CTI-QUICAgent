"""Render the evidence, coverage and research decisions for manual review."""
from tools.common import dump, read, write

REJECTED_LEADS = [
    {"lead": "GriefLure", "classification": "RELATED_ENTITY", "evidence_ids": ["E12", "E13"],
     "review": "Shared delivery and build evidence supports a relationship. The publisher describes variant and infrastructure differences. Family identity is unresolved."},
    {"lead": "Trojan.Dedok", "classification": "INSUFFICIENT_EVIDENCE", "evidence_ids": ["E16"],
     "review": "Protection label without an explicit family crosswalk."},
    {"lead": "FRP", "classification": "RELATED_ENTITY", "evidence_ids": ["E07"],
     "review": "T1095 cites FRP as QUIC-capable in ATT&CK. Transport overlap gives context only."},
]


def coverage(root, result):
    dump(root / "mitre/coverage_audit.json", result)
    dump(root / "mitre/alias_candidates.json", {
        "dataset_candidates": [row for row in result["candidates"]
                               if row["classification"] in {"POSSIBLE_ALIAS", "EXACT_MATCH"}],
        "confirmed_aliases": [], "reviewed_identity_leads": REJECTED_LEADS,
    })
    candidates = "\n".join(
        f"- {row['classification']} | {row['attack_id'] or row['id']} | "
        f"{row['name'] or row['type']} | deprecated={row['deprecated']}, revoked={row['revoked']} | "
        f"{', '.join(hit['method'] for hit in row['matches'])} | manual review required"
        for row in result["candidates"]
    ) or "The automated search returned zero dataset candidates."
    methods = "\n".join(f"- {method}" for method in result["methods"])
    leads = "\n".join(f"- **{row['lead']}** ({row['classification']}). {row['review']} "
                      f"{', '.join(row['evidence_ids'])}." for row in REJECTED_LEADS)
    write(root / "mitre/coverage_audit.md", f"""# Enterprise ATT&CK coverage audit

Enterprise {result['version']} | {result['objects_searched']:,} objects | **{result['coverage_status']}**

Search terms include {', '.join(result['terms'])}. Additional leads include {', '.join(result['related_terms'])}.
The name and alias similarity threshold is {result['fuzzy_threshold']} plus length and prefix guards.

{methods}

## Dataset candidates

{candidates}

## Reviewed related leads

{leads}

The result applies to the public snapshot and reviewed terms. See [source assessment](../sources/source_review.md) and [related entities](../intelligence/related_entities.md).
""")


def gap(root, audit, mappings, evidence, sources):
    key_ids = {"E05", "E06", "E07", "E10", "E12", "E13", "E16"}
    eligible = (key_ids <= evidence.keys()
                and all(evidence[key]["verification"] == "VERIFIED_AGAINST_SOURCE" for key in key_ids)
                and sources["S09"]["retrieval_status"] == "VERIFIED"
                and {row["technique_id"] for row in mappings if row["subject"] == "QUICAgent"}
                >= {"T1071.001", "T1102.001", "T1547.001"})
    status = audit["coverage_status"]
    if not eligible:
        decision = "BLOCKED"
    elif any(row["classification"] in {"EXACT_MATCH", "CONFIRMED_ALIAS"}
             for row in audit["candidates"]):
        decision = "NO-GO"
    else:
        decision = "CONDITIONAL GO"
    count = int(decision == "CONDITIONAL GO")
    body = f"""# Contribution gap analysis

**{decision}** | {count} potential category supported for further review

## Category evaluation

| Category | Phase 01 assessment |
| --- | --- |
| New software entry | Leading candidate. The public snapshot reports {status} for the target audit. The vendor describes a Windows implant and several mapped procedures. The family boundary with GriefLure and the protection name need human review. E05–E10, E12–E13, E16. |
| Additional mapping for existing software | Requires a documented, matching software record. No confirmed identity was established. E12–E13, E16. |
| Additional campaign documentation | Myanmar targeting and chronology are documented. Victim-side execution and a named operator are unresolved. Main evidence comes from one team. E01–E04, E12–E15. |
| Additional procedure examples | Candidate descriptions for the software include address resolution, HTTP/3 C2 and logon startup. Existing technique records cover the behavior; there is no verified existing QUICAgent record to amend. E06–E10, M04–M10. |
| Corrections to existing references | The reviewed material identifies no specific erroneous ATT&CK reference. See the coverage audit. |
| No currently supported submission | Appropriate now because family identity and evidentiary scope still need review. This is compatible with retaining a candidate for review. E12–E16. |

## Readiness

The release, checksum, evidence locators and mapping rationales support reproduction. The observations offer defenders distinct host and network signals. Public reporting primarily traces to Seqrite, including the adjacent GriefLure report. Neither secondary summary nor lab coverage establishes independent real-world use. The search cannot rule out unpublished ATT&CK work, undisclosed aliases or duplicate submissions. E06–E10, E12–E16.

MITRE requests a public reference, named software or group, technique identifier and a behavior description. For this project, human review of the family distinction and supporting procedures is a readiness gate. Independent corroboration would improve confidence. [MITRE contribution guidelines]({sources['S09']['url']}).
"""
    write(root / "mitre/gap_analysis.md", body)
    dump(root / "data/processed/gap_decision.json", {"decision": decision, "potential_gaps": count})
    write(root / "submission/contribution_draft.md", f"""# NOT READY | Internal contribution assessment

Current decision **{decision}**.

Candidate software is QUICAgent, a Windows backdoor named and described by Priya Patel and the Seqrite APT Team. This project independently reviewed public reporting and ATT&CK coverage. E05, E12.

| Technique | Preliminary procedure summary | Evidence |
| --- | --- | --- |
| T1102.001 Dead Drop Resolver | The implant retrieves the backend address from a public web service. | E06 |
| T1071.001 Web Protocols | Vendor analysis describes HTTP/3 command-and-control. | E07 |
| T1547.001 Registry Run Keys / Startup Folder | The implant creates a shortcut in the current user’s Startup folder. | E10 |

Named group association is unresolved. Human review should verify family boundaries, real-world procedure scope, and any new catalog coverage before preparing a submission. [Original Seqrite report]({sources['S01']['url']}).
""")
    write(root / "submission/submission_checklist.md", """# Submission checklist

- [x] Pin a current public ATT&CK release and search for possible duplicates.
- [x] Credit the original source and record proposed procedures and technique IDs.
- [x] Document the source dependency and attribution uncertainty.
- [ ] Confirm the family distinction and source scope with a human reviewer.
- [ ] Recheck the current catalog before preparing external material.
- [ ] Obtain explicit approval for any external submission.
""")
    return decision


def reports(root):
    meta = read(root / "data/processed/attack_release.json")
    decision = read(root / "data/processed/gap_decision.json")["decision"]
    evidence = read(root / "evidence/evidence_registry.json")
    sources = read(root / "sources/source_registry.json")
    audit = read(root / "mitre/coverage_audit.json")
    mappings = read(root / "mitre/technique_mapping.json")
    verified = sum(row["verification"] == "VERIFIED_AGAINST_SOURCE" for row in evidence)
    bullets = "\n".join(f"- {row['id']} | {row['publisher']} | {row['category']} | "
                        f"{row['published'] or 'rolling/undated'} | {row['retrieval_status']} | "
                        f"{row['independence']} [{row['title']}]({row['url']})"
                        for row in sources)
    write(root / "sources/source_review.md", f"""# Public source review

“Verified” states that the public document was successfully retrieved and identified. The evidence registry records the review status of individual claims.

{bullets}

The original QUICSILVER analysis is S01. S02 is primary reporting on adjacent activity by the same publisher. S03 and S04 supply contextual coverage, including laboratory material, with no independent confirmation of a victim-side operation. See [search notes](search_review.md).
""")
    write(root / "reports/executive_summary.md", f"""# Executive summary

MM-CTI-001 assessed Operation QUICSILVER and the QUICAgent Windows backdoor against MITRE ATT&CK® Enterprise {meta['version']}.

Seqrite documents Myanmar government and information technology targeting and dates related activity to April 2026. Its report describes deceptive VHD delivery, an HTTP/3 command channel and Startup folder persistence. E01–E03, E05–E10.

The public catalog audit examined {audit['objects_searched']:,} objects with **{audit['coverage_status']}**. {len(mappings)} mappings link the reported behavior to existing techniques. The resulting decision is **{decision}** for the software candidate. The evidence is public and source-checkable, with {verified} verified records, and remains predominantly single-vendor. E12–E16.

The leading follow-up is independent corroboration or human review of the relationship to GriefLure before drafting anything for external submission. E12–E13, E16.
""")
    mapped = "\n".join(f"| {row['id']} | {row['subject']} | {row['technique_id']} {row['technique_name']} | "
                       f"{', '.join(row['evidence_ids'])} | {row['existing_active_uses_relationships']} |"
                       for row in mappings)
    write(root / "reports/technical_report.md", f"""# MM-CTI-001 Phase 01 technical report

## 1. Scope and methodology

The project uses public publications, structured analyst paraphrases and official MITRE ATT&CK® STIX data. The workflow identifies source dependencies, checks audited documents against reviewed fingerprints, searches the full STIX bundle and validates mappings against active techniques and evidence.

## 2. Campaign and timeline

Seqrite reports Myanmar government and IT targeting. Related activity dates to April 2026, followed by June and July VHD artifacts. The delivery artifacts use deceptive types and payload reassembly. The underlying delivery channel remains unresolved. E01–E04. See [campaign profile](../intelligence/campaign_profile.md) and [timeline](../intelligence/timeline.md).

## 3. Malware

QUICAgent is a Windows Go backdoor. The report describes web-service address resolution, HTTP/3 over QUIC, symmetric encryption, initial endpoint and user discovery, and a Startup shortcut created using PowerShell. Remote command and file functions are capability claims. E05–E11. See [malware profile](../intelligence/malware_profile.md).

## 4. Source assessment and evidence matrix

The evidence matrix contains {len(evidence)} claims and {verified} verified against their source. Adjacent GriefLure reporting and dependent secondary accounts do not independently corroborate QUICSILVER. E12–E16. See [evidence matrix](../evidence/evidence_matrix.csv) and [source review](../sources/source_review.md).

## 5. ATT&CK baseline and coverage

Enterprise {meta['version']} was released {meta['release_date']} in STIX {meta['stix_version']}. The validated archive contains {meta['object_count']:,} objects and {len(meta['unresolved_references'])} unresolved references. The full search records **{audit['coverage_status']}** with {len(audit['candidates'])} STIX candidates. See [release provenance](../data/processed/attack_release.json) and [audit methods and related leads](../mitre/coverage_audit.md).

## 6. Preliminary mappings

| ID | Subject | Technique | Evidence | Active ATT&CK uses relationships |
| --- | --- | --- | --- | --- |
{mapped}

Alternative techniques, confidence and behavior scope are preserved in the [mapping register](../mitre/technique_mapping.csv) and visualized in the [Navigator layer](../mitre/navigator_layer.json). The user-execution mapping describes the designed flow. Exfiltration, victim-side operator tasking and the actual delivery channel lack adequate support. E03, E11.

## 7. Attribution

China nexus is Seqrite’s moderate-confidence assessment. GriefLure overlap and the vendor protection label are review leads. A named operator assignment is unsupported. E12–E16. See [attribution review](../intelligence/attribution_review.md).

## 8. Contribution and limitations

**{decision}**. A source-backed software candidate warrants a family-identity review. Existing general techniques cover these behaviors. Research limits include source dependence, laboratory versus victim telemetry, and public snapshot scope. E06–E16. See [category evaluation](../mitre/gap_analysis.md) and [limitations](../analysis/limitations.md).

## 9. Reproducibility and references

Use the [launcher and historical reproduction instructions](../README.md), then inspect the [validation report](validation_report.md). The [source registry](../sources/source_registry.json) supplies publishers, dates, links, review notes and fingerprints.

## 10. Phase 02 recommendation

Seek an independent public observation or a defensible comparison of QUICSILVER and GriefLure family metadata. Have a human review the identity and three strongest implant mappings, then recheck ATT&CK coverage before any submission decision. E06–E07, E10, E12–E13, E16.
""")
