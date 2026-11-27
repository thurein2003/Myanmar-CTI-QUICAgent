"""Build and verify the Phase 02 public-source review and contribution package."""
import argparse
from collections import Counter
import re
import subprocess
import sys

from tools.audit_attack import attack_id
from tools.retrieve_attack import active
from tools.common import ROOT, dump, now, read, sha, table, write
from tools.phase02_detection import RULES, validate_rules
from tools.phase02_inputs import GUIDANCE, SOURCES, inputs, refresh, verify_baseline, verify_remote
from tools.phase02_review import current_coverage, evidence_index, mapping_review, render_reviews, validate_family
from tools.run_pipeline import exclusive, inspect_file

DECISION = "READY_FOR_HUMAN_REVIEW"
REPORT = "reports/phase02_completion.md"
PACK = (
    "submission/mitre_preliminary_inquiry.md",
    "submission/phase02_contribution_draft.md",
    "submission/proposed_software_entry.json",
    "submission/contribution_evidence_matrix.csv",
    "submission/human_review_checklist.md",
    "submission/submission_readiness.md",
)
ARTIFACTS = (
    "analysis/independent_source_review.md", "evidence/source_independence_matrix.csv",
    "evidence/phase02_evidence_registry.json", "reports/corroboration_assessment.md",
    "intelligence/quicagent_grieflure_comparison.md", "evidence/family_identity_matrix.csv",
    "reports/family_identity_assessment.md", "mitre/phase02_mapping_review.csv",
    "mitre/phase02_mapping_review.md", "mitre/validated_technique_mapping.json",
    "mitre/validated_navigator_layer.json", "mitre/phase02_coverage_audit.json",
    "mitre/phase02_coverage_audit.md", "mitre/coverage_changes.md",
    "detection/phase02_detection_research.md", *RULES, *PACK,
)


def package(root, software, release, evidence, sources, family):
    primary, lab = sources["S01"]["url"], sources["S04"]["url"]
    description = ("QUICAgent is a Go-based Windows x64 backdoor documented by Seqrite "
                   "in Operation QUICSILVER, which targeted Myanmar government and IT personnel.")
    entry = {
        "name": "QUICAgent", "type": "malware", "platforms": ["Windows"],
        "description": description, "description_evidence": ["E01", "E05"],
        "confirmed_aliases": [], "reviewed_aliases": [{"candidate": "Trojan.Dedok",
                                                        "status": "UNVERIFIED", "evidence_ids": ["E16"]}],
        "source_references": [
            {"role": "original campaign and malware research", "url": primary,
             "credit": "Priya Patel and the Seqrite APT Team"},
            {"role": "independent static and isolated lab follow-up on supplied artifacts", "url": lab,
             "credit": "MalwareINFO Research Team"},
        ],
        "coverage": {"version": release["version"], "sha256": release["sha256"],
                     "confirmed_matches": 0, "status": "NO_PUBLIC_MATCH_FOUND"},
        "family_identity": family,
        "attribution_limitations": "Seqrite assesses a China nexus with moderate confidence. Named operator and shared family identity remain unresolved.",
        "contributor_acknowledgment": "Myanmar Cyber Threat Intelligence Initiative independently audited ATT&CK coverage, reviewed public evidence and reviewed mappings.",
        "reproduce": "Follow the Phase 02 reproduction instructions in README.md.",
        "readiness": DECISION, "human_review_status": "PENDING",
        "procedures": [
            {key: row[key] for key in ("id", "technique_id", "technique_name", "tactic",
                                      "procedure", "evidence_ids", "scope", "confidence")}
            for row in software
        ],
    }
    dump(root / PACK[2], entry)
    rows = []
    for mapping in software:
        for key in mapping["evidence_ids"]:
            record = evidence[key]
            rows.append({
                "mapping": mapping["id"], "technique": mapping["technique_id"], "evidence": key,
                "role": "primary" if key in {"E06", "E07", "E08", "E09", "E10"} else "supporting_context",
                "source": record["source_url"], "locator": record["locator"],
                "classification": record.get("classification", record.get("type")),
                "limitation": record["limitations"],
            })
    table(root / PACK[3], rows, list(rows[0]))
    procedures = "\n".join(
        f"| {row['technique_id']} {row['technique_name']} | {row['procedure']} | "
        f"{', '.join(row['evidence_ids'])} | {row['confidence']} |" for row in software
    )
    strongest = {"T1102.001", "T1071.001", "T1547.001"}
    write(root / PACK[0], f"""# Preliminary MITRE ATT&CK inquiry

**Draft for internal review. Unsent.**

**Subject** — Enterprise ATT&CK software inquiry for QUICAgent

Hello ATT&CK team,

Is QUICAgent already being considered for an Enterprise ATT&CK software entry? Priya Patel and the Seqrite APT Team described the Windows backdoor in their August 2026 Operation QUICSILVER report. MalwareINFO later documented static and isolated runtime observations of the reported implant, including a Startup-folder shortcut.

We are conducting an independent public-source evidence and mapping review for the Myanmar Cyber Threat Intelligence Initiative. Our audit of Enterprise ATT&CK {release['version']} found no public QUICAgent record or confirmed alias. Candidate procedures include use of a web-service address resolver (T1102.001), HTTP/3 for command and control (T1071.001), and Startup-folder persistence (T1547.001). We credit the original malware research to Seqrite and the lab follow-up to MalwareINFO.

Would a small software-entry proposal be appropriate, or would you prefer a smaller set of procedure examples? We would welcome guidance on the acceptable scope given the unresolved relationship to GriefLure.

Thank you,
Myanmar Cyber Threat Intelligence Initiative

[Seqrite research]({primary}) · [MalwareINFO lab analysis]({lab})
""")
    write(root / PACK[1], f"""# QUICAgent contribution draft

**{DECISION}** | Human approval pending | Internal review copy

{description} The publicly documented target platform is Windows. E01, E05.

## Proposed procedures

| Technique | Proposed procedure | Evidence | Confidence |
| --- | --- | --- | --- |
{procedures}

The initial review should prioritize {', '.join(sorted(strongest))}. The validated layer covers the eligible software procedures. The separate mapping review records delivery-only judgments. [Mapping review](../mitre/phase02_mapping_review.md).

## Public coverage and family identity

The public Enterprise {release['version']} snapshot showed no matching software record, alias or attributed existing procedure. No software ID is assigned to the proposal. No aliases were confirmed. GriefLure overlap at the delivery layer is supported, while the shared-family assessment is **{family}**. E12–E13, E16, E23, E25. [Coverage audit](../mitre/phase02_coverage_audit.md).

## Source independence and attribution

MalwareINFO compared supplied artifacts and observed Startup persistence in a lab. Seqrite supplies the successful network observations. The evidence contains no independent victim-side confirmation or supported named actor. E06–E07, E12, E17–E22, E26–E27. [Corroboration report](../reports/corroboration_assessment.md).

## Credit and reproduction

Credit Priya Patel and the Seqrite APT Team for the original investigation. Credit the MalwareINFO Research Team for its artifact and lab follow-up. The Myanmar Cyber Threat Intelligence Initiative contributed public-source review, ATT&CK coverage auditing and mapping assessment. Follow the Phase 02 reproduction workflow to verify both provenance and generated outputs. [README](../README.md) · [Seqrite]({primary}) · [MalwareINFO]({lab}).
""")
    write(root / PACK[4], f"""# Human review checklist

- [ ] Confirm scope and credit against the [original report]({primary}) and [lab follow-up]({lab}).
- [ ] Review the distinction between GriefLure delivery overlap and malware-family identity.
- [ ] Review T1547.001 and the two Seqrite-based network procedures first.
- [ ] Check the remaining software statements for component, observation and evidence scope.
- [ ] Confirm case-specific reference overlap against the latest public ATT&CK release.
- [ ] Review the unsent inquiry and approve any later external contact explicitly.
- [ ] Review and authorize any later submission as a separate decision.
""")
    write(root / PACK[5], f"""# Submission readiness

**{DECISION}**

The package is ready for a human reviewer to assess. A software entry has a public original reference, platform, identified software, distinct procedure evidence and current catalog audit. The overall contribution describes software use of existing techniques.

| Factor | Assessment |
| --- | --- |
| Evidence | The primary report documents the campaign and implant. The strongest independent support is same-corpus static identity and direct lab persistence. |
| Family identity | Unresolved. Do not claim lineage, a confirmed alias or a named operator. |
| Coverage | The complete public refresh found no match. Pending MITRE work is unknown. |
| Mapping accuracy | Ten items reconciled against current definitions. {len(software)} software procedures are eligible for human review. |
| Relevance | Startup persistence and reported C2 behavior give defenders documented procedure examples on Windows. |
| Limitations | Successful network behavior relies on vendor analysis. Victim execution and sample provenance outside the published corpus remain uncertain. |

MITRE asks for publicly referenced technique use, a software name and a concise behavior description. The single original campaign investigation provides a basis for review. The additional lab evidence strengthens only the claims it independently observed. [Contribution guidance]({GUIDANCE['P01']}) · [FAQ]({GUIDANCE['P02']}) · [Contact page]({GUIDANCE['P03']}).

External contact and submission need explicit human authorization. The inquiry is an unsent draft.
""")


def check_detection_references(objects):
    ids = {row["id"]: attack_id(row) for row in objects.values()}
    linked = {(ids[obj["source_ref"]], ids[obj["target_ref"]])
              for obj in objects.values() if obj.get("relationship_type") == "detects"
              and active(obj) and active(objects[obj["source_ref"]]) and active(objects[obj["target_ref"]])}
    if not {("DET0365", "T1547.001"), ("DET0455", "T1059.001"), ("DET0027", "T1071.001"),
            ("DET0058", "T1102.001")} <= linked:
        raise ValueError("Reassess the detection references against the current release")


def screen(root):
    listed = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root, timeout=30
    )
    paths = set(filter(None, listed.decode().split("\0")))
    for name in paths:
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Unexpected research artifact {name}")
        inspect_file(name + ".json" if name in RULES else name, path.read_bytes())
    if any(not (root / name).is_file() for name in ARTIFACTS):
        raise ValueError("Phase 02 deliverable missing")
    return len(paths)


def test_suite(root):
    result = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
                            cwd=root, capture_output=True, text=True, check=False, timeout=120)
    output = result.stdout + result.stderr
    run = re.search(r"Ran (\d+) tests?", output)
    if result.returncode or not run or "OK" not in output.splitlines()[-1]:
        raise ValueError(f"Phase 02 test suite failed\n{output}")
    skipped = len(re.findall(r" \.\.\. skipped ", output))
    return {"executed": int(run[1]), "passed": int(run[1]) - skipped,
            "failed": 0, "skipped": skipped, "log": output}


def persist(root, baseline, release, evidence, outcome, rules, tests, scanned, remote, stages):
    verified = sum(row["verification"] == "VERIFIED_AGAINST_SOURCE" for row in evidence.values())
    evaluated = {
        "status": "COMPLETED", "readiness": DECISION, "enterprise": release["version"],
        "family_identity": "UNRESOLVED", "evidence_records": len(evidence), "source_verified": verified,
        "independent_technical_followups": 1, "independent_victim_sources": 0,
        "mapping_outcomes": dict(outcome), "confirmed_existing_matches": 0,
        "software_mappings": outcome["ACCEPTED_FOR_DRAFT"] + outcome["REVISED"],
        "defensive_rules": rules, "tests": {key: tests[key] for key in ("executed", "passed", "failed", "skipped")},
        "security": "PASS", "private_origin_verified_before_commit": remote,
        "next_step": "Human review of the three strongest software procedures, family boundaries and the unsent inquiry.",
    }
    dump(root / "data/processed/phase02_test_results.json", tests)
    summary = read(root / "state/progress.json")
    summary.update(active_phase="02", phase02=evaluated)
    dump(root / "state/progress.json", summary)
    checkpoints = read(root / "state/checkpoints.json")
    checkpoints["phase02"] = {
        "baseline_commit": baseline["baseline_commit"], "completed_at": now(),
        "release_checksum": release["sha256"], "stages": stages,
        "artifacts": {name: sha((root / name).read_bytes()) for name in ARTIFACTS},
    }
    dump(root / "state/checkpoints.json", checkpoints)
    write(root / REPORT, f"""# MM-CTI-001 Phase 02 completion

**COMPLETED** | **{DECISION}** | Inquiry drafted and unsent.

## Phase 01 baseline

The local history contains `{baseline['baseline_commit'][:7]}`. All {baseline['preserved_artifacts_verified']} checked Phase 01 artifacts match that commit byte for byte. The baseline evidence manifest matched, with {baseline['evidence']} verified records and {baseline['mappings']} mappings. The original results recorded {baseline['prior_tests']} passing tests and {baseline['coverage']}. The baseline suite was rerun before Phase 02 and is included in the combined suite. No baseline discrepancies were found. At initial review, private main matched the full baseline commit.

## Results

| Metric | Result |
| --- | --- |
| Stable Enterprise release | {release['version']} |
| STIX integrity | {release['object_count']:,} objects, 0 unresolved references |
| Evidence | {len(evidence)} records, {verified} verified against source |
| Independent technical follow-ups / victim-side sources | 1 / 0 |
| Shared malware family | UNRESOLVED |
| Eligible software mappings | {evaluated['software_mappings']} ({outcome['ACCEPTED_FOR_DRAFT']} accepted and {outcome['REVISED']} revised) |
| Campaign-only / delivery-only / rejected | {outcome['CAMPAIGN_ONLY']} / {outcome['DELIVERY_COMPONENT_ONLY']} / {outcome['REJECTED']} |
| Confirmed existing ATT&CK matches | 0 |
| Experimental Windows defensive rules | {rules} |
| Phase 01 and Phase 02 tests | {tests['passed']} passed, {tests['failed']} failed, {tests['skipped']} skipped |
| Security audit | PASS, {scanned} repository paths screened |
| Private origin preflight performed | {'Yes' if remote else 'Offline rebuild'} |

The [source assessment](corroboration_assessment.md) describes direct, conditioned and dependent observations. The [family assessment](family_identity_assessment.md) explains why shared delivery and builder evidence leave family identity unresolved. The [mapping review](../mitre/phase02_mapping_review.md), [coverage audit](../mitre/phase02_coverage_audit.md) and [detection notes](../detection/phase02_detection_research.md) document the verified scope.

The project spent 0 THB and handled no live malware. The [inquiry](../submission/mitre_preliminary_inquiry.md) and [contribution package](../submission/phase02_contribution_draft.md) are internal drafts. External contact requires separate approval.
""")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true", help="Recheck approved public documents and download the stable bundle.")
    parser.add_argument("--verify-remote", action="store_true", help="Verify expected authenticated private GitHub origin.")
    args = parser.parse_args()
    with exclusive(ROOT):
        started = now()
        baseline = verify_baseline(ROOT)
        remote = verify_remote(ROOT) if args.verify_remote else None
        stages = {"baseline": {"status": "COMPLETED", "finished": now()}}
        if args.refresh:
            refresh(ROOT)
        release, objects = inputs(ROOT)
        sources = read(ROOT / SOURCES)
        stages["inputs"] = {"status": "COMPLETED", "finished": now()}
        reviewed = read(ROOT / "config/phase02_review.json")
        evidence = evidence_index(read(ROOT / "evidence/evidence_registry.json"), reviewed["evidence"],
                                  sources, read(ROOT / "config/phase02_source_fingerprints.json"))
        validate_family(reviewed["family"], evidence)
        current_coverage(ROOT, objects, release, reviewed)
        mapped = mapping_review(read(ROOT / "mitre/technique_mapping.json"), reviewed["mapping"], objects, evidence)
        software, outcomes = render_reviews(ROOT, reviewed, evidence, mapped, release)
        if any(row["existing_procedures_with_same_sources"] for row in mapped):
            raise ValueError("A source-linked procedure requires manual overlap review")
        package(ROOT, software, release, evidence, sources, reviewed["family"]["classification"])
        check_detection_references(objects)
        rules = validate_rules(ROOT, software)
        stages["review_and_package"] = {"status": "COMPLETED", "finished": now()}
        scanned = screen(ROOT)
        tests = test_suite(ROOT)
        stages["qa"] = {"status": "COMPLETED", "started_at": started, "finished": now()}
        persist(ROOT, baseline, release, evidence, outcomes, rules, tests, scanned, bool(remote), stages)
        print(f"{DECISION} | {release['version']} | {len(evidence)} evidence | "
              f"{len(software)} software mappings | {rules} rules | {tests['passed']} tests passed")


if __name__ == "__main__":
    main()
