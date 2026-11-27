# MM-CTI-001 Phase 01 technical report

## 1. Scope and methodology

The project uses public publications, structured analyst paraphrases and official MITRE ATT&CK® STIX data. The workflow identifies source dependencies, checks audited documents against reviewed fingerprints, searches the full STIX bundle and validates mappings against active techniques and evidence.

## 2. Campaign and timeline

Seqrite reports Myanmar government and IT targeting. Related activity dates to April 2026, followed by June and July VHD artifacts. The delivery artifacts use deceptive types and payload reassembly. The underlying delivery channel remains unresolved. E01–E04. See [campaign profile](../intelligence/campaign_profile.md) and [timeline](../intelligence/timeline.md).

## 3. Malware

QUICAgent is a Windows Go backdoor. The report describes web-service address resolution, HTTP/3 over QUIC, symmetric encryption, initial endpoint and user discovery, and a Startup shortcut created using PowerShell. Remote command and file functions are capability claims. E05–E11. See [malware profile](../intelligence/malware_profile.md).

## 4. Source assessment and evidence matrix

The evidence matrix contains 16 claims and 16 verified against their source. Adjacent GriefLure reporting and dependent secondary accounts do not independently corroborate QUICSILVER. E12–E16. See [evidence matrix](../evidence/evidence_matrix.csv) and [source review](../sources/source_review.md).

## 5. ATT&CK baseline and coverage

Enterprise 20.1 was released 2026-11-05 in STIX 2.1. The validated archive contains 26,699 objects and 0 unresolved references. The full search records **NO_PUBLIC_MATCH_FOUND** with 0 STIX candidates. See [release provenance](../data/processed/attack_release.json) and [audit methods and related leads](../mitre/coverage_audit.md).

## 6. Preliminary mappings

| ID | Subject | Technique | Evidence | Active ATT&CK uses relationships |
| --- | --- | --- | --- | --- |
| M01 | QUICSILVER delivery | T1036.008 Masquerade File Type | E03 | 21 |
| M02 | QUICSILVER delivery | T1140 Deobfuscate/Decode Files or Information | E04 | 358 |
| M03 | QUICSILVER delivery | T1204.002 Malicious File | E03 | 197 |
| M04 | QUICAgent | T1102.001 Dead Drop Resolver | E06 | 28 |
| M05 | QUICAgent | T1071.001 Web Protocols | E07 | 431 |
| M06 | QUICAgent | T1573.001 Symmetric Cryptography | E08 | 185 |
| M07 | QUICAgent | T1082 System Information Discovery | E09 | 437 |
| M08 | QUICAgent | T1033 System Owner/User Discovery | E09 | 251 |
| M09 | QUICAgent | T1547.001 Registry Run Keys / Startup Folder | E10 | 267 |
| M10 | QUICAgent | T1059.001 PowerShell | E10 | 237 |

Alternative techniques, confidence and behavior scope are preserved in the [mapping register](../mitre/technique_mapping.csv) and visualized in the [Navigator layer](../mitre/navigator_layer.json). The user-execution mapping describes the designed flow. Exfiltration, victim-side operator tasking and the actual delivery channel lack adequate support. E03, E11.

## 7. Attribution

China nexus is Seqrite’s moderate-confidence assessment. GriefLure overlap and the vendor protection label are review leads. A named operator assignment is unsupported. E12–E16. See [attribution review](../intelligence/attribution_review.md).

## 8. Contribution and limitations

**CONDITIONAL GO**. A source-backed software candidate warrants a family-identity review. Existing general techniques cover these behaviors. Research limits include source dependence, laboratory versus victim telemetry, and public snapshot scope. E06–E16. See [category evaluation](../mitre/gap_analysis.md) and [limitations](../analysis/limitations.md).

## 9. Reproducibility and references

Use the [launcher and historical reproduction instructions](../README.md), then inspect the [validation report](validation_report.md). The [source registry](../sources/source_registry.json) supplies publishers, dates, links, review notes and fingerprints.

## 10. Phase 02 recommendation

Seek an independent public observation or a defensible comparison of QUICSILVER and GriefLure family metadata. Have a human review the identity and three strongest implant mappings, then recheck ATT&CK coverage before any submission decision. E06–E07, E10, E12–E13, E16.
