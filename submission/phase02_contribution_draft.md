# QUICAgent contribution draft

**READY_FOR_HUMAN_REVIEW** | Human approval pending | Internal review copy

QUICAgent is a Go-based Windows x64 backdoor documented by Seqrite in Operation QUICSILVER, which targeted Myanmar government and IT personnel. The publicly documented target platform is Windows. E01, E05.

## Proposed procedures

| Technique | Proposed procedure | Evidence | Confidence |
| --- | --- | --- | --- |
| T1102.001 Dead Drop Resolver | QUICAgent retrieved its command server address from a public web service before connecting to the backend. | E06, E20, E22 | high |
| T1071.001 Web Protocols | QUICAgent used HTTP/3 over QUIC to communicate with its command-and-control server in Seqrite’s analysis. | E07, E20, E21 | high |
| T1573.001 Symmetric Cryptography | Seqrite reports that QUICAgent applies RC4 to command-and-control payloads. | E08, E21, E26 | moderate |
| T1082 System Information Discovery | QUICAgent collected the endpoint hostname for its initial beacon, as described by Seqrite. | E09, E21 | moderate |
| T1033 System Owner/User Discovery | QUICAgent collected the current username for its initial beacon, as described by Seqrite. | E09 | moderate |
| T1547.001 Registry Run Keys / Startup Folder | QUICAgent created a shortcut to the implant in the current user’s Startup folder. | E10, E18 | high |
| T1059.001 PowerShell | Seqrite describes QUICAgent invoking PowerShell to create its Startup shortcut. A separate, analyst-modified trace recorded the PowerShell launch. | E10, E19 | moderate |

The initial review should prioritize T1071.001, T1102.001, T1547.001. The validated layer covers the eligible software procedures. The separate mapping review records delivery-only judgments. [Mapping review](../mitre/phase02_mapping_review.md).

## Public coverage and family identity

The public Enterprise 20.1 snapshot showed no matching software record, alias or attributed existing procedure. No software ID is assigned to the proposal. No aliases were confirmed. GriefLure overlap at the delivery layer is supported, while the shared-family assessment is **UNRESOLVED**. E12–E13, E16, E23, E25. [Coverage audit](../mitre/phase02_coverage_audit.md).

## Source independence and attribution

MalwareINFO compared supplied artifacts and observed Startup persistence in a lab. Seqrite supplies the successful network observations. The evidence contains no independent victim-side confirmation or supported named actor. E06–E07, E12, E17–E22, E26–E27. [Corroboration report](../reports/corroboration_assessment.md).

## Credit and reproduction

Credit Priya Patel and the Seqrite APT Team for the original investigation. Credit the MalwareINFO Research Team for its artifact and lab follow-up. The Myanmar Cyber Threat Intelligence Initiative contributed public-source review, ATT&CK coverage auditing and mapping assessment. Follow the Phase 02 reproduction workflow to verify both provenance and generated outputs. [README](../README.md) · [Seqrite](https://www.seqrite.com/blog/operation-quicsilver-china-nexus-actor-targets-myanmar-diplomats-via-vhd-delivered-go-backdoor/) · [MalwareINFO](https://www.malwareinfo.app/blog/posts/operation-quicsilver-vhd-backdoor-malwareinfo-lab-analysis/).
