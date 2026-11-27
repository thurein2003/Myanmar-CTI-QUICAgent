# References

### S01

Priya Patel and the Seqrite APT Team, 17 August 2026. [Operation QUICSILVER: China-Nexus Actor Targets Myanmar Diplomats via VHD-Delivered Go Backdoor](https://www.seqrite.com/blog/operation-quicsilver-china-nexus-actor-targets-myanmar-diplomats-via-vhd-delivered-go-backdoor/). Original campaign and implant research. The Stage 3 sections on dynamic resolution, command execution and persistence support the software procedures.

### S02

Dixit Panchal and Seqrite Labs, 7 May 2026. [Operation GriefLure: Dissecting an APT Campaign Targeting Vietnam’s Military Telecom & Philippine Healthcare](https://www.seqrite.com/blog/operation-grieflure-dissecting-an-apt-campaign-targeting-vietnams-military-telecom-philippine-healthcare/). Original reporting on a related campaign, used for the delivery and family comparison.

### S04

MalwareINFO Research Team, 25 August 2026. [Operation QUICSILVER: Reconstructing and Testing the VHD-Delivered Backdoor](https://www.malwareinfo.app/blog/posts/operation-quicsilver-vhd-backdoor-malwareinfo-lab-analysis/). Separate static and isolated runtime analysis of the same reported specimen. See “Startup persistence observed” and the separate debugger-conditioned trace.

## ATT&CK coverage and guidance

- [Enterprise version history](https://attack.mitre.org/resources/versions/) and [official STIX release index](https://github.com/mitre-attack/attack-stix-data/blob/a8db2f52eb933c9c99060c123e088b3326d3a607/index.md). Enterprise 20.1 was released on 5 November 2026.
- [Commit-pinned Enterprise 20.1 STIX bundle](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/a8db2f52eb933c9c99060c123e088b3326d3a607/enterprise-attack/enterprise-attack-20.1.json). SHA-256 `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`.
- [Contribution guidance](https://attack.mitre.org/resources/engage-with-attack/contribute/), [FAQ](https://attack.mitre.org/resources/faq/), and [contact information](https://attack.mitre.org/resources/engage-with-attack/contact/). For a software procedure, MITRE requests the software name, technique ID and name, a brief implementation description, and a public reference.

To reproduce the coverage check, use the [archived audit code](https://github.com/thurein2003/Myanmar-CTI-QUICAgent/tree/archive/full-research) and the pinned bundle above. Restore the bundle using the archive README, verify the SHA-256, and run the archived review against that snapshot. The expanded search includes the documented GriefLure leads and checks citations and relationships as well as names.
