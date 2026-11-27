# NOT READY | Internal contribution assessment

Current decision **CONDITIONAL GO**.

Candidate software is QUICAgent, a Windows backdoor named and described by Priya Patel and the Seqrite APT Team. This project independently reviewed public reporting and ATT&CK coverage. E05, E12.

| Technique | Preliminary procedure summary | Evidence |
| --- | --- | --- |
| T1102.001 Dead Drop Resolver | The implant retrieves the backend address from a public web service. | E06 |
| T1071.001 Web Protocols | Vendor analysis describes HTTP/3 command-and-control. | E07 |
| T1547.001 Registry Run Keys / Startup Folder | The implant creates a shortcut in the current user’s Startup folder. | E10 |

Named group association is unresolved. Human review should verify family boundaries, real-world procedure scope, and any new catalog coverage before preparing a submission. [Original Seqrite report](https://www.seqrite.com/blog/operation-quicsilver-china-nexus-actor-targets-myanmar-diplomats-via-vhd-delivered-go-backdoor/).
