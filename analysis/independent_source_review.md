# Independent source review

Phase 01 recorded MalwareINFO as secondary coverage for the campaign. Its campaign narrative remains dependent. Phase 02 distinguishes the publisher’s separate analysis of the supplied artifacts from claims repeated from Seqrite. E15, E17–E22, E24, E26–E27.

| Material | What the publication supports | Evidence |
| --- | --- | --- |
| Direct static work | Separate examination of the supplied delivery artifacts yielded the published implant SHA-256. This corroborates artifact identity and the documented delivery design from the same corpus. | E17 |
| Direct runtime work | The hash-matched implant created a current-user Startup shortcut in an isolated run. | E18 |
| Conditioned runtime work | A distinct instrumented run recorded a PowerShell child and failed resolver lookups after analyst intervention. Avoid merging those observations with the direct run. | E19–E20 |
| Supplemental and static findings | Component or dependency evidence can support capability. The article attributes some measurements to supplied materials. | E21 |
| Dependent reporting | Targeting, campaign history, attribution and successful network behavior remain primarily sourced to Seqrite. | E26 |
| Unsupported inference | Tool heuristics and partial memory or API evidence do not establish exploitation, injection or victim-side compromise. | E27 |

The report flags conflicting versions of a resolver path. It also flags a date/weekday mismatch in the original report. The latter is consistent with a calendar check. Neither discrepancy changes the strongest procedure mappings. E22, E24.

Further searches used QUICAgent, QUICSILVER, GriefLure component names, and HTTP/3 regional RATs. Secondary summaries point back to the two main write-ups. Unit 42 independently documents PerfectPioneer and KUKURAT in regional government targeting. The report supplies no public sample, code or named-family crosswalk to QUICAgent. The shared transport and broad geography are insufficient for identity or corroboration. [Unit 42 primary report](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments/)

[Seqrite’s original research](https://www.seqrite.com/blog/operation-quicsilver-china-nexus-actor-targets-myanmar-diplomats-via-vhd-delivered-go-backdoor/) · [MalwareINFO’s public analysis](https://www.malwareinfo.app/blog/posts/operation-quicsilver-vhd-backdoor-malwareinfo-lab-analysis/) · [Claim-by-claim matrix](../evidence/source_independence_matrix.csv)
