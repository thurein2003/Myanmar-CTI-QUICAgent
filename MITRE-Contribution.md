# Proposed Enterprise ATT&CK software entry

**Software** — QUICAgent

**Platform** — Windows (x64)

**Confirmed aliases** — None

QUICAgent is a Go-based Windows backdoor documented by Seqrite in Operation QUICSILVER, which targeted Myanmar government and IT personnel. It establishes logon persistence through a Startup shortcut, resolves its backend address through a public web service, and uses HTTP/3 over QUIC for command and control. [S01](https://www.seqrite.com/blog/operation-quicsilver-china-nexus-actor-targets-myanmar-diplomats-via-vhd-delivered-go-backdoor/) · [S04](https://www.malwareinfo.app/blog/posts/operation-quicsilver-vhd-backdoor-malwareinfo-lab-analysis/)

## Procedure examples

- **[T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/).** QUICAgent creates a shortcut to itself in the current user’s Startup folder for execution at logon. Seqrite describes the behavior, and MalwareINFO independently observed shortcut creation in a lab run of the hash-matched sample. [S01](https://www.seqrite.com/blog/operation-quicsilver-china-nexus-actor-targets-myanmar-diplomats-via-vhd-delivered-go-backdoor/) · [S04](https://www.malwareinfo.app/blog/posts/operation-quicsilver-vhd-backdoor-malwareinfo-lab-analysis/)
- **[T1102.001 — Dead Drop Resolver](https://attack.mitre.org/techniques/T1102/001/).** In Seqrite’s analysis, QUICAgent retrieved its command-and-control server’s hostname from a Cloudflare Workers endpoint. [S01](https://www.seqrite.com/blog/operation-quicsilver-china-nexus-actor-targets-myanmar-diplomats-via-vhd-delivered-go-backdoor/)
- **[T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/).** Seqrite reports that QUICAgent used HTTP/3 over QUIC for command-and-control communications. [S01](https://www.seqrite.com/blog/operation-quicsilver-china-nexus-actor-targets-myanmar-diplomats-via-vhd-delivered-go-backdoor/)

MalwareINFO did not reproduce a successful resolver response or HTTP/3 session. Seqrite assesses a China nexus with moderate confidence. A named operator and shared family identity with GriefLure remain unconfirmed. The public Enterprise 20.1 audit found no matching entry. [Evidence](evidence.csv) · [Coverage and attribution notes](QUICAgent.md)

Credit Priya Patel and the Seqrite APT Team for the original investigation and the MalwareINFO Research Team for the lab follow-up. The contributor’s work is an independent public-source evidence review and ATT&CK catalog and mapping audit, with AI assistance as disclosed in the [README](README.md).

## Preliminary inquiry draft (unsent)

**Subject** — QUICAgent Enterprise ATT&CK software inquiry

Hello ATT&CK team,

Is QUICAgent already being considered for an Enterprise ATT&CK software entry? I reviewed the public reporting and audited Enterprise 20.1, where I found no matching entry. Seqrite originally documented the Windows backdoor, and MalwareINFO independently observed Startup persistence in a lab follow-up.

Would a short software entry covering Startup-folder persistence, web-service address resolution, and HTTP/3 command and control be useful? I can share the evidence and mapping notes if helpful.

Thank you.

[Seqrite original report](https://www.seqrite.com/blog/operation-quicsilver-china-nexus-actor-targets-myanmar-diplomats-via-vhd-delivered-go-backdoor/) · [MalwareINFO follow-up](https://www.malwareinfo.app/blog/posts/operation-quicsilver-vhd-backdoor-malwareinfo-lab-analysis/)
