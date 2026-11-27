# QUICAgent research notes

QUICAgent is a Go backdoor for 64-bit Windows, named by Seqrite in its reporting on Operation QUICSILVER targeting Myanmar. No public alias was confirmed. Trojan.Dedok appears in Seqrite’s protection list without an explicit family crosswalk. [Evidence E01, E05, E16](evidence.csv) · [Seqrite](references.md#s01)

## Proposed mappings

- **[T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)** (Persistence). QUICAgent places a shortcut to itself in the current user’s Startup folder. MalwareINFO independently observed the shortcut in a direct lab run of the hash-matched implant. The Startup location provides the logon mechanism. [E10, E17, E18](evidence.csv)
- **[T1102.001 — Dead Drop Resolver](https://attack.mitre.org/techniques/T1102/001/)** (Command and Control). In Seqrite’s analysis, the implant obtained its backend hostname through a public web service. The service supplied the address of a separate C2 server. MalwareINFO observed failed lookups under disconnected, debugger-conditioned conditions. One reported resolver path differs between sources and is unnecessary to the mapping. [E06, E20, E22](evidence.csv)
- **[T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/)** (Command and Control). Seqrite reports that the implant used HTTP/3 over QUIC for C2. The HTTP/3 application protocol supports this mapping. MalwareINFO’s static context supports capability, and its isolated run did not establish a session. [E07, E20, E21](evidence.csv)

## Other mappings reviewed

- **[T1573.001 — Symmetric Cryptography](https://attack.mitre.org/techniques/T1573/001/)**. Seqrite describes application-layer RC4 and the follow-up provides static context. This is plausible and remains outside the initial proposal for a tighter focus on the three lead procedures. [E08, E21](evidence.csv)
- **[T1082 — System Information Discovery](https://attack.mitre.org/techniques/T1082/)**. The reported hostname alone gives little detail about the operating system or hardware. The proposal omits this mapping. [E09](evidence.csv)
- **[T1033 — System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/)**. Seqrite’s report of current-user collection fits the definition. The initial proposal omits this lower-priority, single-source procedure. [E09](evidence.csv)
- **[T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)**. Seqrite describes PowerShell in the persistence flow. MalwareINFO’s PowerShell trace followed analyst intervention in a separate run. The proposal keeps the directly observed effect under T1547.001. [E10, E18, E19](evidence.csv)

The software proposal covers only the implant. Lure, shortcut delivery and payload assembly belong to the campaign record. GriefLure shares reported delivery tradecraft and a shortcut builder artifact. The relationship between the malware families remains unresolved. Seqrite assesses a China nexus with moderate confidence. The public evidence does not identify a named operator. [E13, E25](evidence.csv)

## Public ATT&CK coverage

On 27 November 2026, the official Enterprise index and version history both identified 20.1 as current. The refreshed search examined all 26,699 STIX objects, including deprecated and revoked records. It checked normalized names and aliases, descriptions, original report citations, and procedure relationships. It also checked related GriefLure names and component labels. No public match or existing procedure citing the same case evidence was found. The result is bounded to the public release and reviewed search terms. [Pinned dataset and reproduction details](references.md#attck-coverage-and-guidance)
