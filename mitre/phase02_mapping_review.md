# Phase 02 technique mapping review

The ten Phase 01 mappings were checked against the official Enterprise 20.1 STIX definitions, tactic phases and software-side procedure references. The validated software layer includes eligible revised mappings. Human approval is pending for each candidate.

### M01 · T1036.008 Masquerade File Type

**DELIVERY_COMPONENT_ONLY** | QUICSILVER delivery | stealth | delivery_artifact | high confidence | Human review pending

Recognizes formatting, type and icon disguise. The container and shortcut present misleading types. Double extension is narrower and cannot cover the container disguise. Evidence E03, E17. Alternative T1036.007 Double File Extension. Existing procedures citing the same source: 0. [Official technique](https://attack.mitre.org/techniques/T1036/008/)

### M02 · T1140 Deobfuscate/Decode Files or Information

**DELIVERY_COMPONENT_ONLY** | QUICSILVER delivery | stealth | delivery_preparation | moderate confidence | Human review pending

Recovers concealed information or artifacts for use. Reassembly recovers the hidden executable. Embedded Payloads describes concealment within carrier content, less specific to the recovered action. Evidence E04, E17. Alternative T1027.009 Embedded Payloads. Existing procedures citing the same source: 0. [Official technique](https://attack.mitre.org/techniques/T1140/)

### M03 · T1204.002 Malicious File

**CAMPAIGN_ONLY** | QUICSILVER delivery | execution | designed_delivery_flow | moderate confidence | Human review pending

Execution depends on a user opening a malicious file. The intended user-open path is documented. An actual victim open and email attachment are unverified. Keep this in campaign notes. Evidence E03, E17. Alternative T1566.001 Spearphishing Attachment. Existing procedures citing the same source: 0. [Official technique](https://attack.mitre.org/techniques/T1204/002/)

### M04 · T1102.001 Dead Drop Resolver

**REVISED** | QUICAgent | command-and-control | vendor_dynamic_with_conditioned_lookup | high confidence | Human review pending

A legitimate external service publishes information pointing to a different C2 location. Seqrite supplies the successful resolver response. The second lab supplies failed lookups only. T1102.002 would require the service to carry the bidirectional task channel. Evidence E06, E20, E22. Alternative T1102.002 Bidirectional Communication. Existing procedures citing the same source: 0. [Official technique](https://attack.mitre.org/techniques/T1102/001/)

### M05 · T1071.001 Web Protocols

**ACCEPTED_FOR_DRAFT** | QUICAgent | command-and-control | vendor_dynamic_observation | high confidence | Human review pending

Uses application-layer web protocols for command and control. HTTP/3 is the application protocol reported by Seqrite. T1095 describes non-application-layer communications. The disconnected lab did not independently reproduce the session. Evidence E07, E20, E21. Alternative T1095 Non-Application Layer Protocol. Existing procedures citing the same source: 0. [Official technique](https://attack.mitre.org/techniques/T1071/001/)

### M06 · T1573.001 Symmetric Cryptography

**ACCEPTED_FOR_DRAFT** | QUICAgent | command-and-control | vendor_technical_analysis | moderate confidence | Human review pending

Uses known symmetric cryptography beyond inherent protocol protections. Seqrite describes symmetric payload protection independent of transport encryption. T1573.002 addresses different cryptographic material. The supplemental source does not report encrypted traffic. Evidence E08, E21, E26. Alternative T1573.002 Asymmetric Cryptography. Existing procedures citing the same source: 0. [Official technique](https://attack.mitre.org/techniques/T1573/001/)

### M07 · T1082 System Information Discovery

**ACCEPTED_FOR_DRAFT** | QUICAgent | discovery | vendor_technical_analysis | moderate confidence | Human review pending

Collects endpoint or operating-system details for discovery. The endpoint hostname is host identification. T1016 would require gathering network configuration information. The statement is limited to the hostname. Evidence E09, E21. Alternative T1016 System Network Configuration Discovery. Existing procedures citing the same source: 0. [Official technique](https://attack.mitre.org/techniques/T1082/)

### M08 · T1033 System Owner/User Discovery

**ACCEPTED_FOR_DRAFT** | QUICAgent | discovery | vendor_technical_analysis | moderate confidence | Human review pending

Identifies the current or primary user of a system. A single current username maps to T1033. T1087.001 requires local account enumeration. Evidence E09. Alternative T1087.001 Local Account. Existing procedures citing the same source: 0. [Official technique](https://attack.mitre.org/techniques/T1033/)

### M09 · T1547.001 Registry Run Keys / Startup Folder

**ACCEPTED_FOR_DRAFT** | QUICAgent | persistence | direct_lab_observation | high confidence | Human review pending

Adds an item to a Startup folder or Registry run key for logon execution. The Startup location supplies the trigger. T1547.009 also covers creation of shortcuts, but this candidate retains the location-specific mapping and avoids double counting. No privilege escalation evidence. Evidence E10, E18. Alternative T1547.009 Shortcut Modification. Existing procedures citing the same source: 0. [Official technique](https://attack.mitre.org/techniques/T1547/001/)

### M10 · T1059.001 PowerShell

**REVISED** | QUICAgent | execution | vendor_analysis_and_conditioned_runtime | moderate confidence | Human review pending

Executes PowerShell commands or scripts. Seqrite describes PowerShell use for persistence. The independent supporting launch was debugger-conditioned. T1059.003 describes the Windows command shell. Evidence E10, E19. Alternative T1059.003 Windows Command Shell. Existing procedures citing the same source: 0. [Official technique](https://attack.mitre.org/techniques/T1059/001/)
