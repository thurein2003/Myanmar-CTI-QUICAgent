# Phase 02 defensive detection research

The two experimental Windows Sigma rules support triage. Each rule selects behavior or artifact context that can occur in other software. The project tested positive and negative matches using synthetic file and process events.

| Candidate | Required telemetry | Scope and limitations |
| --- | --- | --- |
| [Named shortcut in current-user Startup](sigma/file_event_win_startup_systemin.yml) | Windows file-creation events with TargetFilename. Sysmon Event 11 or normalized EDR file events. | T1547.001, E10/E18. Matches the reported shortcut name and standard per-user local path. Redirected or localized Startup paths and a renamed shortcut can evade the selection. Legitimate software could use the same name. |
| [PowerShell child with shortcut-script name pattern](sigma/proc_creation_win_startup_shortcut_script.yml) | Windows process-creation events with ParentImage, Image and CommandLine. Sysmon Event 1 or equivalent. | T1059.001, E10/E19. Intended for investigation of the reported parent and temporary script naming. Legitimate packaging could reuse those names. Detail from MalwareINFO is debugger-conditioned and command line capture may be unavailable. |

Review the shortcut target, process ancestry, signer and local software inventory. When events can be bound to the same host and process lineage, a matching process and file event can increase triage priority. Do not infer execution at a later logon from file creation alone.

## Network hunting

Seqrite observed HTTP/3 communication and a separate address lookup. The disconnected MalwareINFO run supports resolver-attempt context and did not reproduce successful exchange. E06–E07, E20, E22. Combine EDR process-to-network events with QUIC/HTTP/3 classification and DNS or egress metadata when available. Prioritize an unusual process and unexpected destination relative to the local baseline. Correlate with a related persistence or process alert where there is a reliable host/process join. Browser, update and CDN traffic commonly use QUIC. UDP/443 volume and isolated DNS failures are weak signals, so this phase provides a network hunt rather than a standalone network rule.

## ATT&CK detection overlap

- [DET0365](https://attack.mitre.org/detectionstrategies/DET0365/) provides broader Startup and Registry persistence analytics. The local file candidate narrows the signal to a reported artifact.
- [DET0455](https://attack.mitre.org/detectionstrategies/DET0455/) covers wider suspicious PowerShell execution patterns. The local process candidate adds case-relevant artifact context.
- [DET0027](https://attack.mitre.org/detectionstrategies/DET0027/) and [DET0058](https://attack.mitre.org/detectionstrategies/DET0058/) provide web-protocol and resolver hunting context. Validate HTTP/3 visibility in the local telemetry pipeline before operational use.

## Validation

The rules use JSON-form YAML 1.2. The offline suite parses and checks the permitted Sigma field modifiers, case-insensitive matching, positive examples and negative examples with altered fields, missing data and wrong log categories. No backend conversion, sensor collection, production false-positive measurement or malware validation was performed. [Sigma rule specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html).
