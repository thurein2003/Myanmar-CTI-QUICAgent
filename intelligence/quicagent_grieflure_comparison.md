# QUICAgent and GriefLure comparison

| Question | Assessment | Public evidence | Limitation | IDs |
| --- | --- | --- | --- | --- |
| Shared operator | POSSIBLE | Similar delivery chain and a shared builder artifact reported by Seqrite. | Builder reuse or common tooling could produce the overlap. No independently linked operator telemetry. | E12, E13, E25 |
| Related development | POSSIBLE | Seqrite calls QUICAgent a different Go backdoor variant and reports overlap at the delivery layer. | The earlier report does not provide a discoverable code-lineage crosswalk. Shared delivery tooling may be independent of implant development. | E12, E23, E25 |
| Shared malware family | UNRESOLVED | QUICAgent is a Go Windows backdoor. GriefLure’s report describes a Windows executable and DLL-loader chain into a modular payload. | No published matching hash, shared Go build lineage, code similarity, or protocol implementation connects the described implants. | E05, E23, E25 |
| Identical sample or different variants of one family | UNRESOLVED | Seqrite distinguishes the campaign’s backdoor and backend. MalwareINFO ties its sample to Seqrite’s QUICSILVER sample. | A match within QUICSILVER says nothing about GriefLure lineage. Distinct components alone cannot resolve a shared family. | E17, E21, E23, E25 |
| Shared infrastructure | UNRESOLVED | Seqrite reports a shared shortcut builder hostname and different C2 infrastructure. | The build artifact is endpoint metadata. No independently verified common operational backend links the campaigns. | E12, E22, E25 |
| Common technical characteristics | CONFIRMED | Public reports describe deceptive Windows shortcuts and split document-like payload artifacts, with similar scripted delivery. | Technique overlap supports comparison but has limited identity value. The payload chains differ as described. | E03, E04, E13, E17, E23 |
| Protection label Trojan.Dedok | UNRESOLVED | The label appears in a Seqrite protection list. | No explicit signature-to-family crosswalk establishes an alias. | E16 |

Seqrite’s follow-up describes a similar delivery chain using a pair of split files. The earlier GriefLure write-up names a different second fragment and describes an additional DLL stage. The comparison supports a shared pattern at the delivery layer and leaves the exact relationship unresolved. E04, E13, E23, E25.
