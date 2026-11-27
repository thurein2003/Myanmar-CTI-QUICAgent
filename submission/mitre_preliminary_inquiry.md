# Preliminary MITRE ATT&CK inquiry

**Draft for internal review. Unsent.**

**Subject** — Enterprise ATT&CK software inquiry for QUICAgent

Hello ATT&CK team,

Is QUICAgent already being considered for an Enterprise ATT&CK software entry? Priya Patel and the Seqrite APT Team described the Windows backdoor in their August 2026 Operation QUICSILVER report. MalwareINFO later documented static and isolated runtime observations of the reported implant, including a Startup-folder shortcut.

We are conducting an independent public-source evidence and mapping review for the Myanmar Cyber Threat Intelligence Initiative. Our audit of Enterprise ATT&CK 20.1 found no public QUICAgent record or confirmed alias. Candidate procedures include use of a web-service address resolver (T1102.001), HTTP/3 for command and control (T1071.001), and Startup-folder persistence (T1547.001). We credit the original malware research to Seqrite and the lab follow-up to MalwareINFO.

Would a small software-entry proposal be appropriate, or would you prefer a smaller set of procedure examples? We would welcome guidance on the acceptable scope given the unresolved relationship to GriefLure.

Thank you,
Myanmar Cyber Threat Intelligence Initiative

[Seqrite research](https://www.seqrite.com/blog/operation-quicsilver-china-nexus-actor-targets-myanmar-diplomats-via-vhd-delivered-go-backdoor/) · [MalwareINFO lab analysis](https://www.malwareinfo.app/blog/posts/operation-quicsilver-vhd-backdoor-malwareinfo-lab-analysis/)
