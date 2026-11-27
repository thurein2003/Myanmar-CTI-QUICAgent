# Myanmar CTI | QUICAgent

MM-CTI-001 audits public documentation of Operation QUICSILVER and its QUICAgent backdoor against a pinned MITRE ATT&CK® Enterprise snapshot. See [the latest phase status](reports/phase01_completion.md) and [the technical report](reports/technical_report.md).

## Run on Windows

Use Python 3.11+ and PowerShell. The launcher creates a local standard-library virtual environment if needed.

~~~powershell
.\scripts\run_research.ps1
.\scripts\resume_research.ps1 -Offline
.\scripts\verify_project.ps1
~~~

The first command refreshes approved document metadata and discovers the newest stable release from MITRE’s commit-pinned index. The second resumes from the first invalid checkpoint and uses the local dataset and source registry. The third reruns verification and reporting offline. A fresh clone needs the initial online run because the raw bundle is deliberately excluded from Git. For exact historical reproduction, retrieve the immutable URL recorded in data/processed/attack_release.json to the release path in data/attack and verify its SHA-256 before running offline. The historical source metadata and analyst inputs are tracked.

Review any normalized article-text fingerprint changes against the cited sections before updating config/reviewed_source_fingerprints.json. Reports and mappings from a previous successful run may coexist with a blocked refresh. Read state/progress.json for the stage status of the most recent run. Run reports and logs use Asia/Bangkok (UTC+07:00).

No dependency packages are required. GitHub access is independent of the research launcher. Private commits and pushes are human-authorized operations outside the pipeline.
