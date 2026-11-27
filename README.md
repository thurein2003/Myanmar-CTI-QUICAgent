# Myanmar CTI | QUICAgent

MM-CTI-001 audits public documentation of Operation QUICSILVER and QUICAgent against MITRE ATT&CK® Enterprise. [Phase 02 completion](reports/phase02_completion.md) · [Initiative’s contribution draft](submission/phase02_contribution_draft.md) · [Preserved Phase 01 report](reports/technical_report.md).

## Reproduce Phase 02 on Windows

Use Python 3.11+ and the existing workspace virtual environment. Run these commands from the repository root on the Phase 02 branch or its descendant.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m tools.phase02 --refresh
~~~

Skip virtual environment creation if it already exists. The refresh retrieves approved public report pages and compares their normalized article fingerprints to the reviewed pins. It checks MITRE’s current release history against the official STIX index, downloads the commit-pinned Enterprise bundle and records the checksum. It then validates the evidence and mappings, regenerates the review artifacts and runs both phases’ tests.

For a historical rebuild, omit the refresh flag. Restore the bytes from the commit-pinned download URL in [the Phase 02 release metadata](data/processed/phase02_attack_release.json) to the ignored local file data/attack/phase02/enterprise-<version>-<sha256>.json if the archived bundle is missing. The runner checks the SHA-256 before use. The Phase 01 cache is also accepted when its bytes match the Phase 02 checksum. Add the optional --verify-remote flag with authenticated GitHub CLI to confirm the expected private origin. No dependencies beyond the standard library are needed.

If the release adds a candidate or the reviewed article text changes, reassess the claims or coverage before updating the audit inputs. The runner keeps the original Phase 01 evidence and reports. For the Phase 01 launcher and report reproduction, use a separate checkout of baseline commit e7bb570.

## Research status

The current package is ready for human review. Two experimental Windows Sigma rules passed synthetic tests. Read the corroboration and family identity assessments before evaluating the unsent inquiry. [Detection notes](detection/phase02_detection_research.md) · [Readiness assessment](submission/submission_readiness.md).
