"""Run and resume the Phase 01 research workflow."""
import argparse
from contextlib import contextmanager
from pathlib import Path
import re
import subprocess
import sys

from tools import audit_attack, collect_sources, generate_navigator, generate_report
from tools import initialize_project, retrieve_attack, validate_evidence, validate_mappings
from tools.common import ROOT, Fetcher, config, dump, now, read, sha, write

OUTPUTS = [
    ("Environment validation", ("reports/environment_audit.json",)),
    ("Project initialization", ()),
    ("Source collection", ("sources/source_registry.json",)),
    ("Source verification", ("data/processed/source_validation.json",)),
    ("ATT&CK retrieval", ("data/processed/attack_release.json",)),
    ("Dataset validation", ("data/processed/dataset_validation.json",)),
    ("Coverage and alias audit", ("mitre/coverage_audit.json", "mitre/coverage_audit.md", "mitre/alias_candidates.json")),
    ("Evidence registry generation", ("evidence/evidence_registry.json", "evidence/evidence_matrix.csv", "evidence/evidence_manifest.json")),
    ("Mapping validation", ("mitre/technique_mapping.json", "mitre/technique_mapping.csv", "mitre/navigator_layer.json")),
    ("Gap analysis", ("mitre/gap_analysis.md", "data/processed/gap_decision.json", "submission/contribution_draft.md", "submission/submission_checklist.md")),
    ("Research report generation", ("reports/technical_report.md", "reports/executive_summary.md", "sources/source_review.md")),
    ("Automated testing", ("data/processed/test_results.json",)),
    ("Security and repository audit", ("data/processed/security_audit.json",)),
    ("Final research summary", ("reports/environment_audit.md", "reports/phase01_completion.md", "reports/validation_report.md")),
]
REQUIRED = (
    "README.md ROADMAP.md RESEARCH_LOG.md RESEARCH_POLICY.md AGENTS.md LICENSE CHANGELOG.md "
    "requirements.txt pyproject.toml .gitignore .env.example config/research_config.json "
    "config/approved_sources.json intelligence/campaign_profile.md intelligence/malware_profile.md "
    "intelligence/timeline.md intelligence/attribution_review.md intelligence/related_entities.md "
    "analysis/limitations.md detection/README.md scripts/run_research.ps1 scripts/resume_research.ps1 "
    "scripts/verify_project.ps1 state/research_decisions.json state/progress.json "
    "state/checkpoints.json state/errors.json"
).split()
SECRETS = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{25,}|"
    r"AKIA[A-Z0-9]{16}|(?:api_key|password|access_token)\s*=\s*['\x22][^'\x22\r\n]{8,}['\x22]"
)
SAFE_FILE = {".py", ".json", ".md", ".csv", ".toml", ".txt", ".ps1"}
SAFE_NAMES = {".gitattributes", ".env.example", ".gitignore", ".gitkeep", "LICENSE"}


def inspect_file(name, body):
    path = Path(name)
    if (path.suffix not in SAFE_FILE and path.name not in SAFE_NAMES) or (
        name.startswith(("data/attack/", "data/cache/")) and path.name != ".gitkeep"
    ):
        raise ValueError(f"Disallowed repository artifact: {name}")
    text = body.decode("utf-8")
    if "\x00" in text or SECRETS.search(text):
        raise ValueError(f"Binary content or credential pattern in {name}")


def hashes(root, names):
    data = {}
    for name in names:
        file = root / name
        if not file.is_file():
            return None
        data[name] = sha(file.read_bytes())
    return data


def checkpoint_valid(root, checkpoint, inputs, files):
    return (bool(checkpoint) and checkpoint.get("inputs") == inputs
            and (output := hashes(root, files)) is not None
            and output == checkpoint.get("outputs"))


@contextmanager
def exclusive(root):
    with (root / ".research.lock").open("a+b") as stream:
        stream.seek(0)
        if sys.platform == "win32":
            import msvcrt
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


class Pipeline:
    def __init__(self, root, offline, resume):
        self.root, self.offline, self.resume = root, offline, resume
        self.options = config(root)
        self.sources = collect_sources.source_config(root)
        self.urls = {row["url"] for row in self.sources}
        self.fetcher = Fetcher(self.options, self.urls)
        self.state = root / "state"
        self.progress = {
            "research_id": self.options["research_id"], "status": "RUNNING", "offline": offline,
            "stages": {str(i): {"name": name, "status": "PENDING"}
                       for i, (name, _) in enumerate(OUTPUTS, 1)}, "errors": [],
            "human_actions": ["Human review of family identity before external submission"],
        }
        checkpoint_path = self.state / "checkpoints.json"
        self.checkpoints = read(checkpoint_path) if resume and checkpoint_path.exists() else {}
        self.objects = None
        self.metadata_files = tuple(f"sources/metadata/{row['id']}.json" for row in self.sources)
        self.stage_outputs = list(OUTPUTS)
        self.stage_outputs[2] = (OUTPUTS[2][0], (*OUTPUTS[2][1], *self.metadata_files))

    def record(self):
        statuses = self.progress["stages"]
        for key, state in (("completed_stages", "COMPLETED"), ("pending_stages", "PENDING"),
                           ("blocked_stages", "BLOCKED")):
            self.progress[key] = [name for name, row in statuses.items() if row["status"] == state]
        expected = {*REQUIRED, *(name for _, files in self.stage_outputs for name in files)}
        self.progress["deliverables"] = sorted(name for name in expected if (self.root / name).is_file())
        dump(self.state / "progress.json", self.progress)
        dump(self.state / "checkpoints.json", self.checkpoints)
        dump(self.state / "errors.json", self.progress["errors"])

    def local(self, name):
        return read(self.root / name)

    def load_objects(self):
        if self.objects is None:
            body, _ = retrieve_attack.cached(self.root)
            self.objects, self.dataset_stats = retrieve_attack.parse(body)
        return self.objects

    def registry(self):
        registry = collect_sources.validate_sources(
            self.local("sources/source_registry.json"), self.urls, collected=True
        )
        if {key: row["url"] for key, row in registry.items()} != {
            row["id"]: row["url"] for row in self.sources
        }:
            raise ValueError("Source registry does not match the approved documents")
        for row in registry.values():
            if row != self.local(f"sources/metadata/{row['id']}.json"):
                raise ValueError(f"Source registry and metadata differ for {row['id']}")
        return registry

    def evidence(self):
        return validate_evidence.validate_evidence(self.local("evidence/evidence_registry.json"))

    def verify_sources(self):
        registry = self.registry()
        unavailable = [key for key, row in registry.items() if row["retrieval_status"] != "VERIFIED"]
        dump(self.root / "data/processed/source_validation.json",
             {"verified": len(registry) - len(unavailable), "unavailable": unavailable})
        for key, row in registry.items():
            observed = row.get("observed_publication")
            if observed and row["published"] and observed[:10] != row["published"]:
                raise ValueError(f"Source publication changed for {key}")
        if unavailable:
            raise ValueError(f"Public sources unavailable: {', '.join(unavailable)}")

    def validate_dataset(self):
        self.load_objects()
        meta = self.local("data/processed/attack_release.json")
        if self.dataset_stats != {key: meta[key] for key in self.dataset_stats}:
            raise ValueError("Dataset structure does not match recorded release metadata")
        if self.dataset_stats["unresolved_references"]:
            raise ValueError("Unresolved Enterprise STIX references")
        dump(self.root / "data/processed/dataset_validation.json",
             {"status": "PASS", "sha256": meta["sha256"], **self.dataset_stats})

    def validate_mapping(self):
        rows = validate_mappings.generate(
            self.root, self.load_objects(), self.evidence(), self.local("mitre/coverage_audit.json")
        )
        generate_navigator.generate(self.root, self.local("data/processed/attack_release.json")["version"], rows)

    def test(self):
        result = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=self.root,
            capture_output=True, text=True, check=False, timeout=90,
        )
        output = result.stdout + result.stderr
        executed = int(re.search(r"Ran (\d+) tests?", output).group(1))
        skipped = len(re.findall(r" \.\.\. skipped ", output))
        failed = len(re.findall(r" \.\.\. (?:FAIL|ERROR)$", output, flags=re.M))
        dump(self.root / "data/processed/test_results.json", {
            "executed": executed, "passed": executed - failed - skipped, "failed": failed,
            "skipped": skipped, "coverage": None, "return_code": result.returncode, "log": output,
        })
        if result.returncode or not executed:
            raise ValueError("Unit tests failed; see data/processed/test_results.json")

    def security(self):
        git = initialize_project.command("git", "ls-files", "-z", "--cached", "--others",
                                         "--exclude-standard", root=self.root)
        if git.returncode:
            raise ValueError("Git could not enumerate repository candidates")
        candidates = set(filter(None, git.stdout.split("\0")))
        for name in sorted(candidates):
            path = self.root / name
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Unexpected repository path: {name}")
            inspect_file(name, path.read_bytes())
        files = [*REQUIRED, *(file for _, outputs in OUTPUTS[:-2] for file in outputs),
                 *(f"sources/metadata/{row['id']}.json" for row in self.sources)]
        if hashes(self.root, files) is None:
            raise ValueError("Required research artifacts missing")
        retrieve_attack.cached(self.root)
        if self.local("reports/environment_audit.json")["dependencies"]:
            raise ValueError("Unexpected third-party dependencies")
        dump(self.root / "data/processed/security_audit.json", {
            "status": "PASS", "workspace_files_screened": len(candidates),
            "checks": ["text and filename allowlist", "credential patterns", "required deliverables",
                       "official dataset checksum", "source URL allowlist", "zero external dependencies"],
            "scope": "Local research artifacts. Remote identity and visibility are checked before any push.",
        })

    def final_reports(self):
        env = self.local("reports/environment_audit.json")
        meta = self.local("data/processed/attack_release.json")
        tests = self.local("data/processed/test_results.json")
        results = self.local("data/processed/source_validation.json")
        evidence = list(self.evidence().values())
        audit = self.local("mitre/coverage_audit.json")
        gap = self.local("data/processed/gap_decision.json")
        security = self.local("data/processed/security_audit.json")
        checked = sum(row["verification"] == "VERIFIED_AGAINST_SOURCE" for row in evidence)
        rows = "\n".join(f"| {key} | {value} |" for key, value in env.items())
        integration = "Cached metadata and pinned dataset verified." if self.offline else "Approved public documents and official pinned STIX checked online."
        write(self.root / "reports/environment_audit.md", f"""# Environment audit

| Check | Result |
| --- | --- |
{rows}

{integration} Source documents verified: {results['verified']}. Public network outcomes are preserved in the source registry and ATT&CK release metadata.
""")
        write(self.root / "reports/validation_report.md", f"""# Research validation

| Check | Result |
| --- | --- |
| Enterprise STIX | {meta['version']} / STIX {meta['stix_version']} |
| SHA-256 | {meta['sha256']} |
| Reference validation | {len(meta['unresolved_references'])} unresolved |
| Approved sources | {results['verified']} verified |
| Evidence | {checked} of {len(evidence)} verified against source |
| Tests | {tests['executed']} run, {tests['passed']} passed, {tests['failed']} failed, {tests['skipped']} skipped |
| Coverage measurement | Unavailable with the standard-library test runner |
| Local repository checks | {security['status']} |

{integration} Source-checking does not confirm victim impact or validate the provisional attribution. Unsupported email delivery, operator tasking, and a confirmed family alias remain outside the evidence. E03, E11–E16.

See [test output](../data/processed/test_results.json), [security checks](../data/processed/security_audit.json) and [dataset provenance](../data/processed/attack_release.json).
""")
        inventory = "\n".join(
            f"- {name}. Completed. {', '.join(files) or 'Directories initialized.'}"
            for name, files in OUTPUTS
        )
        write(self.root / "reports/phase01_completion.md", f"""# Phase 01 completion

**COMPLETED** for the local research workflow. Contribution decision **{gap['decision']}**. The draft assessment is **NOT READY** for external submission.

Enterprise {meta['version']} | {audit['objects_searched']:,} objects | {results['verified']} verified sources | {checked} verified evidence records | {tests['passed']} tests passed.

## Deliverable inventory

{inventory}

Static research materials, launchers and research policies are present. Sigma and YARA directories are reserved for validated future work. The raw ATT&CK bundle is excluded from Git and its immutable provenance is tracked. Private Git transport is managed outside the pipeline.

No malware samples were downloaded or executed. Expenditure was 0 THB. No MITRE submission was made. Human review of family identity and proposed procedures remains open.
""")
        self.progress.update(dataset_version=meta["version"], tests={k: tests[k] for k in
                             ("executed", "passed", "failed", "skipped")},
                             evidence_verification={"verified": checked, "total": len(evidence)},
                             security_audit=security["status"], final_research_decision=gap["decision"],
                             next_action="Review family identity and procedure evidence in Phase 02.")

    def append_log(self, line):
        log = self.root / "RESEARCH_LOG.md"
        if not log.exists():
            write(log, "# Research log\n\n")
        with log.open("a", encoding="utf-8") as stream:
            stream.write(f"- {now()} | {line}\n")

    def run(self):
        root = self.root
        stages = [
            lambda: initialize_project.environment(root),
            lambda: initialize_project.initialize(root),
            lambda: collect_sources.collect(root, self.fetcher, self.offline),
            self.verify_sources,
            lambda: retrieve_attack.retrieve(root, self.fetcher, self.offline),
            self.validate_dataset,
            lambda: generate_report.coverage(root, audit_attack.audit(
                self.load_objects(), self.options, self.sources,
                self.local("data/processed/attack_release.json")["version"])),
            lambda: validate_evidence.generate(root, self.registry()),
            self.validate_mapping,
            lambda: generate_report.gap(root, self.local("mitre/coverage_audit.json"),
                                        self.local("mitre/technique_mapping.json"), self.evidence(), self.registry()),
            lambda: generate_report.reports(root),
            self.test, self.security, self.final_reports,
        ]
        config_names = [p.relative_to(root).as_posix() for directory in ("config", "tools", "tests")
                        for p in sorted((root / directory).glob("*")) if p.suffix in {".py", ".json"}]
        inputs = hashes(root, config_names)
        for index, (action, (label, files)) in enumerate(zip(stages, self.stage_outputs), 1):
            key = str(index)
            row = self.progress["stages"][key]
            self.progress["current_stage"] = key
            cache_valid = checkpoint_valid(root, self.checkpoints.get(key), inputs, files)
            if cache_valid and index in {5, 6}:
                try:
                    retrieve_attack.cached(root)
                except (ValueError, OSError):
                    cache_valid = False
            if cache_valid and self.resume and index not in {13, 14}:
                row.update(status="COMPLETED", resumed=True, **self.checkpoints[key]["timing"])
                inputs = {**inputs, **self.checkpoints[key]["outputs"]}
                continue
            for later in range(index, len(stages) + 1):
                self.checkpoints.pop(str(later), None)
            row.update(status="RUNNING", started=now())
            self.record()
            print(f"{index:02} {label}", flush=True)
            try:
                action()
                outputs = hashes(root, files)
                if outputs is None:
                    raise ValueError("Stage output missing")
                row.update(status="COMPLETED", finished=now())
                self.checkpoints[key] = {"inputs": inputs, "outputs": outputs,
                                         "timing": {name: row[name] for name in ("started", "finished")}}
                inputs = {**inputs, **outputs}
            except (OSError, ValueError, KeyError, AttributeError, subprocess.SubprocessError) as error:
                row.update(status="BLOCKED" if index in {3, 4, 5, 6, 9} else "FAILED", finished=now())
                self.progress["status"] = "PARTIAL"
                self.progress["errors"].append({"stage": key, "message": str(error)})
                self.progress["next_action"] = "Resolve the recorded stage error and resume."
                print(f"{row['status']}: {error}", file=sys.stderr)
            self.append_log(f"{index:02} {label} | {row['status']}")
            if row["status"] != "COMPLETED":
                self.append_log(self.progress["errors"][-1]["message"])
            self.record()
            if row["status"] != "COMPLETED":
                return 1
        self.progress.update(status="COMPLETED", current_stage=None)
        self.record()
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    with exclusive(ROOT):
        return Pipeline(ROOT, args.offline, args.resume).run()


if __name__ == "__main__":
    raise SystemExit(main())
