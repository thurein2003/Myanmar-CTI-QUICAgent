"""Acquire and verify Phase 02 research inputs while preserving Phase 01 files."""
import json
import re
import subprocess

from tools.audit_attack import attack_id
from tools.collect_sources import ARTICLE_SELECTORS, Page
from tools.common import API, RAW, Fetcher, config, dump, now, read, sha, write
from tools.retrieve_attack import active, current_release, parse

BASE = "e7bb570b154e8139adad28367dbf4f64f06ba50f"
REPO = "thurein2003/Myanmar-CTI-QUICAgent"
ORIGIN = "https://github.com/" + REPO
RELEASE = "data/processed/phase02_attack_release.json"
SOURCES = "data/processed/phase02_sources.json"
PRESERVED = (
    "reports/phase01_completion.md", "reports/executive_summary.md", "reports/technical_report.md",
    "reports/validation_report.md", "reports/environment_audit.md", "reports/environment_audit.json",
    "evidence/evidence_registry.json", "evidence/evidence_matrix.csv", "evidence/evidence_manifest.json",
    "mitre/technique_mapping.json", "mitre/technique_mapping.csv", "mitre/navigator_layer.json",
    "mitre/coverage_audit.json", "mitre/coverage_audit.md", "mitre/alias_candidates.json",
    "mitre/gap_analysis.md", "data/processed/attack_release.json", "data/processed/test_results.json",
    "analysis/limitations.md",
)
GUIDANCE = {
    "P01": "https://attack.mitre.org/resources/engage-with-attack/contribute/",
    "P02": "https://attack.mitre.org/resources/faq/",
    "P03": "https://attack.mitre.org/resources/engage-with-attack/contact/",
    "P04": "https://attack.mitre.org/resources/versions/",
}


def command(root, *args):
    return subprocess.check_output(args, cwd=root, timeout=40)


def private_settings(remote, detail):
    return (remote == ORIGIN and detail.get("visibility") == "PRIVATE"
            and detail.get("isPrivate") is True and detail.get("nameWithOwner") == REPO
            and (detail.get("defaultBranchRef") or {}).get("name") == "main")


def verify_remote(root):
    fetch = command(root, "git", "remote", "get-url", "origin").decode().strip()
    push = command(root, "git", "remote", "get-url", "--push", "origin").decode().strip()
    detail = json.loads(command(root, "gh", "repo", "view", REPO,
                                "--json", "visibility,isPrivate,nameWithOwner,defaultBranchRef"))
    if fetch != push or not private_settings(push, detail):
        raise ValueError("Configured GitHub origin is not the expected private main repository")
    head = command(root, "git", "ls-remote", "--exit-code", "origin", "refs/heads/main")
    return head.decode().split()[0]


def verify_baseline(root):
    command(root, "git", "merge-base", "--is-ancestor", BASE, "HEAD")
    for name in PRESERVED:
        if (root / name).read_bytes() != command(root, "git", "show", f"{BASE}:{name}"):
            raise ValueError(f"Phase 01 baseline changed: {name}")
    registry = read(root / "evidence/evidence_registry.json")
    manifest = read(root / "evidence/evidence_manifest.json")
    if any(sha((root / "evidence" / name).read_bytes()) != digest
           for name, digest in manifest["sha256"].items()):
        raise ValueError("Phase 01 evidence manifest mismatch")
    mappings = read(root / "mitre/technique_mapping.json")
    if (len(registry) != 16 or any(row["verification"] != "VERIFIED_AGAINST_SOURCE" for row in registry)
            or len(mappings) != 10):
        raise ValueError("Unexpected Phase 01 evidence or mapping counts")
    return {
        "baseline_commit": BASE, "preserved_artifacts_verified": len(PRESERVED),
        "evidence": len(registry), "mappings": len(mappings),
        "prior_tests": read(root / "data/processed/test_results.json")["passed"],
        "coverage": read(root / "mitre/coverage_audit.json")["coverage_status"],
        "discrepancies": [],
    }


def bundle_path(root, meta):
    if not re.fullmatch(r"\d+\.\d+", meta["version"]) or not re.fullmatch(r"[0-9a-f]{64}", meta["sha256"]):
        raise ValueError("Invalid Phase 02 release metadata")
    return root / "data/attack/phase02" / f"enterprise-{meta['version']}-{meta['sha256']}.json"


def verify_bundle(body, meta):
    suffix = f"enterprise-attack/enterprise-attack-{meta['version']}.json"
    if (not re.fullmatch(r"[0-9a-f]{40}", meta["commit"])
            or meta["download_url"] != RAW + meta["commit"] + "/" + suffix
            or sha(body) != meta["sha256"]):
        raise ValueError("Phase 02 release provenance or checksum mismatch")
    objects, stats = parse(body)
    if stats["unresolved_references"] or any(meta[key] != value for key, value in stats.items()):
        raise ValueError("Phase 02 release STIX integrity failed")
    return objects


def technique_index(objects):
    return {attack_id(row): row for row in objects.values() if row["type"] == "attack-pattern" and active(row)}


def refresh(root):
    options = config(root)
    articles = {row["id"]: row["url"] for row in read(root / "config/approved_sources.json")
                if row["id"] in {"S01", "S02", "S04"}}
    approved = {**articles, **GUIDANCE}
    fetcher = Fetcher(options, set(approved.values()))
    sources = {}
    for key, url in approved.items():
        body, headers = fetcher.get(url)
        page = Page(ARTICLE_SELECTORS.get(key))
        page.feed(body.decode("utf-8", errors="replace"))
        title = page.metadata.get("og:title") or page.title.strip()
        if not title or (key in articles and not page.article_fingerprint()):
            raise ValueError(f"Could not identify public source {key}")
        sources[key] = {"url": url, "title": title, "sha256": sha(body),
                        "article_sha256": page.article_fingerprint(), "retrieved_at": now(),
                        "last_modified": page.metadata.get("article:modified_time") or headers.get("Last-Modified")}
        if key == "P04":
            history = re.search(rb"Current Version.{0,3000}?ATT(?:&amp;|&)CK v(\d+\.\d+)", body, re.S)
            if not history:
                raise ValueError("Could not parse current version in MITRE version history")
            sources[key]["current_version"] = history.group(1).decode()
    formats = ("application/json", "application/vnd.github+json", "text/plain", "application/octet-stream")
    head, _ = fetcher.get(API + "commits/master", media=formats)
    commit = json.loads(head)["sha"]
    index_url = RAW + commit + "/index.md"
    index, _ = fetcher.get(index_url, media=formats)
    version, date, suffix = current_release(index)
    if version != sources["P04"]["current_version"]:
        raise ValueError("Official release index and version history disagree")
    url = RAW + commit + "/" + suffix
    body, _ = fetcher.get(url, limit=120_000_000, media=formats)
    _, stats = parse(body)
    meta = {"version": version, "release_date": date, "commit": commit, "download_url": url,
            "index_url": index_url, "sha256": sha(body), "retrieved_at": now(), **stats}
    verify_bundle(body, meta)
    write(bundle_path(root, meta), body)
    dump(root / RELEASE, meta)
    dump(root / SOURCES, sources)


def inputs(root):
    release = read(root / RELEASE)
    path = bundle_path(root, release)
    if not path.exists():
        # The Phase 01 cache may hold this exact immutable snapshot.
        prior = root / "data/attack" / f"enterprise-attack-{release['version']}.json"
        path = prior
    return release, verify_bundle(path.read_bytes(), release)
