"""Discover and preserve a commit-pinned Enterprise ATT&CK distribution."""
from collections import Counter
from datetime import datetime
import json
import re

from tools.common import API, RAW, dump, now, read, sha, write

RELEASE_ROW = re.compile(
    r"\[Enterprise ATT&CK v(\d+\.\d+)\]\(([^)]+)\)\s*\|\s*(\d{2} \w+ \d{4})"
)
RELEVANT = {
    "malware", "tool", "intrusion-set", "campaign", "attack-pattern", "relationship",
    "x-mitre-data-source", "x-mitre-data-component", "x-mitre-detection-strategy",
    "x-mitre-analytic",
}


def current_release(body):
    rows = RELEASE_ROW.findall(body.decode("utf-8"))
    if not rows:
        raise ValueError("No stable Enterprise release in official index")
    version, url, date = max(rows, key=lambda row: tuple(map(int, row[0].split("."))))
    suffix = f"enterprise-attack/enterprise-attack-{version}.json"
    if url != RAW + "master/" + suffix:
        raise ValueError("Unexpected Enterprise release path")
    return version, datetime.strptime(date, "%d %B %Y").date().isoformat(), suffix


def active(obj):
    return not (obj.get("revoked") or obj.get("x_mitre_deprecated"))


def references(value):
    if isinstance(value, dict):
        for key, member in value.items():
            if key.endswith("_ref") and isinstance(member, str) and "--" in member:
                yield key, member
            elif key.endswith("_refs") and isinstance(member, list):
                yield from ((key, item) for item in member if isinstance(item, str) and "--" in item)
            else:
                yield from references(member)
    elif isinstance(value, list):
        for member in value:
            yield from references(member)


def parse(body):
    bundle = json.loads(body)
    if (bundle.get("type") != "bundle" or not str(bundle.get("id", "")).startswith("bundle--")
            or not isinstance(bundle.get("objects"), list) or not bundle["objects"]):
        raise ValueError("Invalid STIX bundle shape")
    objects = {}
    for obj in bundle["objects"]:
        if (not isinstance(obj, dict) or not isinstance(obj.get("type"), str)
                or not isinstance(obj.get("id"), str)
                or not obj["id"].startswith(obj["type"] + "--")
                or obj.get("spec_version") != "2.1" or obj["id"] in objects):
            raise ValueError("Invalid or duplicate STIX object")
        if obj["type"] == "relationship" and not all(
            isinstance(obj.get(key), str) and obj[key]
            for key in ("source_ref", "target_ref", "relationship_type")
        ):
            raise ValueError("Incomplete STIX relationship")
        objects[obj["id"]] = obj
    unresolved = [
        {"object": oid, "field": field, "target": target, "active": active(obj)}
        for oid, obj in objects.items() for field, target in references(obj)
        if target not in objects
    ]
    return objects, {
        "stix_version": "2.1",
        "object_count": len(objects),
        "active_relevant": sum(active(obj) and obj["type"] in RELEVANT for obj in objects.values()),
        "deprecated": sum(bool(obj.get("x_mitre_deprecated")) for obj in objects.values()),
        "revoked": sum(bool(obj.get("revoked")) for obj in objects.values()),
        "counts_by_type": dict(sorted(Counter(obj["type"] for obj in objects.values()).items())),
        "unresolved_references": unresolved,
    }


def cached(root):
    meta = read(root / "data/processed/attack_release.json")
    if not re.fullmatch(r"\d+\.\d+", meta["version"]):
        raise ValueError("Invalid cached release version")
    body = (root / "data/attack" / f"enterprise-attack-{meta['version']}.json").read_bytes()
    if sha(body) != meta["sha256"]:
        raise ValueError("Cached Enterprise STIX checksum mismatch")
    return body, meta


def retrieve(root, fetcher, offline):
    if offline:
        return cached(root)[1]
    media = ("application/json", "application/vnd.github+json", "text/plain", "application/octet-stream")
    commit_body, _ = fetcher.get(API + "commits/master", media=media)
    commit = json.loads(commit_body)["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Invalid official repository commit")
    index_url = RAW + commit + "/index.md"
    index_body, _ = fetcher.get(index_url, media=media)
    version, date, suffix = current_release(index_body)
    url = RAW + commit + "/" + suffix
    existing = root / "data/processed/attack_release.json"
    if existing.exists():
        previous = read(existing)
        if previous["download_url"] == url:
            try:
                return cached(root)[1]
            except (FileNotFoundError, ValueError):
                pass
    body, _ = fetcher.get(url, limit=120_000_000, media=media)
    _, stats = parse(body)
    meta = {
        "version": version, "release_date": date, "commit": commit, "download_url": url,
        "index_url": index_url, "retrieved_at": now(), "sha256": sha(body), **stats,
    }
    write(root / "data/attack" / f"enterprise-attack-{version}.json", body)
    dump(existing, meta)
    return meta
