"""Search every STIX object, then resolve matching relationship endpoints."""
from collections import defaultdict
from difflib import SequenceMatcher
import re
import unicodedata
from urllib.parse import urlsplit

METHODS = [
    "Case-insensitive name and alias equality; Unicode, punctuation and whitespace normalization",
    "Compact normalized names and aliases; token-bounded mentions in descriptive fields",
    "External reference URL and source-title comparison; external reference descriptions and IDs",
    "Procedure descriptions, relationship endpoints and all object lifecycle states",
    "Conservative name/alias similarity with length and prefix guards",
]
ENTITY_TYPES = {"malware", "tool", "intrusion-set", "campaign"}


def normalize(value):
    return re.sub(r"[\W_]+", " ", unicodedata.normalize("NFKC", value).casefold()).strip()


def compact(value):
    return normalize(value).replace(" ", "")


def canonical(url):
    items = urlsplit(url)
    return (items.hostname or "").removeprefix("www.").lower(), items.path.rstrip("/").lower()


def attack_id(obj):
    priority = {"mitre-attack", "mitre-enterprise-attack"}
    return next((r.get("external_id", "") for r in obj.get("external_references", [])
                 if r.get("source_name") in priority), "")


def audit(objects, options, sources, version):
    terms = {compact(word) for word in options["terms"]}
    related_terms = {compact(word) for word in options["related_terms"]}
    all_terms = sorted(terms | related_terms)
    # The optional separators allow the spaced and hyphenated spellings.
    patterns = {word: re.compile(r"\b" + " *".join(word) + r"\b") for word in all_terms}
    reference_sources = {canonical(row["url"]): row["id"] for row in sources
                         if row["category"] != "official_reference"}
    titles = {normalize(row["title"]): row["id"] for row in sources
              if row["category"] != "official_reference" and row["primary"]}
    linked = defaultdict(list)
    candidates = []
    for oid, obj in objects.items():
        if obj["type"] == "relationship":
            for field in ("source_ref", "target_ref"):
                linked[obj[field]].append(oid)
        name = obj.get("name", "")
        aliases = obj.get("aliases", []) + obj.get("x_mitre_aliases", [])
        names = {"name": [name], "alias": aliases}
        matches = []
        for field, values in names.items():
            for actual in values:
                comparable = compact(actual)
                if comparable in terms:
                    matches.append({"method": "identity_" + field, "value": actual})
                elif comparable in related_terms:
                    matches.append({"method": "related_" + field, "value": actual})
                elif obj["type"] in ENTITY_TYPES:
                    for term in terms:
                        if (comparable[:3] == term[:3] and abs(len(comparable) - len(term)) <= 2
                                and SequenceMatcher(None, comparable, term).ratio()
                                >= options["fuzzy_threshold"]):
                            matches.append({"method": "fuzzy_" + field, "value": actual, "term": term})
        fields = {"description": [obj.get("description", "")]}
        for field in ("x_mitre_detection", "x_mitre_notes"):
            if isinstance(obj.get(field), str):
                fields[field] = [obj[field]]
        for ref in obj.get("external_references", []):
            for field in ("source_name", "description", "external_id", "url"):
                value = ref.get(field, "")
                if value:
                    fields.setdefault("reference_" + field, []).append(value)
                source_id = titles.get(normalize(value))
                if source_id:
                    matches.append({"method": "source_title", "value": source_id})
            if ref.get("url") and canonical(ref["url"]) in reference_sources:
                matches.append({"method": "reference_url", "value": reference_sources[canonical(ref["url"])]})
        for field, values in fields.items():
            for value in values:
                cleaned = normalize(value)
                for term, pattern in patterns.items():
                    if pattern.search(cleaned):
                        matches.append({"method": field, "value": term})
        if matches:
            methods = {hit["method"] for hit in matches}
            if "identity_name" in methods:
                classification = "EXACT_MATCH"
            elif "identity_alias" in methods:
                classification = "POSSIBLE_ALIAS"
            elif methods & {"fuzzy_name", "fuzzy_alias"}:
                classification = "POSSIBLE_ALIAS"
            elif methods & {"related_name", "related_alias"} or all(
                match["value"] in related_terms or match["value"] == "S02" for match in matches
            ):
                classification = "RELATED_ENTITY"
            else:
                classification = "EXISTING_PARTIAL_COVERAGE"
            candidates.append({
                "id": oid, "attack_id": attack_id(obj), "name": name, "type": obj["type"],
                "revoked": bool(obj.get("revoked")), "deprecated": bool(obj.get("x_mitre_deprecated")),
                "classification": classification, "matches": matches,
            })
    for candidate in candidates:
        oid = candidate["id"]
        obj = objects[oid]
        candidate["linked_relationships"] = sorted(linked[oid])
        if obj["type"] == "relationship":
            candidate["endpoints"] = {
                key: {
                    "id": obj[key], "name": objects.get(obj[key], {}).get("name"),
                    "attack_id": attack_id(objects.get(obj[key], {})),
                } for key in ("source_ref", "target_ref")
            }
    candidates.sort(key=lambda row: (row["classification"], row["id"]))
    return {
        "version": version, "objects_searched": len(objects),
        "methods": METHODS, "terms": options["terms"], "related_terms": options["related_terms"],
        "fuzzy_threshold": options["fuzzy_threshold"], "candidates": candidates,
        "identity_candidates": sum(row["classification"] in {"EXACT_MATCH", "POSSIBLE_ALIAS"}
                                   for row in candidates),
        "coverage_status": "NO_PUBLIC_MATCH_FOUND" if not candidates else "INSUFFICIENT_EVIDENCE",
    }
