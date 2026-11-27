"""Local-only regression checks for the Phase 01 pipeline."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from tools.audit_attack import audit, normalize
from tools.collect_sources import Page, source_config, validate_sources
from tools.common import RAW, ROOT, Fetcher, config, dump, sha, validate_url
from tools.generate_navigator import layer
from tools.generate_report import coverage
from tools.initialize_project import DIRECTORIES, initialize
from tools.retrieve_attack import active, cached, current_release, parse
from tools.run_pipeline import checkpoint_valid, hashes, inspect_file
from tools.validate_evidence import validate_evidence
from tools.validate_mappings import validate

VERIFIED = "VERIFIED_AGAINST_SOURCE"


def obj(kind, key, **fields):
    return {"type": kind, "id": f"{kind}--{key}", "spec_version": "2.1", **fields}


def bundle(*objects):
    return json.dumps({"type": "bundle", "id": "bundle--fixture", "objects": objects}).encode()


def record(**fields):
    return {
        "id": "E01", "type": "PUBLIC_PRIMARY_OBSERVATION", "locator": "Findings",
        "subject": "Fixture", "claim": "Observed startup behavior.",
        "paraphrase": "Startup behavior.", "limitations": "Fixture only",
        "confidence": "high", "reviewer_status": "PENDING_HUMAN_REVIEW",
        "verification": VERIFIED, "contradictory_evidence": [],
        "source_url": "https://attack.mitre.org/",
        **fields,
    }


def technique(key, identifier, **fields):
    return obj("attack-pattern", key, name="Harmless fixture",
               kill_chain_phases=[{"phase_name": "execution"}],
               external_references=[{"source_name": "mitre-attack", "external_id": identifier}],
               **fields)


def mapping(**fields):
    return {"id": "M01", "subject": "Fixture", "technique_id": "T1001",
            "alternative_id": "T1002", "tactic": "execution",
            "scope": "vendor_technical_analysis", "evidence_ids": ["E01"], **fields}


class TempCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)


class WorkspaceTests(TempCase):
    def test_initialize_is_idempotent(self):
        initialize(self.root)
        initialize(self.root)
        self.assertTrue(all((self.root / name).is_dir() for name in DIRECTORIES))

    def test_bad_configuration(self):
        dump(self.root / "config/research_config.json", {**config(ROOT), "attempts": 9})
        with self.assertRaises(ValueError):
            config(self.root)

    def test_valid_checkpoint_and_recovery_after_output_change(self):
        dump(self.root / "output.json", {"ok": True})
        inputs = {"some_file": "some_hash"}
        checkpoint = {"inputs": inputs, "outputs": hashes(self.root, ["output.json"])}
        self.assertTrue(checkpoint_valid(self.root, checkpoint, inputs, ["output.json"]))
        dump(self.root / "output.json", {"ok": False})
        self.assertFalse(checkpoint_valid(self.root, checkpoint, inputs, ["output.json"]))

    def test_report_generation(self):
        result = audit({}, config(ROOT), [], "20.1")
        coverage(self.root, result)
        body = (self.root / "mitre/coverage_audit.md").read_text(encoding="utf8")
        self.assertIn("NO_PUBLIC_MATCH_FOUND", body)
        self.assertIn("GriefLure", body)

    def test_secrets_are_rejected(self):
        with self.assertRaises(ValueError):
            inspect_file("config/mock.json", ("ghp_" + "0" * 32).encode())

    def test_binary_and_cache_rejected(self):
        for name, payload in (("samples/test.exe", b"text"), ("data/cache/test.json", b"{}"),
                              ("plain.md", b"\0"), (".env", b"fake")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                inspect_file(name, payload)
        inspect_file(".env.example", b"# No credentials")


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.url = "https://attack.mitre.org/"
        self.fetcher = Fetcher(config(ROOT), {self.url})
        self.fetcher.opener = Mock()

    def test_source_registry_schema(self):
        sources = source_config(ROOT)
        self.assertGreater(len(sources), 4)
        with self.assertRaises(ValueError):
            validate_sources([sources[0], sources[0]], {sources[0]["url"]})

    def test_article_digest_ignores_page_chrome_and_scripts(self):
        def fingerprint(chrome, paragraph):
            page = Page("article-content")
            page.feed(f'<header>{chrome}</header><div class="article-content">'
                      f'<p>{paragraph}</p><script>{chrome}</script></div>')
            return page.article_fingerprint()
        self.assertEqual(fingerprint("one", "same"), fingerprint("two", "same"))
        self.assertNotEqual(fingerprint("one", "same"), fingerprint("one", "changed"))

    def test_approved_document_restrictions(self):
        validate_url(self.url, {self.url})
        with self.assertRaises(ValueError):
            self.fetcher.get("https://attack.mitre.org/unapproved/")
        self.fetcher.opener.open.assert_not_called()

    def test_unsafe_urls(self):
        for url in ("http://attack.mitre.org/", "https://localhost/",
                    "https://attack.mitre.org@other.invalid/",
                    "https://attack.mitre.org:8080/", "https://attack.mitre.org/%2e%2e",
                    "https://attack.mitre.org/#fragment"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_url(url, {url})

    def test_timeout_is_bounded_and_retried(self):
        self.fetcher.opener.open.side_effect = TimeoutError("fixture timeout")
        with patch("tools.common.time.sleep"), self.assertRaises(TimeoutError):
            self.fetcher.get(self.url)
        self.assertEqual(self.fetcher.opener.open.call_count, 2)
        self.assertEqual(self.fetcher.opener.open.call_args.kwargs["timeout"],
                         config(ROOT)["timeout_seconds"])

    def test_access_denial_is_not_retried(self):
        self.fetcher.opener.open.side_effect = HTTPError(self.url, 403, "fixture", {}, None)
        with self.assertRaises(HTTPError):
            self.fetcher.get(self.url)
        self.fetcher.opener.open.assert_called_once()

    def test_server_failure_has_retry_limit(self):
        self.fetcher.opener.open.side_effect = HTTPError(self.url, 503, "fixture", {}, None)
        with patch("tools.common.time.sleep"), self.assertRaises(HTTPError):
            self.fetcher.get(self.url)
        self.assertEqual(self.fetcher.opener.open.call_count, 2)

    def test_redirect_is_refused(self):
        from tools.common import Redirects

        with self.assertRaises(ValueError):
            Redirects().redirect_request(None, None, 302, "", {}, "https://unapproved.invalid/")


class DatasetTests(TempCase):
    def test_bundle_parsing_and_duplicate_detection(self):
        item = obj("malware", "name", name="Fixture")
        self.assertEqual(parse(bundle(item))[1]["object_count"], 1)
        with self.assertRaises(ValueError):
            parse(bundle(item, item))

    def test_checksum_validation(self):
        body = bundle(obj("tool", "fixture"))
        path = self.root / "data/attack/enterprise-attack-20.1.json"
        path.parent.mkdir(parents=True)
        path.write_bytes(body)
        dump(self.root / "data/processed/attack_release.json", {"version": "20.1", "sha256": sha(body)})
        self.assertEqual(cached(self.root)[0], body)
        path.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            cached(self.root)

    def test_release_discovery_uses_latest_stable_numeric_version(self):
        rows = "\n".join(
            f"[Enterprise ATT&CK v{version}]({RAW}master/enterprise-attack/"
            f"enterprise-attack-{version}.json) | 05 November 2026"
            for version in ("40.1", "39.2", "40.10")
        )
        self.assertEqual(current_release(rows.encode())[:2], ("40.10", "2026-11-05"))

    def test_reference_url_and_source_title(self):
        url = "https://example.invalid/reports/fixture/"
        source = {"id": "S99", "url": url, "title": "Research title", "category": "primary_research", "primary": True}
        item = obj("malware", "a", name="Fixture", external_references=[
            {"source_name": "Research Title", "url": "https://www.example.invalid/reports/fixture"}
        ])
        results = audit({item["id"]: item}, config(ROOT), [source], "20.1")
        candidate = results["candidates"][0]
        self.assertEqual(candidate["classification"], "EXISTING_PARTIAL_COVERAGE")
        self.assertEqual({row["method"] for row in candidate["matches"]}, {"source_title", "reference_url"})

    def test_exact_name(self):
        item = obj("malware", "a", name="quicagent")
        result = audit({item["id"]: item}, config(ROOT), [], "20.1")
        self.assertEqual(result["candidates"][0]["classification"], "EXACT_MATCH")

    def test_normalized_alias(self):
        item = obj("malware", "a", name="Fixture", aliases=["   QUIC--Agent "])
        result = audit({item["id"]: item}, config(ROOT), [], "20.1")
        self.assertEqual(normalize(item["aliases"][0]), "quic agent")
        self.assertEqual(result["candidates"][0]["classification"], "POSSIBLE_ALIAS")

    def test_fuzzy_candidate_requires_review(self):
        item = obj("malware", "a", name="QuicAgnt")
        result = audit({item["id"]: item}, config(ROOT), [], "20.1")
        candidate = result["candidates"][0]
        self.assertEqual(candidate["classification"], "POSSIBLE_ALIAS")
        self.assertEqual(candidate["matches"][0]["method"], "fuzzy_name")

    def test_deprecated_object_is_audited(self):
        item = obj("campaign", "a", name="QUICSILVER", x_mitre_deprecated=True)
        result = audit({item["id"]: item}, config(ROOT), [], "20.1")
        self.assertTrue(result["candidates"][0]["deprecated"])
        self.assertFalse(active(item))

    def test_revoked_object_is_audited(self):
        item = obj("malware", "a", name="QUICAgent", revoked=True)
        result = audit({item["id"]: item}, config(ROOT), [], "20.1")
        self.assertTrue(result["candidates"][0]["revoked"])
        self.assertFalse(active(item))

    def test_relationship_resolution(self):
        left = obj("malware", "a", name="Fixture")
        right = technique("b", "T1001")
        relationship = obj("relationship", "c", description="QUIC Agent",
                           relationship_type="uses", source_ref=left["id"], target_ref=right["id"])
        objects, stats = parse(bundle(left, right, relationship))
        self.assertEqual(stats["unresolved_references"], [])
        result = audit(objects, config(ROOT), [], "20.1")
        self.assertEqual(result["candidates"][0]["endpoints"]["target_ref"]["attack_id"], "T1001")
        self.assertEqual(len(parse(bundle(left, relationship))[1]["unresolved_references"]), 1)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.attack = parse(bundle(technique("x", "T1001"), technique("y", "T1002")))[0]
        self.evidence = validate_evidence([record()])

    def test_evidence_schema(self):
        with self.assertRaises(ValueError):
            validate_evidence([record(type="unrecognized")])

    def test_contradictory_evidence_flag(self):
        second = record(id="E02")
        with self.assertRaises(ValueError):
            validate_evidence([record(contradictory_evidence=["E02"]), second])
        accepted = validate_evidence([record(verification="CONTRADICTED",
                                              contradictory_evidence=["E02"]), second])
        self.assertEqual(accepted["E01"]["verification"], "CONTRADICTED")

    def test_unsupported_attribution(self):
        with self.assertRaises(ValueError):
            validate_evidence([record(claim="A named match to Mustang Panda is confirmed.")])

    def test_valid_mapping_and_navigator_layer(self):
        rows = validate([mapping()], self.attack, self.evidence, {"candidates": []})
        result = layer("20.1", rows)
        self.assertEqual(result["domain"], "enterprise-attack")
        self.assertEqual(result["versions"]["layer"], "4.5")
        self.assertEqual(result["techniques"][0]["techniqueID"], "T1001")
        self.assertIn("E01", result["techniques"][0]["comment"])

    def test_missing_evidence(self):
        row = {**mapping(), "evidence_ids": ["E99"]}
        with self.assertRaisesRegex(ValueError, "evidence"):
            validate([row], self.attack, self.evidence, {"candidates": []})

    def test_unknown_technique_id(self):
        row = {**mapping(), "technique_id": "T9999"}
        with self.assertRaisesRegex(ValueError, "technique"):
            validate([row], self.attack, self.evidence, {"candidates": []})
