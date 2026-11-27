"""Regression tests for Phase 02 evidence, detection and contribution packaging."""
import csv
from copy import deepcopy
from datetime import date
import unittest

from tools.common import ROOT, read, validate_url
from tools.phase02 import ARTIFACTS, DECISION, PACK, check_detection_references
from tools.phase02_detection import RULES, load_rule, matches, validate_rules
from tools.phase02_inputs import GUIDANCE, ORIGIN, REPO, SOURCES, inputs, verify_baseline, verify_bundle
from tools.phase02_inputs import private_settings
from tools.phase02_review import evidence_index, mapping_review, validate_family
from tools.run_pipeline import inspect_file


class Phase02Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.release, cls.objects = inputs(ROOT)
        cls.review = read(ROOT / "config/phase02_review.json")
        cls.prior = read(ROOT / "evidence/evidence_registry.json")
        cls.sources = read(ROOT / SOURCES)
        cls.pins = read(ROOT / "config/phase02_source_fingerprints.json")
        cls.evidence = evidence_index(cls.prior, cls.review["evidence"], cls.sources, cls.pins)
        cls.mappings = read(ROOT / "mitre/technique_mapping.json")
        cls.software = read(ROOT / "mitre/validated_technique_mapping.json")

    def test_phase01_baseline_and_prior_evidence_preserved(self):
        result = verify_baseline(ROOT)
        self.assertEqual((result["evidence"], result["mappings"]), (16, 10))
        self.assertEqual(result["discrepancies"], [])
        self.assertEqual([self.evidence[row["id"]] for row in self.prior], self.prior)

    def test_source_fingerprints_and_independence(self):
        self.assertEqual(self.evidence["E17"]["classification"], "INDEPENDENT_STATIC")
        self.assertEqual(self.evidence["E18"]["classification"], "INDEPENDENT_RUNTIME")
        self.assertEqual(self.evidence["E19"]["classification"], "CONDITIONED_RUNTIME")
        self.assertEqual(self.evidence["E26"]["classification"], "DEPENDENT_REPORTING")
        self.assertEqual(self.evidence["E21"]["classification"], "SUPPLEMENTAL_STATIC")
        pins = {**self.pins, "S04": "1" * 64}
        with self.assertRaisesRegex(ValueError, "Article text changed"):
            evidence_index(self.prior, self.review["evidence"], self.sources, pins)

    def test_conditioned_runtime_cannot_be_misattributed_to_delivery(self):
        row = {**self.evidence["E19"], "subject": "QUICSILVER delivery"}
        with self.assertRaisesRegex(ValueError, "limited to the implant"):
            evidence_index(self.prior, [row], self.sources, self.pins)

    def test_wrong_independent_source_rejected(self):
        row = {**self.evidence["E18"], "source_id": "S01"}
        with self.assertRaisesRegex(ValueError, "misclassified"):
            evidence_index(self.prior, [row], self.sources, self.pins)

    def test_family_confidence_requires_consistent_basis(self):
        entry = self.review["family"]
        validate_family(entry, self.evidence)
        with self.assertRaisesRegex(ValueError, "conflicts"):
            validate_family({**entry, "classification": "CONFIRMED"}, self.evidence)

    def test_contradictory_source_records_stay_visible(self):
        self.assertEqual({key for key, row in self.evidence.items()
                          if row.get("classification") == "DOCUMENTED_DISCREPANCY"},
                         {"E22", "E24"})
        self.assertEqual(date(2026, 7, 3).weekday(), 4)

    def test_all_ten_mappings_reviewed_and_scope_enforced(self):
        rows = mapping_review(self.mappings, self.review["mapping"], self.objects, self.evidence)
        self.assertEqual(len(rows), 10)
        self.assertEqual(sum(row["software_eligible"] for row in rows), 7)
        self.assertTrue(all(row["tactic"] in row["all_tactics"] for row in rows))
        self.assertTrue(all(not row["existing_procedures_with_same_sources"] for row in rows))
        curated = deepcopy(self.review["mapping"])
        curated[0].update(outcome="ACCEPTED_FOR_DRAFT", software_eligible=True, procedure="Fixture")
        with self.assertRaisesRegex(ValueError, "Invalid tactic, scope or evidence"):
            mapping_review(self.mappings, curated, self.objects, self.evidence)

    def test_missing_mapping_support_rejected(self):
        curated = deepcopy(self.review["mapping"])
        curated[3]["evidence_ids"] = ["E99"]
        with self.assertRaisesRegex(ValueError, "Invalid tactic, scope or evidence"):
            mapping_review(self.mappings, curated, self.objects, self.evidence)

    def test_unresolved_discrepancy_cannot_be_sole_direct_support(self):
        constrained = {**self.evidence, "E06": {**self.evidence["E06"], "subject": "Other"},
                       "E20": {**self.evidence["E20"], "subject": "Other"}}
        with self.assertRaisesRegex(ValueError, "No direct supporting evidence for M04"):
            mapping_review(self.mappings, self.review["mapping"], self.objects, constrained)

    def test_refreshed_dataset_checksum_and_version_history(self):
        self.assertEqual(self.release["version"], self.sources["P04"]["current_version"])
        self.assertEqual(len(self.release["sha256"]), 64)
        with self.assertRaisesRegex(ValueError, "checksum"):
            verify_bundle(b"synthetic tampering", self.release)

    def test_current_detection_strategies_and_rule_metadata(self):
        check_detection_references(self.objects)
        self.assertEqual(validate_rules(ROOT, self.software), 2)

    def test_synthetic_startup_file_rule(self):
        name = next(name for name, metadata in RULES.items() if metadata[0] == "file_event")
        rule = load_rule(ROOT / name)
        startup = r"C:\Users\Fixture\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
        event = {"TargetFilename": startup + r"\SYSTEMIN.LNK"}
        self.assertTrue(matches(rule, "file_event", event))
        self.assertFalse(matches(rule, "process_creation", event))
        self.assertFalse(matches(rule, "file_event", {"TargetFilename": startup + r"\Benign.lnk"}))
        self.assertFalse(matches(rule, "file_event", {"TargetFilename": r"C:\Temp\SystemIn.lnk"}))

    def test_synthetic_powershell_rule(self):
        name = next(name for name, metadata in RULES.items() if metadata[0] == "process_creation")
        rule = load_rule(ROOT / name)
        event = {
            "ParentImage": r"C:\Synthetic\Windowsupdate.exe",
            "Image": r"C:\Synthetic\PowerShell.exe",
            "CommandLine": r"C:\Synthetic\create_lnk_fixture.ps1",
        }
        self.assertTrue(matches(rule, "process_creation", event))
        self.assertFalse(matches(rule, "process_creation", {**event, "ParentImage": r"C:\Synthetic\Runner.exe"}))
        self.assertFalse(matches(rule, "process_creation", {**event, "CommandLine": None}))

    def test_submission_complete_and_without_invented_identity(self):
        self.assertTrue(all((ROOT / path).stat().st_size > 0 for path in ARTIFACTS))
        entry = read(ROOT / PACK[2])
        self.assertEqual(entry["platforms"], ["Windows"])
        self.assertEqual(entry["confirmed_aliases"], [])
        self.assertEqual(entry["family_identity"], "UNRESOLVED")
        self.assertEqual(entry["human_review_status"], "PENDING")
        self.assertEqual(entry["readiness"], DECISION)
        self.assertNotRegex(entry["description"], r"S\d{4}|Mustang Panda|APT\d+")
        self.assertNotIn("software_id", entry)
        self.assertIn("Unsent", (ROOT / PACK[0]).read_text(encoding="utf-8"))
        with (ROOT / PACK[3]).open(encoding="utf-8", newline="") as stream:
            matrix = list(csv.DictReader(stream))
        self.assertEqual({(row["mapping"], row["evidence"]) for row in matrix},
                         {(row["id"], key) for row in self.software for key in row["evidence_ids"]})

    def test_layer_exports_only_eligible_software_procedures(self):
        layer = read(ROOT / "mitre/validated_navigator_layer.json")
        self.assertEqual({row["techniqueID"] for row in layer["techniques"]},
                         {row["technique_id"] for row in self.software})
        self.assertEqual(layer["domain"], "enterprise-attack")

    def test_private_configuration_guard(self):
        detail = {"nameWithOwner": REPO, "visibility": "PRIVATE", "isPrivate": True,
                  "defaultBranchRef": {"name": "main"}}
        self.assertTrue(private_settings(ORIGIN, detail))
        self.assertFalse(private_settings(ORIGIN, {**detail, "visibility": "PUBLIC"}))
        self.assertFalse(private_settings(ORIGIN + "-other", detail))

    def test_network_policy_and_secret_exclusion(self):
        for url in GUIDANCE.values():
            validate_url(url, set(GUIDANCE.values()))
        with self.assertRaises(ValueError):
            validate_url("https://example.invalid/stub", set(GUIDANCE.values()))
        with self.assertRaises(ValueError):
            inspect_file("phase02.json", ("github_pat_" + "z" * 40).encode())
        with self.assertRaises(ValueError):
            inspect_file("live-sample.exe", b"fixture")
