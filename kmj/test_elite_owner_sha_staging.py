"""Unit contract tests for the draft owner-SHA-only staging approval route."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

MODULE_PATH = Path(__file__).with_name("elite-owner-sha-staging.py")
spec = importlib.util.spec_from_file_location("kmj_owner_sha_staging", MODULE_PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ApprovalContractTests(unittest.TestCase):
    NOW = 2000000000

    def candidate(self, **updates):
        doc = {
            "schema": 1, "scope": "ELITE_STAGING_ONLY", "host": "KMJ-elite",
            "source_sha": module.SOURCE, "cargo_lock_sha256": module.LOCK,
            "binary_sha256": module.BINARY, "binary_bytes": module.BINARY_BYTES,
            "ci_run_id": module.RUN_ID,
            "issued_at": self.NOW - 100, "expires_at": self.NOW + 3600,
        }
        doc.update(updates)
        return doc

    def pinned_manifest(self, doc):
        raw = (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()
        with patch.object(module, "MANIFEST", hashlib.sha256(raw).hexdigest()):
            return module.inspect_manifest(raw, self.NOW)

    def approval(self):
        candidate = self.candidate()
        return module.make_approval(candidate, self.NOW)

    def test_exact_main_manifest_fields_are_accepted(self):
        self.assertEqual(self.pinned_manifest(self.candidate())["source_sha"], module.SOURCE)

    def test_new_approval_is_root_intent_not_production(self):
        result = self.approval()
        self.assertEqual(result["scope"], "ELITE_PRIVATE_STAGING_INTENT_ONLY")
        self.assertEqual(result["method"], "EXPLICIT_LOCAL_ROOT_OPERATOR_EXACT_SHA")
        self.assertEqual(result["source_sha"], module.SOURCE)
        self.assertEqual(result["expires_at"], self.NOW + module.MAX_APPROVAL_AGE
                         if self.candidate()["expires_at"] >= self.NOW + module.MAX_APPROVAL_AGE
                         else self.candidate()["expires_at"])
        self.assertNotIn("production_ready", result)
        self.assertNotIn("production_approved", result)

    def test_approval_is_capped_by_manifest_expiry(self):
        doc = self.candidate(expires_at=self.NOW + 900)
        result = module.make_approval(doc, self.NOW)
        self.assertEqual(result["expires_at"], doc["expires_at"])

    def test_verified_approval_matches_all_pins(self):
        doc = self.candidate()
        raw = json.dumps(module.make_approval(doc, self.NOW)).encode()
        with patch.object(module, "MANIFEST", module.MANIFEST):
            approval = module.inspect_approval(raw, doc, self.NOW)
        self.assertEqual(approval["source_sha"], module.SOURCE)

    def test_reject_unrelated_source_sha(self):
        with self.assertRaises(module.Refused):
            self.pinned_manifest(self.candidate(source_sha="0" * 40))

    def test_reject_expired_manifest(self):
        with self.assertRaises(module.Refused):
            self.pinned_manifest(self.candidate(expires_at=self.NOW))

    def test_reject_future_issued_manifest(self):
        with self.assertRaises(module.Refused):
            self.pinned_manifest(self.candidate(issued_at=self.NOW + 30))

    def test_reject_manifest_over_24_hours(self):
        with self.assertRaises(module.Refused):
            self.pinned_manifest(self.candidate(expires_at=self.NOW + 86400))

    def test_reject_ci_run_or_binary_mismatch(self):
        for changes in ({"ci_run_id": 123}, {"binary_sha256": "0" * 64},
                        {"cargo_lock_sha256": "0" * 64},
                        {"binary_bytes": module.BINARY_BYTES - 1},
                        {"scope": "PRODUCTION"}):
            with self.subTest(changes=changes):
                with self.assertRaises(module.Refused):
                    self.pinned_manifest(self.candidate(**changes))

    def test_reject_boolean_ci_run(self):
        with self.assertRaises(module.Refused):
            self.pinned_manifest(self.candidate(ci_run_id=True))

    def test_reject_duplicate_keys(self):
        self.assertRaises(module.Refused, module.load_json, b'{"schema":1,"schema":1}')

    def test_reject_different_or_expired_root_approval(self):
        doc = self.candidate()
        cases = [{"source_sha": "0" * 40},
                 {"scope": "ELITE_PRODUCTION"},
                 {"method": "CI_AUTO_APPROVED"},
                 {"approved_at": self.NOW + 10},
                 {"expires_at": self.NOW},
                 {"expires_at": self.NOW + 36000},
                 {"manifest_sha256": "f" * 64}]
        for modification in cases:
            with self.subTest(modification=modification):
                approval = module.make_approval(doc, self.NOW)
                approval.update(modification)
                with self.assertRaises(module.Refused):
                    module.inspect_approval(json.dumps(approval).encode(), doc, self.NOW)

    def test_reject_extra_approval_field(self):
        doc = self.candidate()
        approval = module.make_approval(doc, self.NOW)
        approval["unreviewed_override"] = True
        with self.assertRaises(module.Refused):
            module.inspect_approval(json.dumps(approval).encode(), doc, self.NOW)

    def test_no_production_or_service_actions_in_module(self):
        source = MODULE_PATH.read_text(encoding="utf-8")
        self.assertNotIn("systemctl start", source)
        self.assertNotIn("postfix reload", source)
        self.assertNotIn("CREATE DATABASE", source)
        self.assertNotIn("pkeyutl -sign", source)
        self.assertNotIn("private_key", source)


if __name__ == "__main__":
    unittest.main()
