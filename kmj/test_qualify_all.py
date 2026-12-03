"""Offline security contract tests; these DO NOT prove real mail delivery."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, call, Mock

spec = importlib.util.spec_from_file_location("allqual", Path(__file__).with_name("qualify-all.py"))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.imap = self.root / "imap.json"
        self.jmap = self.root / "jmap.json"
        self.u = {"smtp_port": 2525, "imap_port": 2993, "alpha_password": "alpha-test-secret-long",
                  "beta_password": "beta-test-secret-long", "ca_file": "/unused/private-test-ca"}
        self.j = {"smtp_port": 2525, "jmap_port": 28443, "alpha_password": "alpha-test-secret-long",
                  "beta_password": "beta-test-secret-long", "ca_file": "/unused/private-test-ca"}
        self.write()

    def write(self):
        self.imap.write_text(json.dumps(self.u))
        self.jmap.write_text(json.dumps(self.j))
        self.imap.chmod(0o600)
        self.jmap.chmod(0o600)

    def test_root_rejected_before_guard_or_file_io(self):
        with patch.object(q.os, "geteuid", return_value=0), \
             patch.object(q, "require_isolated_network") as net, \
             patch.object(q, "private_fixture") as reader, \
             patch.object(q.subprocess, "run") as proc:
            with self.assertRaisesRegex(q.QualificationFailure, "ROOT_FORBIDDEN"):
                q.run(self.imap, self.jmap)
            net.assert_not_called(); reader.assert_not_called(); proc.assert_not_called()

    def test_host_namespace_rejected_before_file_io(self):
        with patch.object(q.os, "geteuid", return_value=1000), \
             patch.object(q, "require_isolated_network", side_effect=ValueError("sensitive")), \
             patch.object(q, "private_fixture") as reader, \
             patch.object(q.subprocess, "run") as proc:
            with self.assertRaisesRegex(q.QualificationFailure, "HOST_NETWORK_FORBIDDEN"):
                q.run(self.imap, self.jmap)
            reader.assert_not_called(); proc.assert_not_called()

    def test_mismatched_accounts_and_ca_block_both_protocols(self):
        with patch.object(q.os, "geteuid", return_value=1000), \
             patch.object(q, "require_isolated_network"), \
             patch.object(q, "run_protocol") as proc:
            for key, val in (("beta_password", "different-long-password"), ("ca_file", "/other-ca"),
                             ("smtp_port", 2526)):
                old = self.j[key]; self.j[key] = val; self.write()
                with self.assertRaisesRegex(q.QualificationFailure, "MISMATCHED_FIXTURES"):
                    q.run(self.imap, self.jmap)
                proc.assert_not_called()
                self.j[key] = old; self.write()

    def test_rejects_private_fixture_symlink_and_permissions(self):
        alias = self.root / "link"
        alias.symlink_to(self.imap)
        with self.assertRaises(q.QualificationFailure): q.private_fixture(alias, "imap")
        self.imap.chmod(0o644)
        with self.assertRaisesRegex(q.QualificationFailure, "UNSAFE_FIXTURE"):
            q.private_fixture(self.imap, "imap")

    def test_rejects_duplicate_json_and_overlong(self):
        self.imap.write_text(json.dumps(self.u)[:-1] + ', "smtp_port": 2526}')
        with self.assertRaisesRegex(q.QualificationFailure, "DUPLICATE_JSON_KEY"):
            q.private_fixture(self.imap, "imap")
        self.imap.write_bytes(b"x" * 8193)
        with self.assertRaisesRegex(q.QualificationFailure, "OVERSIZED_FIXTURE"):
            q.private_fixture(self.imap, "imap")

    def test_success_is_scope_limited_not_production_readiness(self):
        with patch.object(q.os, "geteuid", return_value=1000), \
             patch.object(q, "require_isolated_network"), \
             patch.object(q, "run_protocol") as run_protocol:
            result=q.run(self.imap, self.jmap)
            self.assertEqual(run_protocol.call_args_list, [call("imap",self.imap), call("jmap", self.jmap)])
            self.assertEqual(result["two_account_smtp_jmap"], "PASS")
            self.assertIs(result["production_ready"], False)
            self.assertIs(result["candidate_binary_provenance_verified"], False)

    def test_only_exact_success_receipts_accepted(self):
        for kind in ("imap", "jmap"):
            data={key:"PASS" for key in q.CHECKS[kind]}
            data.update(scope="ISOLATED_SYNTHETIC_ONLY", production_ready=False)
            q.parse_success(json.dumps(data).encode(),kind)
            for change in ({"production_ready":True},{"scope":"PRODUCTION"},{next(iter(q.CHECKS[kind])):"UNKNOWN"}):
                with self.assertRaisesRegex(q.QualificationFailure, "FAIL_CLOSED_RESULT"):
                    q.parse_success(json.dumps({**data,**change}).encode(),kind)
            with self.assertRaisesRegex(q.QualificationFailure,"DUPLICATE_JSON_KEY"):
                q.parse_success(b'{"scope":"A","scope":"B"}',kind)

    def test_subprocess_failure_never_echoes_secrets(self):
        with patch.object(q.subprocess,"run",return_value=Mock(returncode=1,stdout=b"secret-pw",stderr=b"private token")), \
             patch.object(q.Path,"is_file",return_value=True), \
             patch.object(q.Path,"is_symlink",return_value=False):
            with self.assertRaisesRegex(q.QualificationFailure,"QUALIFIER_FAILED") as e:
                q.run_protocol("imap", self.imap)
            self.assertNotIn("secret",str(e.exception))


if __name__ == "__main__": unittest.main()
