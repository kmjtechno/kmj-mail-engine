"""Review-only account plan safety tests: no Stalwart server or live sockets."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "fixtureplan", Path(__file__).with_name("fixture-plan.py"))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)


class FixturePlanTests(unittest.TestCase):
    def test_root_rejected_without_io_or_network(self):
        with patch.object(q.os, "geteuid", return_value=0), \
                patch.object(q, "require_isolated_network") as guard, \
                patch.object(q.tempfile, "mkdtemp") as create:
            with self.assertRaisesRegex(q.FixtureError, "ROOT_FORBIDDEN"):
                q.create()
            guard.assert_not_called()
            create.assert_not_called()

    def test_host_namespace_rejected_before_files(self):
        with patch.object(q.os, "geteuid", return_value=1000), \
                patch.object(q, "require_isolated_network",
                             side_effect=ValueError("host namespace")), \
                patch.object(q.tempfile, "mkdtemp") as create:
            with self.assertRaisesRegex(q.FixtureError, "HOST_NETWORK_FORBIDDEN"):
                q.create()
            create.assert_not_called()

    def test_two_synthetic_accounts_private_no_server_activation(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(q.os, "geteuid", return_value=1000), \
                patch.object(q, "require_isolated_network") as guard:
            result = q.create(root_parent=tmp)
            guard.assert_called_once_with()
            f = Path(result["private_plan_path"])
            self.assertTrue(f.is_file())
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(f.parent.stat().st_mode), 0o700)
            rows = [json.loads(line) for line in f.read_text().splitlines()]
            self.assertEqual([x["object"] for x in rows],
                             ["Domain", "Account", "SystemSettings"])
            accounts = rows[1]["value"]
            self.assertEqual(set(accounts), {"alpha", "beta"})
            self.assertEqual({x["domainId"] for x in accounts.values()}, {"#d-kmj"})
            passwords = [x["credentials"]["0"]["secret"]
                         for x in accounts.values()]
            self.assertNotEqual(passwords[0], passwords[1])
            for password in passwords:
                self.assertGreaterEqual(len(password), 32)
                self.assertNotIn(password, json.dumps(result))
            self.assertEqual(rows[0]["value"]["d-kmj"]["name"],
                             "kmj-qualification.test")
            self.assertEqual(rows[0]["value"]["d-kmj"]["dnsManagement"],
                             {"@type": "Manual"})
            for flag in ("listeners_configured", "cli_apply_performed",
                         "mailbox_delivery_verified", "production_ready"):
                self.assertIs(result[flag], False)

    def test_bad_or_repeated_secrets_fail_closed(self):
        with self.assertRaisesRegex(q.FixtureError, "INVALID_SYNTHETIC_SECRETS"):
            q.plan("short", "b" * 32)
        with self.assertRaisesRegex(q.FixtureError, "DUPLICATE_SYNTHETIC_SECRETS"):
            q.plan("x" * 40, "x" * 40)

    def test_plan_no_delete_no_reconcile_no_real_domain(self):
        rows = q.plan("a" * 40, "b" * 40)
        self.assertEqual([r["@type"] for r in rows],
                         ["upsert", "upsert", "update"])
        self.assertEqual(rows[1]["matchOn"], ["name", "domainId"])
        encoded = json.dumps(rows)
        for forbidden in ("kmjtechno.com", "http://", "https://",
                          "STALWART_RECOVERY_ADMIN", "delete", "destroy"):
            self.assertNotIn(forbidden, encoded)


if __name__ == "__main__":
    unittest.main()
