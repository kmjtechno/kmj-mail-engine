import hashlib
import importlib.util
from pathlib import Path
import time
import unittest


def load_mod():
    path = Path(__file__).with_name("elite-mail-public-persistent-fence-numeric.py")
    spec = importlib.util.spec_from_file_location("pfn", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git_blob_sha1(path: Path) -> str:
    raw = path.read_bytes()
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


class PersistentFenceNumericTest(unittest.TestCase):
    def test_pins_match_numeric_egress_blob(self):
        mod = load_mod()
        egress_path = Path(__file__).with_name("elite-mail-public-egress-fence-numeric.py")
        self.assertIn("elite-mail-public-egress-fence-numeric.py", mod.PINS)
        self.assertNotIn("elite-mail-public-egress-fence.py", mod.PINS)
        self.assertEqual(
            mod.PINS["elite-mail-public-egress-fence-numeric.py"],
            git_blob_sha1(egress_path),
        )

    def test_unit_points_to_numeric_successor(self):
        mod = load_mod()
        rendered = mod.unit().decode("ascii")
        self.assertIn(
            "ExecStart=/usr/bin/python3 -I -B "
            "/usr/local/libexec/kmj-mail-engine/elite-mail-public-persistent-fence-numeric.py "
            "--activate-signed-fences",
            rendered,
        )

    def test_policy_requires_v2_schema_and_rejects_v1(self):
        mod = load_mod()
        now = int(time.time())
        key_hash = "a" * 64
        doc = {
            "schema": "KMJ_PUBLIC_PERSISTENT_FENCE_POLICY_V2",
            "scope": "OWNER_SIGNED_EXACT_MAIL_FENCES_ONLY",
            "host": "KMJ-elite",
            "source_sha": mod.SOURCE,
            "issued_at": now - 60,
            "expires_at": now + 3600,
            "proxy_uid": 986,
            "native_uid": 985,
            "hashes": {k: key_hash for k in mod.HASHES},
            "module_git_blobs": dict(mod.PINS),
            "restore_missing_tables_authorized": True,
            "public_cutover": False,
        }
        parsed = mod.policy(mod.canonical(doc), now, key_hash)
        self.assertEqual(parsed["schema"], "KMJ_PUBLIC_PERSISTENT_FENCE_POLICY_V2")

        doc_v1 = dict(doc, schema="KMJ_PUBLIC_PERSISTENT_FENCE_POLICY_V1")
        with self.assertRaises(mod.Refused):
            mod.policy(mod.canonical(doc_v1), now, key_hash)

    def test_reconcile_verifies_existing_egress_and_restores_proxy_only(self):
        mod = load_mod()
        events = []

        class FakeProxy:
            def __init__(self):
                self.present = False

            def identity(self):
                return 986

            def rules(self, uid):
                return b"proxy-rules"

            def table_present(self):
                return self.present

            def unused(self):
                return True

            def verify_dedicated_idle(self, uid):
                events.append("proxy_idle")

            def install(self, guard, journal):
                assert guard() is True
                self.present = True
                events.append("proxy_install")

            def observe(self, uid):
                return b"proxy-observed"

        class FakeEgress:
            def identity(self):
                return 985

            def read_blocks(self):
                return ("127.0.0.0/8",)

            def canonical(self, items):
                return mod.canonical(items)

            def rules(self, uid, blocks):
                return b"egress-rules"

            def table_present(self):
                return True

            def stopped(self, uid):
                return True

            def verify_existing(self, guard, expected_blocks_sha256, expected_rules_sha256):
                assert guard() is True
                events.append("egress_verify")

            def install(self, *args, **kwargs):
                raise AssertionError("existing egress must not be reinstalled")

        proxy = FakeProxy()
        egress = FakeEgress()
        doc = {
            "proxy_uid": 986,
            "native_uid": 985,
            "hashes": {
                "proxy_rules_sha256": mod.sha(b"proxy-rules"),
                "egress_rules_sha256": mod.sha(b"egress-rules"),
                "egress_blocks_sha256": mod.sha(mod.canonical(["127.0.0.0/8"])),
            },
        }
        receipt = mod.reconcile(proxy, egress, doc, lambda: True, lambda _: True)
        self.assertEqual(receipt["schema"], "KMJ_PERSISTENT_FENCE_READBACK_V2")
        self.assertTrue(receipt["proxy_restored"])
        self.assertFalse(receipt["egress_restored"])
        self.assertFalse(receipt["public_cutover"])
        self.assertEqual(events, ["egress_verify", "proxy_idle", "proxy_install", "egress_verify"])


if __name__ == "__main__":
    unittest.main()
