import hashlib
import importlib.util
from pathlib import Path
import time
import unittest

DIR = Path(__file__).resolve().parent

def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), DIR / name)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

start = load("elite-mail-public-stateless-prebind-start.py")
apply_mod = load("elite-mail-public-stateless-prebind-apply.py")

class Tests(unittest.TestCase):
    def test_start_dropin_and_grant_validation(self):
        drop = start.dropin().decode("ascii")
        self.assertIn("Requires=kmj-mail-public-proxy-fence.service", drop)
        self.assertIn("LoadCredential=kmj-public-fullchain.pem:", drop)
        self.assertIn("LoadCredential=kmj-public-privkey.pem:", drop)
        self.assertIn("--authorize-systemd-start", drop)
        self.assertIn("--prebind-child", drop)
        for port in (":25", ":465", ":587", ":993"):
            self.assertNotIn(port, drop)

        now = int(time.time())
        h = {k: "a" * 64 for k in (
            "helper_sha256", "dropin_sha256", "config_sha256",
            "cert_sha256", "key_sha256", "leaf_sha256",
            "historical_milter_grant_sha256", "historical_milter_receipt_sha256",
            "registry_witness_sha256", "backup_witness_sha256",
        )}
        owner = "b" * 64
        grant = {
            "schema": "KMJ_STATELESS_PREBIND_START_GRANT_V1",
            "scope": "NATIVE_LOOPBACK_PREBIND_ONLY",
            "host": "KMJ-elite",
            "source_sha": start.SOURCE,
            "owner_public_key_sha256": owner,
            "issued_at": now - 5,
            "expires_at": now + 3600,
            "hashes": h,
            "registry_cas_supported": False,
            "internet_egress_authorized": False,
            "public_cutover": False,
        }
        raw = start.canonical(grant)
        doc = start.validate_grant(raw, now, owner)
        self.assertEqual(doc["owner_public_key_sha256"], owner)

        bad = dict(grant, public_cutover=True)
        with self.assertRaises(start.Refused):
            start.validate_grant(start.canonical(bad), now, owner)

    def test_apply_grant_roundtrip_and_drift_rejection(self):
        now = int(time.time())
        hx = "c" * 64
        exp = apply_mod.build_apply_grant(
            "kmj-mail-public-prebind.ABCD1234",
            hx, hx, hx, hx, hx, hx, hx, hx, hx, hx, hx, hx, hx, hx, now,
        )
        raw = apply_mod.canonical(exp)
        doc = apply_mod.validate_apply_grant(raw, exp, now)
        self.assertFalse(doc["public_cutover"])
        self.assertFalse(doc["registry_cas_supported"])
        tampered = dict(exp, attempt="kmj-mail-public-prebind.OTHER999")
        with self.assertRaises(apply_mod.Refused):
            apply_mod.validate_apply_grant(apply_mod.canonical(tampered), exp, now)

if __name__ == "__main__":
    unittest.main()
