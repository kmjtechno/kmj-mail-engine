import importlib.util
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("admission", Path(__file__).with_name("elite-staging-admission.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


class AdmissionContract(unittest.TestCase):
    def sample(self):
        return {"schema": 1, "scope": "ELITE_STAGING_ONLY", "host": "KMJ-elite",
                "source_sha": "a"*40, "cargo_lock_sha256": "b"*64,
                "binary_sha256": hashlib.sha256(b"candidate").hexdigest(),
                "binary_bytes": 9, "ci_run_id": 123, "issued_at": 100, "expires_at": 200}

    def test_manifest_scope_identity_and_expiry(self):
        m = self.sample()
        self.assertEqual(a.manifest(json.dumps(m).encode(), "a"*40, 150), m)
        for changes in ({"scope": "PRODUCTION"}, {"host": "other"}, {"source_sha": "c"*40},
                        {"binary_bytes": True}, {"binary_sha256": "z"*64},
                        {"expires_at": 150}, {"issued_at": 151},
                        {"expires_at": 1000000}, {"ci_run_id": False}, {"extra": 1}):
            with self.subTest(changes=changes), self.assertRaises(a.Refused):
                a.manifest(json.dumps({**m, **changes}).encode(), "a"*40, 150)
        with self.assertRaises(a.Refused):
            a.manifest(json.dumps(m).encode(), "b"*40, 150)
        with self.assertRaises(a.Refused):
            a.manifest(json.dumps(m).encode()[:-1] + b', "schema":1}', "a"*40, 150)

    def test_nonroot_or_wrong_host_never_reads_key(self):
        for uid, host in ((1000, "KMJ-elite"), (0, "other")):
            with patch.object(a.os, "geteuid", return_value=uid), \
                 patch.object(a.socket, "gethostname", return_value=host), \
                 patch.object(a, "trusted_file") as read:
                with self.assertRaisesRegex(a.Refused, "ELITE_ROOT_REQUIRED"):
                    a.admit("a"*40)
                read.assert_not_called()

    def test_real_signature_tampering_and_binary_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            private, public, raw, sig = [p / name for name in ("private", "public", "manifest", "sig")]
            def run(*args):
                subprocess.run([a.OPENSSL, *map(str, args)], check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            run("genpkey", "-algorithm", "ED25519", "-out", private)
            run("pkey", "-in", private, "-pubout", "-out", public)
            raw.write_bytes(json.dumps(self.sample()).encode())
            run("pkeyutl", "-sign", "-inkey", private, "-rawin", "-in", raw, "-out", sig)
            with public.open("rb") as k, raw.open("rb") as m, sig.open("rb") as s:
                a.verify_signature(k, m, s)
            raw.write_bytes(raw.read_bytes() + b" ")
            with public.open("rb") as k, raw.open("rb") as m, sig.open("rb") as s:
                with self.assertRaisesRegex(a.Refused, "SIGNATURE"):
                    a.verify_signature(k, m, s)
            binary = p / "binary"
            binary.write_bytes(b"candidate")
            with binary.open("rb") as f:
                self.assertEqual(a.hash_stream(f, 100), (self.sample()["binary_sha256"], 9))
            with binary.open("rb") as f, self.assertRaises(a.Refused):
                a.hash_stream(f, 8)

    def test_untrusted_symlink_and_hardlink_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            regular = p / "regular"
            regular.write_bytes(b"x")
            alias = p / "alias"
            alias.symlink_to(regular)
            # Only bypass parent trust in this unit test, never in admission.
            with patch.object(a, "trusted_parents"):
                with self.assertRaises(OSError):
                    a.trusted_file(alias, 10)
                hard = p / "hard"
                hard.hardlink_to(regular)
                with self.assertRaises(a.Refused):
                    a.trusted_file(regular, 10)


if __name__ == "__main__":
    unittest.main()
