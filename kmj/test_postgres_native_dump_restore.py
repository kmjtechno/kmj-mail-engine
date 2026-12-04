import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("pgdump", Path(__file__).with_name("postgres-native-dump-restore.py"))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class DumpContract(unittest.TestCase):
    def test_fixed_role_and_loopback_only(self):
        self.assertEqual(r.connection(25432, "kmj_target"),
            ["--host=127.0.0.1", "--port=25432", "--username=kmj_target",
             "--dbname=kmj_target", "--no-password"])
        for port, role in [(543, "kmj_target"), (True, "kmj_source"),
                           (25432, "postgres"), (25432, "production")]:
            with self.assertRaises(r.native.SmokeError):
                r.connection(port, role)

    def test_private_dump_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "dump"
            p.write_bytes(b"PGDMPsynthetic")
            p.chmod(0o600)
            self.assertEqual(len(r.dump_receipt(p)), 64)
            p.chmod(0o644)
            with self.assertRaisesRegex(r.native.SmokeError, "PG_DUMP_PRIVATE_SIZE"):
                r.dump_receipt(p)
            p.chmod(0o600)
            q = p.with_name("link")
            q.symlink_to(p)
            with self.assertRaises(OSError):
                r.dump_receipt(q)
            q.unlink()
            os.link(p, q)
            with self.assertRaisesRegex(r.native.SmokeError, "PG_DUMP_PRIVATE_SIZE"):
                r.dump_receipt(p)
            q.unlink()
            p.write_bytes(b"wrongmagic")
            with self.assertRaisesRegex(r.native.SmokeError, "PG_DUMP_MAGIC"):
                r.dump_receipt(p)

    def test_secrets_only_in_subprocess_environment(self):
        env = r.credentials(Path("/tmp/kmj-fixture"), "A"*43)
        self.assertEqual(env["PGPASSWORD"], "A"*43)
        self.assertNotIn("PGSERVICE", env)
        self.assertNotIn("PGHOST", env)
        self.assertNotIn("A"*43, " ".join(r.connection(25432, "kmj_source")))
