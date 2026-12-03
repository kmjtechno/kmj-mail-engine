"""Real OpenSSL PKI verification without starting a server or reading real data."""
import importlib.util
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("fixture_tls", Path(__file__).with_name("fixture-tls.py"))
tls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tls)


class FixtureTLSTests(unittest.TestCase):
    def test_real_private_ca_and_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receipt = tls.generate(root)
            self.assertEqual(set(p.name for p in root.iterdir()), {"ca.pem", "server.pem", "server.key"})
            self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in root.iterdir()))
            self.assertFalse(receipt["production_ready"])
            self.assertFalse(receipt["live_tls_handshake_verified"])
            self.assertFalse(receipt["ca_signing_key_retained"])
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(receipt["server_cert_file"], receipt["server_key_file"])
            client = ssl.create_default_context(cafile=receipt["ca_file"])
            self.assertTrue(client.check_hostname)
            self.assertEqual(client.verify_mode, ssl.CERT_REQUIRED)
            wrong = subprocess.run([tls.OPENSSL, "verify", "-CAfile", "ca.pem", "-verify_ip",
                                    "127.0.0.2", "server.pem"], cwd=root,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            self.assertNotEqual(wrong.returncode, 0)

    def test_root_rejected_before_filesystem(self):
        with patch.object(tls.os, "geteuid", return_value=0), patch.object(tls.tempfile, "mkdtemp") as mk:
            with self.assertRaisesRegex(tls.FixtureTLSFailure, "ROOT_FORBIDDEN"):
                tls.create()
            mk.assert_not_called()

    def test_host_netns_rejected_before_generation(self):
        with patch.object(tls.os, "geteuid", return_value=1000), \
                patch.object(tls, "require_isolated_network", side_effect=ValueError()), \
                patch.object(tls.tempfile, "mkdtemp") as mk:
            with self.assertRaisesRegex(tls.FixtureTLSFailure, "HOST_NETWORK_FORBIDDEN"):
                tls.create()
            mk.assert_not_called()

    def test_existing_directory_contents_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / "untouched"
            marker.write_text("synthetic")
            with self.assertRaisesRegex(tls.FixtureTLSFailure, "UNSAFE_PRIVATE_DIRECTORY"):
                tls.generate(root)
            self.assertEqual(marker.read_text(), "synthetic")

    def test_failed_generation_cleans_up_private_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "fixture"
            root.mkdir(mode=0o700)
            (root / "ca.key").write_text("synthetic")
            with patch.object(tls.os, "geteuid", return_value=1000), \
                    patch.object(tls, "require_isolated_network"), \
                    patch.object(tls.tempfile, "mkdtemp", return_value=str(root)), \
                    patch.object(tls, "generate", side_effect=tls.FixtureTLSFailure("TEST")):
                with self.assertRaises(tls.FixtureTLSFailure):
                    tls.create()
            self.assertFalse(root.exists())


if __name__ == "__main__":
    unittest.main()
