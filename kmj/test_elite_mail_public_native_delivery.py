import importlib.util
from pathlib import Path
import time
import unittest


def load(name):
    path = Path(__file__).with_name(name)
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m = load("elite-mail-public-native-delivery.py")


class NativeDeliveryTests(unittest.TestCase):
    def test_dropin_and_ports_match_egress_contract(self):
        drop = m.dropin().decode("ascii")
        self.assertIn("Requires=kmj-mail-public-proxy-fence.service", drop)
        self.assertIn("After=kmj-mail-public-proxy-fence.service", drop)
        self.assertIn("LoadCredential=kmj-public-fullchain.pem:", drop)
        self.assertIn("LoadCredential=kmj-public-privkey.pem:", drop)
        self.assertIn(
            "ExecStartPre=+/usr/bin/python3 -I -B "
            "/usr/local/libexec/kmj-mail-engine/elite-mail-public-native-delivery.py "
            "--authorize-systemd-start",
            drop,
        )
        self.assertIn(
            "ExecStart=/usr/bin/python3 -I -B "
            "/usr/local/libexec/kmj-mail-engine/elite-mail-public-native-delivery.py "
            "--delivery-child",
            drop,
        )
        self.assertEqual(m.BIND, (3527, 3528, 3529, 3530, 3993, 3994, 38443))
        self.assertEqual(m.CONNECT, (25, 53, 55433, 7357))

    def test_grant_and_marker_validation(self):
        now = int(time.time())
        owner = "a" * 64
        grant = {
            "schema": "KMJ_NATIVE_DELIVERY_START_GRANT_V1",
            "scope": "NATIVE_PUBLIC_DELIVERY_EGRESS_ONLY",
            "host": "KMJ-elite",
            "source_sha": m.SOURCE,
            "owner_public_key_sha256": owner,
            "issued_at": now - 10,
            "expires_at": now + 3600,
            "bind_ports": list(m.BIND),
            "connect_ports": list(m.CONNECT),
            "hashes": {k: "b" * 64 for k in m.REQ_HASHES},
            "registry_cas_supported": False,
            "internet_egress_authorized": True,
            "public_cutover": False,
        }
        raw = m.canonical(grant)
        doc = m.validate_grant(raw, now, owner)
        self.assertTrue(doc["internet_egress_authorized"])
        self.assertFalse(doc["public_cutover"])

        for bad in (
            dict(grant, public_cutover=True),
            dict(grant, internet_egress_authorized=False),
            dict(grant, connect_ports=[25, 53, 443, 55433, 7357]),
            dict(grant, expires_at=now - 1),
        ):
            with self.assertRaises(m.Refused):
                m.validate_grant(m.canonical(bad), now, owner)

        inv = "1" * 32
        marker_raw = m.canonical(m.make_marker(b"helper", raw, doc, inv, now))
        checked = m.check_marker(marker_raw, b"helper", inv, now + 5)
        self.assertEqual(checked["invocation"], inv)
        with self.assertRaises(m.Refused):
            m.check_marker(marker_raw, b"other", inv, now + 5)
        with self.assertRaises(m.Refused):
            m.check_marker(marker_raw, b"helper", inv, now + 301)


if __name__ == "__main__":
    unittest.main()
