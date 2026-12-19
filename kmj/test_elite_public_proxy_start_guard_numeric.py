import importlib.util
from pathlib import Path
import time
import types
import unittest


def load(name):
    path = Path(__file__).with_name(name)
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m = load("elite-public-proxy-start-guard-numeric.py")


class ProxyStartGuardNumericTests(unittest.TestCase):
    def test_pins_numeric_fence_modules_and_v2_receipt(self):
        self.assertIn("elite-mail-public-egress-fence-numeric.py", m.PINS)
        self.assertIn("elite-mail-public-persistent-fence-numeric.py", m.PINS)
        self.assertNotIn("elite-mail-public-egress-fence.py", m.PINS)
        self.assertNotIn("elite-mail-public-persistent-fence.py", m.PINS)

        receipt = {
            "schema": "KMJ_PERSISTENT_FENCE_READBACK_V2",
            "proxy_restored": False,
            "egress_restored": False,
            "proxy_readback_sha256": "a" * 64,
            "egress_rules_sha256": "b" * 64,
            "both_exact_fences_verified": True,
            "actual_native_restart_verified": False,
            "actual_egress_qualification": False,
            "external_delivery_verified": False,
            "public_cutover": False,
            "production_ready": False,
        }
        parsed = m.validate_fence_receipt(m.canonical(receipt), "a" * 64, "b" * 64)
        self.assertEqual(parsed["schema"], "KMJ_PERSISTENT_FENCE_READBACK_V2")

        with self.assertRaises(m.Refused):
            m.validate_fence_receipt(
                m.canonical(dict(receipt, schema="KMJ_PERSISTENT_FENCE_READBACK_V1")),
                "a" * 64,
                "b" * 64,
            )

    def test_unit_for_guard_replaces_only_guard_path(self):
        svc = types.SimpleNamespace(
            GUARD=Path("/usr/local/libexec/kmj-mail-engine/elite-public-proxy-start-guard.py"),
            unit=lambda: (
                b"[Service]\n"
                b"ExecStartPre=+/usr/bin/python3 -I -B "
                b"/usr/local/libexec/kmj-mail-engine/elite-public-proxy-start-guard.py "
                b"--authorize-systemd-start\n"
            ),
        )
        rendered = m.unit_for_guard(svc).decode("ascii")
        self.assertIn("elite-public-proxy-start-guard-numeric.py --authorize-systemd-start", rendered)
        self.assertNotIn("elite-public-proxy-start-guard.py", rendered)

    def test_grant_and_delivery_evidence_validation(self):
        now = int(time.time())
        key_hash = "c" * 64
        grant = {
            "schema": "KMJ_PUBLIC_PROXY_START_GRANT_V2",
            "scope": "SINGLE_USE_PUBLIC_PROXY_START_ONLY",
            "host": "KMJ-elite",
            "source_sha": m.SOURCE,
            "issued_at": now - 5,
            "expires_at": now + 600,
            "nonce": "d" * 32,
            "candidate_pid": 551995,
            "proxy_uid": 984,
            "native_uid": 985,
            "module_git_blobs": dict(m.PINS),
            "incoming_outage_owner_authorized": True,
            "public_cutover": True,
            "hashes": {k: key_hash for k in m.HASHES},
        }
        doc = m.validate_grant(m.canonical(grant), now, key_hash)
        self.assertEqual(doc["nonce"], "d" * 32)

        with self.assertRaises(m.Refused):
            m.validate_grant(
                m.canonical(dict(grant, incoming_outage_owner_authorized=False)),
                now,
                key_hash,
            )
        with self.assertRaises(m.Refused):
            m.validate_grant(
                m.canonical(dict(grant, expires_at=now + 901)),
                now,
                key_hash,
            )

        ev = {
            "schema": "KMJ_NATIVE_DELIVERY_QUALIFICATION_V1",
            "scope": "ACTUAL_NATIVE_DELIVERY_PRECUTOVER_ONLY",
            "host": "KMJ-elite",
            "source_sha": m.SOURCE,
            "candidate_pid": 551995,
            "candidate_instance_sha256": "1" * 64,
            "candidate_invocation": "2" * 32,
            "launcher_sha256": "3" * 64,
            "dropin_sha256": "4" * 64,
            "certificate_leaf_sha256": "5" * 64,
            "egress_blocks_sha256": "6" * 64,
            "egress_rules_sha256": "7" * 64,
            "verified_at": now - 10,
            "expires_at": now + 1200,
            "checks": {k: True for k in m.DELIVERY_CHECKS},
            "public_cutover": False,
            "external_inbound_verified": False,
            "production_ready": False,
        }
        parsed = m.delivery_evidence(
            m.canonical(ev), now, 551995, "1" * 64, "5" * 64, "6" * 64, "7" * 64, "3" * 64, "4" * 64
        )
        self.assertEqual(parsed["candidate_pid"], 551995)

        rows = [("127.0.0.1", p, frozenset({551995})) for p in m.PORTS]
        m.validate_socket_scope(rows, 551995)
        with self.assertRaises(m.Refused):
            m.validate_socket_scope(rows + [("150.242.200.81", 25, frozenset({703533}))], 551995)


if __name__ == "__main__":
    unittest.main()
