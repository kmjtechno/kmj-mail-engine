import copy
import importlib.util
from pathlib import Path
import unittest


def load(name):
    path = Path(__file__).with_name(name)
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m = load("elite-mail-public-stateless-egress-registry.py")


class FakeRegistry:
    def __init__(self):
        self.dns = {
            "id": "singleton",
            "@type": "System",
            "attempts": 2,
            "enableEdns": True,
            "maxConcurrentRequests": 2,
            "preserveIntermediates": True,
            "tcpOnError": True,
            "timeout": 5000,
        }
        self.routes = {
            "r_local": {
                "id": "r_local",
                "@type": "Local",
                "name": "local",
                "description": None,
            },
            "r_mx": {
                "id": "r_mx",
                "@type": "Mx",
                "name": "mx",
                "description": None,
                "ipLookupStrategy": "v4ThenV6",
                "maxMultihomed": 2,
                "maxMxHosts": 4,
            },
        }
        self.strategy = {"id": "singleton", "route": copy.deepcopy(m.STRATEGY)}

    def call(self, obj, op, args):
        if op == "get":
            if obj == "DnsResolver":
                return {"list": [copy.deepcopy(self.dns)]}
            if obj == "MtaRoute":
                return {"list": [copy.deepcopy(v) for v in self.routes.values()]}
            if obj == "MtaOutboundStrategy":
                return {"list": [copy.deepcopy(self.strategy)]}
        if op == "set":
            assert "ifInState" not in args
            upd = args["update"]
            if obj == "DnsResolver":
                patch = copy.deepcopy(upd["singleton"])
                self.dns = {"id": "singleton", **patch}
                return {"updated": {"singleton": None}}
            if obj == "MtaRoute":
                for rid, patch in upd.items():
                    self.routes[rid].update(patch)
                return {"updated": {rid: None for rid in upd}}
        raise AssertionError((obj, op, args))


class StatelessEgressRegistryTests(unittest.TestCase):
    def test_apply_and_rollback_without_state_token(self):
        reg = FakeRegistry()
        journal = []
        before = m.observe(reg.call, lambda: True)
        receipt = m.apply(
            reg.call,
            lambda: True,
            lambda row: journal.append(row) or True,
            expected_snapshot_sha256=m.digest(before),
            resolver_dnssec_dnsbl_verified=True,
            uid_egress_fence_verified=True,
            backup_restore_verified=True,
        )
        self.assertEqual(receipt["schema"], "KMJ_STATELESS_EGRESS_REGISTRY_COMPLETE_V1")
        self.assertFalse(receipt["registry_cas_supported"])
        self.assertEqual(reg.dns["@type"], "Custom")
        self.assertEqual(
            reg.dns["servers"],
            {"0": {"protocol": "tcp", "address": "127.0.0.53", "port": 53}},
        )
        self.assertEqual(reg.routes["r_mx"]["ipLookupStrategy"], "v4Only")

        rb = m.rollback(
            reg.call,
            lambda: True,
            lambda row: journal.append(row) or True,
            receipt,
            expected_record_sha256=m.digest(receipt),
            backup_restore_verified=True,
        )
        self.assertTrue(rb["registry_rollback_verified"])
        self.assertEqual(reg.dns["@type"], "System")
        self.assertEqual(reg.routes["r_mx"]["ipLookupStrategy"], "v4ThenV6")

    def test_refuses_missing_prerequisite(self):
        reg = FakeRegistry()
        before = m.observe(reg.call, lambda: True)
        with self.assertRaises(m.Refused):
            m.apply(
                reg.call,
                lambda: True,
                lambda _: True,
                expected_snapshot_sha256=m.digest(before),
                resolver_dnssec_dnsbl_verified=False,
                uid_egress_fence_verified=True,
                backup_restore_verified=True,
            )


if __name__ == "__main__":
    unittest.main()
