import copy
import importlib.util
import pathlib
import unittest

P = pathlib.Path(__file__).with_name("elite-mail-public-stateless-listener-recovery.py")
s = importlib.util.spec_from_file_location("stateless_listener", P)
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)

class Peer:
    def __init__(self):
        self.rows = {"p" + str(i): {"id": "p" + str(i), **spec,
                    "overrideProxyTrustedNetworks": None}
                    for i, spec in enumerate(m.private_specs().values())}
        self.initial = copy.deepcopy(self.rows)
        self.writes = []
        self.log = []
        self.failure = None
        self.lease = True

    def guard(self):
        return self.lease

    def journal(self, row):
        self.log.append(copy.deepcopy(row))
        return True

    def call(self, obj, op, args):
        assert obj == "NetworkListener" and "ifInState" not in args
        if op == "get":
            reply = {"list": list(copy.deepcopy(self.rows).values()), "notFound": []}
            if self.failure == "state":
                reply["state"] = "invented"
            return reply
        assert self.log[-1]["schema"].endswith("INTENT_V1")
        self.writes.append(copy.deepcopy(args))
        if "create" in args:
            name, spec = next(iter(args["create"].items()))
            rid = "new" + str(len(self.writes))
            self.rows[rid] = {"id": rid, **copy.deepcopy(spec)}
            if self.failure == "uncertain":
                raise OSError("committed before lost response")
            return {"created": {name: {"id": rid}}}
        rid = args["destroy"][0]
        del self.rows[rid]
        return {"destroyed": [rid]}

    def apply(self):
        return m.apply(self.call, self.guard, self.journal,
                       expected_baseline_sha256=m.digest(self.initial))

    def rollback(self, receipt):
        return m.rollback(self.call, self.guard, self.journal, receipt,
                          expected_record_sha256=m.digest(receipt))

class StatelessListenerTests(unittest.TestCase):
    def test_exact_apply_and_rollback_without_fake_state(self):
        p = Peer()
        receipt = p.apply()
        self.assertEqual(len(p.writes), 4)
        self.assertEqual(len(p.rows), 7)
        self.assertFalse(receipt["registry_cas_supported"])
        self.assertFalse(receipt["production_ready"])
        self.assertEqual(sum(r["schema"].endswith("OWNED_V1") for r in p.log), 4)
        result = p.rollback(receipt)
        self.assertTrue(result["registry_readback_restored"])
        self.assertFalse(result["native_restart_verified"])
        self.assertEqual(p.rows, p.initial)
        self.assertEqual(len(p.writes), 8)

    def test_uncertain_create_no_replay_or_inferred_ownership(self):
        p = Peer()
        p.failure = "uncertain"
        with self.assertRaisesRegex(m.Refused, "WRITE_UNCERTAIN"):
            p.apply()
        self.assertEqual(len(p.writes), 1)
        self.assertEqual(len(p.rows), 4)
        self.assertEqual(len(p.log), 1)
        self.assertTrue(p.log[0]["schema"].endswith("INTENT_V1"))
        p.failure = None
        with self.assertRaises(m.Refused):
            p.apply()
        self.assertEqual(len(p.writes), 1)

    def test_lease_and_durable_intent_required_before_write(self):
        p = Peer()
        p.lease = False
        with self.assertRaises(m.Refused):
            p.apply()
        p.lease = True
        p.journal = lambda row: False
        with self.assertRaises(m.Refused):
            p.apply()
        self.assertEqual(p.writes, [])

    def test_state_or_private_listener_drift_refused(self):
        p = Peer()
        p.failure = "state"
        with self.assertRaises(m.Refused):
            p.apply()
        p.failure = None
        p.rows["p0"]["overrideProxyTrustedNetworks"] = {"127.0.0.1": True}
        with self.assertRaises(m.Refused):
            p.apply()
        self.assertEqual(p.writes, [])

    def test_rollback_refuses_tampered_record_and_live_drift(self):
        p = Peer()
        receipt = p.apply()
        altered = copy.deepcopy(receipt)
        altered["owned"][next(iter(altered["owned"]))] = "p0"
        with self.assertRaises(m.Refused):
            p.rollback(altered)
        p.rows["p0"]["maxConnections"] = 31
        with self.assertRaises(m.Refused):
            p.rollback(receipt)
        self.assertEqual(len(p.writes), 4)

if __name__ == "__main__":
    unittest.main()
