"""Pure signed-recovery DNS/MX registry transaction regressions."""
import copy
import importlib.util
from pathlib import Path
import unittest
spec=importlib.util.spec_from_file_location("egress",Path(__file__).with_name(
    "elite-mail-public-egress-registry.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Registry:
    def __init__(self):
        self.state=1;self.calls=[];self.mutations=0;self.fail_at=None
        self.rows={
            "DnsResolver":{"singleton":{"id":"singleton","@type":"System",
               "attempts":2,"maxConcurrentRequests":2,"timeout":5000,
               "enableEdns":True,"preserveIntermediates":True,"tcpOnError":True}},
            "MtaRoute":{"local1":{"id":"local1","@type":"Local","name":"local","description":None},
              "mx1":{"id":"mx1","@type":"Mx","name":"mx","description":None,
                     "ipLookupStrategy":"v4ThenV6","maxMultihomed":2,"maxMxHosts":5}},
            "MtaOutboundStrategy":{"singleton":{"id":"singleton","route":copy.deepcopy(m.STRATEGY)}}}
    def call(self,obj,op,args):
        self.calls.append((obj,op,copy.deepcopy(args)));token="s"+str(self.state)
        if op=="get":
            ids=args["ids"] if args["ids"] is not None else list(self.rows[obj])
            return {"state":token,"list":[{k:copy.deepcopy(v) for k,v in self.rows[obj][rid].items()
                if k in args["properties"]} for rid in ids]}
        if op!="set" or args["ifInState"]!=token:raise AssertionError("unexpected CAS")
        self.mutations+=1
        for rid,patch in args["update"].items():
            if obj=="DnsResolver" and patch["@type"]=="System":
                self.rows[obj][rid].pop("servers",None)
            self.rows[obj][rid].update(copy.deepcopy(patch))
        self.state+=1
        if self.fail_at==self.mutations:raise OSError("ambiguous write")
        return {"oldState":token,"newState":"s"+str(self.state),
                "updated":{rid:None for rid in args["update"]}}
def journal(log):
    def write(d):log.append(copy.deepcopy(d));return True
    return write
def apply(reg,logs,**kwargs):
    opts={"expected_snapshot_sha256":m.digest(m.observe(reg.call,lambda:True)),
          "resolver_dnssec_dnsbl_verified":True,"uid_egress_fence_verified":True,
          "backup_restore_verified":True}|kwargs
    return m.apply(reg.call,lambda:True,journal(logs),**opts)
class EgressRegistryTests(unittest.TestCase):
    def test_pin_exact_keyed_list_ms_duration_and_direct_ipv4_only(self):
        r=Registry();logs=[];before=copy.deepcopy(r.rows)
        receipt=apply(r,logs)
        self.assertEqual(r.mutations,2)
        self.assertEqual(r.rows["DnsResolver"]["singleton"]["servers"],
                         {"0":{"protocol":"tcp","address":"127.0.0.53","port":53}})
        self.assertEqual(r.rows["DnsResolver"]["singleton"]["timeout"],5000)
        self.assertEqual(r.rows["MtaRoute"]["mx1"]["ipLookupStrategy"],"v4Only")
        self.assertEqual(r.rows["MtaOutboundStrategy"],before["MtaOutboundStrategy"])
        self.assertEqual(r.rows["MtaRoute"]["local1"],before["MtaRoute"]["local1"])
        self.assertEqual([x["schema"] for x in logs],[
            "KMJ_EGRESS_REGISTRY_INTENT_V1","KMJ_EGRESS_REGISTRY_READBACK_V1",
            "KMJ_EGRESS_REGISTRY_INTENT_V1","KMJ_EGRESS_REGISTRY_READBACK_V1",
            "KMJ_EGRESS_REGISTRY_COMPLETE_V1"])
        self.assertFalse(receipt["public_cutover"])
        result=m.rollback(r.call,lambda:True,journal(logs),receipt,
            expected_record_sha256=m.digest(receipt),backup_restore_verified=True)
        self.assertEqual(r.rows,before)
        self.assertEqual(r.mutations,4)
        self.assertTrue(result["registry_rollback_verified"])
        self.assertFalse(result["production_ready"])
    def test_guard_prerequisites_and_exact_signed_baseline(self):
        for opts in ({"resolver_dnssec_dnsbl_verified":False},{"uid_egress_fence_verified":False},
                     {"backup_restore_verified":False},{"expected_snapshot_sha256":"0"*64}):
            r=Registry()
            with self.assertRaises(m.Refused):apply(r,[],**opts)
            self.assertEqual(r.mutations,0)
        r=Registry()
        with self.assertRaises(m.Refused):m.observe(r.call,lambda:False)
        self.assertEqual(r.calls,[])
    def test_refuse_relay_unknown_route_dnssec_downgrade_and_wrong_dns_shape(self):
        for mutate in (
            lambda r:r.rows["MtaRoute"].update(relay1={"id":"relay1","@type":"Relay","name":"relay"}),
            lambda r:r.rows["MtaRoute"]["mx1"].update(ipLookupStrategy="v6Only"),
            lambda r:r.rows["MtaOutboundStrategy"]["singleton"]["route"].update(else_="'relay'"),
            lambda r:r.rows["DnsResolver"]["singleton"].update(enableEdns=False),
            lambda r:r.rows["DnsResolver"]["singleton"].update(timeout="5s"),
            lambda r:r.rows["DnsResolver"]["singleton"].update(attempts=True),
            lambda r:r.rows["DnsResolver"]["singleton"].update(servers=[{"protocol":"tcp","address":"127.0.0.53","port":53}]),
            lambda r:r.rows["DnsResolver"]["singleton"].update(**{"@type":"Custom","servers":{"0":{"protocol":"udp","address":"127.0.0.53","port":53}}})):
            r=Registry();mutate(r)
            with self.assertRaises(m.Refused):apply(r,[])
            self.assertEqual(r.mutations,0)
    def test_uncertain_write_not_replayed_or_blindly_rolled_back(self):
        for failure in (1,2):
            r=Registry();logs=[];r.fail_at=failure
            with self.assertRaisesRegex(m.Refused,"TRANSPORT_UNCERTAIN"):apply(r,logs)
            self.assertEqual(r.mutations,failure)
            self.assertEqual(logs[-1]["schema"],"KMJ_EGRESS_REGISTRY_INTENT_V1")
            self.assertFalse(any(x["schema"]=="KMJ_EGRESS_REGISTRY_COMPLETE_V1" for x in logs))
    def test_rollback_requires_exact_receipt_and_current_readback(self):
        r=Registry();logs=[];receipt=apply(r,logs)
        with self.assertRaisesRegex(m.Refused,"ROLLBACK_RECORD"):
            m.rollback(r.call,lambda:True,journal(logs),receipt,
                       expected_record_sha256="0"*64,backup_restore_verified=True)
        r.rows["MtaRoute"]["mx1"]["maxMxHosts"]=6
        with self.assertRaisesRegex(m.Refused,"ROLLBACK_DRIFT"):
            m.rollback(r.call,lambda:True,journal(logs),receipt,
                       expected_record_sha256=m.digest(receipt),backup_restore_verified=True)
        self.assertEqual(r.mutations,2)
    def test_plan_does_not_claim_network_or_delivery(self):
        p=m.plan()
        self.assertEqual(p["required_tcp_connect_ports"],[25,53,55433,7357])
        self.assertEqual(len(p["required_tcp_bind_ports"]),7)
        self.assertTrue(p["resolver_dnssec_dnsbl_capability_and_actual_dane_required"])
        self.assertTrue(p["mta_sts_https_policy_requires_separate_safe_qualification"])
        self.assertFalse(p["production_ready"])
        self.assertFalse(p["external_delivery_verified"])
if __name__=="__main__":unittest.main()
