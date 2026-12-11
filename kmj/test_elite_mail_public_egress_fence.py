"""Offline destination fence and owned-rollback regressions, no host mutation."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
ROOT=Path(__file__).parent
spec=importlib.util.spec_from_file_location("egress_fence",ROOT/"elite-mail-public-egress-fence.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
UID=987
ROUTES=b'[{"dst":"default","gateway":"150.242.200.1"},{"dst":"150.242.200.0/24"},{"dst":"192.168.10.0/24"},{"dst":"127.0.0.1"}]'
BLOCKS=m.route_blocks(ROUTES)
def wire(d):return json.dumps(d).encode()
def fixture(uid=UID,blocks=BLOCKS):
    owner=m.meta("skuid",uid)
    expr=[
        [m.ip("saddr","127.0.0.1"),m.ip("daddr","127.0.0.1"),
         m.tcp("sport",{"set":list(m.BIND)}),m.match({"ct":{"key":"direction"}},"reply"),
         m.match({"ct":{"key":"state"}},"established","in"),{"accept":None}],
        [m.ip("daddr","127.0.0.1"),m.tcp("dport",{"set":list(m.LOCAL)}),{"accept":None}],
        [m.ip("daddr",m.RESOLVER),m.tcp("dport",53),{"accept":None}],
        [m.meta("nfproto","ipv4"),m.match({"fib":{"flags":["daddr"],"result":"type"}},
         "unicast","!="),{"drop":None}],
        [m.ip("daddr",{"set":list(blocks)}),{"drop":None}],
        [m.meta("nfproto","ipv4"),m.tcp("dport",25),{"accept":None}],
        [{"drop":None}]]
    rows=[{"metainfo":{"json_schema_version":1}},
        {"table":{"family":"inet","name":m.TABLE,"handle":1}},
        {"chain":{"family":"inet","table":m.TABLE,"name":m.CHAIN,"type":"filter",
                  "hook":"output","prio":m.PRIORITY,"policy":"accept","handle":2}}]
    for i,e in enumerate(expr):
        rows.append({"rule":{"family":"inet","table":m.TABLE,"chain":m.CHAIN,
                             "handle":i+3,"expr":[copy.deepcopy(owner),*e]}})
    return {"nftables":rows}
class EgressFenceTests(unittest.TestCase):
    def test_exact_special_and_host_route_exclusions(self):
        import ipaddress
        for address in ("127.0.0.53","169.254.169.254","10.10.1.1","100.64.1.1",
                         "224.1.1.1","192.0.2.1","198.51.100.17","150.242.200.1",
                         m.PUBLIC_IP,"150.242.200.250"):
            self.assertTrue(any(ipaddress.IPv4Address(address) in ipaddress.IPv4Network(b)
                                for b in BLOCKS),address)
        self.assertFalse(any(ipaddress.IPv4Address("8.8.8.8") in ipaddress.IPv4Network(b)
                             for b in BLOCKS))
        for raw in (b"[]",b'[{"dst":"10.0.0.0/8"}]',b'[{"dst":"default"},{"dst":"::/0"}]',
                    b'[{"dst":"default"},{"dst":"10.0.0.1/8"}]',
                    b'[{"dst":"default","dst":"10.0.0.0/8"}]'):
            with self.assertRaises(m.Refused):m.route_blocks(raw)
    def test_exact_rule_order_denies_other_protocols_and_preserves_other_uid(self):
        raw=m.rules(UID,BLOCKS).decode()
        self.assertEqual(raw.count("meta skuid 987 "),7)
        self.assertIn("ip daddr 127.0.0.53 tcp dport 53 accept",raw)
        self.assertIn("tcp dport { 55433, 7357 } accept",raw)
        self.assertIn("ct direction reply ct state established accept",raw)
        self.assertIn("meta nfproto ipv4 fib daddr type != unicast drop",raw)
        self.assertTrue(raw.endswith("meta skuid 987 drop\n"))
        self.assertNotIn("udp",raw);self.assertNotIn("tcp dport 443",raw)
        self.assertTrue(m.exact_fence(wire(fixture()),UID,BLOCKS))
        for bad in (0,True,65534):
            with self.assertRaises(m.Refused):m.rules(bad,BLOCKS)
        with self.assertRaises(m.Refused):m.rules(UID,("10.0.0.0/8",))
    def test_readback_rejects_scope_order_and_destination_drift(self):
        for mutate in (
            lambda d:d["nftables"][3]["rule"]["expr"].pop(4), # no direction
            lambda d:d["nftables"][3]["rule"]["expr"].__setitem__(4,m.match({"ct":{"key":"direction"}},"original")),
            lambda d:d["nftables"][4]["rule"]["expr"][2]["match"]["right"]["set"].append(25),
            lambda d:d["nftables"][5]["rule"]["expr"][1]["match"].update(right="8.8.8.8"),
            lambda d:d["nftables"][6]["rule"]["expr"][2]["match"].update(op="=="),
            lambda d:d["nftables"][7]["rule"]["expr"][1]["match"]["right"]["set"].pop(),
            lambda d:d["nftables"][8]["rule"]["expr"][2]["match"].update(right=443),
            lambda d:d["nftables"][9]["rule"]["expr"].__setitem__(1,{"accept":None}),
            lambda d:d["nftables"].__setitem__(slice(7,9),list(reversed(d["nftables"][7:9]))),
            lambda d:d["nftables"].append({"rule":d["nftables"][8]["rule"]})):
            d=fixture();mutate(d)
            self.assertFalse(m.exact_fence(wire(d),UID,BLOCKS))
        self.assertFalse(m.exact_fence(wire(fixture()),UID+1,BLOCKS))
    def test_install_precondition_rollback_and_ambiguity(self):
        pin=m.sha(m.canonical(list(BLOCKS)));raw=wire(fixture())
        for drift in (False,True):
            calls=[];logs=[];active=False
            def run(args,code,**kw):
                nonlocal active
                calls.append(args)
                if args==[m.NFT,"-f","-"]:active=True
                elif args==[m.NFT,"delete","table","inet",m.TABLE]:active=False
                return b""
            def journal(d):
                logs.append(d);return d["schema"]!="KMJ_PUBLIC_EGRESS_FENCE_READBACK_V1"
            with patch.object(m,"root_scope"),patch.object(m,"identity",return_value=UID), \
                 patch.object(m,"read_blocks",return_value=BLOCKS),patch.object(m,"stopped",return_value=True), \
                 patch.object(m,"table_present",side_effect=lambda:active),patch.object(m,"run",side_effect=run), \
                 patch.object(m,"observe",side_effect=[raw,raw,raw+b"\n" if drift else raw]):
                with self.assertRaisesRegex(m.Refused,"ROLLBACK_REVIEW_REQUIRED" if drift else "COMPLETION_JOURNAL"):
                    m.install(lambda:True,journal,expected_blocks_sha256=pin,backup_restore_verified=True)
            self.assertEqual(active,drift)
            self.assertEqual([m.NFT,"delete","table","inet",m.TABLE] in calls,not drift)
    def test_historical_confinement_blob_and_registry_ports_aligned(self):
        raw=(ROOT/"elite-private-network-confinement.py").read_bytes()
        self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
                         m.OLD_NETWORK_BLOB)
        spec=importlib.util.spec_from_file_location("egress_registry",ROOT/"elite-mail-public-egress-registry.py")
        reg=importlib.util.module_from_spec(spec);spec.loader.exec_module(reg)
        self.assertEqual(m.BIND,reg.BIND_PORTS)
        self.assertEqual(m.CONNECT,reg.CONNECT_TCP_PORTS)
        self.assertEqual(m.RESOLVER,reg.RESOLVER)
        self.assertFalse(reg.plan()["production_ready"])
if __name__=="__main__":unittest.main()
