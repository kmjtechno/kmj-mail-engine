"""Offline exact fence and transaction failure tests. No privileged host actions."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("fence",Path(__file__).with_name(
    "elite-mail-public-proxy-fence.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
UID=987
def fixture(uid=UID):
    ports=m.match({"payload":{"protocol":"tcp","field":"dport"}},{"set":list(m.PORTS)})
    addr=m.match({"payload":{"protocol":"ip","field":"daddr"}},"127.0.0.1")
    return {"nftables":[{"metainfo":{"json_schema_version":1}},
        {"table":{"family":"inet","name":m.TABLE,"handle":1}},
        {"chain":{"family":"inet","table":m.TABLE,"name":m.OUT,"type":"filter",
                   "hook":"output","prio":m.PRIORITY,"policy":"accept","handle":2}},
        {"chain":{"family":"inet","table":m.TABLE,"name":m.IN,"type":"filter",
                   "hook":"input","prio":m.PRIORITY,"policy":"accept","handle":3}},
        {"rule":{"family":"inet","table":m.TABLE,"chain":m.OUT,"handle":4,
                  "expr":[copy.deepcopy(addr),copy.deepcopy(ports),
                          m.match({"meta":{"key":"skuid"}},uid,"!="),
                          {"reject":{"type":"tcp reset"}}]}},
        {"rule":{"family":"inet","table":m.TABLE,"chain":m.IN,"handle":5,
                  "expr":[m.match({"meta":{"key":"iifname"}},"lo","!="),
                          copy.deepcopy(addr),copy.deepcopy(ports),{"drop":None}]}}]}
def wire(d):return json.dumps(d).encode()
class FenceTests(unittest.TestCase):
    def test_exact_rules_and_json(self):
        raw=wire(fixture());self.assertTrue(m.fence_matches(raw,UID))
        text=m.rules(UID).decode()
        self.assertIn("meta skuid != 987 reject with tcp reset",text)
        self.assertIn('iifname != "lo"',text)
        self.assertNotIn("0.0.0.0",text)
        self.assertNotIn("tcp dport 25 ",text)
        for bad in (0,65534,True,"987",1<<32):
            with self.assertRaises(m.Refused):m.rules(bad)
    def test_refuse_weak_rules_unknown_objects_and_wrong_uid(self):
        for mutate in (
            lambda d:d["nftables"][4]["rule"]["expr"].pop(2),
            lambda d:d["nftables"][4]["rule"]["expr"][2]["match"].update(op="=="),
            lambda d:d["nftables"][4]["rule"]["expr"][2]["match"].update(right=0),
            lambda d:d["nftables"][4]["rule"]["expr"][1]["match"]["right"]["set"].append(25),
            lambda d:d["nftables"][5]["rule"]["expr"][0]["match"].update(right="eth0"),
            lambda d:d["nftables"][5]["rule"]["expr"].__setitem__(3,{"accept":None}),
            lambda d:d["nftables"][2]["chain"].update(policy="drop"),
            lambda d:d["nftables"].append({"rule":d["nftables"][4]["rule"]}),
            lambda d:d["nftables"].append({"set":{}})):
            doc=fixture();mutate(doc)
            self.assertFalse(m.fence_matches(wire(doc),UID))
        self.assertFalse(m.fence_matches(wire(fixture()),UID+1))
        self.assertFalse(m.fence_matches(b'{"nftables":[],"nftables":[]}',UID))
    def test_canary_result_cannot_claim_native_or_public_ready(self):
        records=[];calls=[];active=False;raw=wire(fixture())
        def run(args,reason,**kw):
            nonlocal active
            calls.append((args,reason))
            if args==[m.NFT,"-f","-"]:active=True
            elif args==[m.NFT,"delete","table","inet",m.TABLE]:active=False
            return b""
        def journal(d):records.append(d);return True
        with patch.object(m,"root_scope"),patch.object(m,"identity",return_value=UID), \
             patch.object(m,"verify_dedicated_idle"),patch.object(m,"unused",return_value=True), \
             patch.object(m,"table_present",side_effect=lambda:active), \
             patch.object(m,"run",side_effect=run),patch.object(m,"observe",return_value=raw), \
             patch.object(m,"canary",return_value={"four_actual_loopback_canaries_verified":True,
                 "actual_native_proxy_listener_verified":False,"public_cutover":False}):
            result=m.install(lambda:True,journal)
        self.assertTrue(active);self.assertTrue(result["fence_active"])
        self.assertFalse(result["durable_restart_verified"])
        self.assertFalse(result["actual_native_proxy_listener_verified"])
        self.assertFalse(result["production_ready"])
        self.assertEqual([x["schema"] for x in records[:2]],[
             "KMJ_PUBLIC_PROXY_FENCE_INTENT_V1","KMJ_PUBLIC_PROXY_FENCE_READBACK_V1"])
        self.assertEqual([args for args,_ in calls],[[m.NFT,"-c","-f","-"],[m.NFT,"-f","-"]])
    def test_failed_canary_rolls_back_only_unchanged_owned_table(self):
        for drift in (False,True):
            calls=[];active=False;raw=wire(fixture());other=wire(fixture())+b"\n"
            def run(args,reason,**kw):
                nonlocal active
                calls.append(args)
                if args==[m.NFT,"-f","-"]:active=True
                elif args==[m.NFT,"delete","table","inet",m.TABLE]:active=False
                return b""
            with patch.object(m,"root_scope"),patch.object(m,"identity",return_value=UID), \
                 patch.object(m,"verify_dedicated_idle"),patch.object(m,"unused",return_value=True), \
                 patch.object(m,"table_present",side_effect=lambda:active), \
                 patch.object(m,"run",side_effect=run), \
                 patch.object(m,"observe",side_effect=[raw,other if drift else raw]), \
                 patch.object(m,"canary",side_effect=m.Refused("TEST_CANARY_FAILURE")):
                with self.assertRaisesRegex(m.Refused,"ROLLBACK_REVIEW_REQUIRED" if drift else "TEST_CANARY_FAILURE"):
                    m.install(lambda:True,lambda _:True)
            self.assertEqual(active,drift)
            self.assertEqual([m.NFT,"delete","table","inet",m.TABLE] in calls,not drift)
    def test_missing_guard_or_journal_refuses_before_install(self):
        with patch.object(m,"root_scope"),patch.object(m,"identity",return_value=UID), \
             patch.object(m,"verify_dedicated_idle"),patch.object(m,"unused",return_value=True), \
             patch.object(m,"table_present",return_value=False),patch.object(m,"run") as run:
            with self.assertRaisesRegex(m.Refused,"SIGNED_LEASE"):m.install(lambda:False,lambda _:True)
            run.assert_not_called()
            with self.assertRaisesRegex(m.Refused,"INTENT"):m.install(lambda:True,lambda _:False)
            self.assertEqual(run.call_count,1)
    def test_named_dedicated_account_allows_distinct_uid_gid_but_no_sharing(self):
        from types import SimpleNamespace
        u=SimpleNamespace(pw_name=m.ACCOUNT,pw_uid=987,pw_gid=986,
            pw_dir="/nonexistent",pw_shell="/usr/sbin/nologin")
        g=SimpleNamespace(gr_name=m.ACCOUNT,gr_gid=986,gr_mem=[])
        with patch.object(m,"root_scope"),patch.object(m,"locked_shadow",return_value=True), \
             patch.object(m.pwd,"getpwnam",return_value=u),patch.object(m.pwd,"getpwuid",return_value=u), \
             patch.object(m.pwd,"getpwall",return_value=[u]),patch.object(m.grp,"getgrnam",return_value=g), \
             patch.object(m.grp,"getgrgid",return_value=g),patch.object(m.grp,"getgrall",return_value=[g]):
            self.assertEqual(m.identity(),987)
            duplicate=SimpleNamespace(gr_name="foreign",gr_gid=986,gr_mem=[])
            with patch.object(m.grp,"getgrall",return_value=[g,duplicate]):
                with self.assertRaises(m.Refused):m.identity()
            shared=SimpleNamespace(pw_name="foreign",pw_uid=985,pw_gid=986)
            with patch.object(m.pwd,"getpwall",return_value=[u,shared]):
                with self.assertRaisesRegex(m.Refused,"SHARED_IDENTITY"):m.identity()
            supplemental=SimpleNamespace(gr_name="foreign",gr_gid=985,gr_mem=[m.ACCOUNT])
            with patch.object(m.grp,"getgrall",return_value=[g,supplemental]):
                with self.assertRaises(m.Refused):m.identity()

if __name__=="__main__":unittest.main()
