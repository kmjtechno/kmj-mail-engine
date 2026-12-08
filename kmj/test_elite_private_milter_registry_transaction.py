"""Hermetic regression coverage for fixed private registry and SMTP QA."""
import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock
def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
r=load("elite-private-milter-registry-transaction")
s=load("elite-private-milter-smtp-data-qa")
a=load("elite-private-milter-admission-contract")
class FakeRegistry:
    def __init__(self):
        self.stage={"else":"40000000"};self.filters=[];self.fail_update=False
    def __call__(self,kind,op,args):
        if op=="get":
            return {"list":copy.deepcopy(self.filters if kind=="MtaMilter" else [{"id":"singleton","maxMessageSize":self.stage}])}
        if kind=="MtaMilter" and "create" in args:
            self.filters=[dict(args["create"]["kmj-native-scanner"],id="m1")]
            return {"created":{"kmj-native-scanner":{"id":"m1"}}}
        if kind=="MtaMilter" and "destroy" in args:
            assert args["destroy"]==["m1"];self.filters=[];return {"destroyed":["m1"]}
        if self.fail_update:
            self.fail_update=False;return {"notUpdated":{"singleton":{"type":"invalidProperties"}}}
        self.stage=copy.deepcopy(args["update"]["singleton"]["maxMessageSize"])
        return {"updated":{"singleton":None}}
class RegistryTest(unittest.TestCase):
    def test_contract_matches_admission(self):
        self.assertEqual(r.spec(),a.registry_contract()["MtaMilter"])
        self.assertEqual(r.size_patch(),a.registry_contract()["MtaStageData"])
    def test_success_and_exact_rollback(self):
        f=FakeRegistry();back=[];ids=[]
        self.assertTrue(r.activate(f,back.append,ids.append)["registry_readback_verified"])
        self.assertEqual(ids,["m1"]);self.assertEqual(f.stage,r.size_patch()["maxMessageSize"])
        self.assertTrue(r.rollback(f,back[0],ids[0])["registry_rollback_verified"])
        self.assertEqual(f.stage,{"else":"40000000"});self.assertEqual(f.filters,[])
    def test_default_singleton_is_resolved_from_native_peer(self):
        f=FakeRegistry();back=[];ids=[];calls=[]
        def native(k,o,a):
            calls.append((k,o,copy.deepcopy(a)))
            if k=="MtaStageData" and o=="get" and "ids" not in a:
                return {"list":[]}
            return f(k,o,a)
        self.assertTrue(r.activate(native,back.append,ids.append)["registry_readback_verified"])
        self.assertEqual(back[0]["stage_id"],"singleton")
        self.assertIn(("MtaStageData","get",{"ids":["singleton"],"properties":["id","maxMessageSize"]}),calls)
        self.assertTrue(r.rollback(native,back[0],ids[0])["registry_rollback_verified"])
        self.assertEqual(f.stage,{"else":"40000000"})
    def test_missing_or_foreign_singleton_refused_without_mutation(self):
        for bad in ([],[{"id":"foreign","maxMessageSize":{"else":"1"}}],
                    [{"id":"singleton","maxMessageSize":{"else":"1"}}]*2):
            f=FakeRegistry()
            def native(k,o,a):
                if k=="MtaStageData" and o=="get":
                    return {"list":bad if "ids" in a else []}
                return f(k,o,a)
            with self.assertRaises(r.Refused):
                r.activate(native,lambda _:self.fail("snapshot written"),lambda _:self.fail("owned written"))
            self.assertEqual(f.filters,[])
    def test_unexpected_persisted_stage_refused(self):
        f=FakeRegistry()
        def native(k,o,a):
            if k=="MtaStageData" and o=="get":
                return {"list":[{"id":"foreign","maxMessageSize":{"else":"1"}}]}
            return f(k,o,a)
        with self.assertRaisesRegex(r.Refused,"STAGE_SINGLETON_DRIFT"):
            r.activate(native,lambda _:self.fail("snapshot written"),lambda _:self.fail("owned written"))
        self.assertEqual(f.filters,[])
    def test_update_failure_rolls_back(self):
        f=FakeRegistry();f.fail_update=True
        with self.assertRaisesRegex(r.Refused,"ACTIVATION_ROLLED_BACK"):
            r.activate(f,lambda _:None,lambda _:None)
        self.assertEqual(f.filters,[]);self.assertEqual(f.stage,{"else":"40000000"})
    def test_never_destroy_preexisting_or_unowned_filter(self):
        f=FakeRegistry();back=r.snapshot(f)
        f.filters=[dict(r.spec(),id="other")]
        with self.assertRaises(r.Refused):r.activate(f,lambda _:None,lambda _:None)
        with self.assertRaisesRegex(r.Refused,"ROLLBACK_OWNERSHIP"):
            r.rollback(f,back,"m1")
        self.assertEqual(f.filters[0]["id"],"other")
    def test_snapshot_failure_never_writes_registry(self):
        f=FakeRegistry()
        def fail(_):raise OSError()
        with self.assertRaises(OSError):r.activate(f,fail,lambda _:None)
        self.assertEqual(f.filters,[])
    def test_lost_create_reply_requires_owner_review(self):
        f=FakeRegistry()
        def lost(k,o,a):
            x=f(k,o,a)
            if "create" in a:raise TimeoutError()
            return x
        with self.assertRaisesRegex(r.Refused,"ROLLBACK_REVIEW_REQUIRED"):
            r.activate(lost,lambda _:None,lambda _:None)
        self.assertEqual(f.filters[0]["id"],"m1")
class SmtpTest(unittest.TestCase):
    def test_fixture_bytes(self):
        for kind in ("clean","eicar","outage"):
            msg,raw=s.message(kind)
            self.assertEqual(s.EICAR in raw,kind=="eicar")
            self.assertEqual(str(msg["To"]),s.RECIPIENT)
    def test_data_terminal_actions_only(self):
        for kind,code in (("clean",250),("eicar",550),("outage",451)):
            c=Mock();c.mail.return_value=c.rcpt.return_value=(250,b"ok");c.data.return_value=(code,b"reply")
            self.assertEqual(s.expect_data(c,b"fixture",kind),code)
            c.data.assert_called_once_with(b"fixture")
            c.data.return_value=(251 if kind=="clean" else 250,b"unexpected")
            with self.assertRaises(s.Refused):s.expect_data(c,b"fixture",kind)
    def test_early_recipient_rejection_is_not_scanner_pass(self):
        c=Mock();c.mail.return_value=(250,b"ok");c.rcpt.return_value=(550,b"no")
        with self.assertRaisesRegex(s.Refused,"NATIVE_SMTP_RCPT"):
            s.expect_data(c,b"fixture","eicar")
        c.data.assert_not_called()
if __name__=="__main__":unittest.main()
