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
    def test_duration_values_are_native_jmap_numeric_milliseconds(self):
        # crates/registry/src/types/duration.rs RegistryJsonPatch accepts
        # Value::Number milliseconds, not human-formatted strings like "5s".
        expected={"connectTimeout":5000,"commandTimeout":15000,
                  "dataTimeout":60000}
        for name,value in expected.items():
            self.assertIs(type(r.spec()[name]),int)
            self.assertEqual(r.spec()[name],value)
            self.assertEqual(a.registry_contract()["MtaMilter"][name],value)
    def test_success_and_exact_rollback(self):
        f=FakeRegistry();back=[];ids=[]
        self.assertTrue(r.activate(f,back.append,ids.append)["registry_readback_verified"])
        self.assertEqual(ids,["m1"]);self.assertEqual(f.stage,r.size_patch()["maxMessageSize"])
        self.assertTrue(r.rollback(f,back[0],ids[0])["registry_rollback_verified"])
        self.assertEqual(f.stage,{"else":"40000000"});self.assertEqual(f.filters,[])
    def test_native_empty_match_normalization_activation_and_rollback(self):
        f=FakeRegistry();back=[];ids=[]
        def native(k,o,a):
            result=f(k,o,a)
            if k=="MtaMilter" and o=="get":
                for row in result["list"]:
                    row["enable"]={"match":{},"else":"true"}
            return result
        self.assertTrue(r.activate(native,back.append,ids.append)["registry_readback_verified"])
        self.assertTrue(r.rollback(native,back[0],ids[0])["registry_rollback_verified"])
        self.assertEqual(f.filters,[])
    def test_native_both_expressions_canonical_activation_and_exact_rollback(self):
        f=FakeRegistry();f.stage={"else":"104857600","match":{}};back=[];ids=[]
        def native(k,o,a):
            result=f(k,o,a)
            if o=="get":
                for row in result["list"]:
                    field="enable" if k=="MtaMilter" else "maxMessageSize"
                    row[field]=dict(row[field],match={})
            return result
        self.assertTrue(r.activate(native,back.append,ids.append)["registry_readback_verified"])
        self.assertEqual(r.read_stage(native,back[0]),{"else":"20971520","match":{}})
        self.assertTrue(r.rollback(native,back[0],ids[0])["registry_rollback_verified"])
        self.assertEqual(f.stage,back[0]["old_size"])
        self.assertEqual(f.filters,[])
    def test_size_target_rejects_any_other_expression(self):
        for value in ({"else":"20971520","match":{"0":"foreign"}},
                      {"else":"20971520","match":[]},{"else":20971520},
                      {"else":"20971521","match":{}},{"else":"20971520","extra":1}):
            with self.subTest(value=value):
                self.assertFalse(r.target_size_matches(value))
                f=FakeRegistry();rec=r.snapshot(f);f.stage=value
                with self.assertRaisesRegex(r.Refused,"ROLLBACK_SIZE_DRIFT"):
                    r.rollback(f,rec,None)
                self.assertEqual(f.stage,value)
    def test_enable_normalization_refuses_every_other_drift(self):
        for value in ({"match":{"0":{"if":"true","then":"false"}},"else":"true"},
                      {"match":[],"else":"true"},{"match":{},"else":True},
                      {"match":{},"else":"false"},{"match":{},"else":"true","extra":1}):
            with self.subTest(value=value):
                f=FakeRegistry();rec=r.snapshot(f)
                f.filters=[dict(r.spec(),id="m1",enable=value)]
                with self.assertRaisesRegex(r.Refused,"FILTER_DRIFT"):
                    r.rollback(f,rec,"m1")
                self.assertEqual(len(f.filters),1)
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
    def test_create_rejection_reports_only_bounded_fields_after_rollback(self):
        for error,expected in (
            ({"type":"invalidProperties","properties":["host"],
              "description":"SECRET_DO_NOT_LOG"},
             "ACTIVATION_ROLLED_BACK__REJECTED_CREATE_INVALID_PROPERTIES_HOST"),
            ({"type":"forbidden","description":"SECRET_DO_NOT_LOG"},
             "ACTIVATION_ROLLED_BACK__REJECTED_CREATE_FORBIDDEN"),
            ({"type":"invalidProperties","properties":["secret.invalid"],
              "description":"SECRET_DO_NOT_LOG"},
             "ACTIVATION_ROLLED_BACK__REJECTED_CREATE_INVALID_PROPERTIES"),
        ):
            f=FakeRegistry();back=[];owned=[]
            def native(k,o,a):
                if k=="MtaMilter" and o=="set" and "create" in a:
                    return {"notCreated":{"kmj-native-scanner":error}}
                return f(k,o,a)
            with self.subTest(error_type=error["type"]):
                with self.assertRaises(r.Refused) as ctx:
                    r.activate(native,back.append,owned.append)
                self.assertIn(expected,str(ctx.exception))
                self.assertNotIn("SECRET_DO_NOT_LOG",str(ctx.exception))
                self.assertEqual(owned,[])
                self.assertEqual(len(back),1)
                self.assertEqual(f.filters,[])
    def test_create_rejection_never_emits_untrusted_type(self):
        f=FakeRegistry()
        def native(k,o,a):
            if k=="MtaMilter" and o=="set" and "create" in a:
                return {"notCreated":{"kmj-native-scanner":
                    {"type":"token=PRIVATE_SECRET","description":"PRIVATE_SECRET"}}}
            return f(k,o,a)
        with self.assertRaises(r.Refused) as ctx:
            r.activate(native,lambda _:None,lambda _:None)
        self.assertNotIn("PRIVATE_SECRET",str(ctx.exception))
        self.assertIn("ACTIVATION_ROLLED_BACK__REJECTED",str(ctx.exception))
    def test_transport_error_is_not_rendered_or_accepted(self):
        f=FakeRegistry()
        def native(k,o,a):
            if k=="MtaMilter" and o=="set" and "create" in a:
                raise OSError("PRIVATE_SECRET")
            return f(k,o,a)
        with self.assertRaises(r.Refused) as ctx:
            r.activate(native,lambda _:None,lambda _:None)
        self.assertEqual(str(ctx.exception),
                         "MILTER_REGISTRY_ACTIVATION_ROLLED_BACK_UNKNOWN")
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
