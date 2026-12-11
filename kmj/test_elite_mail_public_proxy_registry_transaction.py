"""Offline transaction tests. No native service, credentials or real socket."""
import copy
import importlib.util
from pathlib import Path
import unittest

def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
m=load("elite-mail-public-proxy-registry-transaction")
front=load("elite-mail-public-frontdoor-contract")
class Fake:
    def __init__(self):
        self.state="state0";self.rows={}
        for index,spec in enumerate(m.private_specs().values()):
            rid="private"+str(index)
            self.rows[rid]={"id":rid,**spec,"overrideProxyTrustedNetworks":{}}
        self.writes=[];self.journal=[];self.allowed=True
    def guard(self):return self.allowed
    def record(self,doc):
        self.journal.append(copy.deepcopy(doc));return True
    def call(self,obj,op,args):
        assert obj=="NetworkListener"
        if op=="get":
            assert args=={"properties":m.PROPS}
            return {"state":self.state,"list":copy.deepcopy(list(self.rows.values()))}
        assert op=="set" and args["ifInState"]==self.state
        self.writes.append(copy.deepcopy(args));old=self.state
        self.state="state"+str(len(self.writes))
        if "create" in args:
            created={}
            for index,(name,spec) in enumerate(args["create"].items()):
                rid="proxy"+str(index);self.rows[rid]={"id":rid,**copy.deepcopy(spec)}
                created[name]={"id":rid}
            return {"oldState":old,"newState":self.state,"created":created}
        for rid in args["destroy"]:del self.rows[rid]
        return {"oldState":old,"newState":self.state,"destroyed":args["destroy"]}
    def create(self,**overrides):
        kw=dict(uid_fence_verified=True,bind_profile_verified=True,
                rollback_restore_verified=True);kw.update(overrides)
        return m.create(self.call,self.guard,self.record,**kw)

class TransactionTests(unittest.TestCase):
    def test_exact_frontdoor_design(self):
        self.assertEqual(m.proxy_specs(),front.listeners())
    def test_create_then_owned_only_rollback(self):
        f=Fake();before=copy.deepcopy(f.rows);result=f.create()
        self.assertEqual(len(f.rows),7)
        self.assertEqual(len(f.writes),1)
        self.assertEqual(f.journal[0]["private_listeners"],before)
        self.assertEqual(f.journal[1],result)
        self.assertEqual(set(result["owned"]),set(m.proxy_specs()))
        self.assertFalse(result["public_cutover"])
        receipt=m.rollback(f.call,f.guard,f.record,result)
        self.assertTrue(receipt["registry_rollback_verified"])
        self.assertFalse(receipt["production_ready"])
        self.assertEqual(f.rows,before)
        self.assertEqual(len(f.writes),2)
    def test_refuse_unverified_prerequisites_and_unknown_or_changed_listener(self):
        for key in ("uid_fence_verified","bind_profile_verified","rollback_restore_verified"):
            f=Fake()
            with self.assertRaisesRegex(m.Refused,"HOST_PREREQUISITES"):f.create(**{key:False})
            self.assertEqual(f.writes,[])
        for field,value in (("name","unknown"),("maxConnections",True),
                            ("overrideProxyTrustedNetworks",{"127.0.0.1":True}),
                            ("bind",{"0.0.0.0:3527":True})):
            f=Fake();f.rows["private0"][field]=value
            with self.assertRaises(m.Refused):f.create()
            self.assertEqual(f.writes,[])
    def test_no_retry_after_ambiguous_write(self):
        f=Fake()
        def call(obj,op,args):
            reply=f.call(obj,op,args)
            if op=="set":raise TimeoutError("uncertain")
            return reply
        with self.assertRaises(TimeoutError):
            m.create(call,f.guard,f.record,uid_fence_verified=True,
                     bind_profile_verified=True,rollback_restore_verified=True)
        self.assertEqual(len(f.writes),1)
        self.assertEqual(len(f.journal),1)
        with self.assertRaisesRegex(m.Refused,"PREEXISTING_PROXY"):f.create()
        self.assertEqual(len(f.writes),1)
    def test_no_destroy_on_registry_state_or_private_drift(self):
        f=Fake();record=f.create();f.state="different"
        with self.assertRaisesRegex(m.Refused,"ROLLBACK_DRIFT"):
            m.rollback(f.call,f.guard,f.record,record)
        self.assertEqual(len(f.writes),1)
        f.state=record["state"];f.rows["private0"]["overrideProxyTrustedNetworks"]=None
        with self.assertRaisesRegex(m.Refused,"ROLLBACK_DRIFT"):
            m.rollback(f.call,f.guard,f.record,record)
        self.assertEqual(len(f.writes),1)
    def test_lost_guard_after_mutation_is_not_ownership(self):
        f=Fake()
        def call(obj,op,args):
            result=f.call(obj,op,args)
            if op=="set":f.allowed=False
            return result
        with self.assertRaisesRegex(m.Refused,"LEASE_LOST"):
            m.create(call,f.guard,f.record,uid_fence_verified=True,
                     bind_profile_verified=True,rollback_restore_verified=True)
        self.assertEqual(len(f.writes),1)
        self.assertEqual(len(f.journal),1)
if __name__=="__main__":unittest.main()
