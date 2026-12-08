"""Bounded recovery tests, no actual service or registry writes."""
import copy
import importlib.util
from pathlib import Path
import unittest
def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
m=load("owner-private-milter-owned-recovery")
r=load("elite-private-milter-registry-transaction")
class RecoveryTest(unittest.TestCase):
    def fixture(self):
        record={"schema":"KMJ_PRIVATE_MILTER_REGISTRY_ROLLBACK_V1",
                "stage_id":"singleton","old_size":{"else":"40000000"},
                "milters":[],"public_cutover":False}
        filters=[dict(r.spec(),id="owned",enable={"match":{},"else":"true"})]
        stage=copy.deepcopy(record["old_size"]);writes=[]
        def call(obj,op,args):
            if op=="get":
                return {"list":copy.deepcopy(filters if obj=="MtaMilter" else
                        [{"id":"singleton","maxMessageSize":stage}])}
            writes.append((obj,op,args))
            self.assertEqual((obj,op,args),("MtaMilter","set",{"destroy":["owned"]}))
            filters.clear()
            return {"destroyed":["owned"]}
        return record,filters,stage,writes,call
    def test_only_exact_owned_filter_removed(self):
        record,filters,stage,writes,call=self.fixture()
        m.owned_rollback(r,call,record,"owned")
        self.assertEqual(filters,[])
        self.assertEqual(writes,[("MtaMilter","set",{"destroy":["owned"]})])
        self.assertEqual(stage,record["old_size"])
    def test_wrong_id_other_filter_stage_drift_never_mutate(self):
        for defect in ("id","extra","stage","host","match"):
            record,filters,stage,writes,call=self.fixture()
            if defect=="id":filters[0]["id"]="other"
            if defect=="extra":filters.append(dict(filters[0],id="other"))
            if defect=="stage":stage["else"]="1"
            if defect=="host":filters[0]["host"]="127.0.0.2"
            if defect=="match":filters[0]["enable"]["match"]={"0":"foreign"}
            with self.subTest(defect=defect),self.assertRaises((m.Refused,r.Refused)):
                m.owned_rollback(r,call,record,"owned")
            self.assertEqual(writes,[])
    def test_recovery_registry_pin_matches(self):
        import hashlib
        raw=Path(r.__file__).read_bytes()
        self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),m.NEW_REGISTRY)
if __name__=="__main__":unittest.main()
