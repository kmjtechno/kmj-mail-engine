"""Hermetic size-only recovery cases using actual Elite registry shapes."""
import copy
import importlib.util
from pathlib import Path
import unittest
def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
m=load("owner-private-milter-size-recovery")
r=load("elite-private-milter-registry-transaction")
class SizeRecoveryTest(unittest.TestCase):
    def fixture(self):
        rec={"schema":"KMJ_PRIVATE_MILTER_REGISTRY_ROLLBACK_V1","stage_id":"singleton",
             "old_size":{"else":"104857600","match":{}},"milters":[],"public_cutover":False}
        stage={"else":"20971520","match":{}};filters=[];writes=[]
        def call(obj,op,args):
            if op=="get":
                return {"list":copy.deepcopy(filters if obj=="MtaMilter" else
                    [{"id":"singleton","maxMessageSize":stage}])}
            writes.append((obj,op,args))
            self.assertEqual((obj,op,args),("MtaStageData","set",{"update":{"singleton":
                             {"maxMessageSize":rec["old_size"]}}}))
            stage.clear();stage.update(rec["old_size"])
            return {"updated":{"singleton":None}}
        return rec,stage,filters,writes,call
    def test_size_only_restores_original(self):
        rec,stage,filters,writes,call=self.fixture()
        m.owned_rollback(r,call,rec,"owned")
        self.assertEqual(stage,rec["old_size"]);self.assertEqual(len(writes),1)
        self.assertEqual(filters,[])
    def test_no_writes_on_foreign_filter_or_size(self):
        for defect in ("filter","size","match","original","singleton"):
            rec,stage,filters,writes,call=self.fixture()
            if defect=="filter":filters.append({"id":"unknown"})
            if defect=="size":stage["else"]="20971521"
            if defect=="match":stage["match"]={"0":"foreign"}
            if defect=="original":rec["old_size"]["else"]="1"
            if defect=="singleton":rec["stage_id"]="other"
            with self.subTest(defect=defect),self.assertRaises((m.Refused,r.Refused)):
                m.owned_rollback(r,call,rec,"owned")
            self.assertEqual(writes,[])
if __name__=="__main__":unittest.main()
