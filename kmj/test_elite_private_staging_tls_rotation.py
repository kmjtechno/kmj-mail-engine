"""Offline rotation regressions use real generated TLS material, fake registry."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
import copy
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location("rotation",HERE/"elite-private-staging-tls-rotation.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        root=Path(cls.tmp.name)
        cls.material=[]
        for name in ("old","new"):
            key=root/(name+".key");cert=root/(name+".pem")
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                "-subj","/CN=mail.kmj-elite-staging.test","-keyout",str(key),"-out",str(cert)],
                check=True,capture_output=True)
            p,k=cert.read_text(),key.read_text()
            cls.material.append((p,k,m.leaf(p),m.sha(p.encode()),m.sha(k.encode())))
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):
        self.current=self.material[0][0];self.calls=[];self.entries=[]
        self.fail=False;self.wrong=False;self.host=m.HOST;self.guard=True
    def call(self,obj,op,args):
        self.calls.append((obj,op))
        if obj=="SystemSettings":
            return {"list":[{"id":"sys","defaultHostname":self.host,"defaultCertificateId":"cert",
                             "includeSecrets":False}],"notFound":[]}
        if op=="get":
            assert args=={"properties":["id","certificate"]}
            return {"list":[{"id":"cert","certificate":{"@type":"Text","value":self.current}}],"notFound":[]}
        assert obj=="Certificate" and op=="set" and set(args)=={"update"}
        assert set(args["update"])=={"cert"}
        assert len(self.entries)>=1
        self.current=args["update"]["cert"]["certificate"]["value"]
        if self.fail:raise OSError("ambiguous")
        return {"updated":{"wrong" if self.wrong else "cert":None}}
    def journal(self,row):
        self.entries.append(copy.deepcopy(row));return True
    def rotate(self,previous=0,new=1,**kw):
        p,k,ld,pd,kd=self.material[new]
        old=self.material[previous][2]
        projection={"system_id":"sys","certificate_id":"cert","hostname":m.HOST",
                    "leaf_der_sha256":old,"secret_export_enabled":False}
        args=dict(system_id="sys",certificate_id="cert",prior_projection_sha=m.sha(m.canonical(projection)),
                  prior_leaf_sha=old,new_leaf_sha=ld,new_pem=p,new_key=k,new_pem_sha=pd,new_key_sha=kd,
                  signed_request_sha="a"*64,rollback_material_verified=True)
        args.update(kw)
        return m.rotate(self.call,lambda:self.guard,self.journal,**args)
    def test_apply_and_explicit_inverse(self):
        result=self.rotate()
        self.assertTrue(result["public_certificate_readback_verified"])
        self.assertFalse(result["live_tls_verified"])
        self.assertEqual(self.current,self.material[1][0])
        self.assertEqual(self.calls.count(("Certificate","set")),1)
        self.assertEqual(len(self.entries),2)
        self.rotate(1,0,mode="rollback")
        self.assertEqual(self.current,self.material[0][0])
        self.assertEqual(self.calls.count(("Certificate","set")),2)
        self.assertNotIn("BEGIN PRIVATE KEY",str(self.entries))
    def test_uncertain_write_not_retried(self):
        self.fail=True
        with self.assertRaisesRegex(m.Refused,"WRITE_UNCERTAIN"):self.rotate()
        self.assertEqual(self.calls.count(("Certificate","set")),1)
        self.assertEqual(len(self.entries),1)
    def test_bad_ack_no_completion(self):
        self.wrong=True
        with self.assertRaisesRegex(m.Refused,"UPDATE_UNCERTAIN"):self.rotate()
        self.assertEqual(len(self.entries),1)
    def test_wrong_scope_and_pins_refused(self):
        for kw in ({"prior_projection_sha":"c"*64},{"new_key_sha":"d"*64},{"rollback_material_verified":False}):
            with self.assertRaises(m.Refused):self.rotate(**kw)
        self.host="mail.kmjtechno.com"
        with self.assertRaises(m.Refused):self.rotate()
        self.assertNotIn(("Certificate","set"),self.calls)
    def test_expired_or_missing_guard_refuses(self):
        self.guard=False
        with self.assertRaises(m.Refused):self.rotate()
        self.assertEqual(self.calls,[])
    def test_prewriting_drift_refuses(self):
        def drift(row):
            self.entries.append(row);self.current=self.material[1][0];return True
        self.journal=drift
        with self.assertRaisesRegex(m.Refused,"PREWRITE_DRIFT"):self.rotate()
        self.assertNotIn(("Certificate","set"),self.calls)
if __name__=="__main__":unittest.main()
