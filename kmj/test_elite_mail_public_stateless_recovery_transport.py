import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
from types import SimpleNamespace

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

m = load("elite-mail-public-stateless-recovery-transport")
listener = load("elite-mail-public-stateless-listener-recovery")
wire = load("elite-mail-public-recovery-transport")
tls = load("elite-mail-public-tls-registry-transaction")
milter = load("elite-private-milter-registry-transaction")

class FixtureTLS:
    HOST = tls.HOST
    OLD_LEAF = tls.OLD_LEAF
    public_fields = staticmethod(tls.public_fields)
    @staticmethod
    def leaf(pem):
        if pem != "test-old-public-certificate":
            raise ValueError("bad fixture")
        return tls.OLD_LEAF

class Fake:
    def __init__(self):
        self.cert = {"@type":"Text","value":"test-old-public-certificate"}
        self.calls = []
        self.journal = []
        self.fail = False
        self.bad_ack = False
        self.secret_export = False
    def call(self,obj,op,args):
        self.calls.append((obj,op,copy.deepcopy(args)))
        if op == "set":
            if self.fail:
                raise TimeoutError("simulated ambiguous request")
            self.cert = copy.deepcopy(args["update"]["cert1"]["certificate"])
            return {"updated":{"cert1":None}} if not self.bad_ack else {"updated":{"cert2":None}}
        if obj == "Certificate":
            return {"list":[{"id":"cert1","certificate":copy.deepcopy(self.cert)}],"notFound":[]}
        return {"list":[{"id":"singleton","defaultHostname":tls.HOST,
                         "defaultCertificateId":"cert1","includeSecrets":self.secret_export}],"notFound":[]}
    def record(self,row):
        self.journal.append(copy.deepcopy(row))
        return True

class TestStateless(unittest.TestCase):
    def setUp(self):
        self.f = Fake()
    def apply(self, **kwargs):
        args = dict(cert_id="cert1",expected_public_leaf="a"*64,
                    private_trust_rehearsed=True,credential_visible=True,rollback_verified=True)
        args.update(kwargs)
        return m.apply_tls(self.f.call,lambda:True,self.f.record,FixtureTLS,**args)
    def auth(self,obj,op,args,mode="apply",owned=(),old=None):
        return m.authorize(wire,listener,tls,milter,"cert1",mode,owned,old,obj,op,args)
    def test_tls_apply_and_rollback(self):
        receipt = self.apply()
        self.assertFalse(receipt["registry_cas_supported"])
        self.assertFalse(receipt["native_restart_verified"])
        self.assertEqual(receipt["expected_public_leaf_sha256"],"a"*64)
        self.assertEqual(self.f.cert,tls.public_fields()["certificate"])
        result = m.rollback_tls(self.f.call,lambda:True,self.f.record,FixtureTLS,
            cert_id="cert1",old_pem="test-old-public-certificate",old_key="fixture-only",
            rollback_material_verified=True,expected_public_leaf="a"*64)
        self.assertEqual(result["phase"],"rollback")
        self.assertFalse(result["public_cutover"])
        self.assertEqual(self.f.cert["value"],"test-old-public-certificate")
        self.assertNotIn("fixture-only",repr(self.f.journal))
        writes = [a for _,op,a in self.f.calls if op=="set"]
        self.assertEqual(len(writes),2)
        self.assertTrue(all("ifInState" not in a for a in writes))
    def test_ambiguous_write_no_retry(self):
        self.f.fail = True
        with self.assertRaisesRegex(m.Refused,"WRITE_UNCERTAIN"):
            self.apply()
        self.assertEqual(sum(op=="set" for _,op,_ in self.f.calls),1)
        self.assertEqual(len(self.f.journal),1)
    def test_wrong_ack_no_completion(self):
        self.f.bad_ack = True
        with self.assertRaisesRegex(m.Refused,"UPDATE_UNCERTAIN"):
            self.apply()
        self.assertEqual(len(self.f.journal),1)
    def test_secret_export_and_prerequisite_refused(self):
        self.f.secret_export = True
        with self.assertRaisesRegex(m.Refused,"DEFAULT_DRIFT"):
            self.apply()
        with self.assertRaisesRegex(m.Refused,"PREREQUISITES"):
            self.apply(rollback_verified=False)
        self.assertFalse(any(op=="set" for _,op,_ in self.f.calls))
    def test_scope(self):
        name,spec = next(iter(listener.proxy_specs().items()))
        self.auth("NetworkListener","set",{"create":{name:spec}})
        self.auth("Certificate","set",{"update":{"cert1":tls.public_fields()}})
        for obj,args in [
            ("NetworkListener",{"create":listener.proxy_specs()}),
            ("NetworkListener",{"create":{name:dict(spec,bind={"0.0.0.0:25":True})}}),
            ("NetworkListener",{"destroy":["owned1"]}),
            ("Certificate",{"update":{"other":tls.public_fields()}}),
            ("Certificate",{"ifInState":"fake","update":{"cert1":tls.public_fields()}}),
            ("SystemSettings",{"update":{"singleton":{"includeSecrets":True}}})]:
            with self.assertRaises(m.Refused):
                self.auth(obj,"set",args)
        self.auth("NetworkListener","set",{"destroy":["owned1"]},"rollback",("owned1",))
        with self.assertRaises(m.Refused):
            self.auth("NetworkListener","set",{"destroy":["private1"]},"rollback",("owned1",))
    def test_factory_and_guard(self):
        cls = m.transport_class(wire,listener,tls,milter)
        self.assertTrue(issubclass(cls,wire.Transport))
        with self.assertRaisesRegex(m.Refused,"LEASE"):
            m.apply_tls(self.f.call,lambda:False,self.f.record,FixtureTLS,cert_id="cert1",
                expected_public_leaf="a"*64,private_trust_rehearsed=True,
                credential_visible=True,rollback_verified=True)
        self.assertEqual(self.f.calls,[])

    def test_get_projection_and_no_secret_projection(self):
        self.auth("Certificate","get",{"properties":["id","certificate"]})
        with self.assertRaises(wire.Refused):
            self.auth("Certificate","get",{"properties":["id","certificate","privateKey"]})
    def test_wire_peer_and_stateless_envelope(self):
        cls = m.transport_class(wire,listener,tls,milter)
        tr = object.__new__(cls)
        tr.cert_id,tr.mode,tr.owned,tr.old_fields = "cert1","apply",(),None
        tr.pid,tr.password = 123,"test-fixture-only"
        tr.p = SimpleNamespace(CORE="core",REG="registry")
        tr.alive = lambda: True
        tr.boot = SimpleNamespace(sockets=lambda _:None,
            socket_rows=lambda _: [("127.0.0.1:38444","127.0.0.1:55555",{123})])
        calls = []
        class Connection:
            def __init__(self,*args,**kwargs):
                self.sock = SimpleNamespace(getsockname=lambda:("127.0.0.1",55555),
                    getpeername=lambda:("127.0.0.1",38444))
            def connect(self): pass
            def request(self,verb,path,raw,headers):
                self.connect()
                calls.append(wire.strict(raw))
            def getresponse(self):
                return SimpleNamespace(status=200,
                    getheader=lambda key,default="": "application/json" if key=="Content-Type" else default,
                    read=lambda _:wire.canonical({"methodResponses":[
                        ["x:Certificate/set",{"updated":{"cert1":None}},"kmj-public-prebind"]]}))
            def close(self): pass
        with patch.object(m.http.client,"HTTPConnection",Connection):
            self.assertEqual(tr.call("Certificate","set",{"update":{"cert1":tls.public_fields()}}),
                             {"updated":{"cert1":None}})
            self.assertEqual(len(calls),1)
            self.assertNotIn("ifInState",calls[0]["methodCalls"][0][1])
            tr.boot.socket_rows = lambda _: [("127.0.0.1:38444","127.0.0.1:55555",{456})]
            with patch.object(m.time,"sleep",lambda _:None):
                with self.assertRaisesRegex(m.Refused,"WRITE_UNCERTAIN"):
                    tr.call("Certificate","set",{"update":{"cert1":tls.public_fields()}})
            self.assertEqual(len(calls),1)
