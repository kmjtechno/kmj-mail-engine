"""Synthetic peer, exact write scope and recovery transaction regression tests."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import patch
ROOT=Path(__file__).parent
def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
m=load("elite-mail-public-recovery-transport")
prebind=load("elite-mail-public-native-prebind")
proxy=load("elite-mail-public-proxy-registry-transaction")
tls=load("elite-mail-public-tls-registry-transaction")
milter=load("elite-private-milter-registry-transaction")
REHEARSAL={"scope":"ACTUAL_TRANSIENT_SYSTEMD_CREDENTIAL_ACCESS_ONLY",
    "service_uid_read_only_credentials_verified":True,"candidate_unit_credentials_verified":False,
    "native_restart_verified":False,"public_cutover":False,"production_ready":False}
class Registry:
    def __init__(self):
        self.state=1;self.calls=[];self.writes=[];self.logs=[];self.fail_cert=False;self.rollback=None
        self.rows={
            "NetworkListener":[dict({"id":"l"+str(i),"overrideProxyTrustedNetworks":None},**r)
                               for i,r in enumerate(proxy.private_specs().values())],
            "Certificate":[{"id":"cert1","certificate":{"@type":"Text","value":"synthetic-old-certificate"}}],
            "SystemSettings":[{"id":"singleton","defaultHostname":tls.HOST,
                                "defaultCertificateId":"cert1","includeSecrets":False}],
            "MtaMilter":[dict(id="milter1",**milter.spec())],
            "MtaStageData":[{"id":"singleton","maxMessageSize":{"else":str(20*1024*1024),"match":{}}}]}
    def call(self,obj,op,args):
        self.calls.append((obj,op,copy.deepcopy(args)))
        if self.rollback is None:m.allowed(obj,op,args,proxy,tls,milter,"cert1",write=True)
        else:m.allowed_rollback(obj,op,args,proxy,tls,milter,"cert1",self.rollback)
        state="s"+str(self.state)
        if op=="get":return {"state":state,"list":copy.deepcopy(self.rows[obj])}
        assert args["ifInState"]==state
        self.writes.append(obj)
        if obj=="NetworkListener" and "destroy" in args:
            destroyed=args["destroy"]
            self.rows[obj]=[r for r in self.rows[obj] if r["id"] not in destroyed]
            self.state+=1
            return {"oldState":state,"newState":"s"+str(self.state),"destroyed":destroyed}
        if obj=="NetworkListener":
            created={}
            for i,(name,row) in enumerate(args["create"].items()):
                rid="p"+str(i);created[name]={"id":rid}
                self.rows[obj].append(dict(id=rid,**copy.deepcopy(row)))
            self.state+=1
            return {"oldState":state,"newState":"s"+str(self.state),"created":created}
        self.rows[obj][0]["certificate"]=copy.deepcopy(args["update"]["cert1"]["certificate"])
        self.state+=1
        if self.fail_cert:raise OSError("synthetic ambiguous write")
        return {"oldState":state,"newState":"s"+str(self.state),"updated":{"cert1":None}}
    def old(self,call,guard,old_digest):
        # TLS PEM parser is independently covered; this fixture does not
        # manufacture the historical real private certificate.
        state,row=tls.observe(call,guard)
        assert row["certificate"]["@type"]=="Text" and old_digest==tls.OLD_LEAF
        return state,row["id"]
    def baseline(self):
        rows={r["id"]:r for r in self.rows["NetworkListener"]}
        return m.sha(m.canonical({"listener_state":"s1","listener_rows_sha256":m.sha(m.canonical(rows)),
            "certificate_state":"s1","certificate_id":"cert1","milter_id":"milter1",
            "milter_row_sha256":m.sha(m.canonical(self.rows["MtaMilter"][0])),
            "stage_sha256":m.sha(m.canonical(self.rows["MtaStageData"][0]))}))
    def transition(self,**kw):
        opts={"expected_baseline_sha256":self.baseline(),"expected_cert_id":"cert1",
              "expected_milter_id":"milter1","expected_public_leaf_sha256":"b"*64,
              "backup_restore_verified":True,"private_trust_rehearsed":True,
              "credential_rehearsal":dict(REHEARSAL),"uid_fence_verified":True,
              "bind_profile_verified":True}|kw
        with patch.object(tls,"old_observation",side_effect=self.old):
            return m.transition(self.call,lambda:True,lambda d:self.logs.append(copy.deepcopy(d)) is None,
                                prebind,proxy,tls,milter,**opts)
class TransportTests(unittest.TestCase):
    def test_exact_source_pins(self):
        for name,pin in m.PINS.items():self.assertEqual(m.blob((ROOT/name).read_bytes()),pin,name)
    def test_only_fixed_get_projections_and_two_exact_writes(self):
        def allow(obj,op,args,write=True):
            return m.allowed(obj,op,args,proxy,tls,milter,"cert1",write=write)
        allow("Certificate","get",{"properties":["id","certificate"]},False)
        allow("SystemSettings","get",{"ids":["singleton"],"properties":["id","defaultHostname",
                                      "defaultCertificateId","includeSecrets"]},False)
        create={"ifInState":"s1","create":proxy.proxy_specs()}
        cert={"ifInState":"s1","update":{"cert1":tls.public_fields()}}
        allow("NetworkListener","set",create);allow("Certificate","set",cert)
        for obj,op,args,write in (
            ("Certificate","get",{"properties":["id","privateKey"]},False),
            ("Certificate","get",{"properties":["id","certificate"],"ids":["another"]},False),
            ("Account","get",{"properties":["id"]},False),
            ("NetworkListener","set",create,False),
            ("NetworkListener","set",{"ifInState":"s1","destroy":["old"]},True),
            ("Certificate","set",{"ifInState":"s1","update":{"another":tls.public_fields()}},True),
            ("Certificate","set",{"ifInState":"s1","update":{"cert1":{"privateKey":{"@type":"Text","secret":"fake"}}}},True),
            ("SystemSettings","set",{"ifInState":"s1","update":{"singleton":{"includeSecrets":True}}},True)):
            with self.assertRaises(m.Refused):allow(obj,op,args,write)
        with self.assertRaises(m.Refused):m.no_secrets("Certificate","get",{"list":[{"privateKey":"fake"}]})
        with self.assertRaises(m.Refused):m.no_secrets("Certificate","get",{"list":[{"value":{"secret":"fake"}}]})
    def test_combined_transaction_real_registry_modules_and_durable_intent(self):
        r=Registry();receipt=r.transition()
        self.assertEqual(r.writes,["NetworkListener","Certificate"])
        self.assertEqual(len(r.rows["NetworkListener"]),7)
        self.assertEqual(receipt["readback"]["milter_id"],"milter1")
        self.assertEqual(receipt["readback"]["certificate_id"],"cert1")
        self.assertEqual([x["schema"] for x in r.logs],[
            "KMJ_PUBLIC_PREBIND_RECOVERY_INTENT_V1","KMJ_PROXY_REGISTRY_CREATE_INTENT_V1",
            "KMJ_PROXY_REGISTRY_OWNED_V1","KMJ_PUBLIC_TLS_STAGED_REFERENCE_INTENT_V1",
            "KMJ_PUBLIC_PREBIND_RECOVERY_COMPLETE_V1"])
        self.assertFalse(receipt["tls_registry_receipt"]["actual_candidate_credentials_verified"])
        self.assertFalse(receipt["tls_registry_receipt"]["public_tls_handshake_verified"])
        self.assertFalse(receipt["actual_candidate_credentials_verified"])
        self.assertFalse(receipt["native_restart_verified"])
        self.assertFalse(receipt["production_ready"])
    def test_failed_or_ambiguous_operation_keeps_journal_no_retry(self):
        r=Registry();r.fail_cert=True
        with self.assertRaises(ValueError):r.transition()
        self.assertEqual(r.writes,["NetworkListener","Certificate"])
        self.assertEqual(r.logs[-1]["schema"],"KMJ_PUBLIC_TLS_STAGED_REFERENCE_INTENT_V1")
        self.assertFalse(any(x["schema"]=="KMJ_PUBLIC_PREBIND_RECOVERY_COMPLETE_V1" for x in r.logs))
        for change in ({"backup_restore_verified":False},{"private_trust_rehearsed":False},
                       {"uid_fence_verified":False},{"bind_profile_verified":False},
                       {"credential_rehearsal":dict(REHEARSAL,candidate_unit_credentials_verified=True)},
                       {"expected_baseline_sha256":"0"*64}):
            r=Registry()
            with self.assertRaises(ValueError):r.transition(**change)
            self.assertEqual(r.writes,[])
    def test_verified_peer_transport_and_no_automatic_retry(self):
        sent=[];connects=[]
        class Conn:
            def __init__(self,host,port,timeout):
                assert (host,port)==("127.0.0.1",m.PORT)
                self.sock=SimpleNamespace(getsockname=lambda:("127.0.0.1",45001),
                                           getpeername=lambda:("127.0.0.1",m.PORT))
            def connect(self):connects.append(1)
            def request(self,method,path,body,headers):
                self.connect();sent.append((method,path,json.loads(body),headers["Authorization"]))
            def getresponse(self):
                request=sent[-1][2]["methodCalls"][0]
                raw=m.canonical({"methodResponses":[[request[0],{"state":"s1","list":[]},request[2]]]})
                return SimpleNamespace(status=200,getheader=lambda key,default:
                    "application/json" if key=="Content-Type" else default,read=lambda n:raw)
            def close(self):pass
        p=SimpleNamespace(SOURCE=m.SOURCE,RECOVERY_PORT=m.PORT,UNIT=m.RECOVERY,STEADY_UNIT=m.CANDIDATE,
            CORE="core",REG="registry",unit_identity=lambda boot,active:321)
        boot=SimpleNamespace(show=lambda unit:{"ActiveState":"inactive","MainPID":"0"},
            sockets=lambda connected:[],socket_rows=lambda rows:[("127.0.0.1:"+str(m.PORT),"127.0.0.1:45001",{321})])
        with patch.object(m.os,"getuid",return_value=0),patch.object(m.os,"geteuid",return_value=0), \
             patch.object(m.socket,"gethostname",return_value="KMJ-elite"), \
             patch.object(m,"instance",return_value="a"*64),patch.object(m.http.client,"HTTPConnection",Conn):
            t=m.Transport(p,boot,321,"a"*48,lambda:True,proxy,tls,milter,"cert1")
            self.assertEqual(t.call("Certificate","get",{"properties":["id","certificate"]}),{"state":"s1","list":[]})
            self.assertEqual(len(sent),1);self.assertEqual(len(connects),1)
            with self.assertRaises(m.Refused):t.call("Certificate","set",{"ifInState":"s1","update":{"cert1":tls.public_fields()}})
            self.assertEqual(len(sent),1)
            with patch.object(boot,"socket_rows",return_value=[]),patch.object(m.time,"sleep"):
                with self.assertRaisesRegex(m.Refused,"READ_REFUSED"):t.call("Certificate","get",{"properties":["id","certificate"]})
            self.assertEqual(len(sent),1);self.assertEqual(len(connects),2)
    def test_completed_rollback_uses_fresh_cas_after_certificate_revision(self):
        r=Registry();before=copy.deepcopy(r.rows);receipt=r.transition()
        pin=m.sha(m.canonical(receipt));pem=before["Certificate"][0]["certificate"]["value"]
        key="synthetic-test-key"
        with patch.object(tls,"leaf",return_value=tls.OLD_LEAF), \
             patch.object(tls,"old_observation",side_effect=r.old):
            r.rollback=m.rollback_plan(receipt,pin,pem,key,tls,proxy)
            out=m.rollback_completed(r.call,lambda:True,lambda d:r.logs.append(copy.deepcopy(d)) is None,
                prebind,proxy,tls,milter,receipt,expected_record_sha256=pin,
                old_pem=pem,old_key=key,rollback_material_verified=True)
        self.assertEqual(r.rows,before)
        self.assertEqual(r.writes,["NetworkListener","Certificate","Certificate","NetworkListener"])
        self.assertTrue(out["owned_only_listener_restore_verified"])
        self.assertTrue(out["old_certificate_registry_restored"])
        self.assertFalse(out["old_private_tls_handshake_verified"])
        self.assertFalse(out["production_ready"])
        self.assertNotIn(key,json.dumps(r.logs))
        destroy=[args for obj,op,args in r.calls if op=="set" and "destroy" in args]
        self.assertEqual(destroy,[{"ifInState":"s4","destroy":["p0","p1","p2","p3"]}])
    def test_rollback_refuses_partial_or_drifted_receipts_and_foreign_destroy(self):
        r=Registry();receipt=r.transition();pin=m.sha(m.canonical(receipt))
        pem="synthetic-old-certificate";key="synthetic-test-key"
        with patch.object(tls,"leaf",return_value=tls.OLD_LEAF):
            r.rollback=m.rollback_plan(receipt,pin,pem,key,tls,proxy)
            for obj,args in (
                ("NetworkListener",{"ifInState":"s3","destroy":["l0","p1","p2","p3"]}),
                ("Certificate",{"ifInState":"s3","update":{"cert1":{"privateKey":{"@type":"Text","secret":"foreign"}}}})):
                with self.assertRaises(m.Refused):
                    m.allowed_rollback(obj,"set",args,proxy,tls,milter,"cert1",r.rollback)
            with self.assertRaises(m.Refused):
                m.rollback_plan(receipt,"0"*64,pem,key,tls,proxy)
            with self.assertRaises(m.Refused):
                m.rollback_plan({"schema":"KMJ_PROXY_REGISTRY_OWNED_V1"},pin,pem,key,tls,proxy)
            r.state+=1
            with self.assertRaisesRegex(m.Refused,"COMPLETE_READBACK_DRIFT"):
                m.rollback_completed(r.call,lambda:True,lambda _:True,prebind,proxy,tls,milter,
                    receipt,expected_record_sha256=pin,old_pem=pem,old_key=key,rollback_material_verified=True)
        self.assertEqual(r.writes,["NetworkListener","Certificate"])

if __name__=="__main__":unittest.main()
