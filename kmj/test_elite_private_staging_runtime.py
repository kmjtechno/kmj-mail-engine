"""Offline tests only; no host service/DB/port writes and no real credentials."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

def load(name):
    spec=importlib.util.spec_from_file_location(name.replace("-","_"),
        Path(__file__).with_name(name+".py"))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

install=load("elite-private-runtime-install")
boot=load("elite-private-bootstrap-supervisor")
orchestrate=load("elite-private-recovery-orchestration")
activate=load("elite-private-activate")
transport=load("elite-private-recovery-transport")
tls=load("elite-private-tls")

class PrivateRuntimeTests(unittest.TestCase):
    NOW=1796457600
    def manifest(self,**change):
        x={"schema":1,"scope":"ELITE_STAGING_ONLY","host":"KMJ-elite",
            "source_sha":install.SOURCE,"cargo_lock_sha256":install.LOCK,
            "binary_sha256":install.BINARY,"binary_bytes":install.BYTES,
            "ci_run_id":install.CI,"issued_at":self.NOW-10,"expires_at":self.NOW+20}
        x.update(change);return json.dumps(x).encode()
    def verify(self,raw):
        with patch.object(install,"MANIFEST",hashlib.sha256(raw).hexdigest()):
            return install.verify_manifest_pins(raw,self.NOW)
    def test_manifest_pins_and_expiry(self):
        self.assertEqual(self.verify(self.manifest())["source_sha"],install.SOURCE)
        for change in ({"scope":"PRODUCTION"},{"source_sha":"0"*40},
                       {"ci_run_id":False},{"binary_bytes":1},
                       {"expires_at":self.NOW},{"issued_at":self.NOW+1}):
            with self.subTest(change=change),self.assertRaises(install.Refused):
                self.verify(self.manifest(**change))
    def test_manifest_hash_must_match(self):
        with self.assertRaises(install.Refused):
            install.verify_manifest_pins(self.manifest(),self.NOW)
    def test_runtime_requires_fixed_root_operation(self):
        with patch.object(install.os,"getuid",return_value=123):
            with self.assertRaises(install.Refused):install.main()
    def test_bootstrap_requires_fixed_root_operation(self):
        with patch.object(boot.os,"getuid",return_value=123):
            with self.assertRaises(boot.Refused):boot.main()
    def test_activation_requires_fixed_root_operation(self):
        with patch.object(activate.os,"getuid",return_value=123):
            with self.assertRaises(activate.Refused):activate.main()
    def test_missing_runtime_receipt_is_not_created(self):
        with patch.object(activate,"trusted_read",side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError):activate.verify_policy()
    def test_parse_established_server_side_peer(self):
        rows=boot.socket_rows([
            '0 0 127.0.0.1:28444 127.0.0.1:51234 users:(("mail",pid=123,fd=9))',
            '0 0 127.0.0.1:51234 127.0.0.1:28444 users:(("python",pid=1,fd=7))'])
        self.assertEqual(rows[0],("127.0.0.1:28444","127.0.0.1:51234",{123}))
        with patch.object(boot,"current_pid",return_value=123),patch.object(boot,"sockets",return_value=[
            '0 0 127.0.0.1:28444 127.0.0.1:51234 users:(("mail",pid=123,fd=9))']):
            self.assertTrue(boot.peer_guard(123,("127.0.0.1",51234),("127.0.0.1",28444)))
    def test_peer_guard_rejects_changed_pid(self):
        with patch.object(boot,"current_pid",return_value=456):
            with self.assertRaises(boot.Refused):
                boot.peer_guard(123,("127.0.0.1",51234),("127.0.0.1",28444))
    def test_peer_guard_rejects_public_endpoint(self):
        with self.assertRaises(boot.Refused):
            boot.peer_guard(123,("127.0.0.1",51234),("192.0.2.1",28444))
    def test_recovery_transport_requires_credentials_and_peer_guard(self):
        with self.assertRaises(transport.Refused):
            transport.RecoveryTransport("short",lambda a,b:True)
        with self.assertRaises(transport.Refused):
            transport.RecoveryTransport("x"*40,None)
    def test_peer_rejection_closes_before_auth(self):
        class FakeSocket:
            def getsockname(self):return ("127.0.0.1",51234)
            def getpeername(self):return ("127.0.0.1",28444)
            def close(self):pass
        c=transport.GuardedConnection(lambda local,remote:False)
        def connected(_):c.sock=FakeSocket()
        with patch.object(transport.http.client.HTTPConnection,"connect",connected):
            with self.assertRaises(transport.Refused):c.connect()
        self.assertIsNone(c.sock)
    def test_socket_activation_rejects_wrong_pid_bind_or_extra_listener(self):
        ok=[("127.0.0.1",p,{123}) for p in activate.PORTS]
        activate.validate_socket_rows(ok,123)
        for rows in (ok+[("127.0.0.1",9876,{123})],
                     [("0.0.0.0",p,{123}) for p in activate.PORTS],
                     [("127.0.0.1",p,{456}) for p in activate.PORTS]):
            with self.assertRaises(activate.Refused):activate.validate_socket_rows(rows,123)
        with self.assertRaises(activate.Refused):activate.validate_socket_rows(ok)
    def test_activation_failure_stops_only_fixed_private_unit(self):
        with patch.object(activate,"production_healthy"),patch.object(activate,"verify_policy"),patch.object(activate,"show",return_value={"ActiveState":"inactive"}),patch.object(activate,"require_service_identity"),patch.object(activate,"listener_rows",return_value=[]),patch.object(activate,"run") as run,patch.object(activate,"stop_private") as stop:
            run.return_value.returncode=1
            with self.assertRaises(activate.Refused):activate.activate()
            stop.assert_called_once_with()
            self.assertEqual(run.call_args.args[0],[activate.SYSTEMCTL,"start",activate.UNIT])
    def test_bootstrap_ack_does_not_claim_running_service(self):
        c=orchestrate.contract
        cfg={"@type":"PostgreSql","host":"127.0.0.1","port":5432,"database":c.DB,
            "authUsername":c.ROLE,"authSecret":{"@type":"Value","secret":"s"*40},
            "poolMaxConnections":4,"useTls":False,"allowInvalidCerts":False}
        raw=json.dumps(cfg).encode()
        def fake(body):
            method,args,tag=json.loads(body)["methodCalls"][0]
            result={"list":[{"id":"boot"}]} if method.endswith("/get") else {"updated":{"boot":None}}
            return json.dumps({"methodResponses":[[method,result,tag]]}).encode()
        result=orchestrate.initial_bootstrap(fake,raw,hashlib.sha256(raw).hexdigest())
        self.assertTrue(result["bootstrap_update_acknowledged"])
        self.assertFalse(result["registry_verified"])
    def test_invalid_certificate_fails_without_network(self):
        with self.assertRaises(orchestrate.contract.ContractError):
            orchestrate.certificate_payload("invalid","invalid")
    def test_tls_refuses_nonroot_before_filesystem(self):
        with patch.object(tls.os,"getuid",return_value=123):
            with self.assertRaises(tls.Refused):tls.generate(Path("/not-used"))

class PrivateCredentialACLTests(unittest.TestCase):
    def test_systemd_acl_positive_and_negative_cases(self):
        import struct
        from types import SimpleNamespace
        module=load("elite-private-recovery-launch")
        uid=12345
        entries=[(1,4,0xffffffff),(2,4,uid),(4,0,0xffffffff),
                 (16,4,0xffffffff),(32,0,0xffffffff)]
        def acl(rows):
            return struct.pack("<I",2)+b"".join(struct.pack("<HHI",*row) for row in rows)
        meta=SimpleNamespace(st_mode=0o100440,st_uid=0,st_gid=0)
        with patch.object(module.os,"fstatvfs",return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            for rows,expected in [(entries,True),(entries+[(2,4,uid+1)],False),
                ([r if r[0]!=4 else (4,4,0xffffffff) for r in entries],False),
                ([r if r[0]!=32 else (32,4,0xffffffff) for r in entries],False)]:
                with patch.object(module.os,"getxattr",return_value=acl(rows)):
                    self.assertIs(module.private_credential_access(99,meta,uid),expected)
            with patch.object(module.os,"getxattr",side_effect=OSError):
                self.assertFalse(module.private_credential_access(99,meta,uid))
            self.assertTrue(module.private_credential_access(99,SimpleNamespace(st_mode=0o100400,st_uid=uid,st_gid=uid),uid))
        with patch.object(module.os,"fstatvfs",return_value=SimpleNamespace(f_flag=0)):
            self.assertFalse(module.private_credential_access(99,meta,uid))


class NetworkConfinementTests(unittest.TestCase):
    def test_filter_decisions(self):
        import socket
        module=load("elite-private-network-confinement")
        def verdict(machine,nr,domain=0,kind=0,protocol=0,arch=None):
            expected={"x86_64":0xc000003e,"aarch64":0xc00000b7}[machine]
            data={0:nr,4:expected if arch is None else arch,16:domain,24:kind,32:protocol}
            program=module.socket_filter_program(machine)
            pc=0; a=0
            for _ in range(len(program)+1):
                code,jt,jf,k=program[pc]
                if code==0x20:a=data[k];pc+=1
                elif code==0x15:pc+=1+(jt if a==k else jf)
                elif code==0x45:pc+=1+(jt if a&k else jf)
                elif code==0x54:a&=k;pc+=1
                elif code==0x06:return k
                else:raise AssertionError("Unexpected filter instruction")
            raise AssertionError("Filter did not terminate")
        allow=0x7fff0000
        deny=0x00050001
        for machine,nr in (("x86_64",41),("aarch64",198)):
            for proto in (0,socket.IPPROTO_TCP):
                self.assertEqual(verdict(machine,nr,socket.AF_INET,socket.SOCK_STREAM,proto),allow)
            self.assertEqual(verdict(machine,nr,socket.AF_UNIX,socket.SOCK_STREAM),allow)
            self.assertEqual(verdict(machine,nr,socket.AF_INET,socket.SOCK_DGRAM),deny)
            self.assertEqual(verdict(machine,nr,socket.AF_INET6,socket.SOCK_STREAM),deny)
            self.assertEqual(verdict(machine,nr,socket.AF_INET,socket.SOCK_STREAM,132),deny)
            for call in (425,426,427):self.assertEqual(verdict(machine,call),deny)
            self.assertEqual(verdict(machine,nr,arch=0),0x80000000)
        self.assertEqual(verdict("x86_64",0x40000029),deny)

    def test_ports_fail_closed(self):
        module=load("elite-private-network-confinement")
        module.ports_valid((28444,),(5432,))
        for bind,connect in (((),(5432,)),((0,),(5432,)),((28444,28444),(5432,)),((28444,),(65536,)),((True,),(5432,))):
            with self.assertRaises(module.Refused):module.ports_valid(bind,connect)

class ConsolidatedDeploymentTests(unittest.TestCase):
    def review(self,module):
        head="a"*40
        return {"schema":1,"scope":"INDEPENDENT_EXACT_HEAD_PRIVATE_DEPLOYMENT_REVIEW",
                "repository":"kmjtechno/kmj-mail-engine","pull_request":29,"head":head,
                "signed_source":module.SOURCE,"reviewer":"independent-reviewer","review_id":123,
                "reviewed_commit":head,"ci_head":head,
                "ci_checks":{name:"success" for name in ("private-runtime-contract",
                    "private-bootstrap-contract","linux-community","source-contract","policy-regression")},
                "artifacts":{name:"b"*64 for name in module.FILES},
                "issued_at":1000,"expires_at":1500}
    def test_review_exact_head_green_complete_only(self):
        module=load("elite-private-reviewed-deploy")
        module.check_review(self.review(module),1100)
        for field,value in (("ci_head","c"*40),("reviewed_commit","c"*40),
                            ("expires_at",1099),("review_id",0),("signed_source","0"*40)):
            p=self.review(module);p[field]=value
            with self.subTest(field=field),self.assertRaises(module.Refused):module.check_review(p,1100)
        for field,key,value in (("ci_checks","linux-community","pending"),
                                ("ci_checks","private-runtime-contract","failure"),
                                ("artifacts","elite-private-network-confinement.py","missing")):
            p=self.review(module);p[field][key]=value
            with self.subTest(field=field,key=key),self.assertRaises(module.Refused):module.check_review(p,1100)
        p=self.review(module);del p["artifacts"]["elite-private-qualification.py"]
        with self.assertRaises(module.Refused):module.check_review(p,1100)
    def test_qualification_refuses_without_actual_bootstrap_receipt(self):
        q=load("elite-private-qualification")
        with patch.object(q,"read",side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError):q.check_policy(1100)
    def test_qualification_never_accepts_untrusted_json_duplicates(self):
        q=load("elite-private-qualification")
        with self.assertRaises(q.Refused):q.strict(b'{"scope":"valid","scope":"invalid"}')

class NativeBootstrapResumeTests(unittest.TestCase):
    def setUp(self):
        self.resume=load("elite-private-bootstrap-resume")
        self.contract=load("elite-private-bootstrap-contract")
        self.cfg={"@type":"PostgreSql","host":"127.0.0.1","port":5432,
            "database":"kmj_mail_engine_staging","authUsername":"kmj_mail_engine_staging_svc",
            "authSecret":{"@type":"Value","secret":"x"*48},"poolMaxConnections":4,
            "useTls":False,"allowInvalidCerts":False}
    def test_native_serialized_defaults_and_exact_secret(self):
        full=dict(self.cfg,connectTimeout=15000,responseTimeout=120000,poolRecyclingMethod="fast",options=None)
        raw=json.dumps(self.cfg).encode()
        self.assertTrue(self.resume.native_datastore(self.cfg,full))
        self.assertEqual(self.contract.persisted_datastore(raw,hashlib.sha256(raw).hexdigest(),json.dumps(full).encode()),self.cfg)
        for change in ({"connectTimeout":15001},{"responseTimeout":True},
                       {"poolRecyclingMethod":"verified"},{"options":"changed"},
                       {"host":"127.0.0.2"},{"authSecret":{"@type":"Value","secret":"y"*48}},
                       {"readReplicas":[]},{"poolMaxConnections":True}):
            with self.subTest(change=list(change)),self.assertRaises(self.resume.Refused):
                self.resume.native_datastore(self.cfg,dict(full,**change))
            with self.assertRaises(self.contract.ContractError):
                self.contract.persisted_datastore(raw,hashlib.sha256(raw).hexdigest(),json.dumps(dict(full,**change)).encode())
        with self.assertRaises(self.resume.Refused):
            self.resume.native_datastore(self.cfg,self.cfg)
    def test_native_singleton_notfound_only_after_initialization(self):
        def body(result,method="x:Bootstrap/get",tag="kmj-private"):
            return json.dumps({"methodResponses":[[method,result,tag]]}).encode()
        self.assertEqual(self.resume.singleton_from_initialized_bootstrap(body({"list":[],"notFound":["singleton"]}),self.contract),"singleton")
        for raw in (body({"list":[{"id":"singleton"}],"notFound":[]}),
                    body({"list":[],"notFound":[]}),
                    body({"list":[],"notFound":["one","two"]}),
                    body({"list":[],"notFound":["singleton"]},"error")):
            with self.assertRaises(self.resume.Refused):
                self.resume.singleton_from_initialized_bootstrap(raw,self.contract)
    def test_native_admin_is_preserved_without_allowing_unknown_accounts(self):
        admin={"id":"admin-id","@type":"User","name":"admin","domainId":"domain-id",
               "roles":{"@type":"Admin"},"description":"System administrator"}
        self.assertEqual(self.resume.expected_admin({"list":[admin]},self.contract,"domain-id"),"admin-id")
        self.assertEqual(self.contract.require_native_admin({"list":[admin]},"domain-id"),"admin-id")
        for change in ({"name":"other"},{"roles":{"@type":"User"}},
                       {"description":"custom"},{"domainId":"other"}):
            with self.assertRaises(self.resume.Refused):
                self.resume.expected_admin({"list":[dict(admin,**change)]},self.contract,"domain-id")
        with self.assertRaises(self.contract.ContractError):
            self.resume.expected_admin({"list":[admin,dict(admin,id="another") ]},self.contract,"domain-id")
    def test_duplicate_json_and_wrong_resume_scope_refused(self):
        with self.assertRaises(self.resume.Refused):self.resume.strict(b'{"options":null,"options":"changed"}')
        with patch.object(self.resume.os,"getuid",return_value=1000):
            with self.assertRaises(self.resume.Refused):self.resume.main()

class ResumeCIProviderTests(unittest.TestCase):
    def setUp(self):
        self.resume=load("elite-private-bootstrap-resume")
        self.head="a"*40
        self.names=("linux-community","policy-regression","source-contract","author-policy",
                    "private-runtime-contract","private-bootstrap-contract","Check","Trivy")
    def checks(self):
        rows=[{"name":n,"head_sha":self.head,"status":"completed","conclusion":"success",
               "app":{"slug":"github-advanced-security" if n=="Trivy" else "github-actions"}}
              for n in self.names]
        return {"total_count":len(rows),"check_runs":rows}
    def test_observed_eight_successful_checks(self):
        self.assertEqual(self.resume.validate_checks(self.checks(),self.head)["Trivy"],
                         "github-advanced-security")
    def test_ci_rejects_untrusted_providers_failed_checks_and_incomplete_evidence(self):
        for index,change in ((0,{"app":{"slug":"github-advanced-security"}}),
                             (7,{"app":{"slug":"unknown-app"}}),
                             (7,{"conclusion":"failure"}),(7,{"head_sha":"b"*40}),
                             (7,{"status":"in_progress"}),(7,{"name":"linux-community"})):
            d=self.checks();d["check_runs"][index].update(change)
            with self.subTest(index=index,change=change),self.assertRaises(self.resume.Refused):
                self.resume.validate_checks(d,self.head)
        d=self.checks();d["total_count"]+=1
        with self.assertRaises(self.resume.Refused):self.resume.validate_checks(d,self.head)
        d=self.checks();del d["check_runs"][5];d["total_count"]-=1
        with self.assertRaises(self.resume.Refused):self.resume.validate_checks(d,self.head)
    def test_policy_window_is_bounded_by_signed_manifest_and_preserves_pins(self):
        prior={"scope":"fixed","source_sha":"a"*40,"config_sha256":"b"*64,
               "issued_at":1,"expires_at":3601}
        self.assertEqual(self.resume.fresh_policy(prior,4000,9000),
                         dict(prior,issued_at=4000,expires_at=7600))
        self.assertEqual(self.resume.fresh_policy(prior,4000,5200),
                         dict(prior,issued_at=4000,expires_at=5200))
        self.assertEqual(prior["issued_at"],1)
        with self.assertRaises(self.resume.Refused):self.resume.fresh_policy(prior,4000,4899)

class QualificationLiveReadbackTests(unittest.TestCase):
    def setUp(self):
        self.q=load("elite-private-qualification")
    def witness(self,sender,recipient,nonce):
        m=self.q.EmailMessage(policy=self.q.policy.SMTP)
        m["From"]=sender+"@"+self.q.DOMAIN
        m["To"]=recipient+"@"+self.q.DOMAIN
        m["Subject"]="KMJ private witness "+nonce
        m["Message-ID"]="<"+nonce+"@"+self.q.DOMAIN+">"
        m.set_content("KMJ synthetic private qualification "+nonce)
        return m,nonce
    def test_jmap_https_connector_is_not_shadowed_by_request_function(self):
        from unittest.mock import Mock
        connection=Mock()
        response=connection.getresponse.return_value
        response.status=200
        response.getheader.side_effect=lambda name,default="": {
            "Content-Type":"application/json","Content-Encoding":"identity"}.get(name,default)
        response.read.return_value=b'{"ok":true}'
        with patch.object(self.q,"HTTPSConnection",return_value=connection) as factory:
            self.assertEqual(self.q.http(None,"alpha@"+self.q.DOMAIN,"synthetic","/jmap/session"),{"ok":True})
            factory.assert_called_once_with("127.0.0.1",28443,context=None,timeout=10)
            connection.close.assert_called_once()
    def test_imap_fresh_uid_inventory_and_exact_content(self):
        from unittest.mock import Mock
        own=self.witness("beta","alpha","a"*32)
        other=self.witness("alpha","beta","b"*32)
        client=Mock()
        client.noop.return_value=("OK",[b""])
        payload=own[0].as_bytes()
        client.uid.side_effect=[("OK",[b"1"]),("OK",[b"1 (UID 1 RFC822.SIZE "+str(len(payload)).encode()+b")"]),
                                ("OK",[(b"1 (UID 1 BODY[]",payload),b")"])]
        self.q.check_imap_witness(client,own,other,"alpha@"+self.q.DOMAIN,"beta@"+self.q.DOMAIN)
        client.noop.assert_called_once()
        client.uid.assert_any_call("SEARCH",None,"ALL")
        client.uid.assert_any_call("FETCH",b"1","(BODY.PEEK[])")
    def test_imap_foreign_and_duplicate_witness_rejected(self):
        from unittest.mock import Mock
        own=self.witness("beta","alpha","a"*32)
        other=self.witness("alpha","beta","b"*32)
        for observed in (other[0],own[0]):
            with patch.object(self.q,"imap_ids",return_value=[b"1",b"2"]),patch.object(self.q,"imap_message",side_effect=[own[0],observed]):
                with self.assertRaises(self.q.Refused):
                    self.q.check_imap_witness(Mock(),own,other,"alpha@"+self.q.DOMAIN,"beta@"+self.q.DOMAIN)
    def test_jmap_complete_inventory_not_search_index_and_cross_account_leak(self):
        own=self.witness("beta","alpha","a"*32)
        other=self.witness("alpha","beta","b"*32)
        a={"id":"a1","subject":str(own[0]["Subject"]),"messageId":[own[1]+"@"+self.q.DOMAIN],
           "from":[{"email":"beta@"+self.q.DOMAIN}],"to":[{"email":"alpha@"+self.q.DOMAIN}]}
        b={"id":"b1","messageId":[other[1]+"@"+self.q.DOMAIN]}
        query=("Email/query",{"accountId":"aid","position":0,"total":1,"ids":["a1"]})
        get=("Email/get",{"accountId":"aid","notFound":[],"list":[a]})
        with patch.object(self.q,"call",side_effect=[query,get]) as call:
            self.assertEqual(self.q.check_jmap_witness(None,"alpha@"+self.q.DOMAIN,"synthetic","aid",own,other,"beta@"+self.q.DOMAIN),"a1")
            self.assertEqual(call.call_args_list[0].args[-1],{"accountId":"aid","limit":129,"calculateTotal":True})
        with patch.object(self.q,"jmap_messages",return_value=[a,b]):
            with self.assertRaises(self.q.Refused):
                self.q.check_jmap_witness(None,"alpha@"+self.q.DOMAIN,"synthetic","aid",own,other,"beta@"+self.q.DOMAIN)
        with patch.object(self.q,"call",return_value=("Email/query",{"accountId":"aid","position":0,"total":2,"ids":["a1"]})):
            with self.assertRaises(self.q.Refused):
                self.q.jmap_messages(None,"alpha@"+self.q.DOMAIN,"synthetic","aid")
    def test_qualification_resume_keeps_real_bootstrap_timestamp(self):
        from unittest.mock import Mock
        r=load("elite-private-bootstrap-resume")
        p={"source_sha":r.SOURCE,"config_sha256":"a"*64,"issued_at":1000,"expires_at":4600,
           "recovery_policy_sha256":"b"*64}
        q=Mock();q.EVIDENCE=Path("/not-real-evidence.json")
        raw=b'{"issued_at":1100}'
        with patch.object(r,"trusted_read",return_value=raw),patch.object(r.os.path,"lexists",return_value=False):
            historical,evidence=r.historical_bootstrap_policy(p,q,None,None,b"cfg")
            self.assertEqual(historical,p);self.assertEqual(evidence,raw)
            q.verify_bootstrap.assert_called_once_with(p,None,None,b"cfg")
            with self.assertRaises(r.Refused):
                r.historical_bootstrap_policy(dict(p,issued_at=1200),q,None,None,b"cfg")

if __name__=="__main__":unittest.main()
