"""Pure synthetic contracts for fail-closed private production resume checkpoint.

No Elite files, credentials, mail, TCP ports or database touched in CI.
"""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock,patch
from types import SimpleNamespace

path=Path(__file__).with_name("elite-private-production-resume-audit.py")
spec=importlib.util.spec_from_file_location("kmj_production_resume_audit",path)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
def basic():
    return {
        "Domain":[{"id":"domain","name":"kmjtechno.com"}],
        "Account":[{"id":"admin","name":"admin"}],
        "Certificate":[],"NetworkListener":[],
        "MtaStageRcpt":[{"id":"singleton"}],"SystemSettings":[{"id":"singleton"}]
    }
class CheckpointAuditTests(unittest.TestCase):
    def setUp(self):
        self.p=SimpleNamespace(DOMAIN="kmjtechno.com",ACCOUNTS=("info","mail-pilot","qa-private"))
    def test_original_review_source_pinned(self):
        self.assertEqual(m.PROFILE_SHA,
            "28980016c708769c0874cc05ebbd0cc6360c8a493567632ba834af2d4a07ee39")
        self.assertEqual(m.REVIEWED_PROFILE_HEAD,
            "b57bcba74a111209a31f680d27bc88d859d5370a")
        self.assertEqual(m.REVIEWER_HELPER_SHA,
            "956448ceb58320794384772d1e0fb284691ca3246d2d88e7444a4551bc5ca895")
    def test_clean_original_registry_baseline(self):
        c=m.classify_registry(self.p,basic())
        self.assertEqual(c["class"],"INITIAL_BOOTSTRAP_ONLY")
        self.assertEqual(c["account_count"],1)
        self.assertEqual(c["listener_count"],0)
    def test_any_provision_attempt_persists_as_partial(self):
        for kind,row in (
            ("Account",{"id":"info","name":"info"}),
            ("Certificate",{"id":"cert","name":"private"}),
            ("NetworkListener",{"id":"listener","name":"kmj-prod-smtp"})):
            source=basic()
            source[kind].append(row)
            c=m.classify_registry(self.p,source)
            self.assertEqual(c["class"],"EXISTING_REGISTRY_MUTATIONS_BLOCKED")
    def test_foreign_account_and_domain_refused(self):
        for rows in (
            dict(basic(),Account=[{"id":"admin","name":"admin"},{"id":"x","name":"outsider"}]),
            dict(basic(),Domain=[{"id":"d","name":"external.example"}]),
            dict(basic(),Domain=basic()["Domain"]+[{"id":"other","name":"kmjtechno.com"}]),
            dict(basic(),Account=[{"id":"id","name":"info"}]),
            dict(basic(),MtaStageRcpt=[]),
            dict(basic(),SystemSettings=[]),
            dict(basic(),Domain=[])):
            with self.assertRaises(m.Refused):m.classify_registry(self.p,rows)
    def test_duplicate_registry_ids_and_missing_fields_refused(self):
        for rows in (
            dict(basic(),Account=[{"id":"x","name":"admin"},{"id":"x","name":"info"}]),
            dict(basic(),Certificate=[{"id":"a"}]*2),
            dict(basic(),Account=[{}]),
            dict(basic(),bogus=[])):
            with self.assertRaises(m.Refused):m.classify_registry(self.p,rows)
    def test_get_only_recovery_inspector_always_stops(self):
        services=Mock()
        services.DOMAIN="kmjtechno.com"
        services.ACCOUNTS=("info","mail-pilot","qa-private")
        services.start_recovery.return_value=12345
        services.registry.side_effect=lambda boot,pid,password,obj,op,args: (
            {"list":basic()[obj]} if op=="get" and args=={"properties":{
                "Domain":["id","name"],"Account":["id","name"],"Certificate":["id"],
                "NetworkListener":["id","name"],"MtaStageRcpt":["id"],
                "SystemSettings":["id"]}[obj]} else None)
        s=m.get_registry(services,Mock(),"synthetic-only")
        self.assertEqual(s["class"],"INITIAL_BOOTSTRAP_ONLY")
        self.assertEqual(services.start_recovery.call_count,1)
        self.assertEqual(services.stop_recovery.call_count,1)
        self.assertEqual(services.registry.call_count,6)
        self.assertTrue(all(call.args[4]=="get" for call in services.registry.call_args_list))
    def test_registry_failure_stops_recovery(self):
        p=Mock()
        p.start_recovery.return_value=123
        p.registry.side_effect=RuntimeError("synthetic")
        with self.assertRaises(RuntimeError):m.get_registry(p,Mock(),"synthetic-only")
        p.stop_recovery.assert_called_once()
    def test_service_stop_error_fails_closed(self):
        p=Mock()
        p.start_recovery.return_value=123
        p.registry.side_effect=RuntimeError("synthetic")
        p.stop_recovery.side_effect=OSError("stop failed")
        with self.assertRaises(OSError):m.get_registry(p,Mock(),"synthetic-only")
        p.stop_recovery.assert_called_once()
    def test_review_not_skipped_for_mutating_probe(self):
        for args in ((33,"a"*40,b"source"),(34,"short",b"source")):
            with self.assertRaises(m.Refused):m.admit_probe(*args)
    def test_admin_credential_shape_and_no_echo(self):
        p=SimpleNamespace(ETC=Path("/etc/kmj-mail-engine/production-candidate"))
        with patch.object(m,"trusted_root",return_value=b"X"*64+b"\n"):
            self.assertEqual(m.owner_token(p),"X"*64)
        with patch.object(m,"trusted_root",return_value=b"short\n"):
            with self.assertRaises(m.Refused):m.owner_token(p)
    def test_renewal_refuses_unneeded_policy_without_file_access(self):
        p=Mock()
        with patch.object(m.time,"time",return_value=1_000_000):
            with self.assertRaisesRegex(m.Refused,"POLICY_RENEWAL_NOT_NEEDED"):
                m.renew_policy(p,{"expires_at":1_010_000},b"pin")
        p.assert_not_called()
    def test_renew_policy_preserves_scope_by_construction(self):
        import inspect
        src=inspect.getsource(m.renew_policy)
        self.assertIn("updated=dict(existing,issued_at=now,expires_at=now+3600)",src)
        self.assertIn('existing["profile_sha256"]==sha(original_raw)',src)
        self.assertIn('os.replace(tmp,policy_path)',src)
        self.assertNotIn("p.pgsql(",src)
        self.assertNotIn("p.provision(",src)
        self.assertNotIn("p.start_recovery(",src)
    def test_resume_requires_unexpired_policy_and_immutable_original(self):
        fake=Mock()
        state={"policy_remaining":599,"policy":{"profile_sha256":m.sha(b"old")}}
        boot=Mock()
        with self.assertRaisesRegex(m.Refused,"RESUME_POLICY_NEEDS_RENEWAL"):
            m.resume_clean_candidate(fake,boot,state,b"old")
        boot.assert_not_called()
        fake.assert_not_called()
        state["policy_remaining"]=1000
        with self.assertRaisesRegex(m.Refused,"RESUME_REVIEWED_PROFILE_PIN"):
            m.resume_clean_candidate(fake,boot,state,b"different")
        fake.assert_not_called()

    def test_resume_refuses_candidate_state_already_mutated(self):
        from pathlib import Path
        p=Mock()
        p.ETC=Path("/synthetic/etc")
        p.STEADY_PATH=Path("/synthetic/steady")
        p.RUNTIME=Path("/synthetic/releases/id/kmj-mail-engine")
        state={"policy_remaining":1200,"policy":{"profile_sha256":m.sha(b"original")}}
        with patch.object(m.os.path,"lexists",return_value=True):
            with self.assertRaisesRegex(m.Refused,"RESUME_ALREADY_ATTEMPTED"):
                m.resume_clean_candidate(p,Mock(),state,b"original")
        p.start_recovery.assert_not_called()
        p.provision.assert_not_called()

    def test_resume_clean_checkpoint_provisions_only_after_exact_get_readback(self):
        from pathlib import Path
        p=Mock()
        p.ETC=Path("/synthetic/etc")
        p.CA=Path("/synthetic/etc/tls/ca.pem")
        p.RUNTIME=Path("/synthetic/releases/source/kmj-mail-engine")
        p.STEADY_PATH=Path("/synthetic/steady")
        p.RECOVERY_PORT=38444
        p.PORTS={"smtp":3527,"imap":3993,"http":38443}
        p.SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
        p.DOMAIN="kmjtechno.com"
        p.ACCOUNTS=("info","mail-pilot","qa-private")
        import json
        p.canonical.side_effect=lambda d:(json.dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode()
        cfg={"key":"synthetic"}
        accounts={"info":"A"*64,"mail-pilot":"B"*64,"qa-private":"C"*64}
        config_raw=p.canonical(cfg)
        accounts_raw=p.canonical({"domain":p.DOMAIN,"accounts":accounts})
        policy={"profile_sha256":m.sha(b"original"),"config_sha256":m.sha(config_raw),
                "expires_at":20000000}
        state={"policy_remaining":1200,"policy":policy,"config":cfg,
               "review":{"pr":33,"reviewer":"nskmedia"}}
        basic_responses=basic()
        p.start_recovery.return_value=123
        def api(_,pid,secret,kind,op,args):
            self.assertEqual(pid,123)
            self.assertEqual(op,"get")
            return {"list":basic_responses[kind]}
        p.registry.side_effect=api
        p.rows.side_effect=lambda result,count:result["list"]
        p.oid.side_effect=lambda value:value
        p.provision.return_value={
            "domain_id":"domain",
            "account_ids":{"info":"i","mail-pilot":"m","qa-private":"q"},
            "listener_ids":{"smtp":"s","imap":"i","http":"h"},
            "certificate_id":"c"}
        p.unit_identity.return_value={"ActiveState":"inactive"}
        boot=Mock()
        boot.show.return_value={"ActiveState":"active"}
        stored={}
        def trusted(path,*_args):
            name=Path(path).name
            if name=="config.json":return config_raw
            if name=="accounts.json":return accounts_raw
            if name=="ca.pem":return b"C"*800
            if name=="server.pem":return b"D"*800
            if name=="server.key":return b"E"*800
            if name=="bootstrap-evidence.json":return stored["evidence"]
            self.fail("unexpected file "+name)
        def write(_,data):stored["evidence"]=data
        p.write.side_effect=write
        with patch.object(m,"read_accounts",return_value=accounts),\
             patch.object(m,"trusted_root",side_effect=trusted),\
             patch.object(m,"owner_token",return_value="synthetic"),\
             patch.object(m.os.path,"lexists",return_value=False),\
             patch.object(m.time,"time",return_value=19999600),\
             patch.object(Path,"unlink",return_value=None):
            m.resume_clean_candidate(p,boot,state,b"original")
        p.provision.assert_called_once()
        p.stop_recovery.assert_called_once()
        p.activate_private_candidate.assert_called_once()
        self.assertEqual(json.loads(stored["evidence"])["registry_readback_verified"],True)
        self.assertEqual(json.loads(stored["evidence"])["recovery_stopped"],True)
        boot.existing_mail.assert_called()

    def test_resume_partial_registry_never_mutates_or_replays(self):
        from pathlib import Path
        p=Mock()
        p.ETC=Path("/synthetic/etc")
        p.CA=Path("/synthetic/etc/tls/ca.pem")
        p.RUNTIME=Path("/synthetic/releases/source/kmj-mail-engine")
        p.STEADY_PATH=Path("/synthetic/steady")
        p.RECOVERY_PORT=38444
        p.PORTS={"smtp":3527,"imap":3993,"http":38443}
        p.DOMAIN="kmjtechno.com"
        p.ACCOUNTS=("info","mail-pilot","qa-private")
        p.canonical.side_effect=lambda d:(__import__("json").dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode()
        cfg={"key":"synthetic"}
        accounts={"info":"A"*64,"mail-pilot":"B"*64,"qa-private":"C"*64}
        policy={"profile_sha256":m.sha(b"original"),
                "config_sha256":m.sha(p.canonical(cfg)),
                "expires_at":20000000}
        state={"policy_remaining":1200,"policy":policy,"config":cfg}
        data=basic()
        data["Account"].append({"id":"account1","name":"info"})
        p.registry.side_effect=lambda _boot,_pid,_secret,kind,op,args:{"list":data[kind]}
        p.start_recovery.return_value=123
        def trusted(path,*_args):
            name=Path(path).name
            return {
              "config.json":p.canonical(cfg),
              "accounts.json":p.canonical({"domain":p.DOMAIN,"accounts":accounts}),
              "ca.pem":b"C"*800,"server.pem":b"D"*800,"server.key":b"E"*800,
            }[name]
        with patch.object(m,"read_accounts",return_value=accounts),\
             patch.object(m,"trusted_root",side_effect=trusted),\
             patch.object(m,"owner_token",return_value="synthetic"),\
             patch.object(m.os.path,"lexists",return_value=False):
            with self.assertRaisesRegex(m.Refused,"PARTIAL_REGISTRY_REQUIRES_IDEMPOTENT_REVIEW"):
                m.resume_clean_candidate(p,Mock(),state,b"original")
        p.stop_recovery.assert_called_once()
        p.provision.assert_not_called()
        p.write.assert_not_called()
        p.activate_private_candidate.assert_not_called()

    def test_duplicate_json_field_refused(self):
        with self.assertRaises(m.Refused):m.strict(b'{"secret":1,"secret":2}')
    def test_no_registry_writes_in_probe_source(self):
        import inspect
        s=inspect.getsource(m.get_registry)
        self.assertNotIn('"set"',s)
        self.assertNotIn("p.provision(",s)
        self.assertNotIn("p.create_cluster(",s)
        self.assertNotIn("pg_dropcluster",s)
class SingletonRegistryTests(unittest.TestCase):
    """Native GET without ids enumerates only persisted singleton rows.

    Pinned 052c22c7 get.rs returns a default Object when the exact singleton
    ID is requested. No default is manufactured by the recovery script.
    """
    def fake_api(self,kind,op,args):
        self.assertEqual(op,"get")
        if kind in ("MtaStageRcpt","SystemSettings"):
            if "ids" not in args:
                return {"list":[],"notFound":[]}
            self.assertEqual(args["ids"],["singleton"])
            return {"list":[{"id":"singleton"}],"notFound":[]}
        return {"list":basic()[kind],"notFound":[]}

    def test_real_empty_persisted_singletons_are_resolved_by_exact_id(self):
        p=Mock()
        p.DOMAIN="kmjtechno.com"
        p.ACCOUNTS=("info","mail-pilot","qa-private")
        p.start_recovery.return_value=123
        p.registry.side_effect=lambda _b,_pid,_a,k,o,q:self.fake_api(k,o,q)
        self.assertEqual(m.get_registry(p,Mock(),"synthetic")["class"],
                         "INITIAL_BOOTSTRAP_ONLY")
        p.stop_recovery.assert_called_once()
        self.assertEqual(p.registry.call_count,8)

    def test_foreign_or_multiple_singleton_records_remain_blocked(self):
        for rows in ([{"id":"foreign"}],[{"id":"singleton"},{"id":"foreign"}]):
            with self.subTest(rows=rows):
                def api(kind,op,args):
                    if kind=="MtaStageRcpt":
                        return {"list":rows,"notFound":[]}
                    return self.fake_api(kind,op,args)
                p=Mock()
                p.DOMAIN="kmjtechno.com"
                p.ACCOUNTS=("info","mail-pilot","qa-private")
                p.start_recovery.return_value=123
                p.registry.side_effect=lambda _b,_pid,_a,k,o,q:api(k,o,q)
                with self.assertRaises(m.Refused):m.get_registry(p,Mock(),"synthetic")
                p.stop_recovery.assert_called_once()

    def test_missing_explicit_singleton_never_synthesized(self):
        for bad in ({"list":[],"notFound":[]},
                    {"list":[{"id":"foreign"}],"notFound":[]},
                    {"list":[{"id":"singleton"}],"notFound":["singleton"]}):
            def api(kind,op,args):
                if kind=="MtaStageRcpt" and "ids" in args:return bad
                return self.fake_api(kind,op,args)
            p=Mock()
            p.DOMAIN="kmjtechno.com"
            p.ACCOUNTS=("info","mail-pilot","qa-private")
            p.start_recovery.return_value=123
            p.registry.side_effect=lambda _b,_pid,_a,k,o,q:api(k,o,q)
            with self.assertRaises(m.Refused):m.get_registry(p,Mock(),"synthetic")
            p.stop_recovery.assert_called_once()

    def test_provision_lookup_retains_effective_relay_properties_and_set_payload(self):
        adapt=getattr(m,"singleton_registry_call",None)
        self.assertTrue(callable(adapt),"native singleton adapter missing")
        def api(kind,op,args):
            if op=="set":
                return {"updated":{"singleton":None}}
            if "ids" not in args:return {"list":[],"notFound":[]}
            self.assertEqual(args,{"ids":["singleton"],"properties":["id","allowRelaying"]})
            return {"list":[{"id":"singleton","allowRelaying":{"else":"false"}}],"notFound":[]}
        call=Mock(side_effect=api)
        self.assertEqual(adapt(call,"MtaStageRcpt","get",{"properties":["id","allowRelaying"]})
                         ["list"][0]["allowRelaying"],{"else":"false"})
        payload={"update":{"singleton":{"allowRelaying":{"else":"false"}}}}
        self.assertEqual(adapt(call,"MtaStageRcpt","set",payload),{"updated":{"singleton":None}})
        call.assert_called_with("MtaStageRcpt","set",payload)

class RenewalAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.now=2_000_000
        self.original_expiry=self.now-60
        self.expected={
            "schema":1,"scope":"ELITE_PRIVATE_REAL_DOMAIN_CANDIDATE_RECOVERY_ONLY",
            "host":"KMJ-elite","source_sha":"a"*40,
            "original_manifest_sha256":"b"*64,"cargo_lock_sha256":"c"*64,
            "binary_sha256":"d"*64,"binary_bytes":92545472,"ci_run_id":12345,
            "profile_sha256":"e"*64,"config_sha256":"f"*64,"accounts_sha256":"0"*64,
        }
        self.doc=dict(self.expected,issued_at=self.now-1,expires_at=self.now+7200)

    def raw(self,doc):
        import json
        return (json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode()

    def test_fresh_exact_owner_envelope_is_accepted_as_private_admission_only(self):
        validate=getattr(m,"validate_renewal",None)
        self.assertTrue(callable(validate),"private owner-signed renewal validator is missing")
        self.assertEqual(validate(self.raw(self.doc),self.now,self.expected,self.original_expiry),self.doc)

    def test_renewal_denies_wrong_scope_identity_types_and_unsafe_time(self):
        validate=getattr(m,"validate_renewal",None)
        self.assertTrue(callable(validate),"private owner-signed renewal validator is missing")
        mutations=[
            {"scope":"PUBLIC_PRODUCTION"}, {"source_sha":"b"*40},
            {"original_manifest_sha256":"0"*64},{"binary_sha256":"0"*64},
            {"config_sha256":"0"*64},{"accounts_sha256":"1"*64},
            {"binary_bytes":True},{"ci_run_id":"12345"},{"schema":True},
            {"issued_at":self.now+1},{"issued_at":self.original_expiry-1},
            {"expires_at":self.now-1},{"expires_at":self.now+4499},
            {"expires_at":self.doc["issued_at"]+86401},{"extra":True},
        ]
        for update in mutations:
            with self.subTest(update=update):
                with self.assertRaises(m.Refused):
                    validate(self.raw(dict(self.doc,**update)),self.now,self.expected,self.original_expiry)
        with self.assertRaises(m.Refused):
            validate(b'{"schema":1,"schema":1}',self.now,self.expected,self.original_expiry)

    def test_actual_ed25519_signature_is_required_for_fresh_envelope(self):
        import tempfile
        import subprocess
        admission_spec=importlib.util.spec_from_file_location(
            "synthetic_admission",Path(__file__).with_name("elite-staging-admission.py"))
        admission=importlib.util.module_from_spec(admission_spec)
        admission_spec.loader.exec_module(admission)
        verify=getattr(m,"verify_owner_signed_renewal",None)
        self.assertTrue(callable(verify),"signed renewal verification is missing")
        # Disposable CI fixture only, never a production signing key.
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);priv=root/"fixture.pem";pub=root/"fixture.pub"
            doc=root/"manifest.json";sig=root/"manifest.sig"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(priv)],
                           check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(priv),"-pubout","-out",str(pub)],
                           check=True,capture_output=True)
            doc.write_bytes(self.raw(self.doc))
            subprocess.run(["openssl","pkeyutl","-sign","-rawin","-inkey",str(priv),
                            "-in",str(doc),"-out",str(sig)],check=True,capture_output=True)
            def check():
                with pub.open("rb") as k,doc.open("rb") as raw,sig.open("rb") as signature:
                    return verify(admission,k,raw,signature,self.now,self.expected,self.original_expiry)
            self.assertEqual(check(),self.doc)
            # A changed but otherwise valid time field invalidates the signature.
            doc.write_bytes(self.raw(dict(self.doc,expires_at=self.now+7100)))
            with self.assertRaises(admission.Refused):
                check()

    def test_nested_refusal_reason_is_safe_and_actionable(self):
        render=getattr(m,"blocker_code",None)
        self.assertTrue(callable(render),"nested blocker classifier is missing")
        foreign=type("Refused",(ValueError,),{})
        self.assertEqual(render(foreign("APPROVAL_WINDOW")),"APPROVAL_WINDOW")
        self.assertEqual(render(foreign("unexpected sensitive detail")),"Refused")
        self.assertEqual(render(OSError("secret synthetic text")),"OSError")

if __name__=="__main__":unittest.main()
