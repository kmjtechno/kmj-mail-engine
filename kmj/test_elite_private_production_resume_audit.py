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
        "MtaStageRcpt":[{"id":"rcpt"}],"SystemSettings":[{"id":"settings"}]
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
class StagingRenewalTests(unittest.TestCase):
    def setUp(self):
        self.original={"schema":1,"scope":"ELITE_STAGING_ONLY","host":"KMJ-elite",
            "source_sha":"a"*40,"cargo_lock_sha256":"b"*64,"binary_sha256":"c"*64,
            "binary_bytes":123,"ci_run_id":42,"issued_at":100,"expires_at":200}
        self.adm=Mock()
        self.adm.manifest.side_effect=lambda raw,source,now: m.strict(raw)
    def test_renewal_keeps_exact_release_identity(self):
        renewed=dict(self.original,issued_at=201,expires_at=86601)
        raw=m.validate_renewal(self.adm,"a"*40,self.original,renewed,201)
        self.assertEqual(m.strict(raw),renewed)
        self.adm.manifest.assert_called_once_with(raw,"a"*40,201)
    def test_scope_artifact_and_ci_drift_refused(self):
        for key,value in (("scope","PRODUCTION"),("binary_sha256","d"*64),
                          ("source_sha","e"*40),("ci_run_id",43),("binary_bytes",124),
                          ("cargo_lock_sha256","f"*64)):
            renewed=dict(self.original,issued_at=201,expires_at=86601)
            renewed[key]=value
            with self.assertRaisesRegex(m.Refused,"RENEWAL_SCOPE_OR_TIME_DRIFT"):
                m.validate_renewal(self.adm,"a"*40,self.original,renewed,201)
    def test_overlap_refused(self):
        with self.assertRaisesRegex(m.Refused,"RENEWAL_SCOPE_OR_TIME_DRIFT"):
            m.validate_renewal(self.adm,"a"*40,self.original,
                               dict(self.original,issued_at=199,expires_at=300),200)
    def test_real_admission_time_guard_is_not_replaced(self):
        ap=Path(__file__).with_name("elite-staging-admission.py")
        asp=importlib.util.spec_from_file_location("actual_admission",ap)
        adm=importlib.util.module_from_spec(asp)
        asp.loader.exec_module(adm)
        for issued,expiry,now in ((201,300,300),(201,300,200),(201,86602,202)):
            with self.assertRaisesRegex(adm.Refused,"APPROVAL_WINDOW"):
                m.validate_renewal(adm,"a"*40,self.original,
                                   dict(self.original,issued_at=issued,expires_at=expiry),now)
        self.assertEqual(m.strict(m.validate_renewal(adm,"a"*40,self.original,
             dict(self.original,issued_at=201,expires_at=86601),202))["issued_at"],201)
    def test_real_ed25519_renewal_and_tamper_refusal(self):
        import subprocess
        import tempfile
        import hashlib
        ap=Path(__file__).with_name("elite-staging-admission.py")
        asp=importlib.util.spec_from_file_location("real_renewal_admission",ap)
        adm=importlib.util.module_from_spec(asp)
        asp.loader.exec_module(adm)
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            key=base/"owner-ed25519.key"
            pub=base/"owner-ed25519.pub"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(key)],
                           check=True,capture_output=True)
            key.chmod(0o600)
            subprocess.run(["openssl","pkey","-in",str(key),"-pubout","-out",str(pub)],
                           check=True,capture_output=True)
            original=dict(self.original,binary_sha256=hashlib.sha256(b"fixture").hexdigest(),
                          binary_bytes=7)
            raw=m.renewal_bytes(original)
            c=base/"candidate"
            c.mkdir()
            (c/"manifest.json").write_bytes(raw)
            (c/"kmj-mail-engine").write_bytes(b"fixture")
            subprocess.run(["openssl","pkeyutl","-sign","-rawin","-inkey",str(key),
                            "-in",str(c/"manifest.json"),"-out",str(c/"manifest.sig")],
                           check=True,capture_output=True)
            old_sig=(c/"manifest.sig").read_bytes()
            p=SimpleNamespace(ETC=base,SOURCE=original["source_sha"],
                 BINARY_SHA=original["binary_sha256"],BINARY_BYTES=7)
            installer=SimpleNamespace(CANDIDATE=c,MANIFEST=m.sha(raw),SOURCE=p.SOURCE,
                 LOCK=original["cargo_lock_sha256"],CI=original["ci_run_id"],
                 load_admission=lambda:adm)
            def fixture_write(path,data,mode):
                self.assertFalse(path.exists())
                path.write_bytes(data)
                path.chmod(mode)
            p.write=fixture_write
            # Synthetic test fixture only. Real OpenSSL and exact signature bytes;
            # mock host identity and trusted file ownership (CI is not root).
            with patch.object(adm,"KEY",pub),patch.object(adm,"trusted_file",
                    side_effect=lambda path,maximum:open(path,"rb")),\
                 patch.object(m,"trusted_root",side_effect=lambda path,*args:path.read_bytes()),\
                 patch.object(m,"prove_original_review"),patch.object(m,"verify_file"),\
                 patch.object(m.os,"getuid",return_value=0),\
                 patch.object(m.os,"geteuid",return_value=0),\
                 patch.object(m.socket,"gethostname",return_value="KMJ-elite"),\
                 patch.object(m.time,"time",return_value=201):
                m.renew_staging_admission(p,installer,b"reviewed")
                self.assertTrue(m.read_staging_admission(p,installer)["owner_signature_verified"])
                receipt=m.renewal_path(p)
                saved=m.strict(receipt.read_bytes())
                self.assertEqual((c/"manifest.json").read_bytes(),raw)
                self.assertEqual((c/"manifest.sig").read_bytes(),old_sig)
                self.assertEqual((c/"kmj-mail-engine").read_bytes(),b"fixture")
                with patch.object(m.time,"time",return_value=86601):
                    with self.assertRaisesRegex(adm.Refused,"APPROVAL_WINDOW"):
                        m.read_staging_admission(p,installer)
                tampered=dict(saved,signature_hex="00"*64)
                receipt.write_bytes(m.renewal_bytes(tampered))
                with self.assertRaisesRegex(adm.Refused,"SIGNATURE"):
                    m.read_staging_admission(p,installer)
                receipt.write_bytes(m.renewal_bytes(saved))
                (c/"kmj-mail-engine").write_bytes(b"changed")
                with self.assertRaisesRegex(m.Refused,"ORIGINAL_STAGING_ARTIFACT_DRIFT"):
                    m.read_staging_admission(p,installer)

    def test_signature_length_refused_before_file_access(self):
        with self.assertRaisesRegex(m.Refused,"RENEWAL_SIGNATURE_SIZE"):
            m.verify_renewal_signature(self.adm,b"synthetic",b"short")
        self.adm.trusted_file.assert_not_called()
    def test_existing_receipt_never_overwritten(self):
        p=Mock()
        p.ETC=Path("/synthetic")
        with patch.object(m.os,"getuid",return_value=0),patch.object(m.os,"geteuid",return_value=0),\
             patch.object(m.socket,"gethostname",return_value="KMJ-elite"),\
             patch.object(m,"prove_original_review"),patch.object(m,"verify_file"),\
             patch.object(m.os.path,"lexists",return_value=True):
            with self.assertRaisesRegex(m.Refused,"RENEWAL_ALREADY_EXISTS"):
                m.renew_staging_admission(p,Mock(),b"synthetic")
        p.write.assert_not_called()

if __name__=="__main__":unittest.main()
