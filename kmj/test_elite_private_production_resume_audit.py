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
    def test_duplicate_json_field_refused(self):
        with self.assertRaises(m.Refused):m.strict(b'{"secret":1,"secret":2}')
    def test_no_registry_writes_in_probe_source(self):
        import inspect
        s=inspect.getsource(m.get_registry)
        self.assertNotIn('"set"',s)
        self.assertNotIn("p.provision(",s)
        self.assertNotIn("p.create_cluster(",s)
        self.assertNotIn("pg_dropcluster",s)
if __name__=="__main__":unittest.main()
