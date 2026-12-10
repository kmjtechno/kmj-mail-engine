"""Offline signed persistent firewall service tests; no host mutations."""
import importlib.util
from pathlib import Path
import unittest
from types import SimpleNamespace
ROOT=Path(__file__).parent
spec=importlib.util.spec_from_file_location("persistent",ROOT/"elite-mail-public-persistent-fence.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
NOW=1800000000
def fixture():
    return {"schema":"KMJ_PUBLIC_PERSISTENT_FENCE_POLICY_V1","scope":"OWNER_SIGNED_EXACT_MAIL_FENCES_ONLY",
        "host":"KMJ-elite","source_sha":m.SOURCE,"issued_at":NOW,"expires_at":NOW+600,
        "proxy_uid":987,"native_uid":988,"hashes":dict.fromkeys(m.HASHES,"a"*64),
        "module_git_blobs":dict(m.PINS),"restore_missing_tables_authorized":True,"public_cutover":False}
def backup():
    return {"schema":"KMJ_PUBLIC_NATIVE_BACKUP_WITNESS_V1","scope":"ACTUAL_ISOLATED_NATIVE_BACKUP_RESTORE_ONLY",
        "source_sha":m.SOURCE,"native_backup_sha256":"b"*64,"isolated_restore_sha256":"c"*64,
        "verified_at":NOW-30,"restore_verified":True,"production_database_unchanged":True,
        "public_cutover":False}
class Host:
    def __init__(self,proxy,egress,stopped=True):
        self.proxy_exists=proxy;self.egress_exists=egress;self.is_stopped=stopped
        self.calls=[];self.logs=[];self.blocks=("127.0.0.0/8",)
        self.proxy_raw=b"exact proxy readback";self.fail_proxy=False;self.fail_existing=False
        self.proxy=SimpleNamespace(identity=lambda:987,rules=lambda uid:b"proxy-rules",
            table_present=lambda:self.proxy_exists,observe=self.observe_proxy,
            unused=lambda:self.is_stopped,verify_dedicated_idle=lambda uid:self.calls.append("idle"),
            install=self.install_proxy)
        self.egress=SimpleNamespace(identity=lambda:988,read_blocks=lambda:self.blocks,
            rules=lambda uid,blocks:b"egress-rules",canonical=m.canonical,
            table_present=lambda:self.egress_exists,verify_existing=self.verify_egress,
            stopped=lambda uid:self.is_stopped,install=self.install_egress)
    def observe_proxy(self,uid):
        if not self.proxy_exists or self.fail_existing:raise m.Refused("FOREIGN_PROXY_TABLE")
        return self.proxy_raw
    def verify_egress(self,guard,**kw):
        if not self.egress_exists or not guard():raise m.Refused("EGRESS_NOT_VERIFIED")
        self.calls.append("verify-egress")
        return {"exact_destination_fence_verified":True}
    def install_egress(self,guard,journal,**kw):
        assert guard() and kw["backup_restore_verified"] is True
        self.calls.append("install-egress");self.egress_exists=True
        return {"public_cutover":False}
    def install_proxy(self,guard,journal):
        assert guard()
        self.calls.append("install-proxy")
        if self.fail_proxy:raise m.Refused("PROXY_INSTALL_FAILED")
        self.proxy_exists=True
        return {"public_cutover":False}
    def doc(self):
        d=fixture()
        d["hashes"].update(proxy_rules_sha256=m.sha(b"proxy-rules"),
            egress_rules_sha256=m.sha(b"egress-rules"),
            egress_blocks_sha256=m.sha(m.canonical(list(self.blocks))))
        return d
    def reconcile(self,doc=None):
        return m.reconcile(self.proxy,self.egress,doc or self.doc(),lambda:True,
                           lambda d:self.logs.append(d) is None)
class PersistentFenceTests(unittest.TestCase):
    def test_immutable_dependencies_and_exact_unit(self):
        for name,pin in m.PINS.items():self.assertEqual(m.blob((ROOT/name).read_bytes()),pin,name)
        text=m.unit().decode()
        self.assertIn("Type=oneshot",text)
        self.assertIn("RemainAfterExit=yes",text)
        self.assertIn("Before=kmj-mail-public-proxy.service",text)
        self.assertIn("RuntimeDirectoryMode=0700",text)
        self.assertNotIn("ExecStop=",text)
    def test_policy_requires_scope_key_and_bounded_window(self):
        d=fixture();self.assertEqual(m.policy(m.canonical(d),NOW,"a"*64),d)
        for changes in ({"public_cutover":True},{"restore_missing_tables_authorized":False},
             {"expires_at":NOW+m.WINDOW+1},{"expires_at":NOW},{"proxy_uid":True},
             {"proxy_uid":988},{"native_uid":0},{"module_git_blobs":{}},{"host":"other"}):
            with self.assertRaises(m.Refused):m.policy(m.canonical(d|changes),NOW,"a"*64)
        with self.assertRaises(m.Refused):m.policy(m.canonical(d),NOW,"b"*64)
    def test_backup_must_be_exact_actual_isolated_witness(self):
        d=fixture();w=backup();raw=m.canonical(w)
        d["hashes"]["backup_restore_witness_sha256"]=m.sha(raw)
        self.assertEqual(m.backup_witness(raw,d),w)
        for changed in (dict(w,restore_verified=False),dict(w,production_database_unchanged=False),
                        dict(w,public_cutover=True),dict(w,verified_at=NOW-86401)):
            raw=m.canonical(changed);d["hashes"]["backup_restore_witness_sha256"]=m.sha(raw)
            with self.assertRaises(m.Refused):m.backup_witness(raw,d)
    def test_existing_fences_are_verified_without_mutation_even_running(self):
        h=Host(True,True,False);r=h.reconcile()
        self.assertFalse(r["proxy_restored"]);self.assertFalse(r["egress_restored"])
        self.assertTrue(r["both_exact_fences_verified"]);self.assertFalse(r["production_ready"])
        self.assertNotIn("install-proxy",h.calls);self.assertNotIn("install-egress",h.calls)
    def test_missing_fences_restore_egress_before_proxy_only_if_stopped(self):
        h=Host(False,False);r=h.reconcile()
        self.assertEqual([x for x in h.calls if x.startswith("install")],
                         ["install-egress","install-proxy"])
        self.assertTrue(r["proxy_restored"]);self.assertTrue(r["egress_restored"])
        self.assertFalse(r["external_delivery_verified"])
        for present in ((True,False),(False,True),(False,False)):
            h=Host(*present,stopped=False)
            with self.assertRaisesRegex(m.Refused,"NATIVE_NOT_STOPPED"):h.reconcile()
            self.assertFalse(any(x.startswith("install") for x in h.calls))
    def test_foreign_existing_or_route_drift_is_not_replaced(self):
        h=Host(True,False);h.fail_existing=True
        with self.assertRaisesRegex(m.Refused,"FOREIGN_PROXY_TABLE"):h.reconcile()
        self.assertNotIn("install-egress",h.calls)
        h=Host(False,False);d=h.doc();h.blocks=("10.0.0.0/8",)
        with self.assertRaisesRegex(m.Refused,"RULE_OR_ROUTE_PIN"):h.reconcile(d)
        self.assertEqual(h.calls,[])
    def test_partial_failure_retains_restrictive_egress(self):
        h=Host(False,False);h.fail_proxy=True
        with self.assertRaisesRegex(m.Refused,"PROXY_INSTALL_FAILED"):h.reconcile()
        self.assertTrue(h.egress_exists);self.assertFalse(h.proxy_exists)
        self.assertFalse(any(x["schema"]=="KMJ_PERSISTENT_FENCE_READBACK_V1" for x in h.logs))
        h.fail_proxy=False;r=h.reconcile()
        self.assertFalse(r["egress_restored"]);self.assertTrue(r["proxy_restored"])
if __name__=="__main__":unittest.main()
