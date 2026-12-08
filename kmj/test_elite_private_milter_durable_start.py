"""Hermetic tests for private startup authority. No real service mutation."""
import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock,patch

def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
m=load("elite-private-milter-durable-start")
a=load("elite-private-milter-admission-contract")
class StartTest(unittest.TestCase):
    def fixture(self):
        inv="a"*32;pid=1234
        cmd=lambda x:"{ path=/usr/bin/python3 ; argv[]= "+x+" ; ignore_errors=no ; }"
        s=dict(LoadState="loaded",FragmentPath="/etc/systemd/system/"+m.UNIT,
            DropInPaths=str(m.OLD_DROP)+" "+str(m.DROPIN),NeedDaemonReload="no",
            User="kmjmailprd",Group="kmjmailprd",UnitFileState="static",ActiveState="activating",
            SubState="start-pre",MainPID="0",ControlPID=str(pid),
            Requires=m.PG+" "+m.BRIDGE,After=m.BRIDGE+" "+m.PG,Restart="on-failure",
            ExecStartPre=cmd(m.GUARD_ARGV),ExecStart=cmd(m.CHILD_ARGV),
            NoNewPrivileges="yes",InvocationID=inv)
        return s,pid,inv
    def test_guard_loads_exact_installed_admission_contract(self):
        # The real startup loader must accept the exact current source bytes.
        # Never stub contract() itself: stale cross-pins previously escaped CI.
        raw=Path(a.__file__).read_bytes()
        with patch.object(m,"trusted",return_value=raw):
            self.assertEqual(m.contract().registry_contract(),a.registry_contract())
        with patch.object(m,"trusted",return_value=raw+b"\\n"):
            with self.assertRaisesRegex(m.Refused,"MILTER_START_CONTRACT_PIN"):
                m.contract()
    def test_only_exact_root_prestart(self):
        s,pid,inv=self.fixture()
        m.validate_start(s,pid,inv)
        for k,v in (("User","root"),("ControlPID","5678"),("MainPID","5678"),
                    ("DropInPaths",s["DropInPaths"]+" /tmp/other.conf"),
                    ("NoNewPrivileges","no"),("Requires",m.PG),("After",m.PG),
                    ("ExecStart",s["ExecStart"]+" { path=/bin/sh ; }"),
                    ("ExecStartPre",s["ExecStartPre"].replace("ignore_errors=no","ignore_errors=yes")),
                    ("InvocationID","b"*32),("ActiveState","active")):
            with self.subTest(k=k),self.assertRaises(m.Refused):
                m.validate_start(dict(s,**{k:v}),pid,inv)
        with self.assertRaises(m.Refused):m.validate_start(s,1,inv)
    def test_dropin_changes_only_two_commands_and_dependencies(self):
        text=m.DROPIN_TEXT
        self.assertEqual(text.count("ExecStartPre="),2)
        self.assertEqual(text.count("ExecStart="),2)
        self.assertIn("ExecStartPre=+"+m.GUARD_ARGV,text)
        self.assertIn("ExecStart="+m.CHILD_ARGV,text)
        for forbidden in ("User=root","IPAddressAllow=","SocketBindAllow=",
                          "CapabilityBoundingSet=","ExecStart=/bin/sh"):
            self.assertNotIn(forbidden,text)
        self.assertEqual(list(m.BIND),a.FIXED["bind_ports"])
        self.assertEqual(list(m.CONNECT),a.FIXED["connect_ports"])
    def test_marker_bound_to_invocation_ports_source_and_expiry(self):
        own=b"source";inv="a"*32
        doc=m.marker(own,"b"*64,inv,1000,4600)
        m.validate_marker(m.canonical(doc),a,own,inv,1200)
        for mutated,src,invocation,now in (
            (doc,b"new",inv,1200),(doc,own,"c"*32,1200),(doc,own,inv,4600),
            (doc,own,inv,999),(dict(doc,connect_ports=[55433,7357,25]),own,inv,1200),
            (dict(doc,public_cutover=0),own,inv,1200),
            (dict(doc,expires_at=4601),own,inv,1200)):
            with self.assertRaises(m.Refused):
                m.validate_marker(m.canonical(mutated),a,src,invocation,now)
    def test_receipt_is_grant_specific_and_never_public(self):
        digest="b"*64
        d={"schema":"KMJ_PRIVATE_MILTER_REGISTRY_RECEIPT_V1","host":"KMJ-elite",
           "source_sha":a.FIXED["source_sha"],"milter_id":"test-id",
           "registry_contract_sha256":m.sha(a.canonical(a.registry_contract())),
           "extension_grant_sha256":digest,"registry_readback_verified":True,
           "public_cutover":False}
        m.validate_receipt(a.canonical(d),a,digest)
        for k,v in (("extension_grant_sha256","c"*64),("registry_readback_verified",False),
                    ("public_cutover",True),("milter_id","../../other"),("host","other")):
            with self.assertRaises(m.Refused):m.validate_receipt(a.canonical(dict(d,**{k:v})),a,digest)
    def test_pins_bind_both_roles_and_dropin(self):
        with patch.object(m,"scanner_pin",return_value="b"*64):
            p=m.complete_pins(a,Mock(),{},b"source",m.DROPIN_TEXT.encode())
            self.assertEqual(p["new_guard_sha256"],m.sha(b"source"))
            self.assertEqual(p["new_launch_sha256"],m.sha(b"source"))
            self.assertEqual(p["new_dropin_sha256"],m.sha(m.DROPIN_TEXT.encode()))
            with self.assertRaises(m.Refused):m.complete_pins(a,Mock(),{},b"source",b"bad")
    def test_offline_renderer_cannot_claim_live(self):
        doc=m.render()
        self.assertEqual(doc["scope"],"OFFLINE_RENDER_ONLY")
        self.assertFalse(doc["host_mutation"])
        self.assertFalse(doc["public_cutover"])
        self.assertEqual(doc["new_guard_sha256"],doc["new_launch_sha256"])
if __name__=="__main__":unittest.main()
