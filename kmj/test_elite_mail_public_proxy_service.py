"""Source integration and simulated host-readback tests; no host mutation."""
import hashlib
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).parent
def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m
m=load("elite-mail-public-proxy-service")
front=load("elite-mail-public-frontdoor-contract")
registry=load("elite-mail-public-proxy-registry-transaction")
fence=load("elite-mail-public-proxy-fence")
PID=321
def fixture_state():
    return {"Id":m.UNIT,"LoadState":"loaded","ActiveState":"active",
        "SubState":"running","MainPID":str(PID),"ControlGroup":m.CGROUP,
        "FragmentPath":str(m.UNIT_PATH),"DropInPaths":"","NeedDaemonReload":"no",
        "User":m.ACCOUNT,"Group":m.ACCOUNT,"NoNewPrivileges":"yes","Type":"exec",
        "ExecStart":"{ path="+str(m.BINARY)+" ; argv[]= "+str(m.BINARY)+
            " -db -f "+str(m.CONFIG)+" ; ignore_errors=no ; }",
        "CapabilityBoundingSet":"cap_net_bind_service","AmbientCapabilities":"cap_net_bind_service",
        "BindsTo":m.FENCE_UNIT+" kmj-mail-engine-production-candidate.service",
        "After":m.FENCE_UNIT+" kmj-mail-engine-production-candidate.service"}
def fixture_rows():
    return tuple((m.PUBLIC_IP,p,frozenset({PID})) for p in m.PUBLIC_PORTS)
def wire():
    return "\n".join("LISTEN 0 128 "+m.PUBLIC_IP+":"+str(p)+
        ' 0.0.0.0:* users:(("haproxy",pid='+str(PID)+',fd=4))'
        for p in m.PUBLIC_PORTS).encode()
class ProxyServiceTests(unittest.TestCase):
    def test_successor_preserves_historical_blob_and_aligns_all_dependencies(self):
        raw=(ROOT/"elite-mail-public-frontdoor-contract.py").read_bytes()
        self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
                         m.ORIGINAL_FRONTDOOR_BLOB)
        p=m.plan(front,registry,fence)
        self.assertEqual(p["dedicated_uid_account"],fence.ACCOUNT)
        self.assertEqual(p["backend_ports"],list(fence.PORTS))
        self.assertFalse(p["public_cutover"])
        self.assertFalse(p["production_ready"])
        self.assertIn(b"User=kmjmailproxy\n",m.unit())
        self.assertIn(b"Group=kmjmailproxy\n",m.unit())
        self.assertIn(b"AmbientCapabilities=CAP_NET_BIND_SERVICE\n",m.unit())
        self.assertIn(b"ExecStartPre=+/usr/bin/python3",m.unit())
        self.assertIn(b"BindsTo="+m.FENCE_UNIT.encode(),m.unit())
        self.assertNotIn(b"user haproxy",m.config())
        self.assertNotIn(b"daemon",m.config())
        for _,public,private in m.TCP:
            self.assertIn(("bind "+m.PUBLIC_IP+":"+str(public)).encode(),m.config())
            self.assertIn(("127.0.0.1:"+str(private)+" send-proxy-v2").encode(),m.config())
        with patch.object(fence,"ACCOUNT","haproxy"):
            with self.assertRaisesRegex(m.Refused,"DEPENDENCY_DRIFT"):m.plan(front,registry,fence)
    def test_plan_must_read_real_reviewed_frontdoor_blob_not_assume_pin(self):
        self.assertEqual(m.reviewed_frontdoor_blob(),m.ORIGINAL_FRONTDOOR_BLOB)
        with patch.object(m.Path,"read_bytes",return_value=b"mutated source"):
            with self.assertRaisesRegex(m.Refused,"FRONTDOOR_PIN"):
                m.plan(front,registry,fence)
        with patch.object(m.Path,"read_bytes",return_value=b""):
            with self.assertRaisesRegex(m.Refused,"FRONTDOOR_PIN"):
                m.reviewed_frontdoor_blob()

    def test_effective_unit_rejects_generic_root_and_unreviewed_override(self):
        d=fixture_state();self.assertEqual(m.validate_state(d),PID)
        for k,v in (("User","root"),("Group","haproxy"),("DropInPaths","/tmp/other"),
                    ("AmbientCapabilities","cap_net_admin"),("MainPID","0"),
                    ("NeedDaemonReload","yes"),("BindsTo","other.service"),
                    ("ExecStart","/usr/sbin/haproxy -D -f /etc/haproxy/haproxy.cfg")):
            with self.assertRaises(m.Refused):m.validate_state(dict(d,**{k:v}))
    def test_public_listener_ownership_rejects_extra_wildcard_and_foreign(self):
        good=fixture_rows();self.assertTrue(m.validate_listeners(good,PID))
        self.assertEqual(m.listener_rows(wire()),good)
        self.assertTrue(m.validate_listeners(good+(("127.0.0.1",3527,frozenset({999})),),PID))
        for rows in (good[:-1],good+(("127.0.0.1",9000,frozenset({PID})),),
            good+(("0.0.0.0",25,frozenset({999})),),
            good[:-1]+((m.PUBLIC_IP,993,frozenset({PID,999})),),
            good[:-1]+((m.PUBLIC_IP,993,frozenset()),)):
            with self.assertRaises(m.Refused):m.validate_listeners(rows,PID)
    def test_real_readback_requires_signed_guard_exact_files_and_stability(self):
        guard_bytes=b"synthetic exact signed guard"
        files={m.CONFIG:m.config(),m.UNIT_PATH:m.unit(),m.GUARD:guard_bytes}
        d=fixture_state()
        with patch.object(m,"root_scope"),patch.object(m,"fixed_file",side_effect=lambda p,*_:files[p]), \
             patch.object(m,"state",return_value=d),patch.object(m,"process",return_value=("pin",1,2)), \
             patch.object(fence,"identity",return_value=987),patch.object(fence,"observe",return_value=b"nft"), \
             patch.object(m,"run",return_value=wire()):
            r=m.verify_running(fence,lambda:True,expected_guard_sha256=m.sha(guard_bytes))
            self.assertTrue(r["dedicated_uid_verified"])
            self.assertFalse(r["actual_proxy_v2_source_ip_verified"])
            self.assertFalse(r["production_ready"])
            with self.assertRaisesRegex(m.Refused,"SIGNED_GUARD"):
                m.verify_running(fence,lambda:False,expected_guard_sha256=m.sha(guard_bytes))
            with self.assertRaisesRegex(m.Refused,"INSTALLED_PIN"):
                m.verify_running(fence,lambda:True,expected_guard_sha256="a"*64)
            with patch.object(m,"process",side_effect=[("old",1,2),("new",1,2)]):
                with self.assertRaisesRegex(m.Refused,"RUNNING_DRIFT"):
                    m.verify_running(fence,lambda:True,expected_guard_sha256=m.sha(guard_bytes))
if __name__=="__main__":unittest.main()
