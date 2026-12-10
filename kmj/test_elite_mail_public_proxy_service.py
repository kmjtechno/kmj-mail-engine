"""Source integration and simulated host-readback tests; no host mutation."""
import hashlib
import io
import json
import socket
import struct
import importlib.util
from pathlib import Path
from types import SimpleNamespace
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

    def test_nonroot_named_service_gid_may_differ_from_uid(self):
        # Named system users/groups have separate assigned numeric IDs.
        uid,gid=987,995
        values={"Uid":[str(uid)]*4,"Gid":[str(gid)]*4,
                "Groups":[str(gid)],"CapEff":["0000000000000400"],
                "CapPrm":["0000000000000400"],"CapBnd":["0000000000000400"],
                "CapAmb":["0000000000000400"],"NoNewPrivs":["1"]}
        with patch.object(m.pwd,"getpwnam",return_value=SimpleNamespace(
                  pw_uid=uid,pw_gid=gid)),patch.object(m.grp,"getgrnam",
                  return_value=SimpleNamespace(gr_gid=gid)),patch.object(
                  m.grp,"getgrgid",return_value=SimpleNamespace(gr_name=m.ACCOUNT)):
            self.assertEqual(m.dedicated_group(uid),gid)
        self.assertTrue(m.check_process_credentials(values,uid,gid))
        for name,bad in (
            ("Uid",["0"]*4),
            ("Uid",[str(uid)]*3+["0"]),
            ("Gid",[str(uid)]*4),
            ("Gid",[str(gid)]*3+["0"]),
            ("Groups",[str(gid),"0"]),
            ("Groups",[str(gid),"999"]),
            ("NoNewPrivs",["0"]),
        ):
            with self.subTest(name=name,bad=bad):
                with self.assertRaisesRegex(m.Refused,"PROCESS_IDENTITY"):
                    m.check_process_credentials(dict(values,**{name:bad}),uid,gid)
        with patch.object(m.pwd,"getpwnam",return_value=SimpleNamespace(
                  pw_uid=uid,pw_gid=gid)),patch.object(m.grp,"getgrnam",
                  return_value=SimpleNamespace(gr_gid=gid+1)),patch.object(
                  m.grp,"getgrgid",return_value=SimpleNamespace(gr_name=m.ACCOUNT)):
            with self.assertRaisesRegex(m.Refused,"GROUP_SCOPE"):
                m.dedicated_group(uid)
        with patch.object(m.pwd,"getpwnam",return_value=SimpleNamespace(
                  pw_uid=uid,pw_gid=gid)),patch.object(m.grp,"getgrnam",
                  return_value=SimpleNamespace(gr_gid=gid)),patch.object(
                  m.grp,"getgrgid",return_value=SimpleNamespace(gr_name="shared")):
            with self.assertRaisesRegex(m.Refused,"GROUP_SCOPE"):
                m.dedicated_group(uid)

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
    def test_backend_proxy_header_fixed_ports_and_documentation_ip(self):
        for port in m.PORTS:
            raw=m.proxy_header(port)
            signature,ver,fam,length,source,dest,sourceport,destport=struct.unpack("!12sBBH4s4sHH",raw)
            self.assertEqual((signature,ver,fam,length),(m.PROXY_SIGNATURE,0x21,0x11,12))
            self.assertEqual(socket.inet_ntoa(source),"198.51.100.17")
            self.assertEqual(socket.inet_ntoa(dest),"127.0.0.1")
            self.assertEqual((sourceport,destport),(44137,port))
        for port in (25,3527,38443,True,"3528"):
            with self.assertRaises(m.Refused):m.proxy_header(port)
    def test_smtp_reply_strict_and_san_match(self):
        self.assertEqual(m.smtp_reply(io.BytesIO(b"250-example\r\n250 STARTTLS\r\n")),
                         (250,[b"example",b"STARTTLS"]))
        for raw in (b"250-a\r\n220 b\r\n",b"250 x\n",b"250-foo\r\n",
                    b"250 "+b"a"*1024+b"\r\n",b"250 a\rInjected\r\n"):
            with self.assertRaises(m.Refused):m.smtp_reply(io.BytesIO(raw))
        for host in ("mail.kmjtechno.com","MAIL.KMJTECHNO.COM","*.kmjtechno.com"):
            self.assertTrue(m.hostname_ok({"subjectAltName":(("DNS",host),)}))
        for host in ("kmjtechno.com","mail.kmjtechno.com.evil.invalid","*.com","*.*.com",
                     "mail.*.com","mail.kmjtechno.com\n"):
            with self.assertRaises(m.Refused):m.hostname_ok({"subjectAltName":(("DNS",host),)})
    def test_prebind_requires_exact_seven_native_loopback_ports_and_no_public_proxy(self):
        native=tuple(("127.0.0.1",p,frozenset({PID})) for p in (*m.PRIVATE_PORTS,*m.PORTS))
        incumbent=(m.PUBLIC_IP,25,frozenset({999}))
        good=native+(incumbent,)
        m.validate_prebind_rows(good,PID)
        for bad in (native,good[:-2]+(incumbent,),
                    good+(("0.0.0.0",3528,frozenset({PID})),),
                    good+(("127.0.0.1",465,frozenset({888})),),
                    good+(("127.0.0.1",8080,frozenset({PID})),),
                    good[:-1]+(("127.0.0.1",25,frozenset({999})),)):
            with self.assertRaises(m.Refused):m.validate_prebind_rows(bad,PID)
    def test_backend_result_requires_all_eight_exact_fenced_tls_witnesses(self):
        leaf="b"*64
        probes=[{"backend_port":p,"sni_sent":s,"protocol":"imap" if p==3994 else "smtp",
                 "public_ca_and_hostname_verified":True,"expected_leaf_sha256":leaf,
                 "tls_version":"TLSv1.3"} for p in m.PORTS for s in (False,True)]
        doc={"scope":"DEDICATED_UID_PROXY_BACKEND_TLS_ONLY","probes":probes,
             "mail_submitted":False,"auth_attempted":False,"public_cutover":False}
        def encode(d):return json.dumps(d).encode()
        self.assertEqual(m.validate_probe_result(encode(doc),leaf),doc)
        for changed in (dict(doc,mail_submitted=True),dict(doc,public_cutover=True),
                        dict(doc,probes=probes[:-1]),
                        dict(doc,probes=probes[:-1]+[probes[0]]),
                        dict(doc,probes=[dict(probes[0],sni_sent=0)]+probes[1:]),
                        dict(doc,probes=[dict(probes[0],expected_leaf_sha256="c"*64)]+probes[1:]),
                        dict(doc,probes=[dict(probes[0],tls_version="TLSv1")]+probes[1:]),
                        dict(doc,probes=[dict(probes[0],public_ca_and_hostname_verified=False)]+probes[1:])):
            with self.assertRaises(m.Refused):m.validate_probe_result(encode(changed),leaf)
    def test_guarded_backend_qa_preserves_scope_and_rejects_pid_drift(self):
        leaf="b"*64;helper=b"root-pinned helper"
        probes=[{"backend_port":p,"sni_sent":s,"protocol":"imap" if p==3994 else "smtp",
                 "public_ca_and_hostname_verified":True,"expected_leaf_sha256":leaf,
                 "tls_version":"TLSv1.2"} for p in m.PORTS for s in (False,True)]
        wire=json.dumps({"scope":"DEDICATED_UID_PROXY_BACKEND_TLS_ONLY","probes":probes,
                         "mail_submitted":False,"auth_attempted":False,"public_cutover":False}).encode()
        from types import SimpleNamespace
        with patch.object(m,"root_scope"),patch.object(m,"fixed_file",return_value=helper), \
             patch.object(fence,"identity",return_value=987),patch.object(fence,"observe",return_value=b"nft"), \
             patch.object(fence,"verify_dedicated_idle"),patch.object(fence,"root_denied"), \
             patch.object(fence,"run",return_value=b"DENIED\n"), \
             patch.object(m,"prebind_observation",return_value=("old",)), \
             patch.object(m.subprocess,"run",return_value=SimpleNamespace(returncode=0,stdout=wire)) as call:
            r=m.verify_backends(fence,None,lambda:True,expected_helper_sha256=m.sha(helper),
                                expected_leaf_sha256=leaf)
            self.assertTrue(r["native_public_tls_sni_and_no_sni_verified"])
            self.assertFalse(r["actual_external_client_ip_verified"])
            self.assertFalse(r["external_delivery_verified"])
            self.assertFalse(r["production_ready"])
            self.assertEqual(call.call_args.args[0][:4],["/usr/sbin/runuser","-u",m.ACCOUNT,"--"])
            with patch.object(m,"prebind_observation",side_effect=[("old",),("new",)]):
                with self.assertRaisesRegex(m.Refused,"FINAL_DRIFT"):
                    m.verify_backends(fence,None,lambda:True,expected_helper_sha256=m.sha(helper),
                                      expected_leaf_sha256=leaf)

if __name__=="__main__":unittest.main()
