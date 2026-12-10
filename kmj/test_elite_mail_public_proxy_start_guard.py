"""Offline signed-proxy guard contract and one-use claim tests."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
ROOT=Path(__file__).parent
def load(name):
    s=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
m=load("elite-public-proxy-start-guard")
gate=load("elite-mail-public-cutover-gate")
service=load("elite-mail-public-proxy-service")
NOW=1800000000
def fixture():
    return {"schema":"KMJ_PUBLIC_PROXY_START_GRANT_V1",
        "scope":"OWNER_SIGNED_SINGLE_PUBLIC_PROXY_START_ONLY","host":"KMJ-elite",
        "source_sha":m.SOURCE,"issued_at":NOW,"expires_at":NOW+600,
        "nonce":"1"*32,"candidate_pid":123,"hashes":dict.fromkeys(m.HASHES,"a"*64),
        "module_git_blobs":dict(m.PINS),"planned_incoming_outage_authorized":True,
        "start_only_no_retirement":True}
def report():
    return {"schema":gate.SCHEMA,"host":gate.HOST,"domain":gate.DOMAIN,
        "public_ipv4":"150.242.200.81","dns_mail_a":"150.242.200.81",
        "mx_target":gate.HOST,"mx_priority":10,"phase":"pre_cutover",
        "handoff_mode":"planned_incoming_outage","history_mode":"import_verified",
        "incoming_outage_owner_authorized":True,"current_smtp_port25":"postfix",
        "new_candidate_state":"private_qualified",
        "reported_checks":dict.fromkeys(gate.PRE_REQUIRED,True)|dict.fromkeys(gate.POST_REQUIRED,False),
        "retirement_checks":dict.fromkeys(gate.RETIRE,False)}
def probes(leaf):
    return [{"backend_port":p,"sni_sent":s,"protocol":"imap" if p==3994 else "smtp",
             "public_ca_and_hostname_verified":True,"expected_leaf_sha256":leaf,
             "tls_version":"TLSv1.3"} for p in service.PORTS for s in (False,True)]
def witness(g):
    h=g["hashes"]
    return {"schema":"KMJ_PUBLIC_PROXY_PREBIND_WITNESS_V1",
            "candidate_pid":g["candidate_pid"],"candidate_instance_sha256":h["candidate_instance_sha256"],
            "postfix_instance_sha256":h["postfix_instance_sha256"],"observed_at":NOW-2,
            "result":{"scope":"ACTUAL_PRIVATE_FENCED_NATIVE_BACKEND_TLS_ONLY",
                "native_four_proxy_listeners_and_three_private_listeners_verified":True,
                "native_public_tls_sni_and_no_sni_verified":True,"root_and_unrelated_uid_denied":True,
                "incumbent_port25_preserved":True,"actual_external_client_ip_verified":False,
                "external_delivery_verified":False,"public_cutover":False,"production_ready":False,
                "probes":probes(h["certificate_leaf_sha256"])}}
def rollback(g):
    return {"schema":"KMJ_PUBLIC_PROXY_ROLLBACK_WITNESS_V1","scope":"ACTUAL_PUBLIC_HANDOFF_ROLLBACK_REHEARSAL",
            "source_sha":m.SOURCE,"incumbent_preserved":True,"restore_verified":True,
            "public_cutover":False,"postfix_instance_sha256":g["hashes"]["postfix_instance_sha256"],
            "candidate_instance_sha256":g["hashes"]["candidate_instance_sha256"],
            "backup_restore_receipt_sha256":"b"*64,"incumbent_configuration_sha256":"c"*64,
            "rollback_executor_sha256":"d"*64,"verified_at":NOW-30}
class GuardTests(unittest.TestCase):
    def test_exact_predecessor_blob_pins(self):
        aliases={"public-proxy-pinned-preflight.py":"elite-mail-public-frontdoor-host-preflight.py",
                 "public-proxy-pinned-cutover-gate.py":"elite-mail-public-cutover-gate.py"}
        for name,pin in m.PINS.items():
            raw=(ROOT/aliases.get(name,name)).read_bytes()
            self.assertEqual(m.blob(raw),pin,name)
    def test_exact_grant_scope_window_and_key(self):
        d=fixture();self.assertEqual(m.grant(m.canonical(d),NOW,"a"*64),d)
        for change in ({"expires_at":NOW+601},{"expires_at":NOW},{"issued_at":NOW+1},
                       {"candidate_pid":True},{"nonce":"0"*32},{"host":"other"},
                       {"source_sha":"0"*40},{"planned_incoming_outage_authorized":False},
                       {"start_only_no_retirement":False},{"schema":1},{"module_git_blobs":{}},
                       {"hashes":dict(d["hashes"],owner_public_key_sha256="b"*64)},
                       {"hashes":dict(d["hashes"],extra="a"*64)}):
            with self.subTest(change=change):
                with self.assertRaises(m.Refused):m.grant(m.canonical(d|change),NOW,"a"*64)
        with self.assertRaises(m.Refused):m.strict(b'{"nonce":"a","nonce":"b"}')
    def test_signed_report_is_not_standalone_authority(self):
        d=report();raw=m.canonical(d);self.assertEqual(m.preconditions(raw,m.sha(raw),gate),d)
        with self.assertRaises(m.Refused):m.preconditions(raw,"0"*64,gate)
        for key in gate.PRE_REQUIRED:
            bad=copy.deepcopy(d);bad["reported_checks"][key]=False
            raw=m.canonical(bad)
            with self.assertRaises(m.Refused):m.preconditions(raw,m.sha(raw),gate)
        bad=copy.deepcopy(d);bad["retirement_checks"][next(iter(gate.RETIRE))]=True
        raw=m.canonical(bad)
        with self.assertRaises(m.Refused):m.preconditions(raw,m.sha(raw),gate)
    def test_backend_receipt_binds_current_process_and_all_tls_modes(self):
        g=fixture();d=witness(g)
        def check(doc):
            raw=m.canonical(doc);g["hashes"]["native_backend_qa_sha256"]=m.sha(raw)
            return m.backend_evidence(raw,g,service)
        check(d)
        for change in ({"candidate_pid":124},{"candidate_instance_sha256":"b"*64},
                       {"postfix_instance_sha256":"b"*64},{"observed_at":NOW-301}):
            with self.assertRaises(m.Refused):check(d|change)
        for change in ({"probes":d["result"]["probes"][:-1]},
                       {"incumbent_port25_preserved":False},{"production_ready":True},
                       {"root_and_unrelated_uid_denied":False}):
            bad=copy.deepcopy(d);bad["result"].update(change)
            with self.assertRaises((m.Refused,service.Refused)):check(bad)
    def test_rollback_witness_requires_rehearsal_identity_and_freshness(self):
        g=fixture();d=rollback(g)
        def check(doc):
            raw=m.canonical(doc);g["hashes"]["rollback_witness_sha256"]=m.sha(raw)
            return m.rollback_evidence(raw,g)
        self.assertEqual(check(d),d)
        for change in ({"restore_verified":False},{"incumbent_preserved":False},
                       {"public_cutover":True},{"verified_at":NOW-3601},
                       {"postfix_instance_sha256":"b"*64},{"rollback_executor_sha256":"not-a-digest"}):
            with self.assertRaises(m.Refused):check(d|change)
    def test_native_seven_ports_and_no_incumbent_or_foreign_public_bind(self):
        good=tuple(("127.0.0.1",p,frozenset({123})) for p in m.PORTS)
        m.validate_socket_scope(good,123)
        for bad in (good[:-1],good+(("0.0.0.0",25,frozenset({9})),),
                    good+(("127.0.0.1",9000,frozenset({123})),),
                    good[:-1]+(("0.0.0.0",38443,frozenset({123})),)):
            with self.assertRaises(m.Refused):m.validate_socket_scope(bad,123)
    def test_single_use_claim_is_real_exclusive_file_create(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);real=Path.lstat
            def lstat(p):
                if p==root:return SimpleNamespace(st_mode=0o40700,st_uid=0,st_gid=0)
                return real(p)
            with patch.object(m,"CLAIMS",root),patch.object(m,"parents"),patch.object(Path,"lstat",lstat):
                m.claim("1"*32,"2"*32,b"signed")
                receipt=root/("1"*32+".json");before=receipt.read_bytes()
                self.assertEqual(json.loads(before)["grant_sha256"],m.sha(b"signed"))
                self.assertEqual(receipt.stat().st_mode&0o777,0o400)
                with self.assertRaises(FileExistsError):m.claim("1"*32,"3"*32,b"another")
                self.assertEqual(receipt.read_bytes(),before)
    def test_stopped_postfix_refuses_failed_or_running_incumbent(self):
        def result(name,fields):
            return {"Id":name,"LoadState":"loaded","ActiveState":"inactive","SubState":"dead",
                    "MainPID":"0","NeedDaemonReload":"no"}
        with patch.object(m,"systemd",side_effect=result):m.stopped_postfix()
        for change in ({"ActiveState":"active"},{"SubState":"failed"},{"MainPID":"999"}):
            with patch.object(m,"systemd",side_effect=lambda n,f:result(n,f)|change):
                with self.assertRaises(m.Refused):m.stopped_postfix()
    def test_prepare_unsigned_request_binds_real_prebind_qa_without_claim(self):
        import types
        g=fixture();r=report();rb=rollback(g);backend=witness(g)["result"]
        key=b"test owner key";leaf="a"*64;blocks=("127.0.0.0/8",)
        pf=object();admission=object();artifacts={k:"a"*64 for k in
            ("guard_sha256","unit_sha256","config_sha256","haproxy_binary_sha256","fence_unit_sha256")}
        s=types.SimpleNamespace(SELF=Path("/fixed/proxy-service"),prebind_observation=lambda _:
            ({"MainPID":"123"},{"MainPID":"0"},"a"*64,100,
             ("master",1,(0,0,0,0),"a"*64,1,2)),
            validate_probe_result=service.validate_probe_result,
            verify_backends=lambda f,p,guard,**kw:backend if guard() else None)
        fence=types.SimpleNamespace(identity=lambda:987,observe=lambda uid:b"fixed-fence")
        egress=types.SimpleNamespace(read_blocks=lambda:blocks,identity=lambda:988,
            canonical=m.canonical,rules=lambda uid,blocks:b"egress",
            verify_existing=lambda guard,**kw:guard())
        files={m.DIR/"precutover-report.json":m.canonical(r),
               m.DIR/"rollback-witness.json":m.canonical(rb),
               m.DIR/"expected-leaf.sha256":(leaf+"\n").encode(),
               s.SELF:b"fixed helper"}
        with patch.object(m,"root_context",return_value=(s,fence,egress,pf,gate,admission,key,NOW+3600)), \
             patch.object(m,"read",side_effect=lambda p,*args:files[p]), \
             patch.object(m,"exact_artifacts",return_value=artifacts),patch.object(m,"fence_unit"), \
             patch.object(m,"qualified_delivery",return_value={k:"a"*64 for k in m.HASHES if k.startswith("delivery_")}), \
             patch.object(m.time,"time",return_value=NOW),patch.object(m,"claim") as claim:
            d=m.prepare();claim.assert_not_called()
        self.assertEqual(d["scope"],"UNSIGNED_OWNER_REVIEW_REQUEST_ONLY")
        self.assertFalse(d["signature_created"]);self.assertFalse(d["host_mutation"])
        self.assertFalse(d["public_cutover"]);self.assertFalse(d["production_ready"])
        h=d["start_grant"]["hashes"]
        self.assertEqual(h["owner_public_key_sha256"],m.sha(key))
        self.assertEqual(h["native_backend_qa_sha256"],m.sha(m.canonical(d["native_backend_qa"])))
        self.assertEqual(h["rollback_witness_sha256"],m.sha(m.canonical(rb)))
        self.assertEqual(h["proxy_fence_readback_sha256"],m.sha(b"fixed-fence"))
        self.assertEqual(d["start_grant"]["expires_at"],NOW+600)

    def test_persistent_fence_receipt_binds_live_rule_pins_and_never_claims_live(self):
        d={"schema":"KMJ_PERSISTENT_FENCE_READBACK_V1","proxy_restored":True,
           "egress_restored":False,"proxy_readback_sha256":"a"*64,"egress_rules_sha256":"b"*64,
           "both_exact_fences_verified":True,"actual_native_restart_verified":False,
           "actual_egress_qualification":False,"external_delivery_verified":False,
           "public_cutover":False,"production_ready":False}
        self.assertEqual(m.validate_fence_receipt(m.canonical(d),"a"*64,"b"*64),d)
        for change in ({"both_exact_fences_verified":False},{"proxy_restored":1},
                       {"public_cutover":True},{"external_delivery_verified":True},
                       {"actual_native_restart_verified":True},{"proxy_readback_sha256":"c"*64},
                       {"egress_rules_sha256":"c"*64}):
            with self.assertRaises(m.Refused):m.validate_fence_receipt(m.canonical(d|change),"a"*64,"b"*64)

    def test_delivery_qualification_binds_every_required_check_and_current_instance(self):
        d={"schema":"KMJ_NATIVE_DELIVERY_QUALIFICATION_V1",
           "scope":"ACTUAL_NATIVE_DELIVERY_PRECUTOVER_ONLY","host":"KMJ-elite","source_sha":m.SOURCE,
           "candidate_pid":123,"candidate_instance_sha256":"a"*64,"candidate_invocation":"1"*32,
           "launcher_sha256":"b"*64,"dropin_sha256":"c"*64,
           "certificate_leaf_sha256":"d"*64,"egress_blocks_sha256":"e"*64,"egress_rules_sha256":"f"*64,
           "verified_at":NOW-10,"expires_at":NOW+500,"checks":dict.fromkeys(m.DELIVERY_CHECKS,True),
           "public_cutover":False,"external_inbound_verified":False,"production_ready":False}
        def validate(x):
            return m.delivery_evidence(m.canonical(x),NOW,123,"a"*64,"d"*64,
                "e"*64,"f"*64,"b"*64,"c"*64)
        self.assertEqual(validate(d),d)
        for edit in ({"candidate_pid":124},{"candidate_invocation":"0"*32},
                     {"candidate_instance_sha256":"0"*64},{"launcher_sha256":"0"*64},
                     {"dropin_sha256":"0"*64},{"certificate_leaf_sha256":"0"*64},
                     {"egress_blocks_sha256":"0"*64},{"egress_rules_sha256":"0"*64},
                     {"expires_at":NOW},{"expires_at":NOW+1801},
                     {"verified_at":NOW+1},{"public_cutover":True},
                     {"external_inbound_verified":True},{"production_ready":True}):
            with self.subTest(edit=edit):
                with self.assertRaises(m.Refused):validate(d|edit)
        for k in m.DELIVERY_CHECKS:
            with self.assertRaises(m.Refused):validate(d|{"checks":dict(d["checks"],**{k:False})})
        with self.assertRaises(m.Refused):validate(d|{"checks":{}})
    def test_current_native_delivery_unit_refuses_prebind_and_unknown_extra_command(self):
        drops=" ".join(str(m.DELIVERY_DROPIN.with_name(n)) for n in (
            "90-kmj-durable-start.conf","95-kmj-native-milter-start.conf",
            "98-kmj-public-prebind.conf","99-kmj-public-delivery.conf"))
        argv="/usr/bin/python3 -I -B "+str(m.DELIVERY_LAUNCHER)
        d={"Id":m.CANDIDATE,"LoadState":"loaded","ActiveState":"active","SubState":"running",
           "MainPID":"123","InvocationID":"1"*32,"DropInPaths":drops,"NeedDaemonReload":"no",
           "User":"kmjmailprd","Group":"kmjmailprd","ExecStart":"{ argv[]="+argv+" --delivery-child ; }",
           "ExecStartPre":"{ argv[]="+argv+" --authorize-systemd-start ; }","NoNewPrivileges":"yes"}
        with patch.object(m,"systemd",return_value=d):self.assertEqual(m.delivery_unit(123,"1"*32),d)
        for edit in ({"DropInPaths":drops.rsplit(" ",1)[0]},
                     {"ExecStart":"{ argv[]=/usr/bin/python3 -I -B /usr/local/libexec/kmj-mail-engine/elite-mail-public-native-prebind.py --prebind-child ; }"},
                     {"ExecStart":d["ExecStart"]+" { argv[]=/bin/true ; }"},
                     {"NeedDaemonReload":"yes"},{"MainPID":"124"},{"InvocationID":"2"*32}):
            with patch.object(m,"systemd",return_value=d|edit):
                with self.assertRaises(m.Refused):m.delivery_unit(123,"1"*32)
    def test_missing_delivery_evidence_blocks_unsigned_preparation_and_cannot_be_assumed(self):
        with patch.object(m,"read",side_effect=FileNotFoundError),patch.object(m,"delivery_unit") as unit:
            with self.assertRaises(FileNotFoundError):
                m.qualified_delivery(None,b"key",pid=123,instance="a"*64,
                    leaf="b"*64,blocks="c"*64,rules="d"*64)
            unit.assert_not_called()

    def test_exact_proxy_command_order_and_bounded_start_timeout(self):
        guard="/usr/bin/python3 -I -B "+str(m.SELF)+" --authorize-systemd-start"
        check=str(service.BINARY)+" -c -f "+str(service.CONFIG)
        start=str(service.BINARY)+" -db -f "+str(service.CONFIG)
        def record(cmd):return "{ argv[]="+cmd+" ; }"
        d={"ExecStart":record(start),"ExecStartPre":record(guard)+record(check)}
        m.validate_proxy_commands(d,service)
        self.assertIn("TimeoutStartSec=240s\n",service.unit().decode())
        for edit in ({"ExecStart":record(start)+record("/bin/true")},
                     {"ExecStartPre":record(check)+record(guard)},
                     {"ExecStartPre":record(guard)},
                     {"ExecStartPre":record(guard)+record(check)+record("/bin/true")}):
            with self.assertRaises(m.Refused):m.validate_proxy_commands(d|edit,service)
    def test_volatile_claim_directory_created_only_with_exact_nonce_scope(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)/"claims";real=Path.lstat
            def lstat(p):
                s=real(p)
                if p==root:return SimpleNamespace(st_mode=s.st_mode,st_uid=0,st_gid=0)
                return s
            with patch.object(m,"CLAIMS",root),patch.object(m,"parents"),patch.object(Path,"lstat",lstat):
                with self.assertRaises(m.Refused):m.claim("../foreign","2"*32,b"signed")
                self.assertFalse(root.exists())
                m.claim("1"*32,"2"*32,b"signed")
                self.assertTrue(root.is_dir())
                self.assertEqual(root.stat().st_mode&0o777,0o700)
                self.assertTrue((root/("1"*32+".json")).is_file())
                with self.assertRaises(FileExistsError):m.claim("1"*32,"2"*32,b"signed")

if __name__=="__main__":unittest.main()
