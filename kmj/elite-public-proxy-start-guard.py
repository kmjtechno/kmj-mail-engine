#!/usr/bin/python3
"""Single-use owner-signed public proxy *start* guard.

Never stops Postfix, starts services, changes DNS/registry, signs grants or
claims external delivery. The separately reviewed root handoff driver must
produce the pre-cutover evidence, then explicitly authorize a bounded outage
and stop the old listener. Only systemd may consume the signed start grant
while the exact native candidate is still running. Root claim is one-shot
even if the following HAProxy start fails; a new owner grant is then needed.
The historic private launch/admission files remain unchanged.

This is not the full host handoff transaction, persistent firewall installer,
or post-cutover QA. Missing evidence is a refusal, not a recovery shortcut.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types

BASE=Path("/usr/local/libexec/kmj-mail-engine")
SELF=BASE/"elite-public-proxy-start-guard.py"
DIR=Path("/etc/kmj-mail-engine/public-proxy")
CLAIMS=Path("/run/kmj-mail-public-proxy-claims")
UNIT="kmj-mail-public-proxy.service"
FENCE_UNIT="kmj-mail-public-proxy-fence.service"
FENCE_PATH=Path("/etc/systemd/system")/FENCE_UNIT
CANDIDATE="kmj-mail-engine-production-candidate.service"
RECOVERY="kmj-mail-engine-production-candidate-recovery.service"
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
PORTS=(3527,3528,3529,3530,3993,3994,38443)
PUBLIC=(25,465,587,993)
DELIVERY_LAUNCHER=BASE/"elite-mail-public-native-delivery.py"
DELIVERY_DROPIN=Path("/etc/systemd/system")/(CANDIDATE+".d")/"99-kmj-public-delivery.conf"
DELIVERY_WITNESS=DIR/"native-delivery-qualification.json"
DELIVERY_SIGNATURE=DIR/"native-delivery-qualification.sig"
PINS={
    "elite-private-milter-admission-contract.py":"bf7dbabadf48df6652cecc6b23b7c2e7a43c4b4f",
    "elite-mail-public-proxy-service.py":"21ec411d1be83d3d2c9feb1d5a1207fa09a7a32f",
    "elite-mail-public-proxy-fence.py":"b1b9f9538b0dea802ccfceef15de4b550da92ede",
    "elite-mail-public-egress-fence.py":"3dd76a02e1f0cac8581a5cd6fec1e30ff78f7493",
    "elite-mail-public-persistent-fence.py":"d76cfe5ac29eb6d12be2144b34c3777f12e25547",
    # Copy the exact reviewed preflight and gate as distinct immutable
    # public-proxy package inputs; later preflight PRs cannot change them.
    "public-proxy-pinned-preflight.py":"f95dfebbe9387d105c8a5f846a97edfa6acd8f1e",
    "public-proxy-pinned-cutover-gate.py":"58c104fd2cb18ac12e30ff887806ae5d157a9ccd",
}
HASHES=frozenset(("owner_public_key_sha256","guard_sha256","unit_sha256",
    "config_sha256","haproxy_binary_sha256","fence_unit_sha256",
    "precutover_report_sha256","rollback_witness_sha256",
    "candidate_instance_sha256","postfix_instance_sha256",
    "proxy_fence_readback_sha256","egress_blocks_sha256","egress_rules_sha256",
    "certificate_leaf_sha256","native_backend_qa_sha256",
    "delivery_qualification_sha256","delivery_signature_sha256",
    "delivery_launcher_sha256","delivery_dropin_sha256"))
WINDOW=600
HEX=re.compile("[a-f0-9]{64}")
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C",
     "SYSTEMD_PAGER":"cat"}
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(doc):return (json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode()
def strict(raw,bound=65536):
    need(type(raw) is bytes and 0<len(raw)<=bound,"PUBLIC_PROXY_JSON_BOUND")
    def unique(items):
        d={}
        for k,v in items:
            need(k not in d,"PUBLIC_PROXY_JSON_DUPLICATE");d[k]=v
        return d
    def invalid(_):raise Refused("PUBLIC_PROXY_JSON_NONFINITE")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
def parents(path):
    for p in reversed(path.parents):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "PUBLIC_PROXY_FILE_PARENT")
def read(path,mode,bound=262144):
    parents(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=bound,
             "PUBLIC_PROXY_FILE_IDENTITY")
        raw=f.read(bound+1)
        need(len(raw)==s.st_size,"PUBLIC_PROXY_FILE_DRIFT")
    return raw
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def module(name):
    need(name in PINS,"PUBLIC_PROXY_MODULE_SCOPE")
    p=BASE/name;raw=read(p,0o444)
    need(blob(raw)==PINS[name],"PUBLIC_PROXY_MODULE_PIN")
    m=types.ModuleType(name);m.__file__=str(p)
    exec(compile(raw,str(p),"exec"),m.__dict__)
    return m
def hashes_valid(d):
    return type(d) is dict and set(d)==HASHES and all(
        type(v) is str and HEX.fullmatch(v) for v in d.values())
def grant(raw,now,owner_key_hash):
    d=strict(raw,8192)
    need(type(d) is dict and set(d)=={"schema","scope","host","source_sha",
         "issued_at","expires_at","nonce","candidate_pid","hashes","module_git_blobs",
         "planned_incoming_outage_authorized","start_only_no_retirement"},
         "PUBLIC_PROXY_GRANT_FIELDS")
    need(d["schema"]=="KMJ_PUBLIC_PROXY_START_GRANT_V1" and
         d["scope"]=="OWNER_SIGNED_SINGLE_PUBLIC_PROXY_START_ONLY" and
         d["host"]=="KMJ-elite" and d["source_sha"]==SOURCE and
         d["planned_incoming_outage_authorized"] is True and
         d["start_only_no_retirement"] is True and d["module_git_blobs"]==PINS,
         "PUBLIC_PROXY_GRANT_SCOPE")
    need(type(now) is int and type(d["issued_at"]) is int and type(d["expires_at"]) is int
         and 0<d["issued_at"]<=now<d["expires_at"]<=d["issued_at"]+WINDOW
         and type(d["candidate_pid"]) is int and d["candidate_pid"]>1
         and type(d["nonce"]) is str and re.fullmatch("[a-f0-9]{32}",d["nonce"])
         and d["nonce"]!="0"*32 and hashes_valid(d["hashes"])
         and d["hashes"]["owner_public_key_sha256"]==owner_key_hash,
         "PUBLIC_PROXY_GRANT_WINDOW_OR_PIN")
    return d
def bound_evidence(raw,expected):
    need(sha(raw)==expected,"PUBLIC_PROXY_EVIDENCE_PIN")
    return strict(raw)
def preconditions(raw,expected,gate):
    d=bound_evidence(raw,expected)
    r=gate.review_report(raw)
    need(d["phase"]=="pre_cutover" and d["handoff_mode"]=="planned_incoming_outage"
         and d["incoming_outage_owner_authorized"] is True
         and d["new_candidate_state"]=="private_qualified"
         and not r["missing_cutover_checks"]
         and r["private_candidate_handoff"]=="REPORTED_READY_FOR_GUARDED_HANDOFF_NOT_AUTHORIZED"
         and r["authority_to_stop_postfix"] is False
         and all(v is False for v in d["retirement_checks"].values()),
         "PUBLIC_PROXY_PRECUTOVER_REPORT")
    # Report is advisory. It is one digest in the separate signed grant;
    # it never becomes authority without independent owner review.
    return d
def rollback_evidence(raw,g):
    h=g["hashes"];d=bound_evidence(raw,h["rollback_witness_sha256"])
    need(type(d) is dict and set(d)=={"schema","scope","source_sha","incumbent_preserved",
         "restore_verified","public_cutover","postfix_instance_sha256","candidate_instance_sha256",
         "backup_restore_receipt_sha256","incumbent_configuration_sha256","rollback_executor_sha256",
         "verified_at"} and d["schema"]=="KMJ_PUBLIC_PROXY_ROLLBACK_WITNESS_V1"
         and d["scope"]=="ACTUAL_PUBLIC_HANDOFF_ROLLBACK_REHEARSAL" and d["source_sha"]==SOURCE
         and d["incumbent_preserved"] is True and d["restore_verified"] is True
         and d["public_cutover"] is False
         and d["postfix_instance_sha256"]==h["postfix_instance_sha256"]
         and d["candidate_instance_sha256"]==h["candidate_instance_sha256"]
         and type(d["verified_at"]) is int and g["issued_at"]-3600<=d["verified_at"]<=g["issued_at"]
         and all(type(d[k]) is str and HEX.fullmatch(d[k]) for k in
            ("backup_restore_receipt_sha256","incumbent_configuration_sha256","rollback_executor_sha256")),
         "PUBLIC_PROXY_ROLLBACK_WITNESS")
    return d
def backend_evidence(raw,g,service):
    h=g["hashes"];d=bound_evidence(raw,h["native_backend_qa_sha256"])
    need(type(d) is dict and set(d)=={"schema","candidate_pid","candidate_instance_sha256",
         "postfix_instance_sha256","observed_at","result"} and
         d["schema"]=="KMJ_PUBLIC_PROXY_PREBIND_WITNESS_V1" and
         d["candidate_pid"]==g["candidate_pid"] and type(d["candidate_pid"]) is int
         and d["candidate_instance_sha256"]==h["candidate_instance_sha256"]
         and d["postfix_instance_sha256"]==h["postfix_instance_sha256"]
         and type(d["observed_at"]) is int
         and g["issued_at"]-300<=d["observed_at"]<=g["issued_at"],
         "PUBLIC_PROXY_PREBIND_WITNESS")
    r=d["result"]
    expected={"scope":"ACTUAL_PRIVATE_FENCED_NATIVE_BACKEND_TLS_ONLY",
        "native_four_proxy_listeners_and_three_private_listeners_verified":True,
        "native_public_tls_sni_and_no_sni_verified":True,"root_and_unrelated_uid_denied":True,
        "incumbent_port25_preserved":True,"actual_external_client_ip_verified":False,
        "external_delivery_verified":False,"public_cutover":False,"production_ready":False}
    need(type(r) is dict and set(r)==set(expected)|{"probes"}
         and all(type(r[k]) is type(v) and r[k]==v for k,v in expected.items()),
         "PUBLIC_PROXY_PREBIND_RESULT")
    service.validate_probe_result(canonical({"scope":"DEDICATED_UID_PROXY_BACKEND_TLS_ONLY",
        "probes":r["probes"],"mail_submitted":False,"auth_attempted":False,
        "public_cutover":False}),h["certificate_leaf_sha256"])
def run(args,code,timeout=15):
    p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,env=ENV,timeout=timeout,check=False)
    need(p.returncode==0 and len(p.stdout)<=1048576,code)
    return p.stdout
def systemd(name,fields):
    need(name in (UNIT,FENCE_UNIT,CANDIDATE,RECOVERY,"postfix.service","postfix@-.service"),
         "PUBLIC_PROXY_UNIT_SCOPE")
    raw=run(["/usr/bin/systemctl","show","--all","--no-pager",
             "--property="+",".join(fields),"--",name],"PUBLIC_PROXY_SYSTEMD")
    d={}
    for line in raw.decode("utf-8","strict").splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in fields and k not in d,"PUBLIC_PROXY_UNIT_FIELDS")
        d[k]=v
    need(set(d)==set(fields),"PUBLIC_PROXY_UNIT_FIELDS")
    return d
def stopped_postfix():
    for name in ("postfix.service","postfix@-.service"):
        d=systemd(name,("Id","LoadState","ActiveState","SubState","MainPID","NeedDaemonReload"))
        need(d=={"Id":name,"LoadState":"loaded","ActiveState":"inactive",
            "SubState":"dead","MainPID":"0","NeedDaemonReload":"no"},
            "PUBLIC_PROXY_INCUMBENT_NOT_STOPPED")
def validate_proxy_commands(d,service):
    expected={
        "ExecStart":[str(service.BINARY)+" -db -f "+str(service.CONFIG)],
        "ExecStartPre":["/usr/bin/python3 -I -B "+str(SELF)+" --authorize-systemd-start",
                        str(service.BINARY)+" -c -f "+str(service.CONFIG)]}
    for field,commands in expected.items():
        value=d[field]
        need(type(value) is str and re.findall(r"argv\[\]=\s*(.*?)\s+;",value)==commands
             and value.count("argv[]=")==len(commands),"PUBLIC_PROXY_SYSTEMD_ARGV")
def startup_unit(service):
    d=systemd(UNIT,("Id","LoadState","ActiveState","SubState","MainPID","ControlPID",
        "ControlGroup","FragmentPath","DropInPaths","NeedDaemonReload","User","Group",
        "InvocationID","ExecStartPre","ExecStart","Type"))
    inv=os.environ.get("INVOCATION_ID","")
    need(re.fullmatch("[a-f0-9]{32}",inv) and inv!="0"*32 and
         d["Id"]==UNIT and d["LoadState"]=="loaded" and d["ActiveState"]=="activating"
         and d["SubState"]=="start-pre" and d["MainPID"]=="0"
         and d["ControlPID"]==str(os.getpid()) and d["InvocationID"]==inv
         and d["ControlGroup"]==service.CGROUP and d["FragmentPath"]==str(service.UNIT_PATH)
         and d["DropInPaths"]=="" and d["NeedDaemonReload"]=="no"
         and d["User"]==d["Group"]==service.ACCOUNT and d["Type"]=="exec",
         "PUBLIC_PROXY_SYSTEMD_INVOCATION")
    need(Path("/proc/self/cgroup").read_text()=="0::"+service.CGROUP+"\n",
         "PUBLIC_PROXY_SYSTEMD_CGROUP")
    # Exact on-disk unit and no drop-ins were verified separately. Match
    # the live argv too, instead of trusting only the unit name.
    validate_proxy_commands(d,service)
    return inv
def validate_fence_receipt(raw,proxy_hash=None,egress_hash=None):
    d=strict(raw)
    need(type(d) is dict and set(d)=={"schema","proxy_restored","egress_restored",
         "proxy_readback_sha256","egress_rules_sha256","both_exact_fences_verified",
         "actual_native_restart_verified","actual_egress_qualification","external_delivery_verified",
         "public_cutover","production_ready"} and d["schema"]=="KMJ_PERSISTENT_FENCE_READBACK_V1"
         and type(d["proxy_restored"]) is bool and type(d["egress_restored"]) is bool
         and d["both_exact_fences_verified"] is True
         and all(d[k] is False for k in ("actual_native_restart_verified","actual_egress_qualification",
            "external_delivery_verified","public_cutover","production_ready"))
         and all(type(d[k]) is str and HEX.fullmatch(d[k]) for k in
             ("proxy_readback_sha256","egress_rules_sha256"))
         and (proxy_hash is None or d["proxy_readback_sha256"]==proxy_hash)
         and (egress_hash is None or d["egress_rules_sha256"]==egress_hash),
         "PUBLIC_PROXY_PERSISTENT_FENCE_RECEIPT")
    return d
def fence_unit(expected,proxy_hash=None,egress_hash=None):
    persistent=module("elite-mail-public-persistent-fence.py")
    raw=read(FENCE_PATH,0o644,65536)
    need(raw==persistent.unit() and sha(raw)==expected,"PUBLIC_PROXY_FENCE_UNIT_PIN")
    d=systemd(FENCE_UNIT,("Id","LoadState","ActiveState","SubState","MainPID",
                         "FragmentPath","DropInPaths","NeedDaemonReload","InvocationID",
                         "Result","ExecMainStatus"))
    inv=d.pop("InvocationID")
    need(d=={"Id":FENCE_UNIT,"LoadState":"loaded","ActiveState":"active",
        "SubState":"exited","MainPID":"0","FragmentPath":str(FENCE_PATH),
        "DropInPaths":"","NeedDaemonReload":"no","Result":"success","ExecMainStatus":"0"}
        and re.fullmatch("[a-f0-9]{32}",inv) and inv!="0"*32,
        "PUBLIC_PROXY_PERSISTENT_FENCE_UNIT")
    journal=persistent.RUNTIME/inv;parents(journal)
    s=journal.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0 and
         stat.S_IMODE(s.st_mode)==0o700,"PUBLIC_PROXY_PERSISTENT_FENCE_JOURNAL")
    names=sorted(p.name for p in journal.iterdir())
    need(1<=len(names)<=64 and names==[str(i).zfill(3)+".json" for i in range(1,len(names)+1)],
         "PUBLIC_PROXY_PERSISTENT_FENCE_JOURNAL")
    receipt=validate_fence_receipt(read(journal/names[-1],0o400,65536),proxy_hash,egress_hash)
    need(systemd(FENCE_UNIT,("InvocationID","ActiveState","Result"))==
         {"InvocationID":inv,"ActiveState":"active","Result":"success"},
         "PUBLIC_PROXY_PERSISTENT_FENCE_INVOCATION_DRIFT")
    return receipt

DELIVERY_CHECKS=frozenset(("tcp_resolver_dnssec_positive_and_bogus_verified",
    "dnsbl_actual_resolver_compatible","dane_valid_and_invalid_tls_policy_verified",
    "mta_sts_verified_and_invalid_policy_fail_closed",
    "direct_mx_native_delivery_to_authorized_external_test_recipient",
    "native_egress_and_forbidden_destinations_verified",
    "native_jmap_public_url_and_private_client_trust_verified",
    "native_scanner_and_account_isolation_requalified"))
def delivery_evidence(raw,now,pid,instance,leaf,blocks,rules,launcher_hash,dropin_hash):
    d=strict(raw,16384)
    need(type(d) is dict and set(d)=={"schema","scope","host","source_sha","candidate_pid",
         "candidate_instance_sha256","candidate_invocation","launcher_sha256","dropin_sha256",
         "certificate_leaf_sha256","egress_blocks_sha256","egress_rules_sha256","verified_at",
         "expires_at","checks","public_cutover","external_inbound_verified","production_ready"},
         "PUBLIC_PROXY_DELIVERY_EVIDENCE_FIELDS")
    need(d["schema"]=="KMJ_NATIVE_DELIVERY_QUALIFICATION_V1"
         and d["scope"]=="ACTUAL_NATIVE_DELIVERY_PRECUTOVER_ONLY"
         and d["host"]=="KMJ-elite" and d["source_sha"]==SOURCE
         and type(d["candidate_pid"]) is int and d["candidate_pid"]==pid and pid>1
         and d["candidate_instance_sha256"]==instance
         and type(d["candidate_invocation"]) is str and re.fullmatch("[a-f0-9]{32}",d["candidate_invocation"])
         and d["candidate_invocation"]!="0"*32
         and d["launcher_sha256"]==launcher_hash and d["dropin_sha256"]==dropin_hash
         and d["certificate_leaf_sha256"]==leaf and d["egress_blocks_sha256"]==blocks
         and d["egress_rules_sha256"]==rules
         and type(now) is int and type(d["verified_at"]) is int and type(d["expires_at"]) is int
         and 0<d["verified_at"]<=now<d["expires_at"]<=d["verified_at"]+1800
         and d["public_cutover"] is False and d["external_inbound_verified"] is False
         and d["production_ready"] is False
         and type(d["checks"]) is dict and set(d["checks"])==DELIVERY_CHECKS
         and all(v is True for v in d["checks"].values()),"PUBLIC_PROXY_DELIVERY_QUALIFICATION")
    return d
def delivery_unit(pid,inv):
    fields=("Id","LoadState","ActiveState","SubState","MainPID","InvocationID",
        "DropInPaths","NeedDaemonReload","User","Group","ExecStart","ExecStartPre","NoNewPrivileges")
    d=systemd(CANDIDATE,fields)
    expected_dropins=" ".join(str(DELIVERY_DROPIN.with_name(n)) for n in (
        "90-kmj-durable-start.conf","95-kmj-native-milter-start.conf",
        "98-kmj-public-prebind.conf","99-kmj-public-delivery.conf"))
    need(d["Id"]==CANDIDATE and d["LoadState"]=="loaded" and d["ActiveState"]=="active"
         and d["SubState"]=="running" and d["MainPID"]==str(pid) and d["InvocationID"]==inv
         and d["DropInPaths"]==expected_dropins and d["NeedDaemonReload"]=="no"
         and d["User"]==d["Group"]=="kmjmailprd" and d["NoNewPrivileges"]=="yes",
         "PUBLIC_PROXY_NATIVE_DELIVERY_PROFILE_REQUIRED")
    for field,operation in (("ExecStart","--delivery-child"),("ExecStartPre","--authorize-systemd-start")):
        argv="/usr/bin/python3 -I -B "+str(DELIVERY_LAUNCHER)+" "+operation
        # Require exactly one systemd command; an earlier loopback-only
        # launcher or extra command cannot satisfy the delivery contract.
        value=d[field]
        need(value.count("argv[]=")==1 and "argv[]="+argv+" ;" in value,
             "PUBLIC_PROXY_NATIVE_DELIVERY_ARGV")
    return d
def qualified_delivery(admission,key,*,pid,instance,leaf,blocks,rules,expected=None):
    """Verify separate signed delivery QA before preparing OR consuming a grant.

    Seven loopback listeners and TLS QA alone are not delivery. A separately
    reviewed delivery-phase launcher and actual native egress QA issuer are
    required; this guard neither generates that evidence nor changes access.
    It refuses missing files or the loopback-only prebind launch profile.
    """
    raw=read(DELIVERY_WITNESS,0o400,16384);sig=read(DELIVERY_SIGNATURE,0o400,64)
    launcher=read(DELIVERY_LAUNCHER,0o444);drop=read(DELIVERY_DROPIN,0o644,65536)
    pins={"delivery_qualification_sha256":sha(raw),"delivery_signature_sha256":sha(sig),
          "delivery_launcher_sha256":sha(launcher),"delivery_dropin_sha256":sha(drop)}
    need(len(sig)==64 and (expected is None or all(expected.get(k)==v for k,v in pins.items())),
         "PUBLIC_PROXY_DELIVERY_PIN_DRIFT")
    doc=delivery_evidence(raw,int(time.time()),pid,instance,leaf,blocks,rules,
                          pins["delivery_launcher_sha256"],pins["delivery_dropin_sha256"])
    with tempfile.TemporaryFile() as k,tempfile.TemporaryFile() as proof,tempfile.TemporaryFile() as sign:
        for stream,data in ((k,key),(proof,raw),(sign,sig)):
            stream.write(data);stream.flush();stream.seek(0)
        admission.verify_signature(k,proof,sign)
    state=delivery_unit(pid,doc["candidate_invocation"])
    need(read(DELIVERY_WITNESS,0o400,16384)==raw and read(DELIVERY_SIGNATURE,0o400,64)==sig
         and read(DELIVERY_LAUNCHER,0o444)==launcher and read(DELIVERY_DROPIN,0o644,65536)==drop
         and delivery_unit(pid,doc["candidate_invocation"])==state
         and int(time.time())<doc["expires_at"],"PUBLIC_PROXY_DELIVERY_FINAL_DRIFT")
    return pins
def candidate(preflight,g):
    s=preflight.unit(CANDIDATE);r=preflight.unit(RECOVERY);pid=g["candidate_pid"]
    need(s["LoadState"]=="loaded" and s["ActiveState"]=="active" and s["SubState"]=="running"
         and s["MainPID"]==str(pid) and r["ActiveState"]=="inactive" and r["MainPID"]=="0"
         and preflight.candidate_identity(pid)
         and preflight.process_instance(pid)==g["hashes"]["candidate_instance_sha256"]
         and (Path("/proc")/str(pid)/"cgroup").read_text()=="0::/system.slice/"+CANDIDATE+"\n",
         "PUBLIC_PROXY_CANDIDATE_DRIFT")
    rows=preflight.listeners(preflight.run([preflight.TOOLS["ss"],"-H","-ltnp"]))
    validate_socket_scope(rows,pid)
def validate_socket_scope(rows,pid):
    expected={("127.0.0.1",p,frozenset({pid})) for p in PORTS}
    observed=[r for r in rows if r[1] in PORTS or pid in r[2]]
    need(len(observed)==7 and set(observed)==expected
         and not any(r[1] in PUBLIC for r in rows),"PUBLIC_PROXY_SOCKET_SCOPE")
def binary_hash(path):
    parents(path)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022
             and s.st_nlink==1 and 0<s.st_size<=67108864,"PUBLIC_PROXY_BINARY")
        return hashlib.file_digest(f,"sha256").hexdigest()
def claim(nonce,inv,raw):
    need(type(nonce) is str and re.fullmatch("[a-f0-9]{32}",nonce) and nonce!="0"*32
         and type(inv) is str and re.fullmatch("[a-f0-9]{32}",inv) and inv!="0"*32,
         "PUBLIC_PROXY_CLAIM_SCOPE")
    parents(CLAIMS)
    # /run is volatile. Create the fixed root-only directory only after the
    # fully signed and rechecked start admission reaches the claim step.
    # Do not chmod/chown or replace an existing foreign object.
    try:CLAIMS.mkdir(mode=0o700)
    except FileExistsError:pass
    st=CLAIMS.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==st.st_gid==0
         and stat.S_IMODE(st.st_mode)==0o700,"PUBLIC_PROXY_CLAIM_DIRECTORY")
    p=CLAIMS/(nonce+".json")
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    with os.fdopen(fd,"wb") as f:
        f.write(canonical({"schema":"KMJ_PUBLIC_PROXY_START_CLAIM_V1","invocation":inv,
                           "grant_sha256":sha(raw),"consumed_at":int(time.time())}))
        f.flush();os.fsync(f.fileno())
    fd=os.open(CLAIMS,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def root_context():
    need(os.getuid()==os.geteuid()==0 and Path(__file__)==SELF
         and socket.gethostname().split(".")[0]=="KMJ-elite","PUBLIC_PROXY_ELITE_ROOT")
    a=module("elite-private-milter-admission-contract.py")
    service=module("elite-mail-public-proxy-service.py")
    fence=module("elite-mail-public-proxy-fence.py")
    egress=module("elite-mail-public-egress-fence.py")
    pf=module("public-proxy-pinned-preflight.py")
    gate=module("public-proxy-pinned-cutover-gate.py")
    d,p,_,pins,old_until=a.original_authority()
    admission=p.old("elite-private-runtime-install.py").load_admission()
    with admission.trusted_file(admission.KEY,4096) as f:key=f.read(4097)
    need(sha(key)==pins["owner_public_key_sha256"],"PUBLIC_PROXY_OWNER_KEY")
    return service,fence,egress,pf,gate,admission,key,old_until
def exact_artifacts(service):
    own=read(SELF,0o444);unit_raw=read(service.UNIT_PATH,0o644);cfg=read(service.CONFIG,0o644)
    need(unit_raw==service.unit() and cfg==service.config(),"PUBLIC_PROXY_ARTIFACT_PIN")
    return {"guard_sha256":sha(own),"unit_sha256":sha(unit_raw),"config_sha256":sha(cfg),
            "haproxy_binary_sha256":binary_hash(service.BINARY),
            "fence_unit_sha256":sha(read(FENCE_PATH,0o644,65536))}
def prepare():
    """Print an unsigned request, never sign, claim, or change a service.

    Root-only prebind inputs must already exist and contain reviewed,
    actual rollback and pre-cutover evidence. Generate fresh TLS witnesses
    while incumbent Postfix remains the real public port-25 owner. Output
    the request plus witness bytes for owner review in a single JSON object.
    Do not use this as cutover approval.
    """
    service,fence,egress,pf,gate,admission,key,old_until=root_context()
    # Fixed local owner-approved inputs, not caller-supplied paths.
    report_raw=read(DIR/"precutover-report.json",0o400,65536)
    rollback_raw=read(DIR/"rollback-witness.json",0o400,65536)
    preconditions(report_raw,sha(report_raw),gate)
    artifacts=exact_artifacts(service)
    fence_unit(artifacts["fence_unit_sha256"])
    now=int(time.time())
    need(now+WINDOW<=old_until,"PUBLIC_PROXY_PREPARE_HISTORICAL_WINDOW")
    before=service.prebind_observation(pf)
    state,recovery,candidate_pin,postfix_pid,postfix_identity=before
    pid=int(state["MainPID"])
    need(pid>1 and type(postfix_pid) is int and postfix_pid>1 and
         type(postfix_identity) is tuple and len(postfix_identity)==6 and
         type(postfix_identity[3]) is str and HEX.fullmatch(postfix_identity[3]) and
         type(candidate_pin) is str and HEX.fullmatch(candidate_pin),
         "PUBLIC_PROXY_PREPARE_PROCESS_PIN")
    # The expected certificate digest is a separate root-owned reviewed
    # input. Never derive the expected pin from an arbitrary peer certificate.
    leaf=read(DIR/"expected-leaf.sha256",0o400,65)
    need(re.fullmatch(rb"[a-f0-9]{64}\n",leaf),"PUBLIC_PROXY_PREPARE_LEAF")
    leaf=leaf[:-1].decode("ascii")
    uid=fence.identity();fence_readback=sha(fence.observe(uid))
    blocks=egress.read_blocks();native_uid=egress.identity()
    blocks_sha=sha(egress.canonical(list(blocks)))
    rules_sha=sha(egress.rules(native_uid,blocks))
    delivery=qualified_delivery(admission,key,pid=pid,instance=candidate_pin,leaf=leaf,
                                blocks=blocks_sha,rules=rules_sha)
    def stable():
        return (int(time.time())<=now+300 and exact_artifacts(service)==artifacts
            and read(DIR/"precutover-report.json",0o400,65536)==report_raw
            and read(DIR/"rollback-witness.json",0o400,65536)==rollback_raw
            and read(DIR/"expected-leaf.sha256",0o400,65)==(leaf+"\n").encode()
            and service.prebind_observation(pf)==before
            and fence.identity()==uid and sha(fence.observe(uid))==fence_readback)
    need(stable(),"PUBLIC_PROXY_PREPARE_DRIFT")
    egress.verify_existing(stable,expected_blocks_sha256=blocks_sha,expected_rules_sha256=rules_sha)
    result=service.verify_backends(fence,pf,stable,
         expected_helper_sha256=sha(read(service.SELF,0o444)),expected_leaf_sha256=leaf)
    observed=int(time.time())
    witness={"schema":"KMJ_PUBLIC_PROXY_PREBIND_WITNESS_V1","candidate_pid":pid,
        "candidate_instance_sha256":candidate_pin,"postfix_instance_sha256":postfix_identity[3],
        "observed_at":observed,"result":result}
    witness_raw=canonical(witness)
    h=dict(artifacts,**delivery,owner_public_key_sha256=sha(key),
           precutover_report_sha256=sha(report_raw),rollback_witness_sha256=sha(rollback_raw),
           candidate_instance_sha256=candidate_pin,postfix_instance_sha256=postfix_identity[3],
           proxy_fence_readback_sha256=fence_readback,egress_blocks_sha256=blocks_sha,
           egress_rules_sha256=rules_sha,certificate_leaf_sha256=leaf,
           native_backend_qa_sha256=sha(witness_raw))
    egress.verify_existing(stable,expected_blocks_sha256=blocks_sha,expected_rules_sha256=rules_sha)
    fence_unit(h["fence_unit_sha256"],h["proxy_fence_readback_sha256"],h["egress_rules_sha256"])
    need(stable() and qualified_delivery(admission,key,pid=pid,instance=candidate_pin,
        leaf=leaf,blocks=blocks_sha,rules=rules_sha,expected=delivery)==delivery,
        "PUBLIC_PROXY_PREPARE_FINAL_DRIFT")
    issued=int(time.time())
    need(issued+WINDOW<=old_until,"PUBLIC_PROXY_PREPARE_HISTORICAL_WINDOW")
    g={"schema":"KMJ_PUBLIC_PROXY_START_GRANT_V1",
       "scope":"OWNER_SIGNED_SINGLE_PUBLIC_PROXY_START_ONLY","host":"KMJ-elite",
       "source_sha":SOURCE,"issued_at":issued,"expires_at":issued+WINDOW,
       "nonce":os.urandom(16).hex(),"candidate_pid":pid,"hashes":h,
       "module_git_blobs":dict(PINS),"planned_incoming_outage_authorized":True,
       "start_only_no_retirement":True}
    # The request explicitly proposes a planned outage for review; the
    # proposal flag is not authority until independently signed by owner.
    grant(canonical(g),issued,sha(key))
    rollback_evidence(rollback_raw,g)
    backend_evidence(witness_raw,g,service)
    need(stable(),"PUBLIC_PROXY_PREPARE_OUTPUT_DRIFT")
    return {"scope":"UNSIGNED_OWNER_REVIEW_REQUEST_ONLY","start_grant":g,
            "native_backend_qa":witness,"signature_created":False,
            "host_mutation":False,"public_cutover":False,"production_ready":False}
def authorize():
    service,fence,egress,pf,gate,admission,key,old_until=root_context()
    raw=read(DIR/"start-grant.json",0o400,8192)
    sig=read(DIR/"start-grant.sig",0o400,64)
    g=grant(raw,int(time.time()),sha(key));h=g["hashes"]
    need(len(sig)==64 and g["expires_at"]<=old_until,"PUBLIC_PROXY_SIGNATURE_WINDOW")
    with tempfile.TemporaryFile() as k,tempfile.TemporaryFile() as doc,tempfile.TemporaryFile() as s:
        for stream,data in ((k,key),(doc,raw),(s,sig)):
            stream.write(data);stream.flush();stream.seek(0)
        admission.verify_signature(k,doc,s)
    need(sha(read(SELF,0o444))==h["guard_sha256"] and
         read(service.UNIT_PATH,0o644)==service.unit() and sha(service.unit())==h["unit_sha256"]
         and read(service.CONFIG,0o644)==service.config() and sha(service.config())==h["config_sha256"]
         and binary_hash(service.BINARY)==h["haproxy_binary_sha256"],"PUBLIC_PROXY_ARTIFACT_PIN")
    preconditions(read(DIR/"precutover-report.json",0o400,65536),h["precutover_report_sha256"],gate)
    # A separately reviewed driver must provide the exact rollback witness.
    # This guard binds it; it cannot infer successful restore from a digest.
    rollback_evidence(read(DIR/"rollback-witness.json",0o400,65536),g)
    backend_evidence(read(DIR/"native-backend-qa.json",0o400,65536),g,service)
    def delivery_current():
        return qualified_delivery(admission,key,pid=g["candidate_pid"],instance=h["candidate_instance_sha256"],
            leaf=h["certificate_leaf_sha256"],blocks=h["egress_blocks_sha256"],rules=h["egress_rules_sha256"],expected=h)
    delivery=delivery_current()
    inv=startup_unit(service);stopped_postfix();candidate(pf,g);fence_unit(h["fence_unit_sha256"],h["proxy_fence_readback_sha256"],h["egress_rules_sha256"])
    uid=fence.identity();fence.verify_dedicated_idle(uid)
    need(sha(fence.observe(uid))==h["proxy_fence_readback_sha256"],"PUBLIC_PROXY_FENCE_DRIFT")
    def current():
        grant(raw,int(time.time()),sha(key))
        return read(DIR/"start-grant.json",0o400,8192)==raw and read(DIR/"start-grant.sig",0o400,64)==sig
    need(current(),"PUBLIC_PROXY_GRANT_DRIFT")
    egress.verify_existing(current,expected_blocks_sha256=h["egress_blocks_sha256"],
                           expected_rules_sha256=h["egress_rules_sha256"])
    # Actual backend sockets must still reject unrelated UIDs and deliver
    # the expected CA/hostname/leaf on all SNI/no-SNI TLS modes.
    fence.root_denied()
    need(fence.run(["/usr/sbin/runuser","-u","nobody","--","/usr/bin/python3","-I","-B","-c",
        fence.PROBE,"denied"],"PUBLIC_PROXY_UNRELATED_DENIAL",timeout=20)==b"DENIED\n",
        "PUBLIC_PROXY_UNRELATED_DENIAL")
    probe=run(["/usr/sbin/runuser","-u",service.ACCOUNT,"--","/usr/bin/python3","-I","-B",
               str(service.SELF),"--probe-as-dedicated-account",h["certificate_leaf_sha256"]],
              "PUBLIC_PROXY_BACKEND_RECHECK",timeout=150)
    service.validate_probe_result(probe,h["certificate_leaf_sha256"])
    need(current() and startup_unit(service)==inv,"PUBLIC_PROXY_FINAL_GRANT_DRIFT")
    stopped_postfix();candidate(pf,g);fence_unit(h["fence_unit_sha256"],h["proxy_fence_readback_sha256"],h["egress_rules_sha256"])
    need(fence.identity()==uid and sha(fence.observe(uid))==h["proxy_fence_readback_sha256"],
         "PUBLIC_PROXY_FINAL_FENCE_DRIFT")
    fence.verify_dedicated_idle(uid)
    egress.verify_existing(current,expected_blocks_sha256=h["egress_blocks_sha256"],
                           expected_rules_sha256=h["egress_rules_sha256"])
    need(current() and delivery_current()==delivery,"PUBLIC_PROXY_EXPIRED_OR_DELIVERY_DRIFT_BEFORE_CLAIM")
    claim(g["nonce"],inv,raw)
    print("KMJ_PUBLIC_PROXY_START=SIGNED_ONE_SHOT_GUARD_ONLY",flush=True)
if __name__=="__main__":
    try:
        if sys.argv[1:]==["--prepare-unsigned-start-grant","--confirm","OWNER_PREPARE_PUBLIC_PROXY_REVIEW_ONLY"]:
            print(json.dumps(prepare(),sort_keys=True),flush=True)
        else:
            need(sys.argv[1:]==["--authorize-systemd-start"],"PUBLIC_PROXY_FIXED_OPERATION")
            authorize()
    except Exception as e:
        code=str(e) if type(e) is Refused else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,120}",code):code="PUBLIC_PROXY_REFUSED"
        print("KMJ_PUBLIC_PROXY_START_BLOCKED="+code,flush=True)
        sys.exit(2)
