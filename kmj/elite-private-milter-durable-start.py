#!/usr/bin/python3
"""Scanner-enabled private startup. No installer or public cutover.

Use only an owner-signed extension of the original durable grant. Preserve
the original profile, unit and dropin. The fixed second dropin changes only
the guard/launcher and requires the private scanner socket. All root files
must be installed by a separate reviewed transaction.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import sys
import tempfile
import time
import types

BASE=Path("/usr/local/libexec/kmj-mail-engine")
SELF=BASE/"elite-private-milter-durable-start.py"
CONTRACT=BASE/"elite-private-milter-admission-contract.py"
CONTRACT_BLOB="bf7dbabadf48df6652cecc6b23b7c2e7a43c4b4f"
PROFILE=BASE/"elite-private-production-candidate.py"
PROFILE_SHA="28980016c708769c0874cc05ebbd0cc6360c8a493567632ba834af2d4a07ee39"
ETC=Path("/etc/kmj-mail-engine/production-candidate")
ADMISSION=ETC/"native-milter-admission"
SOURCES=ADMISSION/"sources"
UNIT="kmj-mail-engine-production-candidate.service"
PG="postgresql@16-kmjmailprd.service"
BRIDGE="kmj-mail-clamav-bridge.socket"
DROPIN=Path("/etc/systemd/system")/(UNIT+".d")/"95-kmj-native-milter-start.conf"
OLD_DROP=DROPIN.with_name("90-kmj-durable-start.conf")
GUARD_ARGV=f"/usr/bin/python3 -I -B {SELF} --authorize-systemd-start"
CHILD_ARGV=f"/usr/bin/python3 -I -B {SELF} --steady-child"
DROPIN_TEXT=("[Unit]\nRequires="+BRIDGE+"\nAfter="+BRIDGE+
             "\n[Service]\nExecStartPre=\nExecStartPre=+"+GUARD_ARGV+
             "\nExecStart=\nExecStart="+CHILD_ARGV+"\n")
BIND=(3527,3993,38443)
CONNECT=(55433,7357)
MARKER="native-milter-start-policy.json"
WINDOW=3600

class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(doc):return (json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode()
def trusted(path,mode,maximum=262144,gid=0):
    for parent in reversed(path.parents):
        st=parent.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
             "MILTER_START_TRUSTED_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_gid==gid
             and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==mode
             and 0<st.st_size<=maximum,"MILTER_START_TRUSTED_FILE")
        raw=f.read(maximum+1)
    need(len(raw)==st.st_size,"MILTER_START_FILE_BOUND")
    return raw
def module(path,raw):
    m=types.ModuleType(path.stem.replace("-","_"));m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m
def contract():
    raw=trusted(CONTRACT,0o444)
    need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==CONTRACT_BLOB,
         "MILTER_START_CONTRACT_PIN")
    return module(CONTRACT,raw)
def invocation():
    x=os.environ.get("INVOCATION_ID","")
    need(re.fullmatch("[a-f0-9]{32}",x) is not None and x!="0"*32,
         "MILTER_START_INVOCATION")
    return x
FIELDS=("LoadState","FragmentPath","DropInPaths","NeedDaemonReload",
    "User","Group","UnitFileState","ActiveState","SubState","MainPID",
    "ControlPID","Requires","After","Restart","ExecStartPre","ExecStart",
    "NoNewPrivileges","InvocationID")
def exact_argv(observed,wanted):
    return (type(observed) is str and observed.count("{ path=")==1 and
        observed.startswith(("{ path=/usr/bin/python3 ; argv[]= "+wanted+" ;",
                             "{ path=/usr/bin/python3 ; argv[]="+wanted+" ;"))
        and "ignore_errors=no" in observed)
def validate_start(state,pid,inv):
    need(type(state) is dict and set(state)==set(FIELDS),"MILTER_START_UNIT_FIELDS")
    expected={"LoadState":"loaded","FragmentPath":"/etc/systemd/system/"+UNIT,
        "DropInPaths":str(OLD_DROP)+" "+str(DROPIN),"NeedDaemonReload":"no",
        "User":"kmjmailprd","Group":"kmjmailprd","ActiveState":"activating",
        "SubState":"start-pre","MainPID":"0","ControlPID":str(pid),
        "Restart":"on-failure","NoNewPrivileges":"yes","InvocationID":inv}
    need(type(pid) is int and pid>1 and re.fullmatch("[a-f0-9]{32}",inv) is not None
         and inv!="0"*32 and all(state[k]==v for k,v in expected.items())
         and state["UnitFileState"] in ("static","disabled","enabled"),
         "MILTER_START_EFFECTIVE_IDENTITY")
    need(all(unit in state[field].split() for field in ("Requires","After")
             for unit in (PG,BRIDGE)),"MILTER_START_DEPENDENCY")
    need(exact_argv(state["ExecStartPre"],GUARD_ARGV) and
         exact_argv(state["ExecStart"],CHILD_ARGV),"MILTER_START_EXEC_IDENTITY")
def effective_start(p):
    raw=p.checked([p.SC,"show","--all","--no-pager","--property="+",".join(FIELDS),
                   "--",UNIT],"MILTER_START_SYSTEMD_QUERY",timeout=8)
    need(0<len(raw)<=32768,"MILTER_START_UNIT_BOUND")
    result={}
    for line in raw.decode("utf-8","strict").splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in FIELDS and k not in result,"MILTER_START_UNIT_FIELDS")
        result[k]=v
    validate_start(result,os.getpid(),invocation())
    return result
def scanner_pin(a,p):
    sd=SOURCES.lstat()
    need(stat.S_ISDIR(sd.st_mode) and sd.st_uid==sd.st_gid==0
         and stat.S_IMODE(sd.st_mode)==0o700,"MILTER_START_SCANNER_SOURCE_DIR")
    m,_=a.trusted_module(SOURCES/a.INSTREAM,a.INSTREAM_BLOB,0o600)
    mods={name:m.source(SOURCES/name,pin) for name,pin in m.PINS.items()}
    h=mods["elite-mail-native-milter-shared-temp-repair.py"]
    r=mods["elite-mail-native-milter-bridge-retarget.py"]
    b=mods["elite-mail-clamav-loopback-bridge-install.py"]
    s=mods["elite-mail-native-scanner-install.py"]
    f=mods["original-elite-mail-public-frontdoor-contract.py"]
    q=mods["elite-mail-native-milter-data-qa.py"]
    files,_=m.verify_new(h,r,b,s,f,q)
    uid=pwd.getpwnam(p.USER).pw_uid
    plan=b.contract()
    for path,(_,target) in r.target_files(b,plan,uid).items():
        need(h.read_fixed(path,0o644,65536)==target,"MILTER_START_BRIDGE_TARGET")
        files[path]=(target,0o644)
    fence=b.read_root(b.RULES,65536)
    fence_unit=r.UNIT_DIR/b.FENCE
    need(fence==b.fence_rules(uid) and
         b.read_root(fence_unit,65536)==b.units(plan,uid)[fence_unit],"MILTER_START_FENCE")
    b.verify_fence(uid);b.uid_probe(p.USER,"allowed")
    b.verify_bridge_units(True);b.uid_probe("nobody","denied")
    need([x for x,_ in b.ports() if x.endswith(":7357")]==["127.0.0.1:7357"],
         "MILTER_START_BRIDGE_LISTENER")
    b.verify_fence(uid)
    return sha(canonical({str(path):sha(raw) for path,(raw,_) in files.items()}|
                         {str(b.RULES):sha(fence)}))
def complete_pins(a,p,pins,own,drop):
    need(drop==DROPIN_TEXT.encode(),"MILTER_START_DROPIN")
    return dict(pins,registry_contract_sha256=sha(a.canonical(a.registry_contract())),
        new_guard_sha256=sha(own),new_launch_sha256=sha(own),
        new_dropin_sha256=sha(drop),scanner_bridge_plan_sha256=scanner_pin(a,p))
def validate_receipt(raw,a,grant_sha):
    # A trusted transaction receipt is historical evidence, not fresh registry
    # readback; the separate runtime SMTP qualification remains mandatory.
    doc=a.strict(raw)
    need(type(doc) is dict and set(doc)=={"schema","host","source_sha","milter_id",
        "registry_contract_sha256","extension_grant_sha256","registry_readback_verified","public_cutover"},
        "MILTER_START_REGISTRY_RECEIPT")
    need(doc["schema"]=="KMJ_PRIVATE_MILTER_REGISTRY_RECEIPT_V1" and
         doc["host"]=="KMJ-elite" and doc["source_sha"]==a.FIXED["source_sha"] and
         type(doc["milter_id"]) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",doc["milter_id"])
         and doc["registry_contract_sha256"]==sha(a.canonical(a.registry_contract())) and
         doc["extension_grant_sha256"]==grant_sha and
         doc["registry_readback_verified"] is True and doc["public_cutover"] is False,
         "MILTER_START_REGISTRY_RECEIPT_DRIFT")
def original_policy(d,p,pins,admission,now):
    profile=trusted(PROFILE,0o444)
    need(sha(profile)==PROFILE_SHA,"MILTER_START_PROFILE_PIN")
    evidence=(profile,p.read(ETC/"config.json",8192,0o600),
        p.read(ETC/"accounts.json",16384,0o600),
        p.read(ETC/"bootstrap-evidence.json",32768,0o600),
        p.read(ETC/"qualification-evidence.json",32768,0o600),
        p.read(d.DURABLE_DIR/"original-steady-policy.json",16384,0o400))
    grant=trusted(d.DURABLE_DIR/"grant.json",0o400,8192)
    sig=trusted(d.DURABLE_DIR/"grant.sig",0o400,64)
    restore=trusted(d.DURABLE_DIR/"restore-witness.json",0o400,8192)
    base=trusted(p.STEADY_PATH,0o644,65536);drop=trusted(OLD_DROP,0o644,65536)
    guard=trusted(d.GUARD,0o444)
    with admission.trusted_file(admission.KEY,4096) as f:key=f.read(4097)
    actual={"original_grant_sha256":sha(grant),"original_signature_sha256":sha(sig),
        "restore_witness_sha256":sha(restore),"original_profile_sha256":sha(profile),
        "original_unit_sha256":sha(base),"original_dropin_sha256":sha(drop),
        "original_guard_sha256":sha(guard),"owner_public_key_sha256":sha(key)}
    need(all(actual[k]==pins[k] for k in actual),"MILTER_START_ORIGINAL_DRIFT")
    need(base==p.steady_unit().encode() and drop==d.DURABLE_DROPIN.encode(),
         "MILTER_START_ORIGINAL_UNIT")
    need(d.strict(p.read(ETC/"review.json",16384,0o600),16384)==
         d.strict(evidence[3],32768)["review"] and
         d.strict(evidence[3],32768)["ca_sha256"]==sha(p.read(p.CA,16384,0o600)),
         "MILTER_START_ORIGINAL_REVIEW_CA")
    policy=d.authorize_start_transaction(admission,evidence,key,base,drop,guard,
                                         restore,grant,sig,now)
    return policy,key,d.original_evidence_pins(*evidence,now)
def marker(own,grant_sha,inv,issued,until):
    need(type(issued) is int and type(until) is int and 0<issued<until<=issued+WINDOW
         and re.fullmatch("[a-f0-9]{64}",grant_sha) and re.fullmatch("[a-f0-9]{32}",inv)
         and inv!="0"*32,"MILTER_START_MARKER_IDENTITY")
    return {"schema":"KMJ_PRIVATE_MILTER_INVOCATION_V1","guard_sha256":sha(own),
        "grant_sha256":grant_sha,"invocation":inv,"issued_at":issued,"expires_at":until,
        "bind_ports":list(BIND),"connect_ports":list(CONNECT),"public_cutover":False}
def validate_marker(raw,a,own,inv,now):
    doc=a.strict(raw)
    need(type(doc) is dict and type(doc.get("grant_sha256")) is str and
         type(doc.get("issued_at")) is int and type(doc.get("expires_at")) is int,
         "MILTER_START_MARKER_SCHEMA")
    need(doc==marker(own,doc["grant_sha256"],inv,doc["issued_at"],doc["expires_at"])
         and doc["issued_at"]<=now<doc["expires_at"] and
         all(type(x) is int for x in doc["bind_ports"]+doc["connect_ports"])
         and doc["public_cutover"] is False,"MILTER_START_MARKER_DRIFT")
def publish_marker(p,d,acct,doc):
    parent=p.RUNTIME.parent;d.root_directory(parent,0o750,acct.pw_gid)
    path=parent/MARKER
    if os.path.lexists(path):trusted(path,0o440,8192,acct.pw_gid)
    fd,name=tempfile.mkstemp(prefix=".native-milter-start-",dir=parent);tmp=Path(name)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(canonical(doc));f.flush()
            os.fchown(f.fileno(),0,acct.pw_gid);os.fchmod(f.fileno(),0o440);os.fsync(f.fileno())
        os.replace(tmp,path);p.fsync_dir(parent)
    finally:
        if os.path.lexists(tmp):tmp.unlink()
    need(trusted(path,0o440,8192,acct.pw_gid)==canonical(doc),"MILTER_START_MARKER_READBACK")
def authorize():
    need(os.getuid()==os.geteuid()==0 and Path(__file__)==SELF and
         socket.gethostname().split(".")[0]=="KMJ-elite","MILTER_START_ELITE_ROOT")
    a=contract();d,p,boot,pins,old_until=a.original_authority()
    d.root_directory(ADMISSION,0o700)
    own=trusted(SELF,0o444);drop=trusted(DROPIN,0o644,65536)
    state=effective_start(p)
    expected=a.expected_grant(complete_pins(a,p,pins,own,drop))
    grant=trusted(ADMISSION/"grant.json",0o400,8192)
    sig=trusted(ADMISSION/"grant.sig",0o400,64)
    receipt=trusted(ADMISSION/"registry-receipt.json",0o400,8192)
    validate_receipt(receipt,a,sha(grant))
    installer=p.old("elite-private-runtime-install.py");admission=installer.load_admission()
    now=int(time.time());policy,key,evidence_pins=original_policy(d,p,pins,admission,now)
    a.verify_signed_extension(admission,key,grant,sig,expected,now,old_until)
    boot.ports_free({p.RECOVERY_PORT,*p.PORTS.values()})
    pg=boot.show(PG)
    need(pg.get("ActiveState")=="active" and pg.get("SubState")=="running" and
         int(pg.get("MainPID","0"))>1,"MILTER_START_PG_NOT_RUNNING")
    need(p.pgsql("SELECT current_setting('port'),current_setting('data_directory'),"
         "(SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL);")==
         f"{p.PGPORT}|{p.PGDATA}|0" and
         p.pgsql("SELECT count(*) FROM pg_tables WHERE schemaname='public';",p.DB)=="29",
         "MILTER_START_PG_INVENTORY")
    with os.fdopen(os.open(p.PGCONF/"pg_hba.conf",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid in (0,pwd.getpwnam("postgres").pw_uid)
             and st.st_nlink==1 and not st.st_mode&0o022 and st.st_size<=8192
             and f.read(8193)==p.hba_text().encode(),"MILTER_START_PG_HBA")
    need(effective_start(p)==state and trusted(SELF,0o444)==own and
         trusted(DROPIN,0o644,65536)==drop and
         trusted(ADMISSION/"grant.json",0o400,8192)==grant and
         trusted(ADMISSION/"grant.sig",0o400,64)==sig and
         trusted(ADMISSION/"registry-receipt.json",0o400,8192)==receipt,
         "MILTER_START_ADMISSION_CHANGED")
    now=int(time.time());policy,key,evidence_pins=original_policy(d,p,pins,admission,now)
    v=a.verify_signed_extension(admission,key,grant,sig,expected,now,old_until)
    acct=pwd.getpwnam(p.USER)
    old=p.read(p.RUNTIME.parent/"steady-policy.json",16384,0o440)
    d.check_current_policy(p,old,evidence_pins)
    d.publish_private_policy(p,installer,old,policy,acct.pw_gid)
    publish_marker(p,d,acct,marker(own,sha(grant),invocation(),now,min(now+WINDOW,v["not_after"])))
    print("KMJ_PRIVATE_NATIVE_MILTER_START_POLICY=VERIFIED_BOTH_SIGNATURES",flush=True)
def launch():
    need(Path(__file__)==SELF and socket.gethostname().split(".")[0]=="KMJ-elite",
         "MILTER_START_INSTALLED_LAUNCH")
    acct=pwd.getpwnam("kmjmailprd")
    need(os.getuid()==os.geteuid()==acct.pw_uid!=0 and
         os.getgid()==os.getegid()==acct.pw_gid,"MILTER_START_NONROOT_IDENTITY")
    own=trusted(SELF,0o444);a=contract()
    raw=trusted(PROFILE,0o444);need(sha(raw)==PROFILE_SHA,"MILTER_START_PROFILE_PIN")
    p=module(PROFILE,raw)
    need(tuple(p.PORTS.values())==BIND and p.PGPORT==CONNECT[0],"MILTER_START_PROFILE_PORTS")
    validate_marker(trusted(p.RUNTIME.parent/MARKER,0o440,8192,acct.pw_gid),
                    a,own,invocation(),int(time.time()))
    cfg=p.credential("config.json",acct,p.STEADY_UNIT)
    p.inspect_steady_policy(p.strict(trusted(p.RUNTIME.parent/"steady-policy.json",
        0o440,16384,acct.pw_gid)),sha(raw),sha(cfg),int(time.time()))
    parsed=p.strict(cfg);need(parsed==p.config(parsed["authSecret"]["secret"]),"MILTER_START_CONFIG")
    p.parents(p.RUNTIME)
    fd=os.open(p.RUNTIME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_gid==acct.pw_gid and
             st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o550 and st.st_size==p.BINARY_BYTES and
             hashlib.file_digest(f,"sha256").hexdigest()==p.BINARY_SHA,"MILTER_START_BINARY")
    p.old("elite-private-network-confinement.py").restrict_network(BIND,CONNECT)
    env=dict(p.ENV,HOME=str(p.DATA/"data"),STALWART_HOSTNAME=p.HOST,
        STALWART_PUBLIC_URL="https://127.0.0.1:38443")
    if "NOTIFY_SOCKET" in os.environ:env["NOTIFY_SOCKET"]=os.environ["NOTIFY_SOCKET"]
    cred=Path("/run/credentials")/p.STEADY_UNIT/"config.json"
    os.execve(p.RUNTIME,[str(p.RUNTIME),"--config",str(cred)],env)
def render():
    own=Path(__file__).read_bytes()
    return {"scope":"OFFLINE_RENDER_ONLY","new_guard_sha256":sha(own),
        "new_launch_sha256":sha(own),"new_dropin_sha256":sha(DROPIN_TEXT.encode()),
        "dropin":DROPIN_TEXT,"bind_ports":list(BIND),"connect_ports":list(CONNECT),
        "host_mutation":False,"public_cutover":False}
if __name__=="__main__":
    try:
        if sys.argv[1:]==["--render-plan"]:print(json.dumps(render(),sort_keys=True))
        elif sys.argv[1:]==["--authorize-systemd-start"]:authorize()
        elif sys.argv[1:]==["--steady-child"]:launch()
        else:raise Refused("MILTER_START_FIXED_OPERATION")
    except BaseException as e:
        reason=str(e)
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason=type(e).__name__.upper()
        print("KMJ_PRIVATE_NATIVE_MILTER_START_BLOCKED="+reason,flush=True)
        sys.exit(2)
