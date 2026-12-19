#!/usr/bin/python3
"""Owner-signed persistent fence service for the native public successor.

This service may restore ONLY the two exact, destination-limited, signed
nftables tables while the native candidate/recovery is stopped. It never
stops or restarts services, changes DNS, installs public listeners, changes
the native registry, signs grants or permits public mail. If a table already
exists, verify exact signed rules and leave it unchanged. On partial failure
retain restrictive verified tables and require a fresh reviewed attempt.
No cleanup of preexisting firewall state. No general-purpose shell CLI.

The separately reviewed installer must provision the fixed root-only files,
signed policy, dedicated accounts, service and native successor dependencies.
The original private candidate, scanner and signed admission stay unchanged.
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
SELF=BASE/"elite-mail-public-persistent-fence-numeric.py"
DIR=Path("/etc/kmj-mail-engine/public-proxy")
UNIT="kmj-mail-public-proxy-fence.service"
UNIT_PATH=Path("/etc/systemd/system")/UNIT
CGROUP="/system.slice/"+UNIT
RUNTIME=Path("/run/kmj-mail-public-proxy-fence")
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
PINS={
    "elite-private-milter-admission-contract.py":"bf7dbabadf48df6652cecc6b23b7c2e7a43c4b4f",
    "elite-mail-public-proxy-fence.py":"b1b9f9538b0dea802ccfceef15de4b550da92ede",
    "elite-mail-public-egress-fence-numeric.py":"06982a2884fc1e137e1b4c1c007c7bcd2059a0c6",
}
HASHES=frozenset(("owner_public_key_sha256","helper_sha256","unit_sha256",
                 "proxy_rules_sha256","egress_rules_sha256","egress_blocks_sha256",
                 "backup_restore_witness_sha256"))
WINDOW=7*86400
HEX=re.compile("[a-f0-9]{64}")
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C",
     "SYSTEMD_PAGER":"cat"}
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(d):return (json.dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode()
def strict(raw,bound=65536):
    need(type(raw) is bytes and 0<len(raw)<=bound,"PERSISTENT_FENCE_JSON_BOUND")
    def unique(rows):
        d={}
        for k,v in rows:
            need(k not in d,"PERSISTENT_FENCE_DUPLICATE_JSON");d[k]=v
        return d
    def invalid(_):raise Refused("PERSISTENT_FENCE_NONFINITE")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
def parents(path):
    for p in reversed(path.parents):
        st=p.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
             "PERSISTENT_FENCE_PARENT")
def read(path,mode,bound=262144):
    parents(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1
             and stat.S_IMODE(st.st_mode)==mode and 0<st.st_size<=bound,
             "PERSISTENT_FENCE_FILE")
        raw=f.read(bound+1)
    need(len(raw)==st.st_size,"PERSISTENT_FENCE_FILE_DRIFT")
    return raw
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def module(name):
    need(name in PINS,"PERSISTENT_FENCE_MODULE")
    path=BASE/name;raw=read(path,0o444)
    need(blob(raw)==PINS[name],"PERSISTENT_FENCE_SOURCE_PIN")
    m=types.ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m
def unit():
    return ("[Unit]\nDescription=KMJ signed persistent native public mail fences\n"
        "Wants=network-online.target\nAfter=network-online.target postgresql@16-kmjmailprd.service\n"
        "Before=kmj-mail-public-proxy.service\n"
        "[Service]\nType=oneshot\nUser=root\nGroup=root\n"
        "ExecStart=/usr/bin/python3 -I -B "+str(SELF)+" --activate-signed-fences\n"
        "RuntimeDirectory=kmj-mail-public-proxy-fence\nRuntimeDirectoryMode=0700\n"
        "RuntimeDirectoryPreserve=yes\nRemainAfterExit=yes\nRestart=no\n"
        "UMask=0077\nTimeoutStartSec=180s\n").encode("ascii")
def valid_uid(x):
    return type(x) is int and 1<=x<2**32-1 and x!=65534
def policy(raw,now,key_hash):
    d=strict(raw,8192)
    need(type(d) is dict and set(d)=={"schema","scope","host","source_sha","issued_at","expires_at",
        "proxy_uid","native_uid","hashes","module_git_blobs","restore_missing_tables_authorized",
        "public_cutover"} and d["schema"]=="KMJ_PUBLIC_PERSISTENT_FENCE_POLICY_V2"
        and d["scope"]=="OWNER_SIGNED_EXACT_MAIL_FENCES_ONLY"
        and d["host"]=="KMJ-elite" and d["source_sha"]==SOURCE
        and d["module_git_blobs"]==PINS and d["restore_missing_tables_authorized"] is True
        and d["public_cutover"] is False,"PERSISTENT_FENCE_POLICY_SCOPE")
    need(type(now) is int and type(d["issued_at"]) is int and type(d["expires_at"]) is int
         and 0<d["issued_at"]<=now<d["expires_at"]<=d["issued_at"]+WINDOW
         and valid_uid(d["proxy_uid"]) and valid_uid(d["native_uid"])
         and d["proxy_uid"]!=d["native_uid"],"PERSISTENT_FENCE_POLICY_WINDOW_OR_UID")
    h=d["hashes"]
    need(type(h) is dict and set(h)==HASHES
         and all(type(v) is str and HEX.fullmatch(v) for v in h.values())
         and h["owner_public_key_sha256"]==key_hash,"PERSISTENT_FENCE_POLICY_PINS")
    return d
def backup_witness(raw,d):
    need(sha(raw)==d["hashes"]["backup_restore_witness_sha256"],"PERSISTENT_FENCE_BACKUP_PIN")
    b=strict(raw)
    need(type(b) is dict and set(b)=={"schema","scope","source_sha","native_backup_sha256",
         "isolated_restore_sha256","verified_at","restore_verified","production_database_unchanged",
         "public_cutover"} and b["schema"]=="KMJ_PUBLIC_NATIVE_BACKUP_WITNESS_V1"
         and b["scope"]=="ACTUAL_ISOLATED_NATIVE_BACKUP_RESTORE_ONLY"
         and b["source_sha"]==SOURCE and b["restore_verified"] is True
         and b["production_database_unchanged"] is True and b["public_cutover"] is False
         and type(b["verified_at"]) is int and d["issued_at"]-86400<=b["verified_at"]<=d["issued_at"]
         and all(type(b[k]) is str and HEX.fullmatch(b[k]) for k in
            ("native_backup_sha256","isolated_restore_sha256")),
         "PERSISTENT_FENCE_BACKUP_WITNESS")
    return b
def run(args,code):
    p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,env=ENV,timeout=15,check=False)
    need(p.returncode==0 and len(p.stdout)<=65536,code)
    return p.stdout
def invocation():
    fields=("Id","LoadState","ActiveState","SubState","MainPID","ControlPID","ControlGroup",
            "FragmentPath","DropInPaths","NeedDaemonReload","InvocationID","User","Group","Type")
    raw=run(["/usr/bin/systemctl","show","--all","--no-pager","--property="+",".join(fields),
             "--",UNIT],"PERSISTENT_FENCE_SYSTEMD")
    d={}
    for line in raw.decode("utf-8","strict").splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in fields and k not in d,"PERSISTENT_FENCE_UNIT_FIELDS");d[k]=v
    inv=os.environ.get("INVOCATION_ID","")
    need(set(d)==set(fields) and re.fullmatch("[a-f0-9]{32}",inv) and inv!="0"*32
         and d["InvocationID"]==inv and d["Id"]==UNIT and d["LoadState"]=="loaded"
         and d["ActiveState"]=="activating" and d["SubState"]=="start"
         and str(os.getpid()) in (d["MainPID"],d["ControlPID"])
         and d["ControlGroup"]==CGROUP and d["FragmentPath"]==str(UNIT_PATH)
         and d["DropInPaths"]=="" and d["NeedDaemonReload"]=="no"
         and d["User"]==d["Group"]=="root" and d["Type"]=="oneshot"
         and (Path("/proc/self/cgroup")).read_text()=="0::"+CGROUP+"\n",
         "PERSISTENT_FENCE_SYSTEMD_INVOCATION")
    return inv
def journal_for(inv):
    parents(RUNTIME);s=RUNTIME.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0
         and stat.S_IMODE(s.st_mode)==0o700,"PERSISTENT_FENCE_RUNTIME")
    need(type(inv) is str and re.fullmatch("[a-f0-9]{32}",inv),"PERSISTENT_FENCE_INVOCATION")
    root=RUNTIME/inv
    root.mkdir(mode=0o700,exist_ok=False)
    counter=0
    def fsync_dir(path):
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    fsync_dir(RUNTIME)
    def write(doc):
        nonlocal counter
        need(type(doc) is dict and doc.get("public_cutover") is False,
             "PERSISTENT_FENCE_JOURNAL_SCOPE")
        raw=canonical(doc);need(0<len(raw)<=65536 and counter<64,"PERSISTENT_FENCE_JOURNAL_BOUND")
        counter+=1
        p=root/(str(counter).zfill(3)+".json")
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
        with os.fdopen(fd,"wb") as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
        fsync_dir(root)
        return True
    return write
def reconcile(proxy,egress,d,guard,journal):
    """Exact restore or verify, with no deletion of preexisting tables."""
    h=d["hashes"]
    need(callable(guard) and callable(journal) and guard() is True,
         "PERSISTENT_FENCE_LEASE")
    uid=proxy.identity();native=egress.identity();blocks=egress.read_blocks()
    need(uid==d["proxy_uid"] and native==d["native_uid"] and
         sha(proxy.rules(uid))==h["proxy_rules_sha256"] and
         sha(egress.rules(native,blocks))==h["egress_rules_sha256"] and
         sha(egress.canonical(list(blocks)))==h["egress_blocks_sha256"],
         "PERSISTENT_FENCE_RULE_OR_ROUTE_PIN")
    existing_proxy=proxy.table_present();existing_egress=egress.table_present()
    need(type(existing_proxy) is bool and type(existing_egress) is bool,
         "PERSISTENT_FENCE_TABLE_INVENTORY")
    # Read existing tables first; malformed or foreign table is a refusal,
    # never an excuse to replace it. Missing tables require all native
    # listeners/processes stopped and a dedicated proxy UID idle.
    if existing_proxy:proxy.observe(uid)
    if existing_egress:
        egress.verify_existing(guard,expected_blocks_sha256=h["egress_blocks_sha256"],
                               expected_rules_sha256=h["egress_rules_sha256"])
    if not(existing_proxy and existing_egress):
        need(egress.stopped(native) is True and proxy.unused() is True,
             "PERSISTENT_FENCE_NATIVE_NOT_STOPPED")
        proxy.verify_dedicated_idle(uid)
        need(guard() is True and proxy.identity()==uid and egress.identity()==native and
             egress.read_blocks()==blocks and proxy.table_present()==existing_proxy
             and egress.table_present()==existing_egress,"PERSISTENT_FENCE_PREMUTATION_DRIFT")
    need(journal({"schema":"KMJ_PERSISTENT_FENCE_RECONCILE_INTENT_V1",
        "proxy_preexisting":existing_proxy,"egress_preexisting":existing_egress,
        "public_cutover":False}) is True,"PERSISTENT_FENCE_INTENT")
    # Restrict native egress first. If a later step fails, keep that exact
    # restrictive table; never remove a working fence as a side effect.
    if not existing_egress:
        egress.install(guard,journal,expected_blocks_sha256=h["egress_blocks_sha256"],
                       backup_restore_verified=True)
    if not existing_proxy:
        need(guard() is True and egress.stopped(native) is True,
             "PERSISTENT_FENCE_PROXY_RESTORE_LEASE")
        proxy.install(guard,journal)
    proxy_raw=proxy.observe(uid)
    egress.verify_existing(guard,expected_blocks_sha256=h["egress_blocks_sha256"],
                           expected_rules_sha256=h["egress_rules_sha256"])
    need(guard() is True and proxy.identity()==uid and egress.identity()==native
         and egress.read_blocks()==blocks and proxy.observe(uid)==proxy_raw,
         "PERSISTENT_FENCE_FINAL_DRIFT")
    receipt={"schema":"KMJ_PERSISTENT_FENCE_READBACK_V2",
        "proxy_restored":not existing_proxy,"egress_restored":not existing_egress,
        "proxy_readback_sha256":sha(proxy_raw),"egress_rules_sha256":h["egress_rules_sha256"],
        "both_exact_fences_verified":True,"actual_native_restart_verified":False,
        "actual_egress_qualification":False,"external_delivery_verified":False,
        "public_cutover":False,"production_ready":False}
    need(journal(receipt) is True,"PERSISTENT_FENCE_RECEIPT_JOURNAL")
    return receipt
def activate():
    need(os.getuid()==os.geteuid()==0 and Path(__file__)==SELF
         and socket.gethostname().split(".")[0]=="KMJ-elite","PERSISTENT_FENCE_ELITE_ROOT")
    a=module("elite-private-milter-admission-contract.py")
    proxy=module("elite-mail-public-proxy-fence.py")
    egress=module("elite-mail-public-egress-fence-numeric.py")
    _,p,_,pins,old_until=a.original_authority()
    admission=p.old("elite-private-runtime-install.py").load_admission()
    with admission.trusted_file(admission.KEY,4096) as f:key=f.read(4097)
    need(sha(key)==pins["owner_public_key_sha256"],"PERSISTENT_FENCE_OWNER_KEY")
    raw=read(DIR/"persistent-fence-policy.json",0o400,8192)
    sig=read(DIR/"persistent-fence-policy.sig",0o400,64)
    doc=policy(raw,int(time.time()),sha(key));h=doc["hashes"]
    need(len(sig)==64 and doc["expires_at"]<=old_until,"PERSISTENT_FENCE_SIGNATURE_WINDOW")
    with tempfile.TemporaryFile() as k,tempfile.TemporaryFile() as d,tempfile.TemporaryFile() as s:
        for stream,value in ((k,key),(d,raw),(s,sig)):
            stream.write(value);stream.flush();stream.seek(0)
        admission.verify_signature(k,d,s)
    backup_raw=read(DIR/"native-backup-restore-witness.json",0o400,65536)
    backup_witness(backup_raw,doc)
    inv=invocation()
    def guard():
        policy(raw,int(time.time()),sha(key))
        return (invocation()==inv and sha(read(SELF,0o444))==h["helper_sha256"]
            and read(UNIT_PATH,0o644)==unit() and sha(unit())==h["unit_sha256"]
            and read(DIR/"persistent-fence-policy.json",0o400,8192)==raw
            and read(DIR/"persistent-fence-policy.sig",0o400,64)==sig
            and read(DIR/"native-backup-restore-witness.json",0o400,65536)==backup_raw)
    need(guard(),"PERSISTENT_FENCE_ARTIFACT_OR_POLICY_DRIFT")
    return reconcile(proxy,egress,doc,guard,journal_for(inv))
if __name__=="__main__":
    try:
        if sys.argv[1:]==["--render-unit"]:
            print(unit().decode("ascii"),end="")
        else:
            need(sys.argv[1:]==["--activate-signed-fences"],"PERSISTENT_FENCE_FIXED_OPERATION")
            print(json.dumps(activate(),sort_keys=True),flush=True)
    except Exception as e:
        reason=str(e) if type(e) is Refused else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,100}",reason):reason="PERSISTENT_FENCE_REFUSED"
        print("KMJ_PUBLIC_PERSISTENT_FENCE_BLOCKED="+reason,flush=True)
        sys.exit(2)
