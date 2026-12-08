#!/usr/bin/python3
"""Owner-operated, signed PRIVATE scanner activation transaction.

Prepare in a root-owned 0700 directory containing independently reviewed
exact source files. Preparation writes an unsigned request and pinned
source package only. The owner signs request.json with the existing
historical Ed25519 key, placing grant.json and grant.sig (0400, root:root)
in the fixed admission directory. Activation verifies both signatures,
makes and actually restores a fresh PG dump in an isolated scratch cluster,
then changes only the dedicated private candidate's Milter registry and
fixed startup dropin. No public SMTP, DNS, Postfix, OpenDKIM, or Platform
authority mutation. Any ambiguous rollback retains evidence and refuses
to start an unqualified private candidate.
"""
import base64
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import resource
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types

BASE=Path("/usr/local/libexec/kmj-mail-engine")
ETC=Path("/etc/kmj-mail-engine/production-candidate")
ADMISSION=ETC/"native-milter-admission"
SOURCES=ADMISSION/"sources"
CONTRACT="elite-private-milter-admission-contract.py"
GUARD="elite-private-milter-durable-start.py"
REGISTRY="elite-private-milter-registry-transaction.py"
QA="elite-private-milter-smtp-data-qa.py"
PINS={CONTRACT:"00ea946c14b3c11c31d96d344ca9460239affc1c",
      GUARD:"8b5ad920e13e3a873b97e085e0cf05297961c944",
      REGISTRY:"d9b59de146fa113f6ffd05c3ea25eee6beadf520",
      QA:"7bbb9fcf5653eb772ebaeba58088b54591161ae0"}
BRIDGE="elite-mail-clamav-loopback-bridge-install.py"
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def canonical(doc):return (json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode()
def directory(path,mode=0o700):
    for parent in (*reversed(path.parents),path):
        st=parent.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
             "MILTER_INSTALL_ROOT_DIRECTORY")
    st=path.lstat()
    need(st.st_gid==0 and stat.S_IMODE(st.st_mode)==mode,"MILTER_INSTALL_DIRECTORY_MODE")
def read(path,mode=0o600,maximum=262144,gid=0):
    for parent in reversed(path.parents):
        st=parent.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
             "MILTER_INSTALL_ROOT_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_gid==gid and
             st.st_nlink==1 and stat.S_IMODE(st.st_mode)==mode and 0<st.st_size<=maximum,
             "MILTER_INSTALL_ROOT_FILE")
        raw=f.read(maximum+1)
    need(len(raw)==st.st_size,"MILTER_INSTALL_ROOT_FILE_SIZE")
    return raw
def load(path,pin):
    raw=read(path);need(blob(raw)==pin,"MILTER_INSTALL_SOURCE_PIN")
    m=types.ModuleType(path.stem.replace("-","_"));m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m,raw
def package(source):
    directory(source)
    modules={n:load(source/n,pin) for n,pin in PINS.items()}
    a=modules[CONTRACT][0]
    m,raw=load(source/a.INSTREAM,a.INSTREAM_BLOB)
    files={n:x[1] for n,x in modules.items()}
    files[a.INSTREAM]=raw
    for n,pin in m.PINS.items():
        m.source(source/n,pin)
        files[n]=read(source/n)
        need(blob(files[n])==pin,"MILTER_INSTALL_SCANNER_SOURCE_PIN")
    return modules,files
def atomic_replace(p,path,old,new,mode,gid):
    if old is None:
        need(not os.path.lexists(path),"MILTER_INSTALL_CREATE_COLLISION")
        p.write(path,new,mode,gid);return
    need(read(path,mode,262144,gid)==old,"MILTER_INSTALL_REPLACE_DRIFT")
    fd,name=tempfile.mkstemp(prefix=".kmj-milter-install-",dir=path.parent)
    tmp=Path(name)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(new);f.flush();os.fchown(f.fileno(),0,gid)
            os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
        need(read(path,mode,262144,gid)==old,"MILTER_INSTALL_REPLACE_DRIFT")
        os.replace(tmp,path);p.fsync_dir(path.parent)
    finally:
        if os.path.lexists(tmp):tmp.unlink()
    need(read(path,mode,262144,gid)==new,"MILTER_INSTALL_REPLACE_READBACK")
def remove_exact(p,path,raw,mode,gid=0):
    need(read(path,mode,262144,gid)==raw,"MILTER_INSTALL_REMOVE_DRIFT")
    path.unlink();p.fsync_dir(path.parent)
def prepare(source):
    mods,files=package(source)
    a=mods[CONTRACT][0];g=mods[GUARD][0]
    # This original verified preflight checks the running private candidate.
    report=a.host_preflight()
    d,p,boot,pins,until=a.original_authority()
    need(not os.path.lexists(ADMISSION),"MILTER_INSTALL_PREPARATION_EXISTS")
    lock=os.open(ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(d.verify_active_durable_candidate(p,boot)==report["candidate_pid"],
             "MILTER_INSTALL_CANDIDATE_DRIFT")
        expected=dict(report["observed_pins"],new_guard_sha256=sha(files[GUARD]),
            new_launch_sha256=sha(files[GUARD]),new_dropin_sha256=sha(g.DROPIN_TEXT.encode()))
        need(all(expected[k]==v for k,v in pins.items()),"MILTER_INSTALL_ORIGINAL_PINS")
        expected=a.expected_grant(expected)
        now=int(time.time())
        request=dict(expected,issued_at=now,not_after=min(now+a.MAX_GRANT,until))
        raw=canonical(request);a.validate_grant(raw,expected,now,until)
        os.mkdir(ADMISSION,0o700);os.mkdir(SOURCES,0o700)
        directory(ADMISSION);directory(SOURCES)
        for name,data in files.items():p.write(SOURCES/name,data,0o600)
        p.write(ADMISSION/"request.json",raw,0o400)
        p.fsync_dir(ADMISSION);p.fsync_dir(ETC)
        return {"scope":"UNSIGNED_PRIVATE_MILTER_ADMISSION_REQUEST",
            "request_sha256":sha(raw),"owner_signature_required":True,
            "request_path":str(ADMISSION/"request.json"),"public_cutover":False,
            "candidate_restart":False}
    finally:os.close(lock)
def verify_signed_package(a,g,files):
    d,p,boot,pins,until=a.original_authority()
    pid=d.verify_active_durable_candidate(p,boot)
    expected=a.expected_grant(g.complete_pins(a,p,pins,files[GUARD],g.DROPIN_TEXT.encode()))
    grant=read(ADMISSION/"grant.json",0o400,8192)
    sig=read(ADMISSION/"grant.sig",0o400,64)
    need(grant==read(ADMISSION/"request.json",0o400,8192),"MILTER_INSTALL_REQUEST_DRIFT")
    installer=p.old("elite-private-runtime-install.py")
    admission=installer.load_admission()
    with admission.trusted_file(admission.KEY,4096) as key:pub=key.read(4097)
    a.verify_signed_extension(admission,pub,grant,sig,expected,int(time.time()),until)
    return d,p,boot,pid,grant
def fresh_backup(d,p):
    path=ADMISSION/"pre-milter.pgdump"
    need(not os.path.lexists(path),"MILTER_INSTALL_BACKUP_EXISTS")
    limit=d.ARCHIVE_MAX
    size=p.pgsql("SELECT pg_database_size(current_database());",p.DB)
    need(size.isdigit() and 0<int(size)<=limit and
         shutil.disk_usage(ADMISSION).free>=3*limit and
         shutil.disk_usage("/var/tmp").free>=2*limit,"MILTER_INSTALL_BACKUP_CAPACITY")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as out:
        def cap():resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit))
        proc=subprocess.run(["/usr/sbin/runuser","-u","postgres","--",
            "/usr/lib/postgresql/16/bin/pg_dump","-w","-Fc","-h","/var/run/postgresql",
            "-p",str(p.PGPORT),"-d",p.DB],stdin=subprocess.DEVNULL,stdout=out,
            stderr=subprocess.DEVNULL,timeout=300,env=p.ENV,preexec_fn=cap)
        need(proc.returncode==0,"MILTER_INSTALL_PG_DUMP")
        out.flush();os.fchmod(out.fileno(),0o400);os.fsync(out.fileno())
    p.fsync_dir(ADMISSION)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1 and
             stat.S_IMODE(st.st_mode)==0o400 and 5<st.st_size<=limit and f.read(5)==b"PGDMP",
             "MILTER_INSTALL_PG_DUMP_IDENTITY")
        f.seek(0);digest=hashlib.file_digest(f,"sha256").hexdigest()
        need(d.scratch_restore(f,digest)==29,"MILTER_INSTALL_PG_RESTORE")
    p.write(ADMISSION/"fresh-restore.json",canonical({"schema":"KMJ_PRIVATE_MILTER_FRESH_RESTORE_V1",
        "archive_sha256":digest,"restored_tables":29,"verified_at":int(time.time()),
        "public_cutover":False}),0o400)
    print("KMJ_PRIVATE_MILTER_FRESH_BACKUP_RESTORE=PASS",flush=True)
def fixed_registry(p,boot,pid,password,obj,op,args):
    need((obj,op) in {("MtaMilter","get"),("MtaMilter","set"),("MtaStageData","get"),("MtaStageData","set")},
         "MILTER_INSTALL_REGISTRY_METHOD")
    class Guard(http.client.HTTPConnection):
        def connect(self):
            super().connect()
            local=self.sock.getsockname();remote=self.sock.getpeername()
            need(local[0]=="127.0.0.1" and remote==("127.0.0.1",p.RECOVERY_PORT),
                 "MILTER_INSTALL_RECOVERY_PEER")
            for _ in range(20):
                need(p.unit_identity(boot,True)==pid,"MILTER_INSTALL_RECOVERY_PID")
                owners=[ids for a,b,ids in boot.socket_rows(boot.sockets(True))
                    if a==f"127.0.0.1:{p.RECOVERY_PORT}" and b==f"127.0.0.1:{local[1]}"]
                if owners==[{pid}]:return
                time.sleep(.05)
            self.close();raise Refused("MILTER_INSTALL_RECOVERY_PEER_NOT_PROVEN")
    method=f"x:{obj}/{op}"
    req={"using":[p.CORE,p.REG],"methodCalls":[[method,args,"kmj-native-milter"]]}
    conn=Guard("127.0.0.1",p.RECOVERY_PORT,timeout=20)
    try:
        conn.request("POST","/jmap/",canonical(req),{
            "Authorization":"Basic "+base64.b64encode(("admin:"+password).encode()).decode(),
            "Content-Type":"application/json","Accept":"application/json",
            "Accept-Encoding":"identity","Connection":"close"})
        r=conn.getresponse()
        need(r.status==200 and r.getheader("Content-Type","").split(";")[0].strip()=="application/json"
             and r.getheader("Content-Encoding","identity")=="identity","MILTER_INSTALL_REGISTRY_HTTP")
        raw=r.read(262145);need(0<len(raw)<=262144,"MILTER_INSTALL_REGISTRY_BOUND")
        rows=p.strict(raw).get("methodResponses")
        need(type(rows) is list and len(rows)==1 and type(rows[0]) is list and len(rows[0])==3
             and rows[0][0]==method and rows[0][2]=="kmj-native-milter" and
             type(rows[0][1]) is dict,"MILTER_INSTALL_REGISTRY_RESPONSE")
        return rows[0][1]
    finally:conn.close()
class Recovery:
    def __init__(self,p,boot):
        self.p=p;self.boot=boot
        self.acct=pwd.getpwnam(p.USER)
        self.path=p.RUNTIME.parent/"recovery-policy.json"
        self.secret=p.ETC/"recovery-admin"
        self.old=read(self.path,0o440,16384,self.acct.pw_gid) if os.path.lexists(self.path) else None
        need(not os.path.lexists(self.secret) and p.unit_identity(boot)["ActiveState"]=="inactive",
             "MILTER_INSTALL_RECOVERY_COLLISION")
        self.password=secrets.token_urlsafe(48)
        self.secret_raw=(self.password+"\n").encode()
        now=int(time.time())
        self.new=canonical({"scope":"REVIEWED_PRIVATE_REAL_DOMAIN_CANDIDATE_RECOVERY",
            "source_sha":p.SOURCE,"binary_sha256":p.BINARY_SHA,
            "config_sha256":sha(p.read(p.ETC/"config.json",8192,0o600)),
            "profile_sha256":sha(p.read(p.SELF,262144,0o444)),
            "issued_at":now,"expires_at":now+3600})
        self.policy_installed=False;self.credential_installed=False;self.started=False
    def __enter__(self):
        p=self.p
        try:
            atomic_replace(p,self.path,self.old,self.new,0o440,self.acct.pw_gid)
            self.policy_installed=True
            p.write(self.secret,self.secret_raw,0o600);self.credential_installed=True
            self.started=True
            pid=p.start_recovery(self.boot)
            return lambda obj,op,args:fixed_registry(p,self.boot,pid,self.password,obj,op,args)
        except BaseException:
            self.close();raise
    def close(self):
        p=self.p
        if self.started:
            p.stop_recovery(self.boot)
            self.started=False
        if self.credential_installed:
            remove_exact(p,self.secret,self.secret_raw,0o600);self.credential_installed=False
        if self.policy_installed:
            if self.old is None:remove_exact(p,self.path,self.new,0o440,self.acct.pw_gid)
            else:atomic_replace(p,self.path,self.new,self.old,0o440,self.acct.pw_gid)
            self.policy_installed=False
    def __exit__(self,*_):self.close()
def incumbent(bridge,p):
    st,config,pid,identity=bridge.protected()
    return {k:v for k,v in st.items() if k!=p.STEADY_UNIT},config,pid,identity
def verify_live(g,p,boot,expected_pid=None):
    raw=p.checked([p.SC,"show","--all","--no-pager","--property="+",".join(g.FIELDS),
                   "--",p.STEADY_UNIT],"MILTER_INSTALL_LIVE_QUERY",timeout=8)
    state={}
    for line in raw.decode("utf-8","strict").splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in g.FIELDS and k not in state,"MILTER_INSTALL_LIVE_FIELDS");state[k]=v
    need(set(state)==set(g.FIELDS) and state["ActiveState"]=="active" and state["SubState"]=="running"
         and state["ControlPID"]=="0" and state["MainPID"].isdigit(),"MILTER_INSTALL_LIVE_STATE")
    pid=int(state["MainPID"]);need(pid>1 and (expected_pid is None or pid==expected_pid),
                                     "MILTER_INSTALL_LIVE_PID")
    # Reuse exact effective configuration checks, only translate lifecycle
    # fields to the independently observed active state; this does NOT
    # authorize a start or publish a marker.
    check=dict(state,ActiveState="activating",SubState="start-pre",MainPID="0",ControlPID=str(pid))
    g.validate_start(check,pid,state["InvocationID"])
    acct=pwd.getpwnam(p.USER);proc=Path("/proc")/str(pid)
    need(proc.stat().st_uid==acct.pw_uid and os.readlink(proc/"exe")==str(p.RUNTIME),
         "MILTER_INSTALL_LIVE_BINARY")
    marker=read(p.RUNTIME.parent/g.MARKER,0o440,8192,acct.pw_gid)
    doc=p.strict(marker)
    need(doc.get("invocation")==state["InvocationID"] and
         doc.get("guard_sha256")==sha(read(g.SELF,0o444)),"MILTER_INSTALL_LIVE_MARKER")
    observed=[(a,ids) for a,_,ids in boot.socket_rows(boot.sockets()) if pid in ids]
    need(len(observed)==3 and {a for a,_ in observed}=={f"127.0.0.1:{port}" for port in p.PORTS.values()}
         and all(ids=={pid} for _,ids in observed),"MILTER_INSTALL_LIVE_LISTENERS")
    return pid
def activate(source):
    directory(ADMISSION);directory(SOURCES)
    outer,outer_files=package(source)
    mods,files=package(SOURCES)
    need(outer_files==files,"MILTER_INSTALL_STAGED_SOURCE_DRIFT")
    a=mods[CONTRACT][0];g=mods[GUARD][0];r=mods[REGISTRY][0];q=mods[QA][0]
    lock=os.open(ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        d,p,boot,old_pid,grant=verify_signed_package(a,g,files)
        b,_=load(SOURCES/BRIDGE,"e2fee936f31a57e88f25f4a68df7b6095f08d8db")
        baseline=incumbent(b,p)
        snapshot=ADMISSION/"registry-snapshot.json";owned=ADMISSION/"registry-owned-id.json"
        receipt=ADMISSION/"registry-receipt.json"
        for path in (snapshot,owned,receipt,g.CONTRACT,g.SELF,g.DROPIN,ADMISSION/"activation.json"):
            need(not os.path.lexists(path),"MILTER_INSTALL_PREVIOUS_TRANSACTION")
        fresh_backup(d,p)
        # Recheck both signed authorities and old active identity after backup.
        d,p,boot,pid_again,raw=verify_signed_package(a,g,files)
        need(pid_again==old_pid and raw==grant and incumbent(b,p)==baseline,
             "MILTER_INSTALL_PREMUTATION_DRIFT")
        stopped=False;dropin_installed=False
        try:
            stopped=True
            p.checked([p.SC,"stop",p.STEADY_UNIT],"MILTER_INSTALL_STOP_PRIVATE",timeout=45)
            need(d.read_loaded_configuration(p)["ActiveState"]=="inactive","MILTER_INSTALL_STOP_PRIVATE_READBACK")
            with Recovery(p,boot) as call:
                result=r.activate(call,lambda rec:p.write(snapshot,canonical(rec),0o400),
                    lambda oid:p.write(owned,canonical({"id":oid}),0o400))
            doc={"schema":"KMJ_PRIVATE_MILTER_REGISTRY_RECEIPT_V1","host":"KMJ-elite",
                "source_sha":p.SOURCE,"milter_id":result["milter_id"],
                "registry_contract_sha256":sha(a.canonical(a.registry_contract())),
                "extension_grant_sha256":sha(grant),"registry_readback_verified":True,
                "public_cutover":False}
            g.validate_receipt(canonical(doc),a,sha(grant))
            p.write(receipt,canonical(doc),0o400)
            p.write(g.CONTRACT,files[CONTRACT],0o444);p.write(g.SELF,files[GUARD],0o444)
            p.write(g.DROPIN,g.DROPIN_TEXT.encode(),0o644);dropin_installed=True
            env=dict(b.ENV,SYSTEMD_UNIT_PATH=":".join(map(str,b.GENERATOR_DIRS))+":")
            p.checked(["/usr/bin/systemd-analyze","verify",str(p.STEADY_PATH)],
                "MILTER_INSTALL_SYSTEMD_VERIFY",timeout=30,env=env)
            p.checked([p.SC,"daemon-reload"],"MILTER_INSTALL_RELOAD",timeout=30)
            p.checked([p.SC,"start",p.STEADY_UNIT],"MILTER_INSTALL_START_PRIVATE",timeout=210)
            pid=verify_live(g,p,boot)
            need(pid!=old_pid,"MILTER_INSTALL_RESTART_NOT_PROVEN")
            def alive():need(verify_live(g,p,boot,pid)==pid,"MILTER_INSTALL_PRIVATE_PID_DRIFT")
            account_doc=p.strict(p.read(p.ETC/"accounts.json",16384,0o600))
            need(set(account_doc)=={"domain","accounts"} and account_doc["domain"]==p.DOMAIN,
                 "MILTER_INSTALL_QA_ACCOUNTS")
            p.account_props("placeholder",account_doc["accounts"])
            qa=q.normal(p,account_doc["accounts"],alive)
            alive();b.verify_fence(pwd.getpwnam(p.USER).pw_uid)
            need(incumbent(b,p)==baseline,"MILTER_INSTALL_INCUMBENT_DRIFT")
            result={"scope":"ACTUAL_PRIVATE_NATIVE_MILTER_START_AND_SMTP",
                "candidate_pid":pid,"durable_signed_restart_verified":True,
                "registry_readback_verified":True,"fresh_backup_restore_verified":True,
                "smtp":qa,"public_cutover":False}
            p.write(ADMISSION/"activation.json",canonical(result),0o400)
            return result
        except BaseException:
            if stopped:
                try:
                    p.checked([p.SC,"stop",p.STEADY_UNIT],"MILTER_INSTALL_ROLLBACK_STOP",timeout=45)
                    if dropin_installed:
                        remove_exact(p,g.DROPIN,g.DROPIN_TEXT.encode(),0o644)
                    p.checked([p.SC,"daemon-reload"],"MILTER_INSTALL_ROLLBACK_RELOAD",timeout=30)
                    need(d.read_loaded_configuration(p)["ActiveState"]=="inactive",
                         "MILTER_INSTALL_ROLLBACK_UNIT")
                    if os.path.lexists(snapshot):
                        rec=p.strict(read(snapshot,0o400,8192))
                        oid=p.strict(read(owned,0o400,8192))["id"] if os.path.lexists(owned) else None
                        with Recovery(p,boot) as call:r.rollback(call,rec,oid)
                    p.checked([p.SC,"start",p.STEADY_UNIT],"MILTER_INSTALL_ROLLBACK_START",timeout=210)
                    d.verify_active_durable_candidate(p,boot)
                    need(incumbent(b,p)==baseline,"MILTER_INSTALL_ROLLBACK_INCUMBENT_DRIFT")
                    print("KMJ_PRIVATE_MILTER_INSTALL=ROLLED_BACK_DATA_RETAINED",flush=True)
                except BaseException:
                    print("KMJ_PRIVATE_MILTER_INSTALL=ROLLBACK_REVIEW_REQUIRED",flush=True)
                    raise
            raise
    finally:os.close(lock)
if __name__=="__main__":
    try:
        need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
             "MILTER_INSTALL_ELITE_ROOT")
        path=Path(__file__)
        need(path.is_absolute(),"MILTER_INSTALL_ABSOLUTE_SOURCE")
        read(path);directory(path.parent)
        if sys.argv[1:]==["--prepare-unsigned-request"]:
            result=prepare(path.parent)
        elif sys.argv[1:]==["--activate-signed-private-only","--confirm","OWNER_ACTIVATE_PRIVATE_MILTER_ONLY"]:
            result=activate(path.parent)
        else:raise Refused("MILTER_INSTALL_OWNER_SCOPE")
        print(json.dumps(result,sort_keys=True),flush=True)
    except BaseException as e:
        reason=str(e)
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason=type(e).__name__.upper()
        print("KMJ_PRIVATE_MILTER_INSTALL_BLOCKED="+reason,flush=True)
        sys.exit(2)
