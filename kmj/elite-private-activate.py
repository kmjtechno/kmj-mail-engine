#!/usr/bin/python3
"""Fixed private steady-state activation/rollback; reviewed root installation only.

No arbitrary unit, target or command. The root supervisor must independently
qualify recovery, registry, backups, protocol and sandbox enforcement, and
publish the approved unit hash plus activation receipt before this can start.
Never approves itself, changes DNS/Postfix/DB or enables autostart.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import smtplib
import socket
import ssl
import stat
import subprocess
import sys
import time

SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
UNIT="kmj-mail-engine-staging.service"
UNIT_PATH=Path("/etc/systemd/system")/UNIT
HELPER=Path("/usr/local/libexec/kmj-mail-engine/elite-private-activate.py")
POLICY=Path("/etc/kmj-mail-engine/staging/approved-private-unit.json")
RUNTIME=Path("/opt/kmj-mail-engine/staging/releases")/SOURCE
CONFIG=Path("/etc/kmj-mail-engine/staging/config.json")
CA=Path("/etc/kmj-mail-engine/staging/tls/ca.pem")
PREFLIGHT=Path("/usr/local/libexec/kmj-mail-engine-staging-runtime-preflight.py")
NETWORK=Path("/usr/local/libexec/kmj-mail-engine/elite-private-network-confinement.py")
PORTS={2527,1993,28443}
SYSTEMCTL="/usr/bin/systemctl"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}

class Refused(ValueError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)
def trusted_read(path,limit,mode=None):
    for p in reversed(path.parents):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "UNTRUSTED_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1
             and not s.st_mode&0o7022 and 0<s.st_size<=limit and
             (mode is None or stat.S_IMODE(s.st_mode)==mode),"UNTRUSTED_ROOT_FILE")
        raw=f.read(limit+1)
        need(len(raw)==s.st_size,"FILE_READ_MISMATCH")
        return raw
def strict_json(raw):
    def unique(pairs):
        obj={}
        for k,v in pairs:
            need(k not in obj,"DUPLICATE_JSON_FIELD")
            obj[k]=v
        return obj
    return json.loads(raw.decode("utf-8"),object_pairs_hook=unique)
def sha(data):return hashlib.sha256(data).hexdigest()
def run(args,timeout=15):
    return subprocess.run(args,env=ENV,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
def show(unit):
    keys=("LoadState","ActiveState","SubState","MainPID","FragmentPath",
          "DropInPaths","UnitFileState","User","Group","NeedDaemonReload")
    p=run([SYSTEMCTL,"show",unit,*[x for k in keys for x in ("-p",k)]])
    need(p.returncode==0 and len(p.stdout)<=8192,"SYSTEMD_SHOW_FAILED")
    return dict(line.split("=",1) for line in p.stdout.decode().splitlines() if "=" in line)
def production_healthy():
    for name in ("postfix.service","opendkim.service"):
        need(run([SYSTEMCTL,"is-active",name]).stdout.strip()==b"active",
             "EXISTING_MAIL_NOT_ACTIVE")
def listener_rows():
    p=run(["/usr/bin/ss","-H","-ltnp"])
    need(p.returncode==0 and len(p.stdout)<1048576,"SOCKET_INVENTORY_FAILED")
    result=[]
    for line in p.stdout.decode().splitlines():
        cols=line.split()
        if len(cols)<5:continue
        addr=cols[3]
        match=re.fullmatch(r"(.+):([0-9]{1,5})",addr)
        if match:result.append((match.group(1),int(match.group(2)),
             {int(x) for x in re.findall(r"pid=([0-9]+)",line)}))
    return result
def validate_socket_rows(rows,pid=None):
    relevant=[r for r in rows if r[1] in PORTS]
    if pid is None:
        need(not relevant,"PRIVATE_PORT_ALREADY_IN_USE")
        return
    need(len(relevant)==3 and {r[1] for r in relevant}==PORTS and
         all(r[0]=="127.0.0.1" and r[2]=={pid} for r in relevant),
         "PRIVATE_LISTENER_PID_OR_BIND_MISMATCH")
    need(all(r[1] in PORTS and r[0]=="127.0.0.1" for r in rows if pid in r[2]),
         "UNEXPECTED_RUNTIME_TCP_LISTENER")
def load_preflight(raw):
    import types
    module=types.ModuleType("trusted_mail_preflight")
    exec(compile(raw,str(PREFLIGHT),"exec"),module.__dict__)
    return module
def tls_probe():
    ctx=ssl.create_default_context(cafile=str(CA))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    with smtplib.SMTP("127.0.0.1",2527,timeout=8) as smtp:
        code,_=smtp.ehlo("kmj-health.test")
        need(code==250 and smtp.has_extn("starttls"),"SMTP_STARTTLS_UNAVAILABLE")
        code,_=smtp.starttls(context=ctx)
        need(code==220,"SMTP_STARTTLS_FAILED")
    for port in (1993,28443):
        with socket.create_connection(("127.0.0.1",port),timeout=8) as conn:
            with ctx.wrap_socket(conn,server_hostname="mail.kmj-elite-staging.test") as tls:
                need(bool(tls.getpeercert()),"PRIVATE_TLS_PEER_MISSING")
def require_service_identity(s):
    need(s.get("LoadState")=="loaded" and
         s.get("FragmentPath")==str(UNIT_PATH) and not s.get("DropInPaths") and
         s.get("NeedDaemonReload")=="no" and
         s.get("User")=="kmjmailstg" and s.get("Group")=="kmjmailstg" and
         s.get("UnitFileState") in ("static","disabled"),"UNIT_IDENTITY_NOT_APPROVED")
def verify_policy():
    p=strict_json(trusted_read(POLICY,8192,0o600))
    fields={"schema","scope","source_sha","unit_sha256","preflight_sha256",
            "ca_sha256","network_sha256","issued_at","expires_at"}
    now=int(time.time())
    need(type(p) is dict and set(p)==fields and type(p["schema"]) is int
         and p["schema"]==1 and p["scope"]=="REVIEWED_PRIVATE_STEADY_STATE_ONLY"
         and p["source_sha"]==SOURCE and type(p["issued_at"]) is int
         and type(p["expires_at"]) is int
         and p["issued_at"]<=now<p["expires_at"]<=p["issued_at"]+3600,
         "ROOT_REVIEW_POLICY_REQUIRED")
    raw=trusted_read(UNIT_PATH,65536,0o644)
    need(sha(raw)==p["unit_sha256"],"REVIEWED_UNIT_HASH_MISMATCH")
    helper=trusted_read(PREFLIGHT,65536)
    need(sha(helper)==p["preflight_sha256"],"REVIEWED_PREFLIGHT_HASH_MISMATCH")
    need(sha(trusted_read(NETWORK,65536))==p["network_sha256"],"REVIEWED_NETWORK_GUARD_HASH_MISMATCH")
    need(sha(trusted_read(CA,16384))==p["ca_sha256"],"PRIVATE_CA_HASH_MISMATCH")
    preflight=load_preflight(helper)
    receipt=preflight.inspect_receipt(trusted_read(RUNTIME/"activation.json",8192,0o440),now)
    need(receipt["admission_method"]=="OWNER_ED25519_VERIFIED","SIGNED_ADMISSION_REQUIRED")
    preflight.inspect_config(trusted_read(CONFIG,8192,0o600),receipt["config_sha256"])
    # Policy expiry is also bounded by the receipt, which is issued only by
    # the independent supervisor following actual signed admission.
    need(p["expires_at"]<=receipt["expires_at"],"POLICY_EXCEEDS_RECEIPT")
    return p
def stop_private():
    # Never stop a lookalike, public mail or caller-selected service.
    require_service_identity(show(UNIT))
    p=run([SYSTEMCTL,"stop",UNIT],timeout=35)
    need(p.returncode==0 and show(UNIT).get("ActiveState")=="inactive",
         "PRIVATE_SERVICE_STOP_NOT_VERIFIED")
def activate():
    production_healthy()
    verify_policy()
    s=show(UNIT);require_service_identity(s)
    need(s.get("ActiveState")=="inactive","PRIVATE_UNIT_NOT_INACTIVE")
    validate_socket_rows(listener_rows())
    attempted=False
    try:
        attempted=True
        p=run([SYSTEMCTL,"start",UNIT],timeout=105)
        need(p.returncode==0,"PRIVATE_UNIT_START_FAILED")
        s=show(UNIT);require_service_identity(s)
        need(s.get("ActiveState")=="active" and s.get("SubState")=="running",
             "PRIVATE_UNIT_NOT_ACTIVE")
        pid=int(s["MainPID"])
        acct=pwd.getpwnam("kmjmailstg")
        need(pid>1 and Path(f"/proc/{pid}").stat().st_uid==acct.pw_uid,
             "PRIVATE_RUNTIME_UID_MISMATCH")
        need(os.readlink(f"/proc/{pid}/exe")==str(RUNTIME/"kmj-mail-engine"),
             "PRIVATE_RUNTIME_EXE_MISMATCH")
        validate_socket_rows(listener_rows(),pid)
        tls_probe()
        need(show(UNIT).get("MainPID")==str(pid),"PRIVATE_RUNTIME_PID_CHANGED")
        production_healthy()
        print("KMJ_MAIL_PRIVATE_ACTIVATION="+json.dumps({
            "status":"PRIVATE_SERVICE_ACTIVE_TLS_LISTENERS_VERIFIED",
            "source_sha":SOURCE,"uid_nonroot":True,"private_ports":sorted(PORTS),
            "smtp_starttls_verified":True,"imap_tls_verified":True,
            "jmap_tls_verified":True,"existing_mail_active":True,
            "mailbox_delivery_and_restore_verified_by_this_helper":False,
            "production_cutover":False},sort_keys=True,separators=(",",":")))
    except BaseException:
        if attempted:
            try:
                stop_private()
                print("KMJ_MAIL_PRIVATE_ROLLBACK=PRIVATE_UNIT_STOPPED_DATA_RETAINED")
            except BaseException:
                print("KMJ_MAIL_PRIVATE_ROLLBACK=MANUAL_REVIEW_REQUIRED")
        raise
def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
         and Path(__file__).resolve()==HELPER,"INSTALLED_ELITE_ROOT_PROFILE_REQUIRED")
    trusted_read(HELPER,65536)
    if sys.argv[1:]==["--activate-reviewed-private-only"]:activate()
    elif sys.argv[1:]==["--rollback-private-only"]:
        stop_private()
        print("KMJ_MAIL_PRIVATE_ROLLBACK=PRIVATE_UNIT_STOPPED_DATA_RETAINED")
    else:raise Refused("FIXED_OPERATION_REQUIRED")
if __name__=="__main__":
    try:main()
    except BaseException as e:
        print("KMJ_MAIL_PRIVATE_ACTIVATION=BLOCKED_"+(str(e) if isinstance(e,Refused)
              else "LOCAL_OPERATION_FAILED"),flush=True)
        sys.exit(2)
