#!/usr/bin/python3
"""Owner-reviewed private bridge retarget to the dedicated strict native Milter.

Changes only the existing private bridge socket/service unit files, without
changing the UID nft fence or incumbent ClamAV, Postfix, OpenDKIM, staging,
production candidate, credentials, mail delivery or public listener. Persistent
root-owned exact rollback records are required. No restart of native mail.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types

BRIDGE="elite-mail-clamav-loopback-bridge-install.py"
BRIDGE_BLOB="e2fee936f31a57e88f25f4a68df7b6095f08d8db"
SCANNER="elite-mail-native-scanner-install.py"
SCANNER_BLOB="41a79c61fad7fdfd3433498444796fa7ec200384"
CONTRACT="elite-mail-public-frontdoor-contract.py"
CONTRACT_BLOB="55d6e138d892f7173593c3033f26063a187d0026"
BRIDGE_CONTRACT="elite-mail-clamav-loopback-bridge-contract.py"
BRIDGE_CONTRACT_BLOB="49a4cb86510d8c8daec9bbe1ff7156315e064e7c"
DATA_QA="elite-mail-native-milter-data-qa.py"
DATA_QA_BLOB="fc9973da8906d5a86b1716d4ab49bcbbd77f965d"
ETC=Path("/etc/kmj-mail-engine/production-candidate")
BACKUP=ETC/"private-native-bridge-rollback-07122026"
UNIT_DIR=Path("/etc/systemd/system")
OLD_UNIT="clamav-milter.service"
NEW_UNIT="kmj-mail-native-milter.service"
OLD_SOCK="/run/clamav/clamav-milter.ctl"
NEW_SOCK="/run/kmj-mail-native-milter/milter.ctl"
SOCKET="kmj-mail-clamav-bridge.socket"
SERVICE="kmj-mail-clamav-bridge.service"
SC="/usr/bin/systemctl"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C","SYSTEMD_PAGER":"cat"}

class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)

def git_blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

def trusted(path,blob,maximum=262144):
    need(path.is_absolute(),"RETARGET_PATH")
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "RETARGET_TRUSTED_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and
             s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and
             0<s.st_size<=maximum,"RETARGET_TRUSTED_SOURCE")
        raw=f.read(maximum+1)
        need(len(raw)==s.st_size and git_blob(raw)==blob,"RETARGET_SOURCE_PIN")
        return raw

def module(path,blob):
    raw=trusted(path,blob)
    ns=types.ModuleType("kmj_private_retarget_reviewed_"+path.stem.replace("-","_"))
    ns.__file__=str(path)
    exec(compile(raw,str(path),"exec"),ns.__dict__)
    return ns

def run(argv,code="RETARGET_COMMAND",timeout=30,stdin=None):
    try:
        x=subprocess.run(argv,stdin=subprocess.DEVNULL if stdin is None else None,
                         input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                         env=ENV,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired):
        raise Refused(code) from None
    need(x.returncode==0 and len(x.stdout)<=131072,code)
    return x.stdout

def swap_exact(raw,old,new,reason):
    need(type(raw) is bytes and raw.count(old)==1 and old!=new,reason)
    result=raw.replace(old,new)
    need(result.count(new)==1 and old not in result,reason)
    return result

def target_files(bridge,plan,uid):
    old=bridge.units(plan,uid)
    sock=UNIT_DIR/SOCKET
    svc=UNIT_DIR/SERVICE
    need(sock in old and svc in old and len(old)==4,"RETARGET_BASE_FILES")
    new_sock=old[sock]
    for o,n in ((b"Requires="+OLD_UNIT.encode(),b"Requires="+NEW_UNIT.encode()),
                (b"After="+OLD_UNIT.encode(),b"After="+NEW_UNIT.encode()),
                (b"ConditionPathExists="+OLD_SOCK.encode(),
                 b"ConditionPathExists="+NEW_SOCK.encode())):
        new_sock=swap_exact(new_sock,o,n,"RETARGET_SOCKET_TEMPLATE")
    new_svc=old[svc]
    for o,n in ((b"Requires="+OLD_UNIT.encode(),b"Requires="+NEW_UNIT.encode()),
                (b"After="+OLD_UNIT.encode(),b"After="+NEW_UNIT.encode()),
                (b" --connections-max=64 "+OLD_SOCK.encode(),
                 b" --connections-max=64 "+NEW_SOCK.encode())):
        new_svc=swap_exact(new_svc,o,n,"RETARGET_SERVICE_TEMPLATE")
    need(new_sock.count(b"ListenStream=127.0.0.1:7357")==1
         and old[sock]!=new_sock and old[svc]!=new_svc
         and OLD_SOCK.encode() not in new_sock+new_svc
         and b"ExecStart=/usr/lib/systemd/systemd-socket-proxyd"+
         b" --connections-max=64 "+NEW_SOCK.encode() in new_svc,
         "RETARGET_FIXED_DIFF")
    return {sock:(old[sock],new_sock),svc:(old[svc],new_svc)}

def verify_live(bridge,scanner,front):
    plan=bridge.contract()
    uid=pwd.getpwnam("kmjmailprd").pw_uid
    bridge.verify_bridge_units(True)
    bridge.verify_fence(uid)
    baseline=bridge.protected()
    files=target_files(bridge,plan,uid)
    need(bridge.read_root(bridge.RULES,65536)==bridge.fence_rules(uid)
         and all(bridge.read_root(p,65536)==v[0] for p,v in files.items()),
         "RETARGET_BASELINE_FILES")
    need([a for a,_ in bridge.ports() if a.endswith(":7357")]==
         ["127.0.0.1:7357"],"RETARGET_LOCAL_BIND")
    fileplan=scanner.file_plan(front)
    for path,(raw,mode) in fileplan.items():
        s=path.lstat()
        need(stat.S_IMODE(s.st_mode)==mode and
             bridge.read_root(path,262144)==raw,"RETARGET_STRICT_SCANNER_FILE")
    pid_c,label=scanner.process(scanner.CLAMD,"/usr/sbin/clamd")
    pid_m,_=scanner.process(scanner.MILTER,"/usr/sbin/clamav-milter")
    need(label=="/usr/sbin/clamd (enforce)" and
         scanner.scanner_command(pid_c,b"zPING\0")==b"PONG" and
         scanner.milter_qa(pid_m)>=2,"RETARGET_NATIVE_SCANNER")
    need(not os.path.lexists(BACKUP),"RETARGET_BACKUP_EXISTS")
    # No currently open TCP bridge sessions; fail closed rather than drop DATA.
    active=run(["/usr/bin/ss","-H","-tan","state","established"],
               "RETARGET_ACTIVE_TCP")
    need(not any(b":7357" in fields[2] or b":7357" in fields[3]
                 for fields in (line.split() for line in active.splitlines())
                 if len(fields)>=4),
         "RETARGET_INFLIGHT_MILTER_CONNECTION")
    need(bridge.protected()==baseline,"RETARGET_INCUMBENT_DRIFT")
    return baseline,files,uid,(pid_c,pid_m)

def root_write(path,raw,mode):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())

def fsync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def snapshot(files,baseline):
    need(not os.path.lexists(BACKUP),"RETARGET_BACKUP_EXISTS")
    os.mkdir(BACKUP,0o700)
    need(BACKUP.lstat().st_uid==0 and stat.S_IMODE(BACKUP.lstat().st_mode)==0o700,
         "RETARGET_BACKUP_PERMISSIONS")
    for path,(old,new) in files.items():
        need(path in (UNIT_DIR/SOCKET,UNIT_DIR/SERVICE),"RETARGET_BACKUP_SCOPE")
        root_write(BACKUP/("old-"+path.name),old,0o600)
        root_write(BACKUP/("new-"+path.name),new,0o600)
    record={
        "schema":"KMJ_PRIVATE_MILTER_BRIDGE_REVERSIBLE_V1",
        "original_socket_sha256":hashlib.sha256(files[UNIT_DIR/SOCKET][0]).hexdigest(),
        "target_socket_sha256":hashlib.sha256(files[UNIT_DIR/SOCKET][1]).hexdigest(),
        "original_service_sha256":hashlib.sha256(files[UNIT_DIR/SERVICE][0]).hexdigest(),
        "target_service_sha256":hashlib.sha256(files[UNIT_DIR/SERVICE][1]).hexdigest(),
        "public_cutover":False,"candidate_restart":False,
    }
    root_write(BACKUP/"receipt.json",(json.dumps(record,sort_keys=True)+"\n").encode(),0o600)
    fsync_dir(BACKUP);fsync_dir(BACKUP.parent)
    return record

def replace_bytes(path,expected,updated):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(s.st_uid==s.st_gid==0 and stat.S_IMODE(s.st_mode)==0o644
             and s.st_nlink==1 and f.read(65537)==expected,"RETARGET_UNIT_DRIFT")
    name="."+path.name+".kmj-"+os.urandom(8).hex()
    tmp=path.with_name(name)
    try:
        root_write(tmp,updated,0o644)
        os.replace(tmp,path)
        fsync_dir(path.parent)
    finally:
        if tmp.exists():tmp.unlink()
    need(path.read_bytes()==updated,"RETARGET_UNIT_REPLACE_READBACK")

def probe_target(bridge,scanner,pids,baseline,files,uid):
    # The proxy is socket-activated; an active listener does not imply its
    # service is running until the first owned Milter negotiation. Trigger
    # with the exact allowed native UID before requiring full service state.
    bridge.verify_fence(uid)
    bridge.uid_probe("kmjmailprd","allowed")
    bridge.verify_bridge_units(True)
    bridge.uid_probe("nobody","denied")
    state=run([SC,"show","--all","--no-pager","--property=ExecStart,Requires,After",
               "--",SERVICE],"RETARGET_EFFECTIVE_UNIT")
    need(state.count(b"ExecStart=")==1 and
         NEW_SOCK.encode() in state and
         b"kmj-mail-native-milter.service" in state and
         OLD_SOCK.encode() not in state,"RETARGET_EFFECTIVE_TARGET")
    for path,(_,new) in files.items():
        need(path.read_bytes()==new,"RETARGET_POST_UNIT_DRIFT")
    need(scanner.process(scanner.CLAMD,"/usr/sbin/clamd")[0]==pids[0]
         and scanner.process(scanner.MILTER,"/usr/sbin/clamav-milter")[0]==pids[1]
         and bridge.protected()==baseline,"RETARGET_POST_PROTECTED_DRIFT")

def restart_bridge(bridge,files,uid):
    run([SC,"stop",SERVICE],"RETARGET_STOP_PROXY",timeout=30)
    run([SC,"stop",SOCKET],"RETARGET_STOP_SOCKET",timeout=30)
    need(not [a for a,_ in bridge.ports() if a.endswith(":7357")],
         "RETARGET_SOCKET_NOT_STOPPED")
    for path,(old,new) in files.items():
        replace_bytes(path,old,new)
    run(["/usr/bin/systemd-analyze","verify",str(UNIT_DIR/SOCKET),
         str(UNIT_DIR/SERVICE)],"RETARGET_UNIT_VERIFY",timeout=30)
    run([SC,"daemon-reload"],"RETARGET_RELOAD",timeout=35)
    run([SC,"start",SOCKET],"RETARGET_SOCKET_START",timeout=40)

def rollback(bridge,files,uid):
    # Roll back only files whose exact reviewed target bytes were installed.
    run([SC,"stop",SERVICE],"RETARGET_ROLLBACK_STOP_PROXY",timeout=30)
    run([SC,"stop",SOCKET],"RETARGET_ROLLBACK_STOP_SOCKET",timeout=30)
    need(not [a for a,_ in bridge.ports() if a.endswith(":7357")],
         "RETARGET_ROLLBACK_LISTENER")
    for path,(old,new) in files.items():
        observed=bridge.read_root(path,65536)
        if observed==old:continue
        need(observed==new,"RETARGET_ROLLBACK_UNKNOWN_UNIT")
        replace_bytes(path,new,old)
    run(["/usr/bin/systemd-analyze","verify",str(UNIT_DIR/SOCKET),
         str(UNIT_DIR/SERVICE)],"RETARGET_ROLLBACK_VERIFY")
    run([SC,"daemon-reload"],"RETARGET_ROLLBACK_RELOAD",timeout=35)
    run([SC,"start",SOCKET],"RETARGET_ROLLBACK_SOCKET_START",timeout=35)
    need(all(bridge.read_root(p,65536)==old for p,(old,_) in files.items()),
         "RETARGET_ROLLBACK_FILE_DRIFT")
    bridge.verify_fence(uid)
    bridge.uid_probe("kmjmailprd","allowed")
    bridge.verify_bridge_units(True)
    bridge.uid_probe("nobody","denied")

def rollback_owner(bridge,scanner,front):
    need(BACKUP.is_dir() and not BACKUP.is_symlink()
         and BACKUP.lstat().st_uid==0 and
         stat.S_IMODE(BACKUP.lstat().st_mode)==0o700,
         "RETARGET_ROLLBACK_RECEIPT_DIRECTORY")
    uid=pwd.getpwnam("kmjmailprd").pw_uid
    plan=bridge.contract()
    baseline=bridge.protected()
    bridge.verify_fence(uid)
    bridge.verify_bridge_units(True)
    files=target_files(bridge,plan,uid)
    need(scanner.process(scanner.CLAMD,"/usr/sbin/clamd")[0]>1 and
         scanner.process(scanner.MILTER,"/usr/sbin/clamav-milter")[0]>1,
         "RETARGET_ROLLBACK_SCANNER_DRIFT")
    for path,(old,new) in files.items():
        need(bridge.read_root(path,65536)==new and
             (BACKUP/("old-"+path.name)).read_bytes()==old and
             (BACKUP/("new-"+path.name)).read_bytes()==new,
             "RETARGET_ROLLBACK_RECEIPT_DRIFT")
    record=json.loads((BACKUP/"receipt.json").read_bytes())
    need(record=={
        "schema":"KMJ_PRIVATE_MILTER_BRIDGE_REVERSIBLE_V1",
        "original_socket_sha256":hashlib.sha256(files[UNIT_DIR/SOCKET][0]).hexdigest(),
        "target_socket_sha256":hashlib.sha256(files[UNIT_DIR/SOCKET][1]).hexdigest(),
        "original_service_sha256":hashlib.sha256(files[UNIT_DIR/SERVICE][0]).hexdigest(),
        "target_service_sha256":hashlib.sha256(files[UNIT_DIR/SERVICE][1]).hexdigest(),
        "public_cutover":False,"candidate_restart":False,
    },"RETARGET_ROLLBACK_MANIFEST")
    connections=run(["/usr/bin/ss","-H","-tan","state","established"],
                    "RETARGET_ROLLBACK_ACTIVE_TCP")
    need(not any(b":7357" in row[2] or b":7357" in row[3]
                 for row in (line.split() for line in connections.splitlines())
                 if len(row)>=4),"RETARGET_ROLLBACK_INFLIGHT")
    rollback(bridge,files,uid)
    need(bridge.protected()==baseline,"RETARGET_ROLLBACK_INCUMBENT_CHANGED")
    return {"scope":"PRIVATE_BRIDGE_EXACT_ROLLBACK",
            "original_legacy_milter_restored":True,
            "uid_fence_preserved":True,
            "candidate_restart":False,"public_cutover":False}

def activate(bridge,scanner,front):
    baseline,files,uid,pids=verify_live(bridge,scanner,front)
    snapshot(files,baseline)
    attempted=False
    try:
        attempted=True
        restart_bridge(bridge,files,uid)
        probe_target(bridge,scanner,pids,baseline,files,uid)
    except BaseException:
        if attempted:
            try:
                rollback(bridge,files,uid)
                print("KMJ_PRIVATE_BRIDGE_RETARGET=ROLLED_BACK",flush=True)
            except BaseException:
                print("KMJ_PRIVATE_BRIDGE_RETARGET=ROLLBACK_REVIEW_REQUIRED",flush=True)
                raise
        raise
    return {"scope":"PRIVATE_NATIVE_MILTER_BRIDGE_ONLY",
            "native_milter_target_verified":True,"old_target_preserved_in_backup":True,
            "uid_fence_preserved":True,"incumbent_unchanged":True,
            "candidate_profile_changed":False,"candidate_restart":False,
            "smtp_data_scan_verified":False,"boot_enable":False,"public_cutover":False}

def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "RETARGET_ELITE_ROOT")
    own=Path(__file__)
    need(own.is_absolute() and stat.S_IMODE(own.parent.lstat().st_mode)==0o700,
         "RETARGET_REVIEW_DIRECTORY")
    # Main installer bytes must be pinned by owner against approved git blob;
    # verify dependencies again at runtime.
    bridge=module(own.with_name(BRIDGE),BRIDGE_BLOB)
    trusted(own.with_name(BRIDGE_CONTRACT),BRIDGE_CONTRACT_BLOB)
    scanner=module(own.with_name(SCANNER),SCANNER_BLOB)
    front=module(own.with_name(CONTRACT),CONTRACT_BLOB)
    dataqa=module(own.with_name(DATA_QA),DATA_QA_BLOB)
    bridge.trusted_dir(ETC)
    fd=os.open(ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        mode=sys.argv[1:]
        if mode==["--preflight"]:
            verify_live(bridge,scanner,front)
            result={"scope":"PRIVATE_BRIDGE_RETARGET_PREFLIGHT","ready":True,
                    "host_mutation":False,"public_cutover":False}
        elif mode==["--activate-private-native-bridge",
                    "--confirm","OWNER_RETARGET_PRIVATE_MILTER_ONLY"]:
            try:
                qa=dataqa.verify_direct()
            except dataqa.Refused as exc:
                # The reviewed helper has its own Refused exception class;
                # without translation the outer guard only prints REFUSED,
                # hiding the exact terminal action while blocking activation.
                reason=str(exc)
                need(re.fullmatch(r"[A-Z0-9_]{1,112}",reason) is not None,
                     "RETARGET_NATIVE_MILTER_QA_REASON")
                raise Refused("RETARGET_"+reason) from None
            need(qa["scope"]=="ACTUAL_DEDICATED_MILTER_FULL_TRANSACTION_ONLY"
                 and qa["actual_results"][0]["final_action"] in ("a","c")
                 and qa["actual_results"][1]["final_action"]=="r"
                 and qa["native_smtp_data_verified"] is False,
                 "RETARGET_NATIVE_MILTER_DATA_QA")
            result=activate(bridge,scanner,front)
            result["pre_target_native_milter_qa"]=qa
        elif mode==["--rollback-private-bridge",
                    "--confirm","OWNER_RESTORE_ORIGINAL_PRIVATE_MILTER_ONLY"]:
            result=rollback_owner(bridge,scanner,front)
        else:raise Refused("RETARGET_OWNER_SCOPE")
        print(json.dumps(result,sort_keys=True),flush=True)
    finally:os.close(fd)

if __name__=="__main__":
    try:main()
    except BaseException as exc:
        code=str(exc) if isinstance(exc,Refused) else type(exc).__name__.upper()
        if not re.fullmatch(r"[A-Z0-9_]{1,128}",code):code=type(exc).__name__.upper()
        print("KMJ_PRIVATE_BRIDGE_BLOCKED="+code,flush=True)
        sys.exit(2)
