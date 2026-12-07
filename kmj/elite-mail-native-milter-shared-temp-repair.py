#!/usr/bin/python3
"""Guarded private Milter FILDES/AppArmor shared temporary-file repair.

ClamAV-milter sends SCM_RIGHTS for an immediately unlinked regular temp file.
The original dedicated milter has PrivateTmp=yes (a separate mount namespace);
an enforcing clamd may refuse fstat/getattr of that passed file as a
disconnected path. Move ONLY the private milter's temp files into its existing
0700 runtime directory shared by the clamd mount namespace, and permit only
read-only AppArmor access to that dir. Do not change milter action policy,
disable AppArmor, remove PrivateTmp, restart clamd, or touch Postfix/public mail.
All changes require exact observed baseline, private durable rollback and
actual direct clean ACCEPT + EICAR REJECT verification. Fail closed.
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
import types

ETC=Path("/etc/kmj-mail-engine/production-candidate")
MILTER_CFG=ETC/"native-milter.conf"
APPARMOR=Path("/etc/apparmor.d/usr.sbin.clamd")
LOCAL=Path("/etc/apparmor.d/local/usr.sbin.clamd")
BACKUP=ETC/"native-milter-shared-temp-rollback-07122026"
UNIT="kmj-mail-native-milter.service"
CLAMD="kmj-mail-native-clamd.service"
FRONT="elite-mail-public-frontdoor-contract.py"
FRONT_PIN="0f7ecb2c3a05c08fa4eeeea2049d95e9b4f4a445"
OLD_FRONT="original-elite-mail-public-frontdoor-contract.py"
OLD_FRONT_PIN="55d6e138d892f7173593c3033f26063a187d0026"
SCANNER="elite-mail-native-scanner-install.py"
SCANNER_PIN="229ff7a3581f32234c8a4c55722ba48e61ac2aa8"
BRIDGE="elite-mail-clamav-loopback-bridge-install.py"
BRIDGE_PIN="e2fee936f31a57e88f25f4a68df7b6095f08d8db"
DATA_QA="elite-mail-native-milter-data-qa.py"
DATA_QA_PIN="fc9973da8906d5a86b1716d4ab49bcbbd77f965d"
RULES=(b"  /run/kmj-mail-native-milter/ r,\n",
       b"  /run/kmj-mail-native-milter/** r,\n")
CONFIRM="OWNER_FIX_PRIVATE_MILTER_SHARED_TEMP_ONLY"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}
class Refused(RuntimeError):pass

def need(ok,code):
    if not ok:raise Refused(code)

def blob(b):
    return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()

def source(path,pin):
    need(path.is_absolute(),"REPAIR_SOURCE_NOT_ABSOLUTE")
    for p in reversed(path.parents):
        st=p.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
             "REPAIR_SOURCE_DIR_UNTRUSTED")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and
             st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and
             0<st.st_size<=262144,"REPAIR_SOURCE_UNTRUSTED")
        raw=f.read(262145)
    need(len(raw)==st.st_size and blob(raw)==pin,"REPAIR_SOURCE_PIN")
    mod=types.ModuleType("kmj_milter_repair_"+path.stem.replace("-","_"))
    mod.__file__=str(path)
    exec(compile(raw,str(path),"exec"),mod.__dict__)
    return mod

def call(args,code,timeout=30):
    try:
        p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                         stdin=subprocess.DEVNULL,env=ENV,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired):
        raise Refused(code) from None
    need(p.returncode==0 and len(p.stdout)<=262144,code)
    return p.stdout

def write_atomic(path,new,old=None,mode=0o600):
    if old is not None:
        need(path.read_bytes()==old and not path.is_symlink(),
             "REPAIR_FILE_CHANGED")
    temp=path.with_name("."+path.name+".kmj-"+os.urandom(8).hex())
    fd=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(new);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
        os.replace(temp,path)
    finally:
        if os.path.lexists(temp):os.unlink(temp)
    need(path.read_bytes()==new and stat.S_IMODE(path.lstat().st_mode)==mode,
         "REPAIR_FILE_READBACK")

def read_fixed(path,mode,limit):
    need(not path.is_symlink(),"REPAIR_FILE_SYMLINK")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and
             st.st_nlink==1 and stat.S_IMODE(st.st_mode)==mode and
             0<st.st_size<=limit,"REPAIR_FILE_IDENTITY")
        raw=f.read(limit+1)
    need(len(raw)==st.st_size,"REPAIR_FILE_BOUND")
    return raw

def prepared(bridge,oldfront,newfront,scanner,dataqa):
    bridge.trusted_dir(ETC)
    bridge.verify_bridge_units(True)
    acct=pwd.getpwnam("kmjmailprd").pw_uid
    bridge.verify_fence(acct)
    incumbent=bridge.protected()
    expected_old=scanner.file_plan(oldfront)
    expected_new=scanner.file_plan(newfront)
    need(set(expected_old)==set(expected_new)
         and MILTER_CFG in expected_old and
         set(path for path in expected_old if expected_old[path]!=expected_new[path])=={MILTER_CFG}
         and expected_old[MILTER_CFG][1]==expected_new[MILTER_CFG][1]==0o600,
         "REPAIR_SCOPE_ONLY_MILTER_CONFIG")
    for path,(raw,mode) in expected_old.items():
        need(read_fixed(path,mode,262144)==raw,
             "REPAIR_INSTALLED_POLICY_DRIFT")
    oldlocal=read_fixed(LOCAL,0o644,65536)
    need(b"/run/credentials/kmj-mail-native-clamd.service/native-clamd.conf r," in oldlocal
         and b"/run/kmj-mail-native-clamd/clamd.ctl rw," in oldlocal
         and not any(r.strip() in oldlocal.splitlines() for r in RULES),
         "REPAIR_APPARMOR_BASELINE")
    prof=read_fixed(APPARMOR,0o644,262144)
    need(b"<local/usr.sbin.clamd>" in prof,"REPAIR_APPARMOR_INCLUDE")
    newlocal=oldlocal
    if not newlocal.endswith(b"\n"):newlocal+=b"\n"
    newlocal+=b"\n  # KMJ dedicated native milter FILDES temp files - 07122026\n"+b"".join(RULES)
    need(newlocal!=oldlocal and len(newlocal)<=65536,"REPAIR_POLICY_BOUND")
    pidc,label=scanner.process(CLAMD,"/usr/sbin/clamd")
    pidm,_=scanner.process(UNIT,"/usr/sbin/clamav-milter")
    need(label=="/usr/sbin/clamd (enforce)"
         and scanner.scanner_command(pidc,b"zPING\0")==b"PONG"
         and scanner.milter_qa(pidm)>=2,
         "REPAIR_NATIVE_PROCESSES")
    # Explicitly prove current symptom before any host mutation. The result
    # is a failure, but never ignore unexpected early response/fail-open.
    try:
        dataqa.verify_direct()
    except dataqa.Refused as exc:
        need(str(exc).startswith("MILTER_DATA_ACTION_CLEAN_ACTUAL_"),
             "REPAIR_UNRELATED_MILTER_FAILURE")
    else:
        raise Refused("REPAIR_NOT_NEEDED")
    need(not os.path.lexists(BACKUP),"REPAIR_BACKUP_ALREADY_EXISTS")
    need(bridge.protected()==incumbent,"REPAIR_INCUMBENT_CHANGED")
    return incumbent,expected_old,expected_new,oldlocal,newlocal,prof,pidc,pidm

def snapshot(old,new,oldlocal,newlocal,prof):
    need(not os.path.lexists(BACKUP),"REPAIR_BACKUP_ALREADY_EXISTS")
    os.mkdir(BACKUP,0o700)
    for file,data in (("old-native-milter.conf",old),
                      ("new-native-milter.conf",new),
                      ("old-apparmor-local",oldlocal),
                      ("new-apparmor-local",newlocal)):
        dst=BACKUP/file
        fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(data);f.flush();os.fsync(f.fileno())
    rec={
        "schema":"KMJ_NATIVE_MILTER_SHARED_TEMP_REPAIR_ROLLBACK_V1",
        "old_config_sha256":hashlib.sha256(old).hexdigest(),
        "new_config_sha256":hashlib.sha256(new).hexdigest(),
        "old_apparmor_sha256":hashlib.sha256(oldlocal).hexdigest(),
        "new_apparmor_sha256":hashlib.sha256(newlocal).hexdigest(),
        "profile_unchanged_sha256":hashlib.sha256(prof).hexdigest(),
        "public_cutover":False,"incumbent_restart":False,
    }
    payload=(json.dumps(rec,sort_keys=True)+"\n").encode()
    fd=os.open(BACKUP/"receipt.json",os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(payload);f.flush();os.fsync(f.fileno())
    return rec

def apply_policy():
    call(["/usr/sbin/apparmor_parser","-K","-Q",str(APPARMOR)],
         "REPAIR_APPARMOR_PARSE")
    call(["/usr/sbin/apparmor_parser","-K","-r",str(APPARMOR)],
         "REPAIR_APPARMOR_RELOAD")

def restart():
    call(["/usr/bin/systemctl","stop",UNIT],"REPAIR_STOP_NATIVE_MILTER",45)
    call(["/usr/bin/systemctl","start",UNIT],"REPAIR_START_NATIVE_MILTER",45)

def activate(bridge,oldfront,newfront,scanner,dataqa):
    state=prepared(bridge,oldfront,newfront,scanner,dataqa)
    incumbent,old,new,oldlocal,newlocal,prof,pidc,pidm=state
    oldcfg=old[MILTER_CFG][0];newcfg=new[MILTER_CFG][0]
    snapshot(oldcfg,newcfg,oldlocal,newlocal,prof)
    try:
        write_atomic(LOCAL,newlocal,oldlocal,0o644)
        apply_policy()
        write_atomic(MILTER_CFG,newcfg,oldcfg,0o600)
        restart()
        newpid,_=scanner.process(UNIT,"/usr/sbin/clamav-milter")
        need(newpid!=pidm and scanner.process(CLAMD,"/usr/sbin/clamd")[0]==pidc
             and bridge.protected()==incumbent,"REPAIR_POSTRESTART_IDENTITY")
        results=dataqa.verify_direct()
        need(results["scope"]=="ACTUAL_DEDICATED_MILTER_FULL_TRANSACTION_ONLY"
             and len(results["actual_results"])==2
             and results["actual_results"][0]["final_action"] in ("a","c")
             and results["actual_results"][1]["final_action"]=="r"
             and results["native_smtp_data_verified"] is False,
             "REPAIR_CLEAN_EICAR_DATA")
        need(read_fixed(MILTER_CFG,0o600,8192)==newcfg
             and read_fixed(LOCAL,0o644,65536)==newlocal
             and read_fixed(APPARMOR,0o644,262144)==prof
             and bridge.protected()==incumbent,"REPAIR_FINAL_DRIFT")
    except BaseException:
        try:
            # Only restore exact files created by this transaction; never
            # overwrite unrelated drift or change the incumbent Postfix.
            observed=read_fixed(MILTER_CFG,0o600,8192)
            need(observed in (oldcfg,newcfg),"REPAIR_ROLLBACK_CONFIG_DRIFT")
            if observed==newcfg:write_atomic(MILTER_CFG,oldcfg,newcfg,0o600)
            observed=read_fixed(LOCAL,0o644,65536)
            need(observed in (oldlocal,newlocal),"REPAIR_ROLLBACK_APPARMOR_DRIFT")
            if observed==newlocal:
                write_atomic(LOCAL,oldlocal,newlocal,0o644)
                apply_policy()
            restart()
            need(scanner.process(CLAMD,"/usr/sbin/clamd")[0]==pidc
                 and bridge.protected()==incumbent,
                 "REPAIR_ROLLBACK_SERVICE_IDENTITY")
            print("KMJ_SHARED_TEMP_REPAIR=ROLLED_BACK",flush=True)
        except BaseException:
            print("KMJ_SHARED_TEMP_REPAIR=ROLLBACK_REVIEW_REQUIRED",flush=True)
            raise
        raise
    return {
        "scope":"NATIVE_MILTER_PRIVATE_SHARED_TEMP_ONLY",
        "private_milter_clean_action":results["actual_results"][0]["final_action"],
        "private_milter_eicar_action":results["actual_results"][1]["final_action"],
        "enforcing_clamd_unchanged":True,
        "milter_private_tmp_preserved":True,
        "legacy_postfix_opendkim_unchanged":True,
        "bridge_retargeted":False,"native_smtp_data_verified":False,
        "public_cutover":False,
    }

def main():
    need(os.getuid()==os.geteuid()==0 and
         socket.gethostname().split(".")[0]=="KMJ-elite","REPAIR_ELITE_ROOT")
    own=Path(__file__)
    need(own.is_absolute() and stat.S_IMODE(own.parent.lstat().st_mode)==0o700
         and own.parent.lstat().st_uid==0,"REPAIR_ROOT_PRIVATE_DIR")
    bridge=source(own.with_name(BRIDGE),BRIDGE_PIN)
    oldfront=source(own.with_name(OLD_FRONT),OLD_FRONT_PIN)
    newfront=source(own.with_name(FRONT),FRONT_PIN)
    scanner=source(own.with_name(SCANNER),SCANNER_PIN)
    dataqa=source(own.with_name(DATA_QA),DATA_QA_PIN)
    lock=os.open(ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if sys.argv[1:]==["--preflight"]:
            prepared(bridge,oldfront,newfront,scanner,dataqa)
            result={"scope":"PRIVATE_NATIVE_MILTER_FILDES_REPAIR_PREFLIGHT",
                    "ready":True,"host_mutation":False,"public_cutover":False}
        elif sys.argv[1:]==["--repair-private-native-milter-only","--confirm",CONFIRM]:
            result=activate(bridge,oldfront,newfront,scanner,dataqa)
        else:raise Refused("REPAIR_OWNER_SCOPE")
        print(json.dumps(result,sort_keys=True),flush=True)
    finally:os.close(lock)

if __name__=="__main__":
    try:main()
    except BaseException as exc:
        code=str(exc) if isinstance(exc,Refused) else type(exc).__name__.upper()
        if not re.fullmatch(r"[A-Z0-9_]{1,128}",code):code=type(exc).__name__.upper()
        print("KMJ_PRIVATE_MILTER_REPAIR_BLOCKED="+code,flush=True)
        sys.exit(2)
