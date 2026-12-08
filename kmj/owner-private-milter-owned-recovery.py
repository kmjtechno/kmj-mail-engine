#!/usr/bin/python3
"""Recover only the exact Elite signed transaction observed 08122026.
No new grant, public cutover, generic registry writer or unowned deletion.
Owner invokes only after this exact source is independently reviewed.
"""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import time
import types

OLD_INSTALL="3cf891ad1739adf964ad65b788fd94eff5f45072"
NEW_REGISTRY="4347b46d2b19c19ed9ac923a2ba337dd38ef5099"
GRANT="86b11a8c325a7d62db311394cb960fe5806a89d3fae393debe03c1b978e63259"
CONFIRM="OWNER_RECOVER_EXACT_OWNED_PRIVATE_MILTER_ONLY"
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def load(path,pin):
    # Never execute bytes before the exact pin and root inode are verified.
    for parent in reversed(path.parents):
        st=parent.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
             "RECOVERY_PATH")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0
             and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600
             and 0<st.st_size<=262144,"RECOVERY_SOURCE_INODE")
        raw=stream.read(262145)
    need(len(raw)==st.st_size and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==pin,
         "RECOVERY_SOURCE_PIN")
    mod=types.ModuleType(path.stem.replace("-","_"));mod.__file__=str(path)
    exec(compile(raw,str(path),"exec"),mod.__dict__)
    return mod
def incumbent(b,p):
    # The private candidate is deliberately stopped. Independently check all
    # OTHER protected incumbents, including the native scanner socket owner.
    states={n:b.unit(n) for n in b.PROTECTED if n!=p.STEADY_UNIT}
    need(all(s["LoadState"]=="loaded" and s["ActiveState"]=="active"
             and s["NeedDaemonReload"]=="no" for s in states.values()),
         "RECOVERY_INCUMBENT_INACTIVE")
    need(all(s["SubState"]=="running" and int(s["MainPID"])>1 for n,s in states.items()
             if n not in ("postfix.service",b.MILTER_UNIT)),"RECOVERY_INCUMBENT_PROCESS")
    pid,identity=b.resolve_milter(states[b.MILTER_UNIT])
    return states,hashlib.sha256(b.run(["/usr/sbin/postconf","-h","smtpd_milters"])).hexdigest(),pid,identity
def owned_rollback(r,call,rec,owned):
    r.valid_record(rec)
    need(rec["stage_id"]=="singleton","RECOVERY_STAGE_SCOPE")
    current=r.all_filters(call)
    need(len(current)==1 and r.exact_filter(current[0])==owned,"RECOVERY_OWNERSHIP")
    need(current[0]["enable"]=={"match":{},"else":"true"},"RECOVERY_EXPECTED_CANONICAL_DRIFT")
    need(r.read_stage(call,rec)==rec["old_size"],"RECOVERY_STAGE_CHANGED")
    # Do not permit a stage update, creation, or removal of any other ID.
    def bounded(obj,op,args):
        need(op=="get" or (obj=="MtaMilter" and op=="set" and args=={"destroy":[owned]}),
             "RECOVERY_MUTATION_SCOPE")
        return call(obj,op,args)
    result=r.rollback(bounded,rec,owned)
    need(result=={"registry_rollback_verified":True,"public_cutover":False},
         "RECOVERY_ROLLBACK_RESULT")
def recover(old_dir):
    need(old_dir.parent==Path("/root") and re.fullmatch("kmj-reviewed-private-milter-[A-Za-z0-9_]+",old_dir.name)
         is not None,"RECOVERY_OLD_STAGE")
    m=load(old_dir/"elite-private-milter-install.py",OLD_INSTALL)
    r=load(Path(__file__).with_name("elite-private-milter-registry-transaction.py"),NEW_REGISTRY)
    m.directory(old_dir);m.directory(m.ADMISSION);m.directory(m.SOURCES)
    lock=os.open(m.ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        mods,files=m.package(m.SOURCES);_,outer=m.package(old_dir)
        need(files==outer and set(os.listdir(m.SOURCES))==set(files),"RECOVERY_SOURCE_SET")
        D=m.ADMISSION
        names={"request.json","grant.json","grant.sig","pre-milter.pgdump","fresh-restore.json",
               "registry-snapshot.json","registry-owned-id.json","sources"}
        need(set(os.listdir(D))==names,"RECOVERY_TRANSACTION_SET")
        a=mods[m.CONTRACT][0];g=mods[m.GUARD][0]
        d,p,boot,pins,until=a.original_authority()
        need(d.read_loaded_configuration(p)["ActiveState"]=="inactive","RECOVERY_PRIVATE_ACTIVE")
        need(all(not os.path.lexists(x) for x in (g.SELF,g.CONTRACT,g.DROPIN)),
             "RECOVERY_PARTIAL_INSTALL")
        expected=a.expected_grant(g.complete_pins(a,p,pins,files[m.GUARD],g.DROPIN_TEXT.encode()))
        grant=m.read(D/"grant.json",0o400,8192)
        need(m.sha(grant)==GRANT and grant==m.read(D/"request.json",0o400,8192),"RECOVERY_GRANT_SCOPE")
        admission=p.old("elite-private-runtime-install.py").load_admission()
        with admission.trusted_file(admission.KEY,4096) as key:pub=key.read(4097)
        a.verify_signed_extension(admission,pub,grant,m.read(D/"grant.sig",0o400,64),expected,int(time.time()),until)
        rec=p.strict(m.read(D/"registry-snapshot.json",0o400,8192))
        owned_doc=p.strict(m.read(D/"registry-owned-id.json",0o400,8192))
        need(type(owned_doc) is dict and set(owned_doc)=={"id"},"RECOVERY_OWNED_ID")
        owned=r.oid(owned_doc["id"])
        restore=p.strict(m.read(D/"fresh-restore.json",0o400,8192))
        need(restore.get("schema")=="KMJ_PRIVATE_MILTER_FRESH_RESTORE_V1" and
             restore.get("restored_tables")==29 and restore.get("public_cutover") is False,
             "RECOVERY_BACKUP_WITNESS")
        fd=os.open(D/"pre-milter.pgdump",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as stream:
            st=os.fstat(stream.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1 and
                 stat.S_IMODE(st.st_mode)==0o400 and 5<st.st_size<=d.ARCHIVE_MAX and stream.read(5)==b"PGDMP",
                 "RECOVERY_BACKUP_INODE")
            stream.seek(0)
            need(hashlib.file_digest(stream,"sha256").hexdigest()==restore.get("archive_sha256"),
                 "RECOVERY_BACKUP_HASH")
        b,_=m.load(m.SOURCES/m.BRIDGE,"e2fee936f31a57e88f25f4a68df7b6095f08d8db")
        baseline=incumbent(b,p)
        with m.Recovery(p,boot) as call:
            owned_rollback(r,call,rec,owned)
        need(incumbent(b,p)==baseline,"RECOVERY_INCUMBENT_DRIFT")
        p.checked([p.SC,"start",p.STEADY_UNIT],"RECOVERY_PRIVATE_RESTART",timeout=210)
        d.verify_active_durable_candidate(p,boot)
        need(incumbent(b,p)==baseline,"RECOVERY_INCUMBENT_DRIFT")
        need(set(os.listdir(D))==names,"RECOVERY_TRANSACTION_DRIFT")
        dest=D.with_name(D.name+"-preserved-owned-recovered-"+str(int(time.time()))+"-"+secrets.token_hex(5))
        need(not os.path.lexists(dest),"RECOVERY_ARCHIVE_COLLISION")
        os.rename(D,dest);os.fsync(lock)
        need(dest.is_dir() and not os.path.lexists(D),"RECOVERY_ARCHIVE_READBACK")
        print("KMJ_OWNED_PRIVATE_MILTER_ROLLBACK=PASS")
        print("KMJ_PREVIOUS_SIGNED_TRANSACTION_PRESERVED="+str(dest))
        print("PRIVATE_ORIGINAL_RUNTIME_RESTORED=PASS PUBLIC_CUTOVER=NONE")
    finally:os.close(lock)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--old-stage",type=Path,required=True)
    p.add_argument("--confirm",required=True,choices=[CONFIRM])
    a=p.parse_args()
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite","RECOVERY_ELITE_ROOT")
    recover(a.old_stage)
if __name__=="__main__":
    try:main()
    except Exception as e:
        reason=str(e)
        print("KMJ_OWNED_PRIVATE_MILTER_RECOVERY_BLOCKED="+
              (reason if re.fullmatch("[A-Z0-9_]{1,128}",reason) else type(e).__name__.upper()),flush=True)
        raise SystemExit(2)
