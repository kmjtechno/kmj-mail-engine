#!/usr/bin/python3
"""Recover the verified PR76 startup rollback, then run the exact reviewed PR77 installer.
No public cutover; preserve full signed evidence; never reuse its signature.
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

PR=78
OLD_HEAD="4fb8c4b3c4426f2a6b6e9a6a26403a631f68c2a0"
OLD_INSTALL="67c296b71d96bec62c78c6b81f87b46a411eee75"
NEW_INSTALL="3d3ab5029d5e07fe11bb94cdca542595bf72acb1"
OLD_GUARD="acd30bfbf4cc88a12a5d5197bf50b6ec067f27d9"
NEW_GUARD="acd30bfbf4cc88a12a5d5197bf50b6ec067f27d9"
OLD_QA="c4815900929158f9e7304790067d00c97851a29f"
NEW_QA="956d25907a60cbb982302f6555698d3b1610f279"
HANDOFF="owner-private-milter-release-handoff.py"
HANDOFF_PIN="478a283d076916d8e0d8dfdcae2ef133e71f7820"
GUARD="elite-private-milter-durable-start.py"
CONTRACT="elite-private-milter-admission-contract.py"
REGISTRY="elite-private-milter-registry-transaction.py"
REGISTRY_PIN="4347b46d2b19c19ed9ac923a2ba337dd38ef5099"
CONTRACT_PIN="bf7dbabadf48df6652cecc6b23b7c2e7a43c4b4f"
CONFIRM="OWNER_RECOVER_START_AND_ACTIVATE_PRIVATE_MILTER_ONLY"
def load(path,pin):
    for parent in reversed(path.parents):
        st=parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:
            raise RuntimeError("START_RELEASE_PATH")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno());raw=stream.read(262145)
        if not (stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1
                and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size==len(raw)<=262144):
            raise RuntimeError("START_RELEASE_INODE")
    if hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=pin:
        raise RuntimeError("START_RELEASE_SOURCE_PIN")
    m=types.ModuleType("reviewed_"+path.stem.replace("-","_"));m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m
def bind_review(h,root,head):
    h.need(re.fullmatch("[a-f0-9]{40}",head) is not None,"START_RELEASE_HEAD")
    h.reviewed_admission(PR,head)
    h.reviewed_admission(77,OLD_HEAD)
    h.reviewed_admission(h.PREFLIGHT_PR,h.PREFLIGHT_HEAD)
    for n in (Path(__file__).name,HANDOFF):
        raw=h.read(root/n,(0o600,),262144)
        h.need(h.fetch("https://raw.githubusercontent.com/"+h.REPO+"/"+head+"/kmj/"+n,262144)==raw,
               "START_RELEASE_REVIEWED_SOURCE")
    h.PR=PR;h.HEAD=head
    h.PINS=dict(h.PINS,**{h.INSTALL:NEW_INSTALL,GUARD:NEW_GUARD,REGISTRY:REGISTRY_PIN,"elite-private-milter-smtp-data-qa.py":NEW_QA})
    # Pin all fresh source bytes before touching previous transaction.
    for n,pin in h.PINS.items():
        ref=h.OLD if n.startswith("original-") else head
        raw=h.fetch("https://raw.githubusercontent.com/"+h.REPO+"/"+ref+"/kmj/"+n.removeprefix("original-"),262144)
        h.need(h.blob(raw)==pin,"START_RELEASE_FRESH_SOURCE_PIN")
def old_stage(h):
    oldpins=dict(h.PINS,**{h.INSTALL:OLD_INSTALL,GUARD:OLD_GUARD,"elite-private-milter-smtp-data-qa.py":OLD_QA})
    import tempfile
    stage=Path(tempfile.mkdtemp(prefix="kmj-reviewed-start-rollback-",dir="/root"))
    for n,pin in oldpins.items():
        ref=h.OLD if n.startswith("original-") else OLD_HEAD
        raw=h.fetch("https://raw.githubusercontent.com/"+h.REPO+"/"+ref+"/kmj/"+n.removeprefix("original-"),262144)
        h.need(h.blob(raw)==pin,"START_RELEASE_OLD_SOURCE_PIN")
        h.write(stage/n,raw,0o600)
    return stage,oldpins
def exact_inventory(h,top):
    required=set(h.PRIOR_DIR_FILES)|{"registry-snapshot.json","registry-owned-id.json","registry-receipt.json"}
    h.need(set(top)==required,"START_RELEASE_TRANSACTION_INVENTORY")
def archive_rolled_back(h,stage,oldpins):
    D=h.ADMISSION
    m=load(stage/h.INSTALL,OLD_INSTALL)
    mods,files=m.package(stage)
    a=mods[m.CONTRACT][0];g=mods[m.GUARD][0];r=mods[m.REGISTRY][0]
    m.directory(D);m.directory(m.SOURCES)
    fd=os.open(D.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        exact_inventory(h,os.listdir(D))
        _,stored=m.package(m.SOURCES)
        h.need(stored==files and set(os.listdir(m.SOURCES))==set(files),"START_RELEASE_OLD_PACKAGE")
        grant=h.read(D/"grant.json",(0o400,),8192)
        sig=h.read(D/"grant.sig",(0o400,),64)
        h.need(grant==h.read(D/"request.json",(0o400,),8192),"START_RELEASE_OLD_GRANT")
        h.openssl(["pkeyutl","-verify","-rawin","-pubin","-inkey",str(h.KEY),"-in",str(D/"grant.json"),"-sigfile",str(D/"grant.sig")])
        h.need(len(sig)==64 and h.sha(h.read(h.KEY,(0o400,0o444,0o600,0o644),4096))==h.KEY_HASH,
               "START_RELEASE_KEY")
        d,p,boot,pins,until=a.original_authority()
        d.verify_active_durable_candidate(p,boot)
        expected=a.expected_grant(g.complete_pins(a,p,pins,files[m.GUARD],g.DROPIN_TEXT.encode()))
        admission=p.old("elite-private-runtime-install.py").load_admission()
        with admission.trusted_file(admission.KEY,4096) as key:pub=key.read(4097)
        a.verify_signed_extension(admission,pub,grant,sig,expected,int(time.time()),until)
        rec=p.strict(h.read(D/"registry-snapshot.json",(0o400,),8192));r.valid_record(rec)
        own=p.strict(h.read(D/"registry-owned-id.json",(0o400,),8192))
        h.need(type(own) is dict and set(own)=={"id"},"START_RELEASE_OWNED")
        owned=r.oid(own["id"])
        receipt=h.read(D/"registry-receipt.json",(0o400,),8192)
        g.validate_receipt(receipt,a,h.sha(grant))
        h.need(p.strict(receipt)["milter_id"]==owned,"START_RELEASE_RECEIPT_OWNERSHIP")
        restore=h.strict(h.read(D/"fresh-restore.json",(0o400,),8192))
        h.need(restore.get("schema")=="KMJ_PRIVATE_MILTER_FRESH_RESTORE_V1" and
               restore.get("restored_tables")==29 and restore.get("public_cutover") is False,
               "START_RELEASE_BACKUP_WITNESS")
        with os.fdopen(h.open_root(D/"pre-milter.pgdump",(0o400,),d.ARCHIVE_MAX),"rb") as backup:
            h.need(backup.read(5)==b"PGDMP","START_RELEASE_BACKUP_HEADER")
            backup.seek(0)
            h.need(hashlib.file_digest(backup,"sha256").hexdigest()==restore.get("archive_sha256"),"START_RELEASE_BACKUP_HASH")
        h.need(not os.path.lexists(g.DROPIN) and not os.path.lexists(p.ETC/"recovery-admin"),
               "START_RELEASE_PARTIAL_ACTIVE")
        remnants={g.SELF:files[m.GUARD],g.CONTRACT:files[m.CONTRACT]}
        for target,raw in remnants.items():
            h.need(h.read(target,(0o444,),262144)==raw,"START_RELEASE_RETAINED_FILE_DRIFT")
        b,_=m.load(stage/m.BRIDGE,oldpins[m.BRIDGE])
        baseline=m.incumbent(b,p)
        # Independent native GET proves rollback, not merely a journal line.
        try:
            p.checked([p.SC,"stop",p.STEADY_UNIT],"START_RELEASE_STOP_PRIVATE",timeout=45)
            h.need(d.read_loaded_configuration(p)["ActiveState"]=="inactive","START_RELEASE_STOP_READBACK")
            with m.Recovery(p,boot) as call:h.assert_registry_restored(r,call,rec)
        finally:
            p.checked([p.SC,"start",p.STEADY_UNIT],"START_RELEASE_RESTART_PRIVATE",timeout=210)
            d.verify_active_durable_candidate(p,boot)
            h.need(m.incumbent(b,p)==baseline,"START_RELEASE_INCUMBENT_DRIFT")
        exact_inventory(h,os.listdir(D))
        # Retain copies of exact installed files BEFORE removing them; full
        # source package, backup, grant, and receipts remain in archive.
        for target,raw in remnants.items():
            h.write(D/("retained-"+target.name),raw,0o400)
        for target,raw in remnants.items():m.remove_exact(p,target,raw,0o444)
        dest=D.with_name(D.name+"-preserved-start-rollback-"+str(int(time.time()))+"-"+secrets.token_hex(5))
        h.need(not os.path.lexists(dest),"START_RELEASE_ARCHIVE_COLLISION")
        os.rename(D,dest);os.fsync(fd)
        h.need(dest.is_dir() and not os.path.lexists(D),"START_RELEASE_ARCHIVE_READBACK")
        print("KMJ_START_ROLLBACK_REGISTRY_VERIFIED_AND_ARCHIVED=PASS",flush=True)
    finally:os.close(fd)
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--head",required=True)
    parser.add_argument("--owner-key",type=Path,required=True)
    parser.add_argument("--confirm",required=True,choices=[CONFIRM])
    args=parser.parse_args()
    if os.getuid()!=0 or os.geteuid()!=0 or socket.gethostname().split(".")[0]!="KMJ-elite":
        raise RuntimeError("START_RELEASE_ELITE_ROOT")
    os.umask(0o077)
    root=Path(__file__).resolve().parent
    h=load(root/HANDOFF,HANDOFF_PIN)
    bind_review(h,root,args.head)
    fd=h.open_root(args.owner_key,(0o400,0o600),16384)
    try:h.matching_key(fd,h.public_pin())
    finally:os.close(fd)
    stage,pins=old_stage(h)
    archive_rolled_back(h,stage,pins)
    h.install(args.owner_key,False)
if __name__=="__main__":
    try:main()
    except Exception as e:
        reason=str(e)
        print("START_RELEASE_BLOCKED="+(reason if re.fullmatch("[A-Z0-9_]{1,128}",reason) else type(e).__name__.upper()),flush=True)
        raise SystemExit(2)
