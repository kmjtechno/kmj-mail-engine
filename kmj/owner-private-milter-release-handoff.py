#!/usr/bin/python3
"""One local owner handoff for exact-reviewed private scanner activation.

The operator supplies the EXISTING historical Ed25519 private-key path
locally. Never upload the key, pass a passphrase argument, generate a key,
copy a key into a repository, or delegate this operation to the nonroot
agent. Requires independent review and exact-head CI of the fixed merged
installer. No public cutover. A partial or rolled-back installation is
retained for review rather than blindly replayed.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import tempfile
import time
import types
from urllib.request import Request, urlopen

REPO="kmjtechno/kmj-mail-engine"
PR=68
HEAD="f601148b44163a2f322d6ebb0132174efe307db4"
PREFLIGHT_PR=67
PREFLIGHT_HEAD="bcc8a91cdd40526c90ed573d4d80313fcd5e8ce3"
OLD="95ac716efb795469a75021ea03b126a73979588f"
REVIEWER="nskmedia"
KEY=Path("/etc/kmj-mail-engine/staging/owner-ed25519.pub")
KEY_HASH="187d0e53e2eac18d48c2e85df5225bb97a57bd114646a7809885222bc30d2382"
ADMISSION=Path("/etc/kmj-mail-engine/production-candidate/native-milter-admission")
INSTALL="elite-private-milter-install.py"
PINS={
    INSTALL:"3cf891ad1739adf964ad65b788fd94eff5f45072",
    "elite-private-milter-durable-start.py":"8b5ad920e13e3a873b97e085e0cf05297961c944",
    "elite-private-milter-admission-contract.py":"bf7dbabadf48df6652cecc6b23b7c2e7a43c4b4f",
    "elite-private-milter-registry-transaction.py":"3bc3948fb6fa0084e11b809964ca2d0cf9020b2d",
    "elite-private-milter-smtp-data-qa.py":"c4815900929158f9e7304790067d00c97851a29f",
    "elite-mail-native-instream-repair.py":"e837e5edca8744022a4706be179752c3c85814f3",
    "elite-mail-native-milter-shared-temp-repair.py":"3fe93d2e1734235079b6fc4d7f6636b2d3f54a04",
    "elite-mail-native-milter-bridge-retarget.py":"f5dc16ca0fcfa7305c5c7b48de639f973e24cf66",
    "elite-mail-native-milter-data-qa.py":"fc9973da8906d5a86b1716d4ab49bcbbd77f965d",
    "elite-mail-native-scanner-install.py":"229ff7a3581f32234c8a4c55722ba48e61ac2aa8",
    "elite-mail-clamav-loopback-bridge-install.py":"e2fee936f31a57e88f25f4a68df7b6095f08d8db",
    "elite-mail-clamav-loopback-bridge-contract.py":"49a4cb86510d8c8daec9bbe1ff7156315e064e7c",
    "original-elite-mail-public-frontdoor-contract.py":"55d6e138d892f7173593c3033f26063a187d0026",
}
REQUIRED={"linux-community","policy-regression","source-contract","author-policy","private-runtime-contract"}
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def strict(raw):
    def unique(pairs):
        d={}
        for k,v in pairs:
            need(k not in d,"HANDOFF_DUPLICATE_JSON");d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=unique,
        parse_constant=lambda _:(_ for _ in ()).throw(Refused("HANDOFF_JSON")))
def fetch(url,bound):
    with urlopen(Request(url,headers={"User-Agent":"KMJ-Private-Owner-Handoff",
                                     "Accept":"application/json" if "api.github.com/" in url else "*/*"}),
                 timeout=30) as response:
        need(response.geturl()==url,"HANDOFF_REDIRECT")
        raw=response.read(bound+1)
    need(0<len(raw)<=bound,"HANDOFF_DOWNLOAD_BOUND")
    return raw
def api(path):return strict(fetch("https://api.github.com/repos/"+REPO+path,2*1024*1024))
def verify_checks(doc,head=HEAD):
    rows=doc.get("check_runs")
    need(type(rows) is list and type(doc.get("total_count")) is int and
         doc["total_count"]==len(rows) and 0<len(rows)<100,"HANDOFF_CHECKS_INCOMPLETE")
    found={}
    for row in rows:
        name=row.get("name");provider=row.get("app",{}).get("slug")
        need(type(name) is str and name not in found and row.get("head_sha")==head and
             row.get("status")=="completed" and row.get("conclusion")=="success" and
             (provider=="github-actions" or (name=="Trivy" and provider=="github-advanced-security")),
             "HANDOFF_EXACT_CI_REQUIRED")
        found[name]=provider
    need(REQUIRED<=set(found) and all(found[x]=="github-actions" for x in REQUIRED)
         and found.get("Trivy")=="github-advanced-security","HANDOFF_REQUIRED_CHECKS")
    return found
def verify_review(pr,reviews,head=HEAD):
    need(pr.get("merged") is True and pr.get("head",{}).get("sha")==head and
         pr.get("base",{}).get("ref")=="main" and
         re.fullmatch("[a-f0-9]{40}",pr.get("merge_commit_sha") or ""),
         "HANDOFF_EXACT_MERGED_PR_REQUIRED")
    author=pr.get("user",{}).get("login")
    need(type(author) is str and author!=REVIEWER and type(reviews) is list and
         0<len(reviews)<100,"HANDOFF_INDEPENDENT_REVIEW")
    approved=[r["id"] for r in reviews if r.get("state")=="APPROVED" and
        r.get("commit_id")==head and r.get("user",{}).get("login")==REVIEWER and
        type(r.get("id")) is int and r["id"]>0]
    need(bool(approved) and not any(r.get("state")=="CHANGES_REQUESTED" and
         type(r.get("id")) is int and r["id"]>max(approved) for r in reviews),
         "HANDOFF_INDEPENDENT_REVIEW_REQUIRED")
    return max(approved)
def reviewed_admission(number,head):
    pr=api("/pulls/"+str(number))
    review=verify_review(pr,api("/pulls/"+str(number)+"/reviews?per_page=100"),head)
    checks=verify_checks(api("/commits/"+head+"/check-runs?filter=latest&per_page=100"),head)
    merge=pr["merge_commit_sha"]
    cmp=api("/compare/"+merge+"...main?per_page=1")
    need(cmp.get("status") in ("identical","ahead") and
         cmp.get("merge_base_commit",{}).get("sha")==merge,"HANDOFF_NOT_IN_MAIN")
    return {"pr":number,"head":head,"merge_sha":merge,"review_id":review,"checks":sorted(checks)}

def admission():
    result=reviewed_admission(PR,HEAD)
    result["prearchive_preflight_review"]=reviewed_admission(PREFLIGHT_PR,PREFLIGHT_HEAD)
    return result
def trusted_parents(path):
    need(path.is_absolute(),"HANDOFF_ABSOLUTE_PATH")
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,"HANDOFF_TRUSTED_PARENT")
def open_root(path,modes,limit):
    trusted_parents(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1 and
             stat.S_IMODE(s.st_mode) in modes and 0<s.st_size<=limit,"HANDOFF_TRUSTED_FILE")
        return fd
    except BaseException:
        os.close(fd);raise
def read(path,modes,limit):
    with os.fdopen(open_root(path,modes,limit),"rb") as f:return f.read(limit+1)
def write(path,raw,mode):
    trusted_parents(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fchown(f.fileno(),0,0);os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
    d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(d)
    finally:os.close(d)
    need(read(path,(mode,),max(1,len(raw)))==raw,"HANDOFF_WRITE_READBACK")
def stage():
    path=Path(tempfile.mkdtemp(prefix="kmj-reviewed-private-milter-",dir="/root"))
    for name,pin in PINS.items():
        original=name.startswith("original-")
        ref=OLD if original else HEAD
        source=name.removeprefix("original-") if original else name
        raw=fetch("https://raw.githubusercontent.com/"+REPO+"/"+ref+"/kmj/"+source,262144)
        need(blob(raw)==pin,"HANDOFF_REVIEWED_BLOB_PIN")
        write(path/name,raw,0o600)
    return path
def openssl(args,fds=(),data=None):
    p=subprocess.run(["/usr/bin/openssl",*args],input=data,
         stdin=subprocess.DEVNULL if data is None else None,
         stdout=subprocess.PIPE,stderr=None,pass_fds=fds,timeout=60,env=ENV,check=False)
    need(p.returncode==0 and len(p.stdout)<=4096,"HANDOFF_OPENSSL_REFUSED")
    return p.stdout
def public_pin():
    raw=read(KEY,(0o400,0o444,0o600,0o644),4096)
    need(sha(raw)==KEY_HASH,"HANDOFF_HISTORICAL_PUBLIC_KEY")
    return openssl(["pkey","-pubin","-outform","DER"],data=raw)
def matching_key(fd,pub):
    os.lseek(fd,0,os.SEEK_SET)
    actual=openssl(["pkey","-in",f"/proc/self/fd/{fd}","-pubout","-outform","DER"],(fd,))
    need(actual==pub,"HANDOFF_OWNER_KEY_MISMATCH")
PRIOR_REGISTRY_BLOB="d9b59de146fa113f6ffd05c3ea25eee6beadf520"
SNAPSHOT_PR=64
SNAPSHOT_HEAD="a53fa21849b99ff141d9d5802e98d32ac674e2d5"
SNAPSHOT_REGISTRY_BLOB="d8db24124620aa43bfc44b32560dcaf8898b98d2"
SNAPSHOT_NAME="registry-snapshot.json"
# Historical transaction validation must never inherit a new installer pin.
PRIOR_PIN_OVERRIDES={
    "elite-private-milter-admission-contract.py":"00ea946c14b3c11c31d96d344ca9460239affc1c",
    "elite-private-milter-registry-transaction.py":PRIOR_REGISTRY_BLOB,
}
PRIOR_DIR_FILES=frozenset({"request.json","grant.json","grant.sig",
                           "pre-milter.pgdump","fresh-restore.json","sources"})
PRIOR_SOURCE_NAMES=frozenset(PINS)-{INSTALL}
def check_previous_names(top,source,allow_snapshot=False):
    # Require the exact unsigned preparation, valid signature and fresh
    # verified backup, with zero evidence of any registry mutation.
    need(set(top)==(PRIOR_DIR_FILES|{SNAPSHOT_NAME} if allow_snapshot else PRIOR_DIR_FILES),
         "HANDOFF_PRIOR_TRANSACTION_AMBIGUOUS")
    need(set(source)==PRIOR_SOURCE_NAMES,"HANDOFF_PRIOR_SOURCE_INVENTORY")
def unit_active(name):
    result=subprocess.run(["/usr/bin/systemctl","is-active",name],
        env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,timeout=15)
    return result.returncode==0 and result.stdout.splitlines()==[b"active"]
def assert_registry_restored(registry,call,record):
    # GET only. Never attempt to remove an unknown object or repair size.
    registry.valid_record(record)
    def readonly(obj,op,args):
        need(op=="get" and obj in ("MtaMilter","MtaStageData"),
             "HANDOFF_PRIOR_REGISTRY_READ_ONLY")
        return call(obj,op,args)
    need(registry.snapshot(readonly)==record,"HANDOFF_PRIOR_REGISTRY_NOT_RESTORED")

def verify_prior_snapshot(stage_path,record):
    # The existing lock on ADMISSION.parent is held by the caller. Reuse the
    # exact reviewed installer recovery peer checks, with no registry writes.
    raw=read(stage_path/INSTALL,(0o600,),262144)
    need(blob(raw)==PINS[INSTALL],"HANDOFF_REVIEWED_INSTALLER_PIN")
    installer=types.ModuleType("kmj_reviewed_installer")
    installer.__file__=str(stage_path/INSTALL)
    exec(compile(raw,installer.__file__,"exec"),installer.__dict__)
    mods,_=installer.package(stage_path)
    a=mods[installer.CONTRACT][0]
    r=mods[installer.REGISTRY][0]
    r.valid_record(record)
    d,p,boot,_,_=a.original_authority()
    d.verify_active_durable_candidate(p,boot)
    b,_=installer.load(stage_path/installer.BRIDGE,PINS[installer.BRIDGE])
    baseline=installer.incumbent(b,p)
    try:
        p.checked([p.SC,"stop",p.STEADY_UNIT],"HANDOFF_PRIOR_STOP_PRIVATE",timeout=45)
        need(d.read_loaded_configuration(p)["ActiveState"]=="inactive",
             "HANDOFF_PRIOR_STOP_READBACK")
        with installer.Recovery(p,boot) as call:
            assert_registry_restored(r,call,record)
    finally:
        p.checked([p.SC,"start",p.STEADY_UNIT],"HANDOFF_PRIOR_RESTART_PRIVATE",timeout=210)
        d.verify_active_durable_candidate(p,boot)
        need(installer.incumbent(b,p)==baseline,"HANDOFF_PRIOR_INCUMBENT_DRIFT")
    print("KMJ_PRIOR_REGISTRY_READ_ONLY_RESTORED=PASS",flush=True)

def archive_previous_for_fresh_signed_request(stage_path=None):
    # Exact reviewed rollback-only shape. Never delete, overwrite, renew or
    # reuse a former signature; keep the ENTIRE transaction in its parent.
    trusted_parents(ADMISSION)
    lock=os.open(ADMISSION.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        d=ADMISSION.lstat()
        need(stat.S_ISDIR(d.st_mode) and d.st_uid==d.st_gid==0
             and stat.S_IMODE(d.st_mode)==0o700,
             "HANDOFF_PRIOR_DIR_IDENTITY")
        sources=ADMISSION/"sources"
        sd=sources.lstat()
        need(stat.S_ISDIR(sd.st_mode) and sd.st_uid==sd.st_gid==0
             and stat.S_IMODE(sd.st_mode)==0o700,
             "HANDOFF_PRIOR_SOURCES_IDENTITY")
        top=set(os.listdir(ADMISSION))
        has_snapshot=SNAPSHOT_NAME in top and stage_path is not None
        check_previous_names(top,os.listdir(sources),has_snapshot)
        if has_snapshot:
            reviewed_admission(SNAPSHOT_PR,SNAPSHOT_HEAD)
        for name in PRIOR_SOURCE_NAMES:
            expected=PRIOR_PIN_OVERRIDES.get(name,PINS[name])
            if has_snapshot and name=="elite-private-milter-registry-transaction.py":
                expected=SNAPSHOT_REGISTRY_BLOB
            need(blob(read(sources/name,(0o600,),262144))==expected,
                 "HANDOFF_PRIOR_SOURCE_PIN_DRIFT")
        request=read(ADMISSION/"request.json",(0o400,),8192)
        need(read(ADMISSION/"grant.json",(0o400,),8192)==request,
             "HANDOFF_PRIOR_REQUEST_DRIFT")
        sig=read(ADMISSION/"grant.sig",(0o400,),64)
        need(len(sig)==64,"HANDOFF_PRIOR_SIGNATURE_SIZE")
        proof=strict(request)
        need(proof.get("scope")=="ELITE_PRIVATE_NATIVE_MILTER_START_ONLY" and
             proof.get("host")=="KMJ-elite" and
             proof.get("public_cutover") is False and
             proof.get("owner_public_key_sha256")==KEY_HASH and
             proof.get("connect_ports")==[55433,7357] and
             proof.get("bind_ports")==[3527,3993,38443],
             "HANDOFF_PRIOR_SIGNATURE_SCOPE")
        openssl(["pkeyutl","-verify","-rawin","-pubin","-inkey",str(KEY),
                 "-in",str(ADMISSION/"grant.json"),"-sigfile",str(ADMISSION/"grant.sig")])
        restored=strict(read(ADMISSION/"fresh-restore.json",(0o400,),8192))
        need(restored.get("schema")=="KMJ_PRIVATE_MILTER_FRESH_RESTORE_V1" and
             restored.get("restored_tables")==29 and
             restored.get("public_cutover") is False,
             "HANDOFF_PRIOR_RESTORE_RECEIPT")
        with os.fdopen(open_root(ADMISSION/"pre-milter.pgdump",(0o400,),2*1024*1024*1024),"rb") as backup:
            need(backup.read(5)==b"PGDMP","HANDOFF_PRIOR_BACKUP_HEADER")
            backup.seek(0)
            need(hashlib.file_digest(backup,"sha256").hexdigest()==restored.get("archive_sha256"),
                 "HANDOFF_PRIOR_BACKUP_HASH")
        need(unit_active("kmj-mail-engine-production-candidate.service") and
             not unit_active("kmj-mail-engine-production-candidate-recovery.service") and
             unit_active("postfix.service") and unit_active("opendkim.service"),
             "HANDOFF_PRIOR_SERVICE_STATE")
        for path in (Path("/usr/local/libexec/kmj-mail-engine/elite-private-milter-durable-start.py"),
                     Path("/usr/local/libexec/kmj-mail-engine/elite-private-milter-admission-contract.py"),
                     Path("/etc/systemd/system/kmj-mail-engine-production-candidate.service.d/95-kmj-native-milter-start.conf"),
                     Path("/etc/kmj-mail-engine/production-candidate/recovery-admin")):
            need(not os.path.lexists(path),"HANDOFF_PRIOR_PARTIAL_INSTALL")
        if has_snapshot:
            snapshot_raw=read(ADMISSION/SNAPSHOT_NAME,(0o400,),8192)
            verify_prior_snapshot(stage_path,strict(snapshot_raw))
            need(set(os.listdir(ADMISSION))==top and
                 read(ADMISSION/SNAPSHOT_NAME,(0o400,),8192)==snapshot_raw,
                 "HANDOFF_PRIOR_SNAPSHOT_DRIFT")
            need(unit_active("kmj-mail-engine-production-candidate.service") and
                 not unit_active("kmj-mail-engine-production-candidate-recovery.service") and
                 unit_active("postfix.service") and unit_active("opendkim.service"),
                 "HANDOFF_PRIOR_SERVICE_STATE")
        previous=ADMISSION.with_name(ADMISSION.name+"-preserved-"+str(int(time.time()))+"-"+secrets.token_hex(5))
        need(not os.path.lexists(previous),"HANDOFF_PRIOR_ARCHIVE_COLLISION")
        os.rename(ADMISSION,previous)
        os.fsync(lock)
        need(not os.path.lexists(ADMISSION) and previous.is_dir(),
             "HANDOFF_PRIOR_ARCHIVE_READBACK")
        print("KMJ_PREVIOUS_SIGNED_TRANSACTION_PRESERVED="+str(previous),flush=True)
    finally:os.close(lock)

def prearchive_preflight(path):
    # Admission's already signed, read-only host contract can be checked
    # while the previous transaction is still intact. This must pass
    # BEFORE evidence is archived: otherwise a full 4/4 SCRAM connection
    # pool can strand the owner with no active admission directory.
    script=path/"elite-private-milter-admission-contract.py"
    try:
        result=subprocess.run(["/usr/bin/python3","-I","-B",str(script),"--preflight"],
            env=ENV,check=False,stdin=subprocess.DEVNULL,timeout=120)
    except subprocess.TimeoutExpired:
        raise Refused("HANDOFF_PREARCHIVE_PREFLIGHT_TIMEOUT") from None
    need(result.returncode==0,"HANDOFF_PREARCHIVE_PREFLIGHT_REFUSED")

def install(key_path,recover_prior=False):
    receipt=admission()
    print(json.dumps(dict(receipt,scope="EXACT_REVIEWED_PRIVATE_INSTALLER"),sort_keys=True),flush=True)
    key_fd=open_root(key_path,(0o400,0o600),16384)
    try:
        pub=public_pin()
        matching_key(key_fd,pub)
        path=stage();script=path/INSTALL
        if recover_prior:
            prearchive_preflight(path)
            archive_previous_for_fresh_signed_request(path)
        else:
            need(not os.path.lexists(ADMISSION),"HANDOFF_EXISTING_TRANSACTION_REVIEW_REQUIRED")
        def invoke(args):
            # Let the installer finish its own bounded rollback; do not kill
            # it with a wrapper timeout in the middle of a host transaction.
            p=subprocess.run(["/usr/bin/python3","-I","-B",str(script),*args],env=ENV,check=False)
            need(p.returncode==0,"HANDOFF_INSTALLER_BLOCKED_RETAIN_EVIDENCE")
        invoke(["--prepare-unsigned-request"])
        request=ADMISSION/"request.json"
        raw=read(request,(0o400,),8192);doc=strict(raw)
        need(doc.get("scope")=="ELITE_PRIVATE_NATIVE_MILTER_START_ONLY" and
             doc.get("connect_ports")==[55433,7357] and doc.get("bind_ports")==[3527,3993,38443]
             and doc.get("public_cutover") is False and doc.get("owner_public_key_sha256")==KEY_HASH
             and doc.get("new_guard_sha256")==sha(read(path/"elite-private-milter-durable-start.py",(0o600,),262144))
             and doc.get("new_launch_sha256")==doc["new_guard_sha256"],
             "HANDOFF_GRANT_SCOPE")
        print("KMJ_PRIVATE_GRANT_SHA256="+sha(raw),flush=True)
        os.lseek(key_fd,0,os.SEEK_SET)
        sig=openssl(["pkeyutl","-sign","-rawin","-inkey",f"/proc/self/fd/{key_fd}",
                     "-in",str(request)],(key_fd,))
        need(len(sig)==64 and read(request,(0o400,),8192)==raw,"HANDOFF_SIGNATURE_BOUND")
        sig_path=path/"grant.sig"
        write(sig_path,sig,0o400)
        openssl(["pkeyutl","-verify","-rawin","-pubin","-inkey",str(KEY),
                 "-in",str(request),"-sigfile",str(sig_path)])
        need(public_pin()==pub and read(request,(0o400,),8192)==raw,"HANDOFF_SIGNED_BYTES_DRIFT")
        write(ADMISSION/"grant.json",raw,0o400)
        write(ADMISSION/"grant.sig",sig,0o400)
        invoke(["--activate-signed-private-only","--confirm","OWNER_ACTIVATE_PRIVATE_MILTER_ONLY"])
        result=strict(read(ADMISSION/"activation.json",(0o400,),16384))
        need(result.get("durable_signed_restart_verified") is True and
             result.get("registry_readback_verified") is True and
             result.get("smtp",{}).get("outage_verified") is True and
             result.get("public_cutover") is False,"HANDOFF_RUNTIME_RECEIPT")
        print("KMJ_PRIVATE_NATIVE_SMTP_HANDOFF=PASS PUBLIC_CUTOVER=NONE",flush=True)
    finally:os.close(key_fd)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--owner-key",type=Path,required=True)
    p.add_argument("--recover-prior",action="store_true",help="Archive a proved rollback-only prior transaction before a fresh signed grant")
    p.add_argument("--confirm",required=True,choices=["OWNER_SIGN_AND_ACTIVATE_PRIVATE_MILTER_ONLY","OWNER_SIGN_AND_RECOVER_PRIVATE_MILTER_ONLY"])
    a=p.parse_args()
    need(a.recover_prior==(a.confirm=="OWNER_SIGN_AND_RECOVER_PRIVATE_MILTER_ONLY"),
         "HANDOFF_EXACT_OWNER_CONFIRMATION")
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "HANDOFF_ELITE_ROOT")
    os.umask(0o077)
    install(a.owner_key,a.recover_prior)
if __name__=="__main__":
    try:main()
    except Exception as e:
        reason=str(e)
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason=type(e).__name__.upper()
        print("KMJ_PRIVATE_MILTER_HANDOFF_BLOCKED="+reason,flush=True)
        raise SystemExit(2)
