#!/usr/bin/python3
"""Fixed signed Elite private runtime materialization; no start or approval.

Install this helper and its exact admission module only through independent
root review. Running a mutable checkout as root is not supported. The signed
candidate remains immutable. This operation makes no DB, service or DNS change.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import socket
import stat
import sys
import time

SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
LOCK="eb4daee49c75b7de8bd159dcc2804856e0d2d9ce9a51bf5927302a72ebcdf434"
BINARY="dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33"
BYTES=92545472
MANIFEST="500dcb4515a33a9e4a59bfad4285a72c67e2dda850f4e523e8530035b293a297"
CI=47483593533
BUILD_CI=47483593657
USER="kmjmailstg"
ROOT=Path("/opt/kmj-mail-engine/staging/releases")
CANDIDATE=Path("/var/lib/kmj-mail-engine/staging/candidates")/SOURCE
ADMISSION=Path("/usr/local/libexec/kmj-mail-engine/elite-staging-admission.py")
HELPER=ADMISSION.with_name("elite-private-runtime-install.py")
ADMISSION_SHA256="0c6b9955ec0b4b39b553e9c062a837f9ef5a912b248087e6348ec8f0c7090e8d"
CONFIRM="--install-signed-private-runtime-only"

class Refused(Exception): pass
def need(ok, reason):
    if not ok: raise Refused(reason)

def trusted_parents(path):
    for p in reversed(path.parents):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "UNTRUSTED_PARENT")

def trusted_open(path, maximum, mode=None):
    trusted_parents(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1
             and not s.st_mode&0o7022 and 0<s.st_size<=maximum,
             "UNTRUSTED_ROOT_FILE")
        need(mode is None or stat.S_IMODE(s.st_mode)==mode,"FILE_MODE")
        return os.fdopen(fd,"rb")
    except BaseException:
        os.close(fd);raise

def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def verify_manifest_pins(raw, now):
    need(hashlib.sha256(raw).hexdigest()==MANIFEST,"MANIFEST_PIN_MISMATCH")
    def unique(pairs):
        obj={}
        for k,v in pairs:
            need(k not in obj,"DUPLICATE_MANIFEST_FIELD")
            obj[k]=v
        return obj
    doc=json.loads(raw.decode("utf-8"),object_pairs_hook=unique)
    need(type(doc) is dict and set(doc)=={"schema","scope","host","source_sha",
        "cargo_lock_sha256","binary_sha256","binary_bytes","ci_run_id",
        "issued_at","expires_at"},"MANIFEST_FIELDS")
    need(type(doc["schema"]) is int and doc["schema"]==1
         and doc["scope"]=="ELITE_STAGING_ONLY" and doc["host"]=="KMJ-elite"
         and doc["source_sha"]==SOURCE and doc["cargo_lock_sha256"]==LOCK
         and doc["binary_sha256"]==BINARY and type(doc["binary_bytes"]) is int
         and doc["binary_bytes"]==BYTES and type(doc["ci_run_id"]) is int
         and doc["ci_run_id"]==CI,"MANIFEST_RELEASE_PINS")
    issued,expires=doc["issued_at"],doc["expires_at"]
    need(type(issued) is int and type(expires) is int and
         issued<=now<expires<=issued+86400,"MANIFEST_EXPIRED")
    return doc

def root_dir(path, gid, mode):
    trusted_parents(path)
    try:
        os.mkdir(path,0o700)
    except FileExistsError:
        s=path.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and
             not s.st_mode&0o022 and s.st_gid==gid and
             stat.S_IMODE(s.st_mode)==mode,"EXISTING_RUNTIME_PARENT_REVIEW")
    else:
        os.chown(path,0,gid,follow_symlinks=False)
        os.chmod(path,mode,follow_symlinks=False)
        syncdir(path.parent)

def copy_verified(source, dest, gid):
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    digest=hashlib.sha256();total=0
    try:
        with os.fdopen(fd,"wb") as out:
            while True:
                chunk=source.read(1048576)
                if not chunk:break
                total+=len(chunk)
                need(total<=BYTES,"BINARY_TOO_LARGE")
                digest.update(chunk);out.write(chunk)
            need(total==BYTES and digest.hexdigest()==BINARY,"RUNTIME_BINARY_PIN_MISMATCH")
            out.flush()
            os.fchown(out.fileno(),0,gid)
            os.fchmod(out.fileno(),0o550)
            os.fsync(out.fileno())
        with trusted_open(dest,BYTES,0o550) as installed:
            s=os.fstat(installed.fileno())
            need(s.st_gid==gid and s.st_size==BYTES and
                 hashlib.file_digest(installed,"sha256").hexdigest()==BINARY,
                 "INSTALLED_RUNTIME_READBACK_MISMATCH")
    except BaseException:
        dest.unlink()
        raise

def load_admission():
    # The exact installed helper is separately pinned by its reviewed root
    # profile. The fixed root-owned directory is the trust boundary here.
    with trusted_open(ADMISSION,65536) as f:
        data=f.read()
    need(hashlib.sha256(data).hexdigest()==ADMISSION_SHA256,"ADMISSION_HELPER_PIN_MISMATCH")
    spec=importlib.util.spec_from_loader("trusted_mail_admission",loader=None)
    import types
    module=types.ModuleType(spec.name)
    exec(compile(data,str(ADMISSION),"exec"),module.__dict__)
    return module

def main():
    need(os.getuid()==os.geteuid()==0 and
         socket.gethostname().split(".")[0]=="KMJ-elite" and
         sys.argv[1:]==[CONFIRM] and Path(__file__).resolve()==HELPER,
         "REVIEWED_INSTALLED_ELITE_ROOT_PROFILE_ONLY")
    with trusted_open(HELPER,65536):pass
    acct=pwd.getpwnam(USER)
    need(acct.pw_uid>0 and acct.pw_gid>0 and
         acct.pw_shell=="/usr/sbin/nologin","SERVICE_IDENTITY_INVALID")
    with trusted_open(CANDIDATE/"manifest.json",8192,0o400) as f:
        verify_manifest_pins(f.read(),int(time.time()))
    # No alternate/unsigned receipt is accepted, and no key is generated here.
    signed=load_admission().admit(SOURCE)
    need(signed.get("owner_signature_verified") is True and
         signed.get("binary_verified") is True and
         signed.get("source_sha")==SOURCE and signed.get("binary_sha256")==BINARY
         and signed.get("ci_run_id_attested_by_owner")==CI,"SIGNED_ADMISSION_REQUIRED")
    # Independent CI runs are pinned by the reviewed profile; the on-host
    # signature verifier is not independent CI evidence. Before installation
    # the reviewer must verify both exact-main run records out of band.
    root_dir(ROOT.parent.parent,0,0o755)
    root_dir(ROOT.parent,acct.pw_gid,0o750)
    root_dir(ROOT,acct.pw_gid,0o750)
    dest=ROOT/SOURCE
    need(not os.path.lexists(dest),"RUNTIME_EXISTS_NO_OVERWRITE")
    os.mkdir(dest,0o700)
    try:
        with trusted_open(CANDIDATE/"kmj-mail-engine",BYTES,0o500) as original:
            copy_verified(original,dest/"kmj-mail-engine",acct.pw_gid)
        with trusted_open(CANDIDATE/"manifest.json",8192,0o400) as f:
            verify_manifest_pins(f.read(),int(time.time()))
        syncdir(dest)
        os.chown(dest,0,acct.pw_gid,follow_symlinks=False)
        os.chmod(dest,0o750,follow_symlinks=False)
        syncdir(ROOT)
    except BaseException:
        # Only newly created exact files/directories; never recursively delete.
        if (dest/"kmj-mail-engine").exists():(dest/"kmj-mail-engine").unlink()
        dest.rmdir()
        raise
    print("KMJ_MAIL_RUNTIME_INSTALL="+json.dumps({
       "status":"SIGNED_IMMUTABLE_PRIVATE_RUNTIME_INSTALLED_NOT_STARTED",
       "source_sha":SOURCE,"binary_sha256":BINARY,"binary_bytes":BYTES,
       "runtime_mode":"0550","directory_mode":"0750","runtime_path":str(dest),
       "owner_signature_verified":True,"original_candidate_unchanged":True,
       "ci_independently_verified_by_this_helper":False,
       "activation_receipt_created":False,"service_started":False,
       "production_cutover":False},sort_keys=True,separators=(",",":")))

if __name__=="__main__":
    try:main()
    except (Refused,OSError,ValueError,KeyError) as e:
        print("KMJ_MAIL_RUNTIME_INSTALL=BLOCKED_"+(str(e) if isinstance(e,Refused)
            else "LOCAL_IO_OR_ADMISSION_FAILURE"))
        sys.exit(2)
