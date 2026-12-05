#!/usr/bin/python3
"""Review-only non-root runtime preflight for private Mail Engine staging.

This does not admit a release, create a receipt, initialize a registry or start
a service. Only a separately reviewed root activation profile can publish the
receipt. The currently authoritative Ed25519 policy is the sole accepted
admission method here. The alternative owner-SHA proposal is not enabled.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sys
import time

SOURCE = "052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BINARY_SHA = "dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33"
BINARY_BYTES = 92545472
MANIFEST_SHA = "500dcb4515a33a9e4a59bfad4285a72c67e2dda850f4e523e8530035b293a297"
CI_RUN = 47483593533
USER = "kmjmailstg"
DB = "kmj_mail_engine_staging"
ROLE = "kmj_mail_engine_staging_svc"
BASE = Path("/opt/kmj-mail-engine/staging/releases") / SOURCE
CRED_DIR = Path("/run/credentials/kmj-mail-engine-staging.service")
PORTS = {"smtp":2527,"imap":1993,"jmap":28443}
FIELDS = frozenset(("schema","scope","source_sha","manifest_sha256","binary_sha256",
    "binary_bytes","ci_run_id","admission_method","config_sha256","bind_address",
    "ports","database","role","pg_scram_verified","cross_db_denied",
    "registry_initialized","tls_qualified","listeners_qualified","issued_at","expires_at"))

class Refused(Exception):
    pass

def need(ok, code):
    if not ok:
        raise Refused(code)

def strict_json(raw):
    def unique(pairs):
        obj = {}
        for k,v in pairs:
            need(k not in obj,"DUPLICATE_JSON_FIELD")
            obj[k]=v
        return obj
    try:
        return json.loads(raw.decode("utf-8","strict"),object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(Refused("INVALID_JSON_CONSTANT")))
    except (ValueError,UnicodeError):
        raise Refused("INVALID_JSON") from None

def hex64(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}",value) is not None

def inspect_receipt(raw, now):
    x=strict_json(raw)
    need(type(x) is dict and set(x)==FIELDS,"ACTIVATION_RECEIPT_FIELDS")
    need(type(x["schema"]) is int and x["schema"]==1 and
         x["scope"]=="ELITE_PRIVATE_STAGING_RUNTIME_READY" and
         x["source_sha"]==SOURCE and x["manifest_sha256"]==MANIFEST_SHA and
         x["binary_sha256"]==BINARY_SHA and type(x["binary_bytes"]) is int and
         x["binary_bytes"]==BINARY_BYTES and type(x["ci_run_id"]) is int and
         x["ci_run_id"]==CI_RUN and
         x["admission_method"]=="OWNER_ED25519_VERIFIED" and
         hex64(x["config_sha256"]) and x["bind_address"]=="127.0.0.1" and
         type(x["ports"]) is dict and x["ports"]==PORTS and
         x["database"]==DB and x["role"]==ROLE,"ACTIVATION_RECEIPT_PIN_MISMATCH")
    need(all(x[k] is True for k in ("pg_scram_verified","cross_db_denied",
          "registry_initialized","tls_qualified","listeners_qualified")),
          "ACTIVATION_RECEIPT_QUALIFICATION_MISSING")
    issued,expires=x["issued_at"],x["expires_at"]
    need(type(issued) is int and type(expires) is int and
         issued<=now<expires<=issued+3600,"ACTIVATION_RECEIPT_EXPIRED")
    return x

def parent_guard(path):
    for p in path.parents:
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "RUNTIME_PARENT_UNTRUSTED")

def read_runtime_file(path, gid, size_limit, mode, digest=False):
    parent_guard(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_gid==gid and
             s.st_nlink==1 and stat.S_IMODE(s.st_mode)==mode and
             0<s.st_size<=size_limit,"RUNTIME_FILE_METADATA_INVALID")
        if digest:
            need(s.st_size==size_limit,"RUNTIME_BINARY_SIZE")
            return hashlib.file_digest(f,"sha256").hexdigest()
        raw=f.read(size_limit+1)
        need(len(raw)==s.st_size,"RUNTIME_FILE_READ_MISMATCH")
        return raw

def inspect_config(raw, expected_digest):
    need(hashlib.sha256(raw).hexdigest()==expected_digest,"RUNTIME_CONFIG_HASH_MISMATCH")
    x=strict_json(raw)
    need(type(x) is dict and set(x)=={"@type","host","port","database",
        "authUsername","authSecret","poolMaxConnections","useTls","allowInvalidCerts"},
        "RUNTIME_CONFIG_FIELDS")
    need(x["@type"]=="PostgreSql" and x["host"]=="127.0.0.1" and
         type(x["port"]) is int and 1<=x["port"]<=65535 and x["database"]==DB and
         x["authUsername"]==ROLE and type(x["poolMaxConnections"]) is int and
         x["poolMaxConnections"]==4 and x["useTls"] is False and
         x["allowInvalidCerts"] is False,"RUNTIME_CONFIG_DB_MISMATCH")
    secret=x["authSecret"]
    need(type(secret) is dict and set(secret)=={"@type","secret"} and
         secret["@type"]=="Value" and type(secret["secret"]) is str and
         re.fullmatch("[A-Za-z0-9_-]{32,128}",secret["secret"]) is not None,
         "RUNTIME_CONFIG_AUTH_INVALID")

def private_credential_access(fd, s, service_uid):
    """Recognize only systemd read-only owner-only or exact named-user ACL."""
    if not os.fstatvfs(fd).f_flag & os.ST_RDONLY:
        return False
    mode=stat.S_IMODE(s.st_mode)
    if mode in (0o400,0o600):
        return s.st_uid==service_uid
    if mode!=0o440 or s.st_uid!=0 or s.st_gid!=0:
        return False
    import struct
    try:
        acl=os.getxattr(fd,"system.posix_acl_access")
        expected={(1,4,0xffffffff),(2,4,service_uid),(4,0,0xffffffff),
                  (16,4,0xffffffff),(32,0,0xffffffff)}
        return (len(acl)==44 and struct.unpack_from("<I",acl)[0]==2
                and set(struct.iter_unpack("<HHI",acl[4:]))==expected)
    except (OSError,ValueError,struct.error):
        return False

def read_credential(uid):
    need(os.environ.get("CREDENTIALS_DIRECTORY")==str(CRED_DIR),
         "SYSTEMD_CREDENTIAL_DIRECTORY_REQUIRED")
    # The credential directory may be owned by the service uid or root, but
    # must not be group/world writable, a symlink, or shared with another user.
    for p in [Path("/run"),Path("/run/credentials")]:
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "CREDENTIAL_PARENT_UNTRUSTED")
    s=CRED_DIR.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid in (0,uid) and not s.st_mode&0o022,
         "CREDENTIAL_DIRECTORY_UNTRUSTED")
    fd=os.open(CRED_DIR/"config.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid in (0,uid) and
             s.st_nlink==1 and 0<s.st_size<=8192,
             "CREDENTIAL_METADATA_INVALID")
        need(private_credential_access(f.fileno(),s,uid),"CREDENTIAL_ACL_OR_MOUNT_INVALID")
        raw=f.read(8193)
        need(len(raw)==s.st_size,"CREDENTIAL_READ_MISMATCH")
        return raw

def main():
    need(len(sys.argv)==1,"NO_ARGUMENTS")
    user=pwd.getpwnam(USER)
    need(user.pw_uid>0 and os.getuid()==os.geteuid()==user.pw_uid and
         os.getgid()==os.getegid()==user.pw_gid,"NONROOT_SERVICE_IDENTITY_REQUIRED")
    receipt=inspect_receipt(read_runtime_file(BASE/"activation.json",user.pw_gid,
        8192,0o440),int(time.time()))
    need(read_runtime_file(BASE/"kmj-mail-engine",user.pw_gid,
        BINARY_BYTES,0o550,digest=True)==BINARY_SHA,"RUNTIME_BINARY_HASH_MISMATCH")
    inspect_config(read_credential(user.pw_uid),receipt["config_sha256"])
    print("KMJ_MAIL_RUNTIME_PREFLIGHT=RECEIPT_AND_RUNTIME_VERIFIED_NOT_SERVICE_HEALTH")
    return 0

if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (Refused,OSError,ValueError,KeyError) as e:
        # Never emit configuration, credential bytes or arbitrary exception text.
        print("KMJ_MAIL_RUNTIME_PREFLIGHT=BLOCKED_"+(
            str(e) if isinstance(e,Refused) else "LOCAL_IO_OR_IDENTITY_ERROR"))
        raise SystemExit(2)
