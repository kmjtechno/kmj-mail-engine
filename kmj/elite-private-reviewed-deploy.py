#!/usr/bin/python3
"""Fixed owner-operated signed private staging deploy.

Requires a separate root-owned exact-head review record produced after actual
independent GitHub approval and complete green CI. This program validates the
local root trust record, not GitHub's API. It cannot issue its own review record.
No unsigned release, arbitrary root command, production mail or DNS change.
"""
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
import time
import types

SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
ETC=Path("/etc/kmj-mail-engine/staging")
REVIEW=ETC/"independent-deployment-review.json"
BUNDLE_ROOT=Path("/var/lib/kmj-mail-engine/staging/release-review-bundle")
BASE=Path("/usr/local/libexec/kmj-mail-engine")
UNIT_DIR=Path("/etc/systemd/system")
SC="/usr/bin/systemctl"
PY="/usr/bin/python3"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}
MODULES=("elite-staging-admission.py","elite-private-runtime-install.py",
    "elite-private-bootstrap-contract.py","elite-private-recovery-orchestration.py",
    "elite-private-recovery-transport.py","elite-private-recovery-launch.py",
    "elite-private-tls.py","elite-private-bootstrap-supervisor.py",
    "elite-private-network-confinement.py","elite-private-network-probe.py",
    "elite-private-qualification.py","elite-private-activate.py",
    "elite-private-runtime-preflight.py")
UNITS={"elite-private-recovery.service.example":"kmj-mail-engine-recovery.service",
       "elite-private-qualification.service.example":"kmj-mail-engine-qualification.service",
       "elite-private-staging.service.example":"kmj-mail-engine-staging.service"}
SELF="elite-private-reviewed-deploy.py"
FILES=set(MODULES)|set(UNITS)|{SELF}
class Refused(ValueError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def directory(path,mode=None):
    s=path.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022
         and (mode is None or stat.S_IMODE(s.st_mode)==mode),"UNTRUSTED_DIRECTORY")
def parents(path):
    for p in reversed(path.parents):directory(p)
def read(path,limit=262144,mode=None):
    parents(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1
             and not s.st_mode&0o7022 and 0<s.st_size<=limit
             and (mode is None or stat.S_IMODE(s.st_mode)==mode),"UNTRUSTED_FILE")
        raw=f.read(limit+1);need(len(raw)==s.st_size,"FILE_READ");return raw
def strict(raw):
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"DUPLICATE_FIELD");out[k]=v
        return out
    def constant(_):raise Refused("INVALID_JSON_CONSTANT")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=constant)
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def write_new(path,raw,mode):
    parents(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(raw);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
        syncdir(path.parent)
    except BaseException:path.unlink();raise
def write_json(path,obj):
    write_new(path,(json.dumps(obj,sort_keys=True,separators=(",",":"))+"\n").encode(),0o600)
def run(args,timeout=20,live=False):
    return subprocess.run(args,env=ENV,stdin=subprocess.DEVNULL,
        stdout=None if live else subprocess.PIPE,stderr=None if live else subprocess.PIPE,timeout=timeout)
def check_review(p,now):
    need(type(p) is dict and set(p)=={"schema","scope","repository","pull_request","head",
         "signed_source","reviewer","review_id","reviewed_commit","ci_head","ci_checks",
         "artifacts","issued_at","expires_at"}
         and type(p["schema"]) is int and p["schema"]==1
         and p["scope"]=="INDEPENDENT_EXACT_HEAD_PRIVATE_DEPLOYMENT_REVIEW"
         and p["repository"]=="kmjtechno/kmj-mail-engine" and type(p["pull_request"]) is int
         and p["pull_request"]==29 and p["signed_source"]==SOURCE
         and type(p["head"]) is str and re.fullmatch("[a-f0-9]{40}",p["head"])
         and p["reviewed_commit"]==p["head"]==p["ci_head"]
         and type(p["reviewer"]) is str and re.fullmatch("[A-Za-z0-9-]{1,39}",p["reviewer"])
         and type(p["review_id"]) is int and p["review_id"]>0
         and type(p["ci_checks"]) is dict and len(p["ci_checks"])>=5
         and all(type(k) is str and v=="success" for k,v in p["ci_checks"].items())
         and {"private-runtime-contract","private-bootstrap-contract","linux-community","source-contract","policy-regression"}.issubset(p["ci_checks"])
         and type(p["artifacts"]) is dict and set(p["artifacts"])==FILES
         and all(type(v) is str and re.fullmatch("[a-f0-9]{64}",v) for v in p["artifacts"].values())
         and type(p["issued_at"]) is int and type(p["expires_at"]) is int
         and p["issued_at"]<=now<p["expires_at"]<=p["issued_at"]+3600,
         "INDEPENDENT_EXACT_HEAD_REVIEW_REQUIRED")
def checked_bundle():
    now=int(time.time());p=strict(read(REVIEW,32768,0o600));check_review(p,now)
    bundle=BUNDLE_ROOT/p["head"];parents(bundle);directory(bundle,0o700)
    need(Path(__file__).resolve()==bundle/SELF,"RUN_EXACT_ROOT_REVIEW_BUNDLE_ONLY")
    raw={}
    for name in sorted(FILES):
        data=read(bundle/name,262144,0o400)
        need(sha(data)==p["artifacts"][name],"REVIEWED_ARTIFACT_HASH_MISMATCH")
        if name.endswith(".py"):compile(data,name,"exec")
        raw[name]=data
    return p,raw
def installed_path(name):
    if name in UNITS:return UNIT_DIR/UNITS[name]
    if name=="elite-private-runtime-preflight.py":return BASE.parent/"kmj-mail-engine-staging-runtime-preflight.py"
    return BASE/name
def assert_inactive():
    for name in UNITS.values():
        r=run([SC,"show",name,"-p","ActiveState","--value"])
        need(r.stdout.strip() in (b"inactive",b"failed"),"PRIVATE_UNIT_ALREADY_RUNNING")
    for name in ("postfix.service","opendkim.service"):
        need(run([SC,"is-active",name]).stdout.strip()==b"active","EXISTING_MAIL_NOT_ACTIVE")
def load(path,raw):
    m=types.ModuleType(path.stem.replace("-","_"));m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__);return m
def ensure_dirs():
    for path in (BASE.parent,BASE):
        parents(path)
        if not os.path.lexists(path):
            path.mkdir(mode=0o755);syncdir(path.parent)
        directory(path)
def install(p,raw):
    ensure_dirs();assert_inactive()
    # Never overwrite an existing file. Existing exact same reviewed bytes are
    # accepted only after ownership/mode checks. No private config is copied.
    planned=[]
    for name in sorted(FILES-{SELF}):
        path=installed_path(name);mode=0o644 if name in UNITS else 0o444
        if os.path.lexists(path):
            need(read(path,262144,mode)==raw[name],"EXISTING_INSTALL_DIFFERS_NO_OVERWRITE")
        else:planned.append((path,raw[name],mode))
    created=[]
    try:
        for path,data,mode in planned:
            write_new(path,data,mode);created.append(path)
        verify=run(["/usr/bin/systemd-analyze","verify",*[str(UNIT_DIR/n) for n in UNITS.values()]],timeout=30)
        need(verify.returncode==0,"SYSTEMD_UNIT_VALIDATION_FAILED")
        need(run([SC,"daemon-reload"],timeout=30).returncode==0,"SYSTEMD_RELOAD_FAILED")
        for name in UNITS.values():
            r=run([SC,"show",name,"-p","FragmentPath","-p","DropInPaths","-p","User","-p","Group","-p","NeedDaemonReload"])
            d=dict(l.split("=",1) for l in r.stdout.decode().splitlines() if "=" in l)
            need(r.returncode==0 and d.get("FragmentPath")==str(UNIT_DIR/name) and not d.get("DropInPaths")
                 and d.get("User")==d.get("Group")=="kmjmailstg" and d.get("NeedDaemonReload")=="no",
                 "LOADED_UNIT_REVIEW_MISMATCH")
    except BaseException:
        for path in reversed(created):path.unlink();syncdir(path.parent)
        run([SC,"daemon-reload"],timeout=30)
        raise
def policies(p,raw):
    # Reverify the immutable signed binary and actual existing trust before
    # issuing scoped root policies derived from the independent review record.
    installer=load(BASE/"elite-private-runtime-install.py",raw["elite-private-runtime-install.py"])
    with installer.trusted_open(installer.CANDIDATE/"manifest.json",8192,0o400) as f:
        manifest=installer.verify_manifest_pins(f.read(),int(time.time()))
    result=installer.load_admission().admit(SOURCE)
    need(result.get("owner_signature_verified") is True and result.get("binary_verified") is True
         and result.get("source_sha")==SOURCE and result.get("binary_sha256")==installer.BINARY,
         "SIGNED_ADMISSION_REQUIRED")
    target=installer.ROOT/SOURCE/"kmj-mail-engine"
    with installer.trusted_open(target,installer.BYTES,0o550) as f:
        s=os.fstat(f.fileno())
        need(s.st_gid==pwd.getpwnam("kmjmailstg").pw_gid and s.st_size==installer.BYTES
             and hashlib.file_digest(f,"sha256").hexdigest()==installer.BINARY,"SIGNED_RUNTIME_MISMATCH")
    cfg=read(ETC/"config.json",8192,0o600);digest=sha(cfg)
    preflight=load(installed_path("elite-private-runtime-preflight.py"),raw["elite-private-runtime-preflight.py"])
    preflight.inspect_config(cfg,digest)
    boot=load(BASE/"elite-private-bootstrap-supervisor.py",raw["elite-private-bootstrap-supervisor.py"])
    boot.verify_empty_database();boot.ports_free(boot.PORTS);boot.existing_mail()
    now=int(time.time());expires=min(p["expires_at"],manifest["expires_at"],now+3600)
    need(expires-now>=300,"REVIEW_OR_SIGNED_MANIFEST_TOO_NEAR_EXPIRY")
    recovery={"schema":1,"scope":"REVIEWED_SIGNED_PRIVATE_RECOVERY_ONLY","source_sha":SOURCE,
        "modules":{n:sha(raw[n]) for n in boot.FILES},
        "unit_sha256":sha(raw["elite-private-recovery.service.example"]),
        "config_sha256":digest,"issued_at":now,"expires_at":expires}
    recovery_file=ETC/"approved-private-recovery.json"
    qualification_file=ETC/"approved-private-qualification.json"
    need(not any(os.path.lexists(path) for path in (recovery_file,qualification_file,
         ETC/"bootstrap-evidence.json",ETC/"qualification-accounts.json",ETC/"recovery-admin",ETC/"tls",
         ETC/"approved-private-unit.json",target.parent/"activation.json")),"EXISTING_PRIVATE_STATE_REVIEW_REQUIRED")
    write_json(recovery_file,recovery)
    try:
        q={"schema":1,"scope":"INDEPENDENTLY_REVIEWED_PRIVATE_QUALIFY_AND_ACTIVATE","source_sha":SOURCE,
            "qualification_sha256":sha(raw["elite-private-qualification.py"]),
            "bootstrap_sha256":sha(raw["elite-private-bootstrap-supervisor.py"]),
            "activate_sha256":sha(raw["elite-private-activate.py"]),
            "network_sha256":sha(raw["elite-private-network-confinement.py"]),
            "probe_sha256":sha(raw["elite-private-network-probe.py"]),
            "preflight_sha256":sha(raw["elite-private-runtime-preflight.py"]),
            "qualification_unit_sha256":sha(raw["elite-private-qualification.service.example"]),
            "steady_unit_sha256":sha(raw["elite-private-staging.service.example"]),
            "recovery_policy_sha256":sha(read(recovery_file,16384,0o600)),
            "config_sha256":digest,"issued_at":now,"expires_at":expires}
        write_json(qualification_file,q)
    except BaseException:recovery_file.unlink();syncdir(ETC);raise
def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
         and sys.argv[1:]==["--install-and-run-reviewed-private-only"],"FIXED_ELITE_OWNER_SCOPE")
    p,raw=checked_bundle()
    install(p,raw)
    policies(p,raw)
    # The approved independent review binds both operations. Bootstrap produces
    # genuine evidence; qualification consumes it and starts the steady unit.
    print("KMJ_MAIL_REVIEWED_DEPLOYMENT=INSTALLED_SIGNED_PROFILE",flush=True)
    r=run([PY,"-I","-B",str(BASE/"elite-private-bootstrap-supervisor.py"),
           "--bootstrap-signed-private-only"],timeout=300,live=True)
    need(r.returncode==0,"PRIVATE_BOOTSTRAP_FAILED_RETAIN_STATE")
    r=run([PY,"-I","-B",str(BASE/"elite-private-qualification.py"),
           "--qualify-and-activate-reviewed-private-only"],timeout=600,live=True)
    need(r.returncode==0,"PRIVATE_QUALIFICATION_OR_ACTIVATION_FAILED_RETAIN_STATE")
if __name__=="__main__":
    try:main()
    except BaseException as e:
        print("KMJ_MAIL_REVIEWED_DEPLOYMENT=BLOCKED_"+(str(e) if isinstance(e,Refused) else type(e).__name__),flush=True)
        sys.exit(2)
