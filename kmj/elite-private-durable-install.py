#!/usr/bin/python3
"""Exact-reviewed owner installation of the private durable-start guard.

prepare-grant stages only an unsigned exact-scope grant. The owner signs its
bytes locally using the existing owner key. install-signed verifies that
signature and the original live candidate before installing the exact guard
and drop-in. No existing service is started, stopped, enabled or restarted.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time
import types
from urllib.request import Request,urlopen

REPO="kmjtechno/kmj-mail-engine"
PR=44
NAME="elite-private-durable-install.py"
CORE="elite-private-production-durable.py"
DROP="elite-private-durable-start.conf.example"
REVIEW_HEAD="c54b48709b7e43636a9365a312a8d9c489d6a266"
REVIEW_SHA="956448ceb58320794384772d1e0fb284691ca3246d2d88e7444a4551bc5ca895"
REVIEW_NAME="elite-private-bootstrap-resume.py"
WINDOW=30*86400
MAX=262144

class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def read(path,mode,limit=MAX):
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "DURABLE_INSTALL_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=limit,
             "DURABLE_INSTALL_FILE")
        raw=f.read(limit+1)
        need(len(raw)==s.st_size,"DURABLE_INSTALL_FILE_READ")
        return raw

def fetch(head,name):
    need(re.fullmatch("[a-f0-9]{40}",head) and name in (NAME,CORE,DROP,REVIEW_NAME),
         "DURABLE_INSTALL_SOURCE_SCOPE")
    url=f"https://raw.githubusercontent.com/{REPO}/{head}/kmj/{name}"
    with urlopen(Request(url,headers={"User-Agent":"KMJ-Durable-Owner-Install"}),timeout=20) as response:
        need(response.geturl()==url,"DURABLE_INSTALL_SOURCE_REDIRECT")
        raw=response.read(MAX+1)
    need(0<len(raw)<=MAX,"DURABLE_INSTALL_SOURCE_SIZE")
    return raw

def module(name,raw,path):
    m=types.ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m

UNIFIED_CHECKS=frozenset(("private-health","legacy-migration-contract",
                          "public-mail-cutover-policy"))
def verify_unified_checks(providers):
    need(type(providers) is dict and
         all(providers.get(name)=="github-actions" for name in UNIFIED_CHECKS) and
         providers.get("Trivy")=="github-advanced-security",
         "UNIFIED_RELEASE_CHECKS_REQUIRED")

def reviewed_sources(head,own):
    review=fetch(REVIEW_HEAD,REVIEW_NAME)
    need(sha(review)==REVIEW_SHA,"DURABLE_INSTALL_REVIEW_PIN")
    helper=module("kmj_review",review,REVIEW_NAME)
    receipt=helper.verify_merged_approval(PR,head)
    need(receipt["pr"]==PR and receipt["head"]==head and
         receipt["reviewer"]=="nskmedia","DURABLE_INSTALL_REVIEW_REQUIRED")
    verify_unified_checks(receipt["check_providers"])
    need(fetch(head,NAME)==own,"DURABLE_INSTALL_SELF_NOT_REVIEWED")
    guard=fetch(head,CORE);dropin=fetch(head,DROP)
    c=module("kmj_durable",guard,CORE)
    need(dropin==c.DURABLE_DROPIN.encode(),"DURABLE_INSTALL_DROPIN_PIN")
    return c,guard,dropin

def canonical(doc):
    return (json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode()

def fixed_inputs(c,guard,dropin):
    proof=c.inspect_original_host()
    p,profile=c.inspect_profile()
    install=p.old("elite-private-runtime-install.py")
    admission=install.load_admission()
    c.root_directory(c.DURABLE_DIR,0o700)
    config=read(p.ETC/"config.json",0o600,8192)
    accounts=read(p.ETC/"accounts.json",0o600,16384)
    bootstrap=read(p.ETC/"bootstrap-evidence.json",0o600,32768)
    qualification=read(p.ETC/"qualification-evidence.json",0o600,32768)
    original=read(c.DURABLE_DIR/"original-steady-policy.json",0o400,16384)
    restore=read(c.DURABLE_DIR/"restore-witness.json",0o400,8192)
    base=read(p.STEADY_PATH,0o644,65536)
    with admission.trusted_file(admission.KEY,4096) as f:key=f.read(4097)
    need(sha(key)==proof["owner_public_key_sha256"] and
         sha(base)==proof["base_unit_sha256"] and base==p.steady_unit().encode(),
         "DURABLE_INSTALL_ORIGINAL_DRIFT")
    evidence=(profile,config,accounts,bootstrap,qualification,original)
    now=int(time.time())
    pins=c.observed_start_pins(evidence,key,base,dropin,guard,restore,now)
    need(all(pins[k]==v for k,v in proof["original_evidence_pins"].items()),
         "DURABLE_INSTALL_ORIGINAL_EVIDENCE")
    c.check_restore_archive(install,restore)
    # No pre-existing guard or drop-in is accepted except exact intended
    # files left by an interrupted installation. Any other drop-in refuses.
    if os.path.lexists(c.GUARD):
        need(read(c.GUARD,0o444)==guard,"DURABLE_INSTALL_GUARD_DIFFERS")
    if os.path.lexists(c.DROPIN.parent):
        c.root_directory(c.DROPIN.parent,0o755)
        names={x.name for x in c.DROPIN.parent.iterdir()}
        need(names.issubset({c.DROPIN.name}),"DURABLE_INSTALL_OTHER_DROPIN")
        if c.DROPIN.name in names:
            need(read(c.DROPIN,0o644)==dropin,"DURABLE_INSTALL_DROPIN_DIFFERS")
    return p,admission,proof,pins,evidence,key,base,restore

def prepare_grant(c,p,pins):
    path=c.DURABLE_DIR/"grant.json"
    now=int(time.time())
    if os.path.lexists(path):
        raw=read(path,0o400,8192)
        # Retain exact still-valid bytes on retry. Never silently extend
        # existing authorization or replace an owner-signed grant.
        c.start_policy(raw,pins,now)
    else:
        raw=canonical(dict(pins,issued_at=now,not_after=now+WINDOW))
        c.start_policy(raw,pins,now)
        p.write(path,raw,0o400)
    need(read(path,0o400,8192)==raw,"DURABLE_INSTALL_GRANT_READBACK")
    print(json.dumps({"schema":"KMJ_DURABLE_UNSIGNED_GRANT_V1",
          "grant_sha256":sha(raw),"grant_window_days":WINDOW//86400,
          "grant_signed_by_installer":False,"startup_installed":False,
          "public_cutover":False},sort_keys=True),flush=True)

def validate_loaded_guard(c,p,previous_pid):
    # A loaded single drop-in is not enough: require the actual effective
    # pre-start, original non-root command, PG dependency and process/listeners.
    boot=p.old("elite-private-bootstrap-supervisor.py")
    need(c.verify_active_durable_candidate(p,boot,previous_pid)==previous_pid,
         "DURABLE_INSTALL_LOADED_IDENTITY")
    boot.existing_mail()
    need(boot.show(boot.STEADY).get("ActiveState")=="active",
         "DURABLE_INSTALL_STAGING_DRIFT")

def inspect_installed(c,guard,dropin):
    """Read-only recovery/readback after reload, even if installer output was lost."""
    p,profile=c.inspect_profile()
    boot=p.old("elite-private-bootstrap-supervisor.py")
    installer=p.old("elite-private-runtime-install.py")
    admission=installer.load_admission()
    c.root_directory(c.DURABLE_DIR,0o700)
    c.root_directory(c.DROPIN.parent,0o755)
    need({x.name for x in c.DROPIN.parent.iterdir()}=={c.DROPIN.name} and
         read(c.GUARD,0o444)==guard and read(c.DROPIN,0o644)==dropin,
         "DURABLE_INSTALLED_ARTIFACT_DRIFT")
    base=read(p.STEADY_PATH,0o644,65536)
    need(base==p.steady_unit().encode(),"DURABLE_INSTALLED_BASE_DRIFT")
    evidence=(profile,read(p.ETC/"config.json",0o600,8192),
         read(p.ETC/"accounts.json",0o600,16384),
         read(p.ETC/"bootstrap-evidence.json",0o600,32768),
         read(p.ETC/"qualification-evidence.json",0o600,32768),
         read(c.DURABLE_DIR/"original-steady-policy.json",0o400,16384))
    restore=read(c.DURABLE_DIR/"restore-witness.json",0o400,8192)
    grant=read(c.DURABLE_DIR/"grant.json",0o400,8192)
    signature=read(c.DURABLE_DIR/"grant.sig",0o400,64)
    now=int(time.time())
    with admission.trusted_file(admission.KEY,4096) as f:key=f.read(4097)
    need(sha(key)==c.historical_owner_key(p,installer,now),
         "DURABLE_INSTALLED_OWNER_KEY_DRIFT")
    c.authorize_start_transaction(admission,evidence,key,base,dropin,guard,
                                  restore,grant,signature,now)
    c.check_restore_archive(installer,restore)
    pid=c.verify_active_durable_candidate(p,boot)
    validate_loaded_guard(c,p,pid)
    current=p.read(p.RUNTIME.parent/"steady-policy.json",16384,0o440)
    pins=c.original_evidence_pins(*evidence,now)
    c.check_current_policy(p,current,pins)
    need(read(c.DURABLE_DIR/"grant.json",0o400,8192)==grant and
         read(c.DURABLE_DIR/"grant.sig",0o400,64)==signature,
         "DURABLE_INSTALLED_GRANT_CHANGED")
    print(json.dumps({"schema":"KMJ_PRIVATE_DURABLE_GUARD_READBACK_V1",
         "candidate_pid":pid,"guard_sha256":sha(guard),"dropin_sha256":sha(dropin),
         "signed_grant_verified":True,"effective_unit_verified":True,
         "private_process_listeners_verified":True,
         "current_policy_is_original":sha(current)==pins["original_policy_sha256"],
         "restart_verified":False,"boot_verified":False,"public_cutover":False,
         "host_mutation":False},sort_keys=True),flush=True)

def install_signed(c,guard,dropin,inputs):
    p,admission,proof,pins,evidence,key,base,restore=inputs
    raw=read(c.DURABLE_DIR/"grant.json",0o400,8192)
    signature=read(c.DURABLE_DIR/"grant.sig",0o400,64)
    c.authorize_start_transaction(admission,evidence,key,base,dropin,guard,
                                  restore,raw,signature,int(time.time()))
    # Before adding the drop-in, independently re-read the old active
    # original process. All local artifacts are root-owned and exact.
    final=c.inspect_original_host()
    need(final["candidate_pid"]==proof["candidate_pid"] and
         final["original_evidence_pins"]==proof["original_evidence_pins"] and
         final["owner_public_key_sha256"]==proof["owner_public_key_sha256"],
         "DURABLE_INSTALL_ORIGINAL_CHANGED")
    if not os.path.lexists(c.GUARD):p.write(c.GUARD,guard,0o444)
    if not os.path.lexists(c.DROPIN.parent):p.mkdir(c.DROPIN.parent,0o755)
    c.root_directory(c.DROPIN.parent,0o755)
    need({x.name for x in c.DROPIN.parent.iterdir()}.issubset({c.DROPIN.name}),
         "DURABLE_INSTALL_OTHER_DROPIN")
    if not os.path.lexists(c.DROPIN):p.write(c.DROPIN,dropin,0o644)
    need(read(c.GUARD,0o444)==guard and read(c.DROPIN,0o644)==dropin and
         read(c.DURABLE_DIR/"grant.json",0o400,8192)==raw and
         read(c.DURABLE_DIR/"grant.sig",0o400,64)==signature,
         "DURABLE_INSTALL_FINAL_DRIFT")
    c.authorize_start_transaction(admission,evidence,key,base,dropin,guard,
                                  restore,raw,signature,int(time.time()))
    p.checked(["/usr/bin/systemd-analyze","verify",str(p.STEADY_PATH)],
              "DURABLE_INSTALL_UNIT_VERIFY",timeout=30)
    # This is the ONLY systemctl mutation. Reload does not restart or enable.
    p.checked([p.SC,"daemon-reload"],"DURABLE_INSTALL_RELOAD",timeout=30)
    validate_loaded_guard(c,p,proof["candidate_pid"])
    print(json.dumps({"schema":"KMJ_PRIVATE_DURABLE_GUARD_INSTALLED_V1",
         "candidate_pid":proof["candidate_pid"],"guard_sha256":sha(guard),
         "dropin_sha256":sha(dropin),"signed_grant_verified":True,
         "restart_performed":False,"boot_enabled":False,
         "public_cutover":False},sort_keys=True),flush=True)

def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
         and len(sys.argv)==3 and sys.argv[1] in ("--prepare-grant","--install-signed","--inspect-installed")
         and re.fullmatch("[a-f0-9]{40}",sys.argv[2]),"DURABLE_INSTALL_OWNER_SCOPE")
    own=Path(__file__)
    need(own.parent==Path("/run") and
         re.fullmatch("kmj-mail-durable-install-[A-Za-z0-9]+[.]py",own.name),
         "DURABLE_INSTALL_PINNED_RUN_FILE")
    c,guard,dropin=reviewed_sources(sys.argv[2],read(own,0o600))
    if sys.argv[1]=="--inspect-installed":
        inspect_installed(c,guard,dropin)
        return 0
    inputs=fixed_inputs(c,guard,dropin)
    if sys.argv[1]=="--prepare-grant":prepare_grant(c,inputs[0],inputs[3])
    else:install_signed(c,guard,dropin,inputs)
    return 0

if __name__=="__main__":
    try:sys.exit(main())
    except Refused as exc:
        print("KMJ_PRIVATE_DURABLE_INSTALL=BLOCKED_"+str(exc),flush=True)
    except Exception:
        # No raw exception, command output, paths or credential contents.
        print("KMJ_PRIVATE_DURABLE_INSTALL=BLOCKED_LOCAL_OR_REVIEW_EVIDENCE",flush=True)
    sys.exit(2)
