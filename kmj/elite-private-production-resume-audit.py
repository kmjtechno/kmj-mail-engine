#!/usr/bin/python3
"""Reviewed read-only partial-state audit, then optional guarded recovery GET probe.

The --inspect and --probe modes never modify the registry or mail delivery;
--renew reissues only the original one-hour private policy with an immutable
backup. A separately reviewed, explicitly invoked --resume mode can finish
ONLY a proven pristine native-registry checkpoint using the exact pinned
PR33 provisioning and readback, then start private loopback mail services.
--renew-admission creates one independently reviewed, owner-signed, staging-only
renewal receipt without changing the immutable original manifest or signature.
No data deletion, cluster recreation, public port 25, DNS or auto-start.
Probe can ONLY start the
previously installed exact reviewed static recovery unit, issue bounded GET
requests, and stop it in a finally block. The running candidate PG cluster and
all existing mail units are explicitly preserved. No secrets or raw messages
are printed.

Audit source must be downloaded at its exact Git commit with an independent
SHA-256 check. Probe additionally requires a current merged, independently
reviewed and green PR for THIS exact script.
"""
import hashlib
import importlib.util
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
import fcntl
from urllib.request import Request, urlopen
import secrets
import tempfile
import hmac

BASE=Path("/usr/local/libexec/kmj-mail-engine")
PROFILE=BASE/"elite-private-production-candidate.py"
PROFILE_SHA="28980016c708769c0874cc05ebbd0cc6360c8a493567632ba834af2d4a07ee39"
REVIEWED_PROFILE_HEAD="b57bcba74a111209a31f680d27bc88d859d5370a"
REPO="kmjtechno/kmj-mail-engine"
REVIEWER_HELPER_SHA="956448ceb58320794384772d1e0fb284691ca3246d2d88e7444a4551bc5ca895"
REVIEWER_HELPER_HEAD="c54b48709b7e43636a9365a312a8d9c489d6a266"
NAME="elite-private-production-resume-audit.py"
LIMIT=262144
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def strict(raw):
    def unique(items):
        d={}
        for k,v in items:
            need(k not in d,"DUPLICATE_KEY");d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(Refused("NONFINITE_NUMBER")))
def trusted_root(path,size=LIMIT,mode=None):
    path=Path(path)
    for part in reversed(path.parents):
        s=part.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "UNTRUSTED_PATH_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and
             not s.st_mode&0o7022 and 0<s.st_size<=size and
             (mode is None or stat.S_IMODE(s.st_mode)==mode),"UNTRUSTED_ROOT_FILE")
        data=f.read(size+1);need(len(data)==s.st_size,"READ_LENGTH")
        return data
def trusted_service(path,acct,size=8192):
    path=Path(path)
    parent=path.parent.lstat()
    need(stat.S_ISDIR(parent.st_mode) and parent.st_uid==acct.pw_uid and
         parent.st_gid==acct.pw_gid and stat.S_IMODE(parent.st_mode)==0o700,
         "DATA_DIRECTORY_IDENTITY")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==acct.pw_uid and
             s.st_gid==acct.pw_gid and s.st_nlink==1 and
             stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=size,
             "PERSISTED_CONFIG_IDENTITY")
        raw=f.read(size+1)
        need(len(raw)==s.st_size,"PERSISTED_CONFIG_BOUND")
        return raw
def loaded_module(path,raw):
    m=types.ModuleType("kmj_mail_resume_pinned_"+path.stem)
    m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m
def load_profile():
    raw=trusted_root(PROFILE,LIMIT,0o444)
    need(sha(raw)==PROFILE_SHA,"INSTALLED_PROFILE_NOT_REVIEWED")
    return loaded_module(PROFILE,raw),raw
def read_policy(p,raw_profile):
    acct=pwd.getpwnam(p.USER)
    raw=trusted_root(p.RUNTIME.parent/"recovery-policy.json",16384,0o440)
    s=(p.RUNTIME.parent/"recovery-policy.json").lstat()
    need(s.st_gid==acct.pw_gid,"POLICY_GROUP")
    obj=strict(raw)
    fields={"scope","source_sha","binary_sha256","config_sha256",
            "profile_sha256","issued_at","expires_at"}
    need(type(obj) is dict and set(obj)==fields and
         obj["scope"]=="REVIEWED_PRIVATE_REAL_DOMAIN_CANDIDATE_RECOVERY" and
         obj["source_sha"]==p.SOURCE and obj["binary_sha256"]==p.BINARY_SHA and
         obj["profile_sha256"]==sha(raw_profile) and
         type(obj["issued_at"]) is int and type(obj["expires_at"]) is int and
         0<obj["issued_at"]<obj["expires_at"]<=obj["issued_at"]+3600,
         "RECOVERY_POLICY_IDENTITY")
    return obj
def prove_original_review(p,raw_profile):
    proof=p.verify_review(33,REVIEWED_PROFILE_HEAD,raw_profile)
    record=strict(trusted_root(p.ETC/"review.json",16384,0o600))
    need(record==proof and record.get("reviewer")=="nskmedia" and
         record.get("pr")==33 and record.get("head")==REVIEWED_PROFILE_HEAD,
         "ORIGINAL_REVIEW_RECORD_DRIFT")
    return record
def read_accounts(p):
    obj=strict(trusted_root(p.ETC/"accounts.json",16384,0o600))
    need(type(obj) is dict and set(obj)=={"domain","accounts"} and obj["domain"]==p.DOMAIN
         and type(obj["accounts"]) is dict,"CANDIDATE_ACCOUNTS_SCHEMA")
    p.account_props("placeholder",obj["accounts"])
    return obj["accounts"]
def verify_file(path,uid,gid,mode,kind="file"):
    s=path.lstat()
    need(s.st_uid==uid and s.st_gid==gid and stat.S_IMODE(s.st_mode)==mode and
         (stat.S_ISREG(s.st_mode) and s.st_nlink==1 if kind=="file" else stat.S_ISDIR(s.st_mode)),
         "CANDIDATE_PATH_IDENTITY")
def original_staging_evidence(p,install):
    """Historical identity evidence ONLY, never a current admission."""
    adm=install.load_admission()
    c=install.CANDIDATE
    with adm.trusted_file(adm.KEY,4096) as key, \
         adm.trusted_file(c/"manifest.json",8192) as raw, \
         adm.trusted_file(c/"manifest.sig",64) as sig, \
         adm.trusted_file(c/"kmj-mail-engine",adm.MAX_BINARY) as binary:
        data=raw.read(8193)
        need(sha(data)==install.MANIFEST,"ORIGINAL_STAGING_MANIFEST_PIN")
        raw.seek(0)
        adm.verify_signature(key,raw,sig)
        observed,size=adm.hash_stream(binary,adm.MAX_BINARY)
        need(observed==p.BINARY_SHA and size==p.BINARY_BYTES,
             "ORIGINAL_STAGING_ARTIFACT_DRIFT")
    obj=strict(data)
    need(type(obj) is dict and set(obj)==adm.FIELDS and
         type(obj["schema"]) is int and obj["schema"]==1 and
         obj["scope"]=="ELITE_STAGING_ONLY" and obj["host"]=="KMJ-elite" and
         obj["source_sha"]==p.SOURCE==install.SOURCE and
         obj["cargo_lock_sha256"]==install.LOCK and
         obj["binary_sha256"]==p.BINARY_SHA and
         type(obj["binary_bytes"]) is int and obj["binary_bytes"]==p.BINARY_BYTES and
         type(obj["ci_run_id"]) is int and obj["ci_run_id"]==install.CI and
         type(obj["issued_at"]) is int and type(obj["expires_at"]) is int and
         0<obj["issued_at"]<obj["expires_at"]<=obj["issued_at"]+86400,
         "ORIGINAL_STAGING_RELEASE_IDENTITY")
    return adm,obj

def renewal_path(p):
    return p.ETC/"staging-admission-renewal.json"

def renewal_bytes(obj):
    return (json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode("utf-8")

def validate_renewal(adm,source,original,renewed,now):
    # Only the NEW signature's manifest is admitted against actual wall time.
    # The historical original's fixed SHA and signature are not a current grant.
    raw=renewal_bytes(renewed)
    doc=adm.manifest(raw,source,now)
    need({k:v for k,v in doc.items() if k not in ("issued_at","expires_at")}==
         {k:v for k,v in original.items() if k not in ("issued_at","expires_at")} and
         original["expires_at"]<=doc["issued_at"] and
         original["issued_at"]<doc["issued_at"]<doc["expires_at"],
         "RENEWAL_SCOPE_OR_TIME_DRIFT")
    return raw

def verify_renewal_signature(adm,raw,sig):
    need(type(sig) is bytes and len(sig)==64,"RENEWAL_SIGNATURE_SIZE")
    with adm.trusted_file(adm.KEY,4096) as key, tempfile.TemporaryFile() as mf, \
         tempfile.TemporaryFile() as sf:
        mf.write(raw);mf.flush();mf.seek(0)
        sf.write(sig);sf.flush();sf.seek(0)
        adm.verify_signature(key,mf,sf)

def read_staging_admission(p,install):
    adm=install.load_admission()
    path=renewal_path(p)
    if not os.path.lexists(path):
        return adm.admit(p.SOURCE)
    adm,original=original_staging_evidence(p,install)
    record=strict(trusted_root(path,16384,0o400))
    need(type(record) is dict and set(record)=={"original_manifest_sha256","manifest","signature_hex"} and
         record["original_manifest_sha256"]==install.MANIFEST and
         type(record["manifest"]) is dict and type(record["signature_hex"]) is str and
         re.fullmatch("[0-9a-f]{128}",record["signature_hex"]) is not None,
         "RENEWAL_RECEIPT_SCHEMA")
    raw=validate_renewal(adm,p.SOURCE,original,record["manifest"],int(time.time()))
    verify_renewal_signature(adm,raw,bytes.fromhex(record["signature_hex"]))
    return {"scope":"ELITE_STAGING_ARTIFACT_ADMISSION_ONLY","source_sha":p.SOURCE,
            "binary_sha256":p.BINARY_SHA,"ci_run_id_attested_by_owner":install.CI,
            "owner_signature_verified":True,"binary_verified":True,
            "ci_independently_verified":False,"installed":False,
            "production_ready":False,"renewed_staging_admission":True}

def renew_staging_admission(p,install,original_profile):
    """One explicit, review-gated owner renewal, no private key export."""
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "OWNER_ELITE_ROOT_ONLY")
    prove_original_review(p,original_profile)
    verify_file(p.ETC,0,0,0o700,"dir")
    path=renewal_path(p)
    need(not os.path.lexists(path),"RENEWAL_ALREADY_EXISTS_NO_OVERWRITE")
    adm,original=original_staging_evidence(p,install)
    now=int(time.time())
    need(original["expires_at"]<=now,"STAGING_ADMISSION_NOT_EXPIRED")
    renewed=dict(original,issued_at=now,expires_at=now+86400)
    raw=validate_renewal(adm,p.SOURCE,original,renewed,now)
    key_path=adm.KEY.with_name("owner-ed25519.key")
    with adm.trusted_file(adm.KEY,4096) as pub, \
         adm.trusted_file(key_path,8192) as key, tempfile.TemporaryFile() as mf:
        ks=os.fstat(key.fileno())
        need(stat.S_IMODE(ks.st_mode) in (0o400,0o600),"RENEWAL_OWNER_KEY_MODE")
        pd=adm.openssl(["pkey","-pubin","-in",adm.procfd(pub),"-outform","DER"],[pub.fileno()])
        kd=adm.openssl(["pkey","-in",adm.procfd(key),"-pubout","-outform","DER"],[key.fileno()])
        need(pd.returncode==kd.returncode==0 and len(pd.stdout)==44 and
             pd.stdout.startswith(bytes.fromhex("302a300506032b6570032100")) and
             hmac.compare_digest(pd.stdout,kd.stdout),"RENEWAL_EXISTING_OWNER_KEY_MISMATCH")
        key.seek(0)
        mf.write(raw);mf.flush();mf.seek(0)
        signed=adm.openssl(["pkeyutl","-sign","-rawin","-inkey",adm.procfd(key),
                            "-in",adm.procfd(mf)],[key.fileno(),mf.fileno()])
        need(signed.returncode==0 and len(signed.stdout)==64,"RENEWAL_OWNER_SIGN_FAILED")
        signature=signed.stdout
    verify_renewal_signature(adm,raw,signature)
    record={"original_manifest_sha256":install.MANIFEST,"manifest":renewed,
            "signature_hex":signature.hex()}
    # Existing immutable manifest, signature, binary and trust key stay untouched.
    p.write(path,renewal_bytes(record),mode=0o400)
    readback=read_staging_admission(p,install)
    need(readback.get("renewed_staging_admission") is True and
         readback.get("owner_signature_verified") is True,"RENEWAL_READBACK_FAILED")
    print("KMJ_CANDIDATE_STAGING_ADMISSION=OWNER_SIGNED_RENEWAL_VERIFIED",flush=True)

def inventory(p,raw_profile,boot,install):
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "OWNER_ELITE_ROOT_ONLY")
    # Require the same original artifacts admitted by the merged PR33; no
    # candidate-state deletion, new service or cluster creation is allowed.
    proof=prove_original_review(p,raw_profile)
    acct=pwd.getpwnam(p.USER)
    need(acct.pw_uid>0 and acct.pw_gid>0,"CANDIDATE_NONROOT_USER")
    verify_file(p.ETC,0,0,0o700,"dir")
    verify_file(p.DATA,0,0,0o751,"dir")
    verify_file(p.DATA/"data",acct.pw_uid,acct.pw_gid,0o700,"dir")
    verify_file(p.DATA/"logs",acct.pw_uid,acct.pw_gid,0o700,"dir")
    verify_file(p.RUNTIME.parents[2],0,0,0o751,"dir")
    verify_file(p.RUNTIME.parents[1],0,0,0o751,"dir")
    verify_file(p.RUNTIME.parent,0,acct.pw_gid,0o750,"dir")
    verify_file(p.SELF,0,0,0o444)
    verify_file(p.UNIT_PATH,0,0,0o644)
    need(trusted_root(p.SELF,LIMIT,0o444)==raw_profile,"INSTALLED_SCRIPT_DRIFT")
    cfg=strict(trusted_root(p.ETC/"config.json",8192,0o600))
    need(type(cfg) is dict and type(cfg.get("authSecret")) is dict and
         type(cfg["authSecret"].get("secret")) is str and
         cfg==p.config(cfg["authSecret"]["secret"]),"CANDIDATE_CREDENTIAL_CONFIG_DRIFT")
    admin=trusted_root(p.ETC/"recovery-admin",256,0o600)
    need(re.fullmatch(rb"[A-Za-z0-9_-]{64}\n",admin) is not None,"CANDIDATE_ADMIN_IDENTITY")
    accounts=read_accounts(p)
    rec=read_policy(p,raw_profile)
    need(rec["config_sha256"]==sha(trusted_root(p.ETC/"config.json",8192,0o600)),
         "POLICY_CONFIG_DRIFT")
    native=strict(trusted_service(p.DATA/"data"/"recovery-config.json",acct))
    need(native==dict(cfg,connectTimeout=15000,responseTimeout=120000,
                      poolRecyclingMethod="fast",options=None),
         "CANDIDATE_PERSISTED_CONFIG_DRIFT")
    for name in ("ca.pem","server.pem","server.key"):
        verify_file(p.ETC/"tls"/name,0,0,0o600)
    verify_file(p.ETC/"tls",0,0,0o700,"dir")
    cert=subprocess.run(["/usr/bin/openssl","verify","-CAfile",str(p.CA),
        "-purpose","sslserver","-verify_ip","127.0.0.1",
        str(p.ETC/"tls"/"server.pem")],stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,timeout=15)
    need(cert.returncode==0,"PRIVATE_CERTIFICATE_INVALID")
    with install.trusted_open(p.STAGING,p.BINARY_BYTES,0o550) as f:
        need(os.fstat(f.fileno()).st_size==p.BINARY_BYTES and
             hashlib.file_digest(f,"sha256").hexdigest()==p.BINARY_SHA,
             "ORIGINAL_STAGING_RUNTIME_DRIFT")
    with os.fdopen(os.open(p.RUNTIME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_gid==acct.pw_gid
             and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o550 and
             st.st_size==p.BINARY_BYTES and hashlib.file_digest(f,"sha256").hexdigest()==p.BINARY_SHA,
             "CANDIDATE_BINARY_DRIFT")
    signed=read_staging_admission(p,install)
    need(signed.get("owner_signature_verified") is True and
         signed.get("binary_verified") is True and signed.get("source_sha")==p.SOURCE,
         "SIGNED_ADMISSION_NOT_VERIFIED")
    # The separately owned PG cluster is already online. Check its fixed HBA
    # and role against original reviewed security policy. No SQL mutations.
    need(p.pgsql("SHOW port;")==str(p.PGPORT) and
         p.pgsql("SHOW data_directory;")==str(p.PGDATA) and
         p.pgsql("SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL;")=="0",
         "CANDIDATE_CLUSTER_PORT_HBA")
    hbafd=os.open(p.PGCONF/"pg_hba.conf",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(hbafd,"rb") as f:
        hs=os.fstat(f.fileno())
        need(stat.S_ISREG(hs.st_mode) and hs.st_nlink==1 and
             not hs.st_mode&0o022 and hs.st_size<=8192 and
             f.read(8193)==p.hba_text().encode(),"CANDIDATE_HBA_DRIFT")
    need(p.pgsql("SELECT count(*) FROM pg_tables WHERE schemaname='public';",p.DB)=="29",
         "CANDIDATE_SCHEMA_NOT_29")
    p.verify_pg_isolation(cfg["authSecret"]["secret"])
    # Explicitly preserve all production and staging services. Only the
    # separate recovery unit is eligible for a future bounded probe.
    boot.existing_mail()
    status=boot.show(boot.STEADY)
    need(status.get("ActiveState")=="active" and int(status["MainPID"])>1 and
         os.readlink("/proc/"+status["MainPID"]+"/exe")==str(p.STAGING),
         "STAGING_RUNTIME_NOT_LIVE")
    service=p.unit_identity(boot)
    need(service.get("ActiveState")=="inactive" and service.get("MainPID") in ("0",0),
         "RECOVERY_ALREADY_RUNNING")
    need(not any(os.path.lexists(path) for path in
         (p.STEADY_PATH,p.ETC/"bootstrap-evidence.json",
          p.ETC/"qualification-evidence.json",p.RUNTIME.parent/"steady-policy.json")),
         "EXPECTED_PARTIAL_STATE_CHANGED")
    boot.ports_free({p.RECOVERY_PORT,*p.PORTS.values()})
    print("KMJ_CANDIDATE_RESUME_ORIGINAL_PR=33_APPROVED_GREEN",flush=True)
    print("KMJ_CANDIDATE_RESUME_EXISTING_DATABASE=29_TABLES_HBA_SCRAM_VERIFIED",flush=True)
    print("KMJ_CANDIDATE_RESUME_CONFIG_TLS_SIGNED_RUNTIME=VERIFIED",flush=True)
    print("KMJ_CANDIDATE_RESUME_RECOVERY_UNIT=INACTIVE_STATIC_VERIFIED",flush=True)
    print("KMJ_CANDIDATE_RESUME_STAGING_POSTFIX_OPENDKIM=PROTECTED",flush=True)
    remaining=rec["expires_at"]-int(time.time())
    print("KMJ_CANDIDATE_RESUME_POLICY="+("VALID" if remaining>=180 else "EXPIRED_OR_NEAR_EXPIRY"),
          flush=True)
    return {"profile":p,"boot":boot,"config":cfg,"accounts":accounts,
            "review":proof,"policy":rec,"policy_remaining":remaining}
def classify_registry(p,observed):
    """Pure strict categorical decision; only complete clean baseline is eligible."""
    expected={"Domain","Account","Certificate","NetworkListener","MtaStageRcpt","SystemSettings"}
    need(type(observed) is dict and set(observed)==expected,"REGISTRY_SCAN_SCOPE")
    for key in expected:
        rows=observed[key]
        need(type(rows) is list and len(rows)<=64 and
             all(type(r) is dict and type(r.get("id")) is str for r in rows),
             "REGISTRY_ROW_BOUND")
        need(len({r["id"] for r in rows})==len(rows),"REGISTRY_DUPLICATE_ID")
    domain=observed["Domain"];accounts=observed["Account"]
    need(len(domain)==1 and domain[0].get("name")==p.DOMAIN,
         "UNEXPECTED_EXISTING_DOMAIN")
    names={x.get("name") for x in accounts}
    need(len(names)==len(accounts) and names<={"admin",*p.ACCOUNTS} and "admin" in names,
         "UNEXPECTED_ACCOUNT_OWNER")
    need(len(observed["MtaStageRcpt"])==1 and len(observed["SystemSettings"])==1,
         "REGISTRY_SINGLETON_DRIFT")
    # Readback classification is intentionally conservative. Existing
    # production-owned mail and nonempty registry contents are never changed.
    clean=(len(accounts)==1 and not observed["Certificate"] and
           not observed["NetworkListener"])
    partial=not clean
    return {"domain":"REAL_DOMAIN_ONLY",
            "native_admin_present":True,
            "account_count":len(accounts),
            "certificate_count":len(observed["Certificate"]),
            "listener_count":len(observed["NetworkListener"]),
            "mta_singleton_count":1,
            "system_singleton_count":1,
            "class":"INITIAL_BOOTSTRAP_ONLY" if clean else "EXISTING_REGISTRY_MUTATIONS_BLOCKED"}
def get_registry(p,boot,admin):
    pid=p.start_recovery(boot)
    try:
        call=lambda kind,props:p.registry(boot,pid,admin,kind,"get",{"properties":props})
        objects={
            "Domain":["id","name"],
            "Account":["id","name"],
            "Certificate":["id"],
            "NetworkListener":["id","name"],
            "MtaStageRcpt":["id"],
            "SystemSettings":["id"],
        }
        result={}
        for kind,props in objects.items():
            raw=call(kind,props)
            rows=raw.get("list")
            need(type(rows) is list and len(rows)<=64,"REGISTRY_LIST_BOUND")
            result[kind]=rows
        return classify_registry(p,result)
    finally:
        # Recovery must never be left running even when API GET failed.
        try:
            p.stop_recovery(boot)
        except BaseException:
            print("KMJ_CANDIDATE_RECOVERY_STOP=MANUAL_OPERATOR_REVIEW_REQUIRED",flush=True)
            raise
def admit_probe(review_number,head,raw):
    need(type(review_number) is int and review_number>=34 and
         type(head) is str and re.fullmatch("[a-f0-9]{40}",head),
         "FRESH_REVIEW_REQUIRED")
    url="https://raw.githubusercontent.com/"+REPO+"/"+REVIEWER_HELPER_HEAD+"/kmj/elite-private-bootstrap-resume.py"
    def fetch(url,maximum=LIMIT):
        with urlopen(Request(url,headers={"User-Agent":"KMJ-Production-Resume-Audit"}),timeout=20) as req:
            data=req.read(maximum+1)
        need(0<len(data)<=maximum,"REVIEW_FETCH_BOUND")
        return data
    trusted=fetch(url)
    need(sha(trusted)==REVIEWER_HELPER_SHA,"REVIEWER_HELPER_PIN")
    helper=loaded_module(Path("elite-private-bootstrap-resume.py"),trusted)
    review=helper.verify_merged_approval(review_number,head)
    exact=fetch("https://raw.githubusercontent.com/"+REPO+"/"+head+"/kmj/"+NAME)
    need(sha(exact)==sha(raw),"PROBE_SOURCE_NOT_EXACT_APPROVED_HEAD")
    need(review["head"]==head and review["reviewer"]=="nskmedia","PROBE_INDEPENDENT_REVIEW")
    return review
def resume_clean_candidate(p,boot,state,original_profile_bytes):
    """Finish only a precisely proven pristine native-registry checkpoint.

    The original reviewed one-shot bootstrap already installed dedicated PG,
    TLS, config and its immutable runtime. It reached 29 native tables before
    failing. This function NEVER recreates/replaces them. An unexpected
    Account, Certificate, Listener, native singleton or any prior evidence
    is an immediate non-destructive refusal, not a blind replay.
    """
    need(state["policy_remaining"]>=600,"RESUME_POLICY_NEEDS_RENEWAL")
    need(state["policy"]["profile_sha256"]==sha(original_profile_bytes),
         "RESUME_REVIEWED_PROFILE_PIN")
    need(not any(os.path.lexists(x) for x in (
        p.ETC/"bootstrap-evidence.json",p.ETC/"qualification-evidence.json",
        p.STEADY_PATH,p.RUNTIME.parent/"steady-policy.json")),
        "RESUME_ALREADY_ATTEMPTED_OR_CONCURRENT_CHANGE")
    # Exactly re-read the saved root account secrets and original datastore
    # byte representation under the exclusive recovery lock.
    accounts=read_accounts(p)
    config_bytes=trusted_root(p.ETC/"config.json",8192,0o600)
    need(config_bytes==p.canonical(state["config"]),"RESUME_CONFIG_NOT_CANONICAL")
    need(sha(config_bytes)==state["policy"]["config_sha256"],
         "RESUME_CONFIG_PIN_CHANGED")
    ca=trusted_root(p.CA,16384,0o600)
    cert=trusted_root(p.ETC/"tls"/"server.pem",16384,0o600).decode("ascii")
    key=trusted_root(p.ETC/"tls"/"server.key",16384,0o600).decode("ascii")
    need(len(ca)>500 and len(cert)>500 and len(key)>500,
         "RESUME_TLS_MATERIAL_MISSING")
    boot.existing_mail()
    boot.ports_free({p.RECOVERY_PORT,*p.PORTS.values()})
    pid=p.start_recovery(boot)
    stopped=False
    ids=None
    try:
        token=owner_token(p)
        call=lambda kind,op,args:p.registry(boot,pid,token,kind,op,args)
        objects={
            "Domain":["id","name"],
            "Account":["id","name"],
            "Certificate":["id"],
            "NetworkListener":["id","name"],
            "MtaStageRcpt":["id"],
            "SystemSettings":["id"],
        }
        observed={}
        for kind,props in objects.items():
            answer=call(kind,"get",{"properties":props})
            records=answer.get("list")
            need(type(records) is list and len(records)<=64,"RESUME_REGISTRY_LIST_BOUND")
            observed[kind]=records
        check=classify_registry(p,observed)
        need(check["class"]=="INITIAL_BOOTSTRAP_ONLY",
             "PARTIAL_REGISTRY_REQUIRES_IDEMPOTENT_REVIEW_NO_REPLAY")
        boot_id=p.oid(p.rows(call("SystemSettings","get",{"properties":["id"]}),1)[0]["id"])
        need(boot_id==p.oid(observed["SystemSettings"][0]["id"]),
             "RESUME_SYSTEM_SINGLETON_DRIFT")
        need(state["policy"]["expires_at"]-int(time.time())>=300,
             "RESUME_RECOVERY_POLICY_EXPIRING")
        # Existing pristine checkpoint ONLY. The original reviewed
        # candidate's exact registry function completes and independently
        # re-reads real-domain recipient, relay, cert, accounts and listeners.
        ids=p.provision(call,boot_id,accounts,cert,key)
        p.stop_recovery(boot)
        stopped=True
    finally:
        if not stopped:
            try:p.stop_recovery(boot)
            except BaseException:
                print("KMJ_RESUME_RECOVERY_STOP=MANUAL_REVIEW_REQUIRED",flush=True)
                raise
    need(type(ids) is dict and
         set(ids)=={"domain_id","account_ids","listener_ids","certificate_id"},
         "RESUME_REGISTRY_EVIDENCE_NOT_COMPLETE")
    boot.existing_mail()
    need(boot.show(boot.STEADY).get("ActiveState")=="active",
         "RESUME_ORIGINAL_STAGING_CHANGED")
    # Recheck original root config and all protected SHA pins before
    # persisting evidence. The original candidate only accepts a new,
    # absent receipt (O_EXCL), and never overwrites previous evidence.
    need(trusted_root(p.ETC/"config.json",8192,0o600)==config_bytes and
         trusted_root(p.ETC/"accounts.json",16384,0o600)==
         p.canonical({"domain":p.DOMAIN,"accounts":accounts}),
         "RESUME_ORIGINAL_SECRETS_CHANGED")
    review=state["review"]
    witness=p.canonical({
        "scope":"ACTUAL_PRIVATE_REAL_DOMAIN_REGISTRY",
        "source_sha":p.SOURCE,"review":review,
        "config_sha256":sha(config_bytes),
        "accounts_sha256":sha(trusted_root(p.ETC/"accounts.json",16384,0o600)),
        "ca_sha256":sha(ca),
        **ids,"registry_readback_verified":True,
        "recovery_stopped":True,"issued_at":int(time.time()),
    })
    p.write(p.ETC/"bootstrap-evidence.json",witness)
    need(trusted_root(p.ETC/"bootstrap-evidence.json",32768,0o600)==witness,
         "RESUME_BOOTSTRAP_EVIDENCE_READBACK")
    # The recovery credential is deleted ONLY after the unit is proven
    # stopped and registry receipt safely persisted. Leave all mail data.
    need(p.unit_identity(boot).get("ActiveState")=="inactive",
         "RESUME_RECOVERY_STOP_NOT_PROVEN")
    p.ETC.joinpath("recovery-admin").unlink()
    p.fsync_dir(p.ETC)
    print("KMJ_CANDIDATE_RESUME_REGISTRY=REAL_DOMAIN_ACCOUNTS_VERIFIED",flush=True)
    # The original independently reviewed PR33 activation runs only
    # loopback SMTP/IMAP/JMAP, no port 25, no public MX/routing or autostart.
    p.activate_private_candidate(boot,original_profile_bytes,config_bytes,accounts,review)
    print("KMJ_CANDIDATE_RESUME=PRIVATE_LIVE_NO_PUBLIC_CUTOVER",flush=True)

def renew_policy(p,existing,original_raw):
    """Reissue just the exact same 1-hour root policy under a new reviewed PR.

    The original policy must validate, original source hashes stay immutable,
    service must remain inactive and a single preserved root-only backup must
    be written. This renews no permissions, binary, source, account or service.
    """
    now=int(time.time())
    need(type(existing) is dict and existing["expires_at"]-now<1200,
         "POLICY_RENEWAL_NOT_NEEDED")
    policy_path=p.RUNTIME.parent/"recovery-policy.json"
    raw=trusted_root(policy_path,16384,0o440)
    need(strict(raw)==existing and existing["profile_sha256"]==sha(original_raw),
         "POLICY_REREAD_DRIFT")
    acct=pwd.getpwnam(p.USER)
    current=policy_path.lstat()
    need(current.st_uid==0 and current.st_gid==acct.pw_gid and current.st_nlink==1,
         "POLICY_FILE_IDENTITY")
    backup=p.ETC/"recovery-policy-original-backup.json"
    # An existing backup means a renewal has already happened. Fail rather
    # than overwriting it or interpreting an unknown concurrent rollout.
    fd=os.open(backup,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fchmod(f.fileno(),0o600);os.fsync(f.fileno())
    p.fsync_dir(p.ETC)
    need(trusted_root(backup,16384,0o600)==raw,"POLICY_BACKUP_NOT_VERIFIED")
    updated=dict(existing,issued_at=now,expires_at=now+3600)
    tmp=policy_path.with_name(".recovery-policy-reviewed-"+secrets.token_hex(8)+".json")
    new_raw=p.canonical(updated)
    fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(new_raw);f.flush()
            os.fchown(f.fileno(),0,acct.pw_gid)
            os.fchmod(f.fileno(),0o440)
            os.fsync(f.fileno())
        need(trusted_root(tmp,16384,0o440)==new_raw,"POLICY_RENEWED_FILE_DRIFT")
        latest=policy_path.lstat()
        need((latest.st_dev,latest.st_ino,latest.st_size)==
             (current.st_dev,current.st_ino,current.st_size) and
             trusted_root(policy_path,16384,0o440)==raw,"POLICY_CONCURRENT_CHANGE")
        os.replace(tmp,policy_path)
        p.fsync_dir(policy_path.parent)
        need(trusted_root(policy_path,16384,0o440)==new_raw,
             "POLICY_RENEWED_READBACK")
    finally:
        if os.path.lexists(tmp):tmp.unlink()
    print("KMJ_CANDIDATE_RECOVERY_POLICY=RENEWED_EXACT_ORIGINAL_SCOPE_ONE_HOUR",flush=True)

def main():
    need(len(sys.argv)>=2 and sys.argv[1] in ("--inspect","--probe","--renew","--resume","--renew-admission"),
         "FIXED_OPERATION_ONLY")
    if sys.argv[1]=="--inspect":need(len(sys.argv)==2,"INSPECT_NO_ARGUMENTS")
    else:need(len(sys.argv)==4,"PROBE_EXACT_REVIEW_ARGUMENTS")
    need(os.getuid()==0 and os.geteuid()==0,"ELITE_ROOT_ONLY")
    p,old=load_profile()
    boot=p.old("elite-private-bootstrap-supervisor.py")
    install=p.old("elite-private-runtime-install.py")
    here=Path(__file__).resolve()
    # Signed exact file may be a root-owned disposable /run download. Direct
    # symlinks and group/other write permission are forbidden.
    need(here.parent==Path("/run") and
         re.fullmatch("kmj-mail-resume-[A-Za-z0-9]+[.]py",here.name),"PINNED_RUN_FILE_ONLY")
    own=trusted_root(here,LIMIT,0o600)
    if sys.argv[1] in ("--probe","--renew","--resume","--renew-admission"):
        admit_probe(int(sys.argv[2]),sys.argv[3],own)
    state=None if sys.argv[1]=="--renew-admission" else inventory(p,old,boot,install)
    if sys.argv[1]=="--inspect":
        print("KMJ_CANDIDATE_RESUME_READ_ONLY=PASS",flush=True);return
    if sys.argv[1] in ("--probe","--resume"):
        need(state["policy_remaining"]>=180,"RECOVERY_POLICY_EXPIRED_NO_BYPASS")
    # Distinct exclusive lock held for a bounded registry GET or exact-policy renewal.
    # No on-disk mutex creation, no persistent worker, no automatic retry.
    lockpath=Path("/run/lock/kmj-mail-production-candidate-resume.lock")
    fd=os.open(lockpath,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and
             stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1,"RESUME_LOCK_IDENTITY")
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Refused("PARALLEL_RESUME_IN_PROGRESS") from None
        if sys.argv[1]=="--renew-admission":
            renew_staging_admission(p,install,old)
            return
        if sys.argv[1]=="--renew":
            renew_policy(p,state["policy"],own_profile_bytes())
            return
        if sys.argv[1]=="--resume":
            # Inventory is repeated under the exclusive lock to detect
            # intervening changes before the first side effect.
            second=inventory(p,old,boot,install)
            need(second["review"]==state["review"],"RESUME_REVIEW_DRIFT")
            resume_clean_candidate(p,boot,second,own_profile_bytes())
            return
        # This is deliberately GET-only. No auto-provision after reading an
        # unknown partial registry; a separate reviewed idempotent continuation
        # is required once the actual state is known.
        info=get_registry(p,boot,owner_token(state["profile"]))
        for k in ("class","domain","account_count","certificate_count",
                  "listener_count","mta_singleton_count","system_singleton_count"):
            print("KMJ_CANDIDATE_REGISTRY_"+k.upper()+"="+str(info[k]),flush=True)
        print("KMJ_CANDIDATE_RESUME_PROBE=READ_ONLY_REGISTRY_INVENTORY_COMPLETE",flush=True)
    finally:os.close(fd)
def own_profile_bytes():
    return trusted_root(PROFILE,LIMIT,0o444)
def owner_token(p):
    raw=trusted_root(p.ETC/"recovery-admin",256,0o600)
    need(re.fullmatch(rb"[A-Za-z0-9_-]{64}\n",raw) is not None,
         "RECOVERY_SECRET_SHAPE")
    return raw.decode("ascii").rstrip("\n")
if __name__=="__main__":
    try:main()
    except BaseException as exc:
        reason=str(exc) if type(exc).__name__=="Refused" else type(exc).__name__
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason=type(exc).__name__
        print("KMJ_CANDIDATE_RESUME=BLOCKED_"+reason,flush=True)
        sys.exit(2)
