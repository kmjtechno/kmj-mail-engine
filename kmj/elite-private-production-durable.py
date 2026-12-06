"""Admission core and owner-operated read-only original-evidence preflight.

Read-only owner preflight and a fixed systemd-only privileged pre-start guard.
The guard authorizes one private start by replacing only the one-hour policy
after verifying all original evidence, exact reviewed files and signed grant.
No host installation, enabling, service restart, owner-private-key access,
network routing or public cutover is performed by this source.
"""
import hashlib
import io
import secrets
import shutil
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

SCOPE="ELITE_PRIVATE_REAL_DOMAIN_DURABLE_START_ONLY"
PRIVATE_POLICY_SCOPE="REVIEWED_PRIVATE_REAL_DOMAIN_CANDIDATE_ONLY"
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BINARY="dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33"
MAX_WINDOW=90*86400
START_WINDOW=3600
HASH_PINS=frozenset((
    "profile_sha256","config_sha256","accounts_sha256",
    "bootstrap_evidence_sha256","qualification_evidence_sha256",
    "original_policy_sha256","base_unit_sha256","startup_dropin_sha256",
    "guard_sha256","restore_witness_sha256","owner_public_key_sha256",
))
FIXED={
    "schema":1,"scope":SCOPE,"host":"KMJ-elite","source_sha":SOURCE,
    "binary_sha256":BINARY,"database":"kmj_mail_engine_production",
    "pgport":55433,"loopback_ports":[3527,3993,38443],
}

class Refused(ValueError):pass

def need(ok,code):
    if not ok:raise Refused(code)

def strict(raw,maximum=8192):
    need(type(raw) is bytes and 0<len(raw)<=maximum,"DURABLE_GRANT_SIZE")
    def unique(pairs):
        result={}
        for key,value in pairs:
            need(key not in result,"DURABLE_GRANT_DUPLICATE")
            result[key]=value
        return result
    try:
        return json.loads(raw,object_pairs_hook=unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(Refused("DURABLE_GRANT_NONFINITE")))
    except (UnicodeError,json.JSONDecodeError,RecursionError):
        raise Refused("DURABLE_GRANT_JSON") from None

def same(value,other):
    if type(value) is not type(other):return False
    if type(value) is list:
        return len(value)==len(other) and all(same(a,b) for a,b in zip(value,other))
    return value==other

def original_evidence_pins(profile,config,accounts,bootstrap,qualification,
                           original_policy,now):
    """Validate the actual PR33/40 private qualification evidence chain.

    original_policy must be the preserved original bytes, not the mutable
    steady-policy.json regenerated on each authorized start. Historical
    timestamps demonstrate what was qualified; they grant no current start.
    The caller must read fixed trusted files and independently verify the
    installed profile, original owner trust and restore witness.
    """
    need(type(now) is int and now>0,"DURABLE_EVIDENCE_CLOCK")
    inputs=(("profile_sha256",profile,262144),("config_sha256",config,8192),
            ("accounts_sha256",accounts,16384),("bootstrap_evidence_sha256",bootstrap,32768),
            ("qualification_evidence_sha256",qualification,32768),
            ("original_policy_sha256",original_policy,16384))
    for name,raw,limit in inputs:
        need(type(raw) is bytes and 0<len(raw)<=limit,"DURABLE_EVIDENCE_BOUND")
    pins={name:hashlib.sha256(raw).hexdigest() for name,raw,_ in inputs}
    b=strict(bootstrap,32768)
    q=strict(qualification,32768)
    p=strict(original_policy,16384)
    need(type(b) is dict and type(q) is dict and type(p) is dict,
         "DURABLE_ORIGINAL_EVIDENCE_SCHEMA")
    need(b.get("scope")=="ACTUAL_PRIVATE_REAL_DOMAIN_REGISTRY" and
         b.get("source_sha")==SOURCE and
         b.get("config_sha256")==pins["config_sha256"] and
         b.get("accounts_sha256")==pins["accounts_sha256"] and
         b.get("registry_readback_verified") is True and
         b.get("recovery_stopped") is True,
         "DURABLE_ORIGINAL_BOOTSTRAP")
    review=b.get("review")
    need(type(review) is dict and review.get("pr")==33 and
         review.get("head")=="b57bcba74a111209a31f680d27bc88d859d5370a" and
         review.get("reviewer")=="nskmedia" and
         type(review.get("review_id")) is int and review["review_id"]>0 and
         q.get("review")==review,"DURABLE_ORIGINAL_REVIEW_BINDING")
    expected={"scope":PRIVATE_POLICY_SCOPE,"source_sha":SOURCE,"binary_sha256":BINARY,
              "profile_sha256":pins["profile_sha256"],"config_sha256":pins["config_sha256"],
              "bootstrap_evidence_sha256":pins["bootstrap_evidence_sha256"]}
    need(set(p)==set(expected)|{"issued_at","expires_at"} and
         all(same(p[k],v) for k,v in expected.items()),
         "DURABLE_ORIGINAL_POLICY")
    need(q.get("scope")=="ACTUAL_PRIVATE_REAL_DOMAIN_CANDIDATE_PROTOCOLS" and
         q.get("source_sha")==SOURCE and
         q.get("bootstrap_evidence_sha256")==pins["bootstrap_evidence_sha256"] and
         q.get("policy_sha256")==pins["original_policy_sha256"] and
         all(q.get(k) is True for k in (
             "actual_smtp_imap_jmap","cross_account_isolation",
             "unauthenticated_and_authenticated_external_relay_denied",
             "real_info_mailbox_empty","private_service_active")) and
         q.get("automatic_start_enabled") is False and q.get("production_cutover") is False,
         "DURABLE_ORIGINAL_QUALIFICATION")
    bi,pi,pe,qi=b.get("issued_at"),p.get("issued_at"),p.get("expires_at"),q.get("issued_at")
    need(all(type(v) is int for v in (bi,pi,pe,qi)) and
         0<bi<=pi<=qi<pe<=pi+START_WINDOW and qi<=now,
         "DURABLE_ORIGINAL_EVIDENCE_TIME")
    return pins

def start_policy(raw,expected,now):
    """Pure shape/identity/time validation; not signature verification.

    Only the trusted signed entry point below may authorize a real startup.
    The original one-hour policy schema and TTL are retained, not bypassed.
    """
    need(type(expected) is dict and set(expected)==set(FIXED)|HASH_PINS,
         "DURABLE_OBSERVED_FIELDS")
    need(all(same(expected[k],v) for k,v in FIXED.items()),
         "DURABLE_FIXED_SCOPE")
    need(all(type(expected[k]) is str and re.fullmatch("[a-f0-9]{64}",expected[k])
             for k in HASH_PINS),"DURABLE_OBSERVED_PINS")
    doc=strict(raw)
    need(type(doc) is dict and set(doc)==set(expected)|{"issued_at","not_after"},
         "DURABLE_GRANT_FIELDS")
    need(all(same(doc[k],v) for k,v in expected.items()),"DURABLE_IDENTITY_DRIFT")
    issued,until=doc["issued_at"],doc["not_after"]
    need(type(now) is int and type(issued) is int and type(until) is int and
         0<=issued<=now and now+START_WINDOW<=until<=issued+MAX_WINDOW,
         "DURABLE_GRANT_WINDOW")
    return {"scope":PRIVATE_POLICY_SCOPE,"source_sha":SOURCE,"binary_sha256":BINARY,
            "profile_sha256":doc["profile_sha256"],"config_sha256":doc["config_sha256"],
            "bootstrap_evidence_sha256":doc["bootstrap_evidence_sha256"],
            "issued_at":now,"expires_at":now+START_WINDOW}

def verify_signed_start_policy(admission,key,raw,signature,expected,now):
    """Verify the exact bytes with the independently pinned Ed25519 verifier.

    The caller must open root-owned trusted files and supply observed pins,
    including the existing owner public key hash. Snapshot bytes into
    anonymous files to avoid validating one grant and verifying another.
    No private signing key is read or needed at startup.
    """
    key_bytes=key.read(4097)
    grant_bytes=raw.read(8193)
    sig_bytes=signature.read(65)
    need(type(key_bytes) is bytes and 0<len(key_bytes)<=4096 and
         type(sig_bytes) is bytes and len(sig_bytes)==64,"DURABLE_SIGNATURE_INPUT")
    policy=start_policy(grant_bytes,expected,now)
    need(hashlib.sha256(key_bytes).hexdigest()==expected["owner_public_key_sha256"],
         "DURABLE_OWNER_KEY_DRIFT")
    with tempfile.TemporaryFile() as pk, tempfile.TemporaryFile() as doc, tempfile.TemporaryFile() as sig:
        for stream,data in ((pk,key_bytes),(doc,grant_bytes),(sig,sig_bytes)):
            stream.write(data);stream.flush();stream.seek(0)
        admission.verify_signature(pk,doc,sig)
    return policy


RESTORE_SCOPE="ACTUAL_ISOLATED_PRIVATE_CANDIDATE_PG_RESTORE"
RESTORE_FIELDS=frozenset(("schema","scope","host","source_sha","database",
    "postgres_major","archive_sha256","qualification_evidence_sha256",
    "source_public_tables","restored_public_tables","archive_checksum_verified",
    "isolated_restore_verified","verified_at_epoch"))

def restore_witness_pin(raw,qualification_pin,now):
    """Validate a future owner-verified durable restore record's exact shape.

    This validates a signed-grant-bound record, NOT a database restore itself.
    The host installer must collect the record from an actual independently
    verified restore and verify the archive identity; it must not fabricate
    one from a successful test run or from the older PR description.
    """
    obj=strict(raw)
    need(type(obj) is dict and set(obj)==RESTORE_FIELDS,
         "DURABLE_RESTORE_WITNESS_FIELDS")
    need(type(obj["schema"]) is int and obj["schema"]==1 and
         obj["scope"]==RESTORE_SCOPE and obj["host"]==FIXED["host"] and
         obj["source_sha"]==SOURCE and obj["database"]==FIXED["database"] and
         type(obj["postgres_major"]) is int and obj["postgres_major"]==16 and
         type(obj["source_public_tables"]) is int and obj["source_public_tables"]==29 and
         type(obj["restored_public_tables"]) is int and obj["restored_public_tables"]==29 and
         obj["archive_checksum_verified"] is True and obj["isolated_restore_verified"] is True,
         "DURABLE_RESTORE_WITNESS_SCOPE")
    need(type(obj["archive_sha256"]) is str and
         re.fullmatch("[a-f0-9]{64}",obj["archive_sha256"]) and
         type(qualification_pin) is str and re.fullmatch("[a-f0-9]{64}",qualification_pin) and
         obj["qualification_evidence_sha256"]==qualification_pin and
         type(now) is int and type(obj["verified_at_epoch"]) is int and
         0<obj["verified_at_epoch"]<=now,
         "DURABLE_RESTORE_WITNESS_IDENTITY")
    return hashlib.sha256(raw).hexdigest()

def observed_start_pins(evidence,key_bytes,base_unit,dropin,guard,restore,now):
    """Derive the complete grant pins from observed bytes, not a caller JSON map.

    The future root guard must independently verify trust/ownership of each
    fixed path, effective systemd identity, archive evidence and PG availability.
    This pure helper is not a host installer and cannot start any service.
    """
    pins=original_evidence_pins(*evidence,now)
    for name,raw,limit in (
        ("owner_public_key_sha256",key_bytes,4096),
        ("base_unit_sha256",base_unit,65536),
        ("startup_dropin_sha256",dropin,65536),
        ("guard_sha256",guard,262144),
    ):
        need(type(raw) is bytes and 0<len(raw)<=limit,"DURABLE_START_PIN_BYTES")
        pins[name]=hashlib.sha256(raw).hexdigest()
    pins["restore_witness_sha256"]=restore_witness_pin(
        restore,pins["qualification_evidence_sha256"],now)
    # A restore proof must have been recorded after the bound qualification.
    need(strict(restore)["verified_at_epoch"]>=strict(evidence[4],32768)["issued_at"],
         "DURABLE_RESTORE_BEFORE_QUALIFICATION")
    return dict(FIXED,**pins)

def authorize_start_transaction(admission,evidence,key_bytes,base_unit,dropin,guard,
                                restore,grant_bytes,signature_bytes,now):
    """Always require a fresh verification of the current signed durable grant.

    A previous one-hour policy is deliberately NOT an input. Removing the
    grant/signature, expiration, unit drift, restore drift, or a changed key
    must block any attempted new startup. The returned policy may only be
    published by a reviewed root guard after all host-side checks.
    """
    need(type(grant_bytes) is bytes and 0<len(grant_bytes)<=8192 and
         type(signature_bytes) is bytes and len(signature_bytes)==64,
         "DURABLE_CURRENT_GRANT_REQUIRED")
    expected=observed_start_pins(evidence,key_bytes,base_unit,dropin,guard,restore,now)
    return verify_signed_start_policy(admission,io.BytesIO(key_bytes),
        io.BytesIO(grant_bytes),io.BytesIO(signature_bytes),expected,now)

PROFILE=Path("/usr/local/libexec/kmj-mail-engine/elite-private-production-candidate.py")
PROFILE_PIN="28980016c708769c0874cc05ebbd0cc6360c8a493567632ba834af2d4a07ee39"
BINARY_BYTES=92545472

def inspect_profile():
    for parent in reversed(PROFILE.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "DURABLE_PREFLIGHT_PROFILE_PARENT")
    fd=os.open(PROFILE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and
             stat.S_IMODE(s.st_mode)==0o444 and s.st_nlink==1 and
             0<s.st_size<=262144,"DURABLE_PREFLIGHT_PROFILE_FILE")
        raw=f.read(262145)
        need(len(raw)==s.st_size and hashlib.sha256(raw).hexdigest()==PROFILE_PIN,
             "DURABLE_PREFLIGHT_PROFILE_PIN")
    profile=types.ModuleType("kmj_original_private_profile")
    profile.__file__=str(PROFILE)
    exec(compile(raw,str(PROFILE),"exec"),profile.__dict__)
    return profile,raw

def historical_owner_key(p,installer,now):
    """The original manifest is verified as historical evidence only."""
    admission=installer.load_admission()
    with admission.trusted_file(admission.KEY,4096) as key, \
         installer.trusted_open(installer.CANDIDATE/"manifest.json",8192,0o400) as raw, \
         admission.trusted_file(installer.CANDIDATE/"manifest.sig",64) as signature, \
         admission.trusted_file(installer.CANDIDATE/"kmj-mail-engine",admission.MAX_BINARY) as binary:
        doc=strict(raw.read(8193))
        need(type(doc) is dict and type(doc.get("issued_at")) is int and
             doc["issued_at"]<=now,"DURABLE_PREFLIGHT_MANIFEST_TIME")
        raw.seek(0)
        original=installer.verify_manifest_pins(raw.read(8193),doc["issued_at"])
        raw.seek(0)
        key_bytes=key.read(4097)
        need(0<len(key_bytes)<=4096,"DURABLE_PREFLIGHT_OWNER_KEY_SIZE")
        key.seek(0)
        admission.verify_signature(key,raw,signature)
        digest,size=admission.hash_stream(binary,admission.MAX_BINARY)
        need(original["source_sha"]==p.SOURCE==SOURCE and
             original["binary_sha256"]==digest==BINARY and size==BINARY_BYTES,
             "DURABLE_PREFLIGHT_ORIGINAL_ARTIFACT")
        return hashlib.sha256(key_bytes).hexdigest()

def inspect_original_host():
    """No writes, restart, signing, restore, approval renewal or credential output.

    This preflight is only for the original active static unit, BEFORE any
    durable grant/drop-in installation. The owner must preserve the exact
    original policy separately before a future reviewed installer replaces it.
    """
    need(os.getuid()==os.geteuid()==0 and
         socket.gethostname().split(".")[0]=="KMJ-elite","DURABLE_PREFLIGHT_ELITE_ROOT")
    now=int(time.time())
    p,raw_profile=inspect_profile()
    boot=p.old("elite-private-bootstrap-supervisor.py")
    installer=p.old("elite-private-runtime-install.py")
    config=p.read(p.ETC/"config.json",8192,0o600)
    accounts=p.read(p.ETC/"accounts.json",16384,0o600)
    bootstrap=p.read(p.ETC/"bootstrap-evidence.json",32768,0o600)
    qualification=p.read(p.ETC/"qualification-evidence.json",32768,0o600)
    policy=p.read(p.RUNTIME.parent/"steady-policy.json",16384,0o440)
    pins=original_evidence_pins(raw_profile,config,accounts,bootstrap,qualification,policy,now)
    review=strict(p.read(p.ETC/"review.json",16384,0o600),16384)
    need(review==strict(bootstrap,32768)["review"],"DURABLE_PREFLIGHT_ORIGINAL_REVIEW_RECORD")
    cfg=strict(config)
    need(type(cfg) is dict and type(cfg.get("authSecret")) is dict and
         type(cfg["authSecret"].get("secret")) is str and cfg==p.config(cfg["authSecret"]["secret"]),
         "DURABLE_PREFLIGHT_CONFIG")
    account_doc=strict(accounts,16384)
    need(type(account_doc) is dict and set(account_doc)=={"domain","accounts"} and
         account_doc["domain"]==p.DOMAIN and type(account_doc["accounts"]) is dict,
         "DURABLE_PREFLIGHT_ACCOUNTS")
    p.account_props("placeholder",account_doc["accounts"])
    need(strict(bootstrap,32768).get("ca_sha256")==
         hashlib.sha256(p.read(p.CA,16384,0o600)).hexdigest(),"DURABLE_PREFLIGHT_CA")
    key_hash=historical_owner_key(p,installer,now)
    acct=pwd.getpwnam(p.USER)
    with installer.trusted_open(p.RUNTIME,BINARY_BYTES,0o550) as f:
        st=os.fstat(f.fileno())
        need(st.st_gid==acct.pw_gid and st.st_size==BINARY_BYTES and
             hashlib.file_digest(f,"sha256").hexdigest()==BINARY,
             "DURABLE_PREFLIGHT_RUNTIME")
    base=p.read(p.STEADY_PATH,65536,0o644)
    pid=p.steady_identity(boot,True)
    recovery=p.unit_identity(boot)
    need(recovery.get("ActiveState")=="inactive" and recovery.get("MainPID") in ("0",0),
         "DURABLE_PREFLIGHT_RECOVERY_RUNNING")
    boot.existing_mail()
    need(boot.show(boot.STEADY).get("ActiveState")=="active",
         "DURABLE_PREFLIGHT_STAGING")
    need(p.pgsql("SHOW port;")==str(p.PGPORT) and
         p.pgsql("SHOW data_directory;")==str(p.PGDATA) and
         p.pgsql("SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL;")=="0" and
         p.pgsql("SELECT count(*) FROM pg_tables WHERE schemaname='public';",p.DB)=="29",
         "DURABLE_PREFLIGHT_PG_INVENTORY")
    need(p.steady_identity(boot,True)==pid,"DURABLE_PREFLIGHT_PID_CHANGED")
    # Hashes only; account/config contents and owner key bytes are never printed.
    return {"schema":"KMJ_PRIVATE_DURABLE_ORIGINAL_PREFLIGHT_V1",
            "observed_at_epoch":now,"source_sha":SOURCE,"candidate_pid":pid,
            "original_evidence_pins":pins,"owner_public_key_sha256":key_hash,
            "base_unit_sha256":hashlib.sha256(base).hexdigest(),
            "historical_signature_verified":True,"isolated_pg_inventory_verified":True,
            "restore_witness_verified":False,"restart_authorized":False,
            "production_cutover":False,"host_mutation":False}

GUARD=PROFILE.with_name("elite-private-production-durable.py")
PG_UNIT="postgresql@16-kmjmailprd.service"
CANDIDATE_UNIT="kmj-mail-engine-production-candidate.service"
DROPIN=Path("/etc/systemd/system")/(CANDIDATE_UNIT+".d")/"90-kmj-durable-start.conf"
DURABLE_DIR=Path("/etc/kmj-mail-engine/production-candidate/durable-start")
ARCHIVE=Path("/var/lib/kmj-mail-engine/production-candidate/durable-evidence/restore-archive.pgdump")
ARCHIVE_MAX=1024*1024*1024
DURABLE_DROPIN="[Unit]\nRequires=postgresql@16-kmjmailprd.service\nAfter=postgresql@16-kmjmailprd.service\nStartLimitIntervalSec=300\nStartLimitBurst=3\n\n[Service]\n# Fixed, independently reviewed root pre-start guard only. The original\n# non-root ExecStart, capability and network restrictions remain unchanged.\nExecStartPre=+/usr/bin/python3 -I -B /usr/local/libexec/kmj-mail-engine/elite-private-production-durable.py --authorize-systemd-start\nRestart=on-failure\nRestartSec=10s\nTimeoutStartSec=180s\n\n[Install]\nWantedBy=multi-user.target\n"

def root_directory(path,mode,gid=0):
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "DURABLE_TRUSTED_PARENT")
    s=path.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_gid==gid and
         stat.S_IMODE(s.st_mode)==mode,"DURABLE_DIRECTORY_IDENTITY")

def validate_loaded_configuration(state):
    """Exact shared effective unit boundary for installation and startup."""
    need(type(state) is dict and state.get("LoadState")=="loaded" and
         state.get("FragmentPath")=="/etc/systemd/system/"+CANDIDATE_UNIT and
         state.get("DropInPaths")==str(DROPIN) and state.get("NeedDaemonReload")=="no" and
         state.get("User")==state.get("Group")=="kmjmailprd" and
         state.get("UnitFileState") in ("static","disabled","enabled"),
         "DURABLE_SYSTEMD_CONFIGURATION")
    need(PG_UNIT in state.get("Requires","").split() and
         PG_UNIT in state.get("After","").split() and
         state.get("Restart")=="on-failure","DURABLE_SYSTEMD_DEPENDENCY")
    for field,argv in (
        ("ExecStartPre",f"/usr/bin/python3 -I -B {GUARD} --authorize-systemd-start"),
        ("ExecStart",f"/usr/bin/python3 -I -B {PROFILE} --steady-child"),
    ):
        observed=state.get(field,"")
        prefixes=("{ path=/usr/bin/python3 ; argv[]= "+argv+" ;",
                  "{ path=/usr/bin/python3 ; argv[]="+argv+" ;")
        need(observed.count("{ path=")==1 and observed.startswith(prefixes),
             "DURABLE_SYSTEMD_EXEC_IDENTITY")
        need("ignore_errors=no" in observed,"DURABLE_SYSTEMD_IGNORE_ERRORS")

def validate_systemd_start(state,pid):
    """Check the loaded unit identity, not just the on-disk drop-in."""
    validate_loaded_configuration(state)
    need(state.get("ActiveState")=="activating" and state.get("SubState")=="start-pre" and
         state.get("MainPID")=="0" and type(pid) is int and pid>1 and
         state.get("ControlPID")==str(pid),"DURABLE_SYSTEMD_START_IDENTITY")

def read_loaded_configuration(p):
    fields=("LoadState","FragmentPath","DropInPaths","NeedDaemonReload",
            "User","Group","UnitFileState","ActiveState","SubState","MainPID",
            "ControlPID","Requires","After","Restart","ExecStartPre","ExecStart")
    raw=p.checked([p.SC,"show","--no-pager","--property="+",".join(fields),
                   "--",CANDIDATE_UNIT],"DURABLE_SYSTEMD_QUERY",timeout=8)
    need(0<len(raw)<=32768,"DURABLE_SYSTEMD_FIELDS")
    out={}
    for line in raw.decode("utf-8","strict").splitlines():
        key,sep,value=line.partition("=")
        need(sep and key in fields and key not in out,"DURABLE_SYSTEMD_FIELDS")
        out[key]=value
    need(set(out)==set(fields),"DURABLE_SYSTEMD_FIELDS")
    validate_loaded_configuration(out)
    return out

def read_systemd_start(p):
    out=read_loaded_configuration(p)
    validate_systemd_start(out,os.getpid())
    return out

def verify_active_durable_candidate(p,boot,expected_pid=None):
    """Observe loaded guard and private process, not protocol or restart proof."""
    s=read_loaded_configuration(p)
    need(s["ActiveState"]=="active" and s["SubState"]=="running" and
         s["ControlPID"]=="0" and s["MainPID"].isdigit() and
         int(s["MainPID"])>1,"DURABLE_ACTIVE_CANDIDATE")
    pid=int(s["MainPID"])
    need(expected_pid is None or pid==expected_pid,"DURABLE_ACTIVE_PID_CHANGED")
    acct=pwd.getpwnam(p.USER)
    proc=Path("/proc")/str(pid)
    need(proc.stat().st_uid==acct.pw_uid and os.readlink(proc/"exe")==str(p.RUNTIME),
         "DURABLE_ACTIVE_PROCESS_IDENTITY")
    observed=[(a,owners) for a,_,owners in boot.socket_rows(boot.sockets()) if pid in owners]
    need(len(observed)==3 and
         {a for a,_ in observed}=={f"127.0.0.1:{port}" for port in p.PORTS.values()} and
         all(owners=={pid} for _,owners in observed),"DURABLE_ACTIVE_LISTENERS")
    need(read_loaded_configuration(p)==s,"DURABLE_ACTIVE_UNIT_CHANGED")
    return pid

def check_restore_archive(installer,restore_raw):
    root_directory(ARCHIVE.parent,0o700)
    witness=strict(restore_raw)
    with installer.trusted_open(ARCHIVE,ARCHIVE_MAX,0o400) as f:
        s=os.fstat(f.fileno())
        need(s.st_gid==0 and f.read(5)==b"PGDMP","DURABLE_RESTORE_ARCHIVE_FORMAT")
        f.seek(0)
        need(hashlib.file_digest(f,"sha256").hexdigest()==witness["archive_sha256"],
             "DURABLE_RESTORE_ARCHIVE_HASH")

def check_current_policy(p,raw,pins):
    doc=strict(raw,16384)
    need(type(doc) is dict and type(doc.get("issued_at")) is int,
         "DURABLE_CURRENT_POLICY_SCHEMA")
    # Historical structural validation only. It is never current authority.
    p.inspect_steady_policy(doc,pins["profile_sha256"],pins["config_sha256"],
                            doc["issued_at"])
    need(doc["bootstrap_evidence_sha256"]==pins["bootstrap_evidence_sha256"],
         "DURABLE_CURRENT_POLICY_BOOTSTRAP")

def publish_private_policy(p,installer,old,policy,gid):
    """Atomic replacement of ONLY the existing fixed steady-policy.json."""
    path=p.RUNTIME.parent/"steady-policy.json"
    root_directory(path.parent,0o750,gid)
    with installer.trusted_open(path,16384,0o440) as f:
        st=os.fstat(f.fileno())
        need(st.st_gid==gid and f.read(16385)==old,"DURABLE_POLICY_CHANGED")
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    name=".steady-policy-"+secrets.token_hex(16)
    try:
        target=os.stat(path.name,dir_fd=fd,follow_symlinks=False)
        need((st.st_dev,st.st_ino,st.st_size)==(target.st_dev,target.st_ino,target.st_size),
             "DURABLE_POLICY_CHANGED")
        out=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        try:
            with os.fdopen(out,"wb") as stream:
                stream.write(p.canonical(policy));stream.flush()
                os.fchown(stream.fileno(),0,gid);os.fchmod(stream.fileno(),0o440)
                os.fsync(stream.fileno())
            os.replace(name,path.name,src_dir_fd=fd,dst_dir_fd=fd)
            os.fsync(fd)
        finally:
            try:os.unlink(name,dir_fd=fd)
            except FileNotFoundError:pass
    finally:os.close(fd)
    with installer.trusted_open(path,16384,0o440) as f:
        need(os.fstat(f.fileno()).st_gid==gid and f.read(16385)==p.canonical(policy),
             "DURABLE_POLICY_READBACK")

def authorize_systemd_start():
    """Only actual systemd ExecStartPre; no independent start or enable call."""
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
         and Path(__file__)==GUARD,"DURABLE_GUARD_ELITE_SYSTEMD_ONLY")
    p,raw_profile=inspect_profile()
    boot=p.old("elite-private-bootstrap-supervisor.py")
    installer=p.old("elite-private-runtime-install.py")
    admission=installer.load_admission()
    root_directory(DURABLE_DIR,0o700)
    guard=p.read(GUARD,262144,0o444)
    base=p.read(p.STEADY_PATH,65536,0o644)
    need(base==p.steady_unit().encode(),"DURABLE_BASE_UNIT_DRIFT")
    dropin=p.read(DROPIN,65536,0o644)
    need(dropin==DURABLE_DROPIN.encode(),"DURABLE_DROPIN_DRIFT")
    read_systemd_start(p)
    config=p.read(p.ETC/"config.json",8192,0o600)
    accounts=p.read(p.ETC/"accounts.json",16384,0o600)
    bootstrap=p.read(p.ETC/"bootstrap-evidence.json",32768,0o600)
    qualification=p.read(p.ETC/"qualification-evidence.json",32768,0o600)
    original=p.read(DURABLE_DIR/"original-steady-policy.json",16384,0o400)
    restore=p.read(DURABLE_DIR/"restore-witness.json",8192,0o400)
    grant=p.read(DURABLE_DIR/"grant.json",8192,0o400)
    signature=p.read(DURABLE_DIR/"grant.sig",64,0o400)
    evidence=(raw_profile,config,accounts,bootstrap,qualification,original)
    now=int(time.time())
    pins=original_evidence_pins(*evidence,now)
    need(strict(p.read(p.ETC/"review.json",16384,0o600),16384)==
         strict(bootstrap,32768)["review"],"DURABLE_ORIGINAL_REVIEW_RECORD")
    need(strict(bootstrap,32768).get("ca_sha256")==
         hashlib.sha256(p.read(p.CA,16384,0o600)).hexdigest(),"DURABLE_CA_DRIFT")
    cfg=strict(config)
    need(type(cfg) is dict and type(cfg.get("authSecret")) is dict and
         type(cfg["authSecret"].get("secret")) is str and cfg==p.config(cfg["authSecret"]["secret"]),
         "DURABLE_CONFIG_DRIFT")
    doc=strict(accounts,16384)
    need(type(doc) is dict and set(doc)=={"domain","accounts"} and doc["domain"]==p.DOMAIN,
         "DURABLE_ACCOUNT_DRIFT")
    p.account_props("placeholder",doc["accounts"])
    key_pin=historical_owner_key(p,installer,now)
    with admission.trusted_file(admission.KEY,4096) as f:key=f.read(4097)
    need(hashlib.sha256(key).hexdigest()==key_pin,"DURABLE_HISTORICAL_OWNER_KEY_DRIFT")
    # Verify current signed grant BEFORE database/large archive checks; never
    # authorize based on the old one-hour policy or an unsigned hash map.
    authorize_start_transaction(admission,evidence,key,base,dropin,guard,
                                restore,grant,signature,now)
    check_restore_archive(installer,restore)
    acct=pwd.getpwnam(p.USER)
    need(acct.pw_uid>0 and acct.pw_gid>0,"DURABLE_NONROOT_ACCOUNT")
    with installer.trusted_open(p.RUNTIME,BINARY_BYTES,0o550) as f:
        s=os.fstat(f.fileno())
        need(s.st_gid==acct.pw_gid and s.st_size==BINARY_BYTES and
             hashlib.file_digest(f,"sha256").hexdigest()==BINARY,"DURABLE_BINARY_DRIFT")
    recovery=p.unit_identity(boot)
    need(recovery.get("ActiveState")=="inactive" and recovery.get("MainPID") in ("0",0),
         "DURABLE_RECOVERY_RUNNING")
    boot.ports_free({p.RECOVERY_PORT,*p.PORTS.values()})
    pg=boot.show(PG_UNIT)
    need(pg.get("ActiveState")=="active" and pg.get("SubState")=="running" and
         int(pg.get("MainPID","0"))>1,"DURABLE_PG_NOT_RUNNING")
    need(p.pgsql("SELECT current_setting('port'),current_setting('data_directory'),"
                 "(SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL);")==
         f"{p.PGPORT}|{p.PGDATA}|0" and
         p.pgsql("SELECT count(*) FROM pg_tables WHERE schemaname='public';",p.DB)=="29",
         "DURABLE_PG_INVENTORY")
    with os.fdopen(os.open(p.PGCONF/"pg_hba.conf",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        h=os.fstat(f.fileno())
        need(stat.S_ISREG(h.st_mode) and h.st_uid in (0,pwd.getpwnam("postgres").pw_uid)
             and h.st_nlink==1 and not h.st_mode&0o022 and h.st_size<=8192 and
             f.read(8193)==p.hba_text().encode(),"DURABLE_PG_HBA_DRIFT")
    p.verify_pg_isolation(cfg["authSecret"]["secret"])
    old=p.read(p.RUNTIME.parent/"steady-policy.json",16384,0o440)
    check_current_policy(p,old,pins)
    # Re-read exact loaded unit and current signed authority immediately before
    # atomic policy publication. Revocation, drift or expiry fails the hook.
    read_systemd_start(p)
    need(p.read(DURABLE_DIR/"grant.json",8192,0o400)==grant and
         p.read(DURABLE_DIR/"grant.sig",64,0o400)==signature and
         p.read(DROPIN,65536,0o644)==dropin and p.read(GUARD,262144,0o444)==guard and
         p.read(DURABLE_DIR/"original-steady-policy.json",16384,0o400)==original and
         p.read(DURABLE_DIR/"restore-witness.json",8192,0o400)==restore,
         "DURABLE_START_EVIDENCE_CHANGED")
    policy=authorize_start_transaction(admission,evidence,key,base,dropin,guard,
                                      restore,grant,signature,int(time.time()))
    publish_private_policy(p,installer,old,policy,acct.pw_gid)
    print("KMJ_PRIVATE_DURABLE_START_POLICY=VERIFIED_ONE_HOUR",flush=True)

BACKUP=Path("/root/kmj-mail-precutover.8jTk9JPQ")
BACKUP_FILES=("mail-engine.dump","config.tar.gz")
SCRATCH_PORT=55434
PG16=Path("/usr/lib/postgresql/16/bin")

def checksum_manifest(raw):
    need(type(raw) is bytes and 0<len(raw)<=4096,"DURABLE_BACKUP_CHECKSUM_SIZE")
    result={}
    for line in raw.decode("ascii","strict").splitlines():
        m=re.fullmatch(r"([0-9a-f]{64}) [ *](.+)",line)
        need(m is not None,"DURABLE_BACKUP_CHECKSUM_FORMAT")
        name=m.group(2)
        if name.startswith(str(BACKUP)+"/"):name=name[len(str(BACKUP))+1:]
        need(name in BACKUP_FILES and name not in result,"DURABLE_BACKUP_CHECKSUM_SCOPE")
        result[name]=m.group(1)
    need(set(result)==set(BACKUP_FILES),"DURABLE_BACKUP_CHECKSUM_FIELDS")
    return result

def pg_scratch_command(user,program,args,timeout=60,required=True):
    need(program in ("initdb","pg_ctl","createdb","pg_restore","psql"),
         "DURABLE_SCRATCH_COMMAND_SCOPE")
    # No caller command, shell, inherited PG env, or output of dump contents.
    r=subprocess.run(["/usr/sbin/runuser","-u",user,"--",str(PG16/program),*args],
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        timeout=timeout,env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C",
        "PGCONNECT_TIMEOUT":"5"},check=False)
    need(len(r.stdout)<=65536,"DURABLE_SCRATCH_OUTPUT")
    if required:need(r.returncode==0,"DURABLE_SCRATCH_"+program.upper())
    return r

def scratch_restore(archive,archive_hash):
    """Fresh socket-only PG16 scratch restore; never connect to live PG."""
    postgres=pwd.getpwnam("postgres")
    need(postgres.pw_uid>0 and postgres.pw_gid>0,"DURABLE_SCRATCH_USER")
    root=Path(tempfile.mkdtemp(prefix="kmj-mail-durable-restore-",dir="/var/tmp"))
    data=root/"data";sock=root/"socket";copy=root/"mail-engine.dump"
    attempted=False
    safe_cleanup=True
    try:
        os.chown(root,0,postgres.pw_gid);os.chmod(root,0o750)
        for child in (data,sock):
            child.mkdir(mode=0o700)
            os.chown(child,postgres.pw_uid,postgres.pw_gid)
        fd=os.open(copy,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as out:
            archive.seek(0)
            digest=hashlib.sha256();total=0
            for block in iter(lambda:archive.read(1048576),b""):
                total+=len(block)
                need(total<=ARCHIVE_MAX,"DURABLE_SCRATCH_ARCHIVE_BOUND")
                digest.update(block);out.write(block)
            need(total>5 and digest.hexdigest()==archive_hash,"DURABLE_SCRATCH_ARCHIVE_HASH")
            out.flush();os.fchown(out.fileno(),0,postgres.pw_gid)
            os.fchmod(out.fileno(),0o440);os.fsync(out.fileno())
        def pg(program,args,timeout=60,required=True):
            return pg_scratch_command("postgres",program,args,timeout,required)
        pg("initdb",["-D",str(data),"--no-locale","--encoding=UTF8",
                     "--auth-local=peer","--auth-host=reject"],120)
        # Fixed generated path, numeric port and no TCP listeners.
        options=f"-c listen_addresses='' -c unix_socket_directories='{sock}' -c unix_socket_permissions=0700 -p {SCRATCH_PORT} -c shared_buffers=32MB -c max_connections=8"
        attempted=True;safe_cleanup=False
        pg("pg_ctl",["-D",str(data),"-l",str(data/"scratch.log"),"-o",options,
                     "-w","-t","60","start"],90)
        connection=["-h",str(sock),"-p",str(SCRATCH_PORT),"-U","postgres"]
        def query(db,statement):
            return pg("psql",["-X","-w","-q","-At",*connection,"-d",db,
                              "-v","ON_ERROR_STOP=1","-c",statement],30).stdout.decode().strip()
        def identity():
            need(query("postgres","SELECT current_setting('data_directory'),current_setting('port'),current_setting('listen_addresses'),inet_server_addr() IS NULL;")==
                 f"{data}|{SCRATCH_PORT}||t","DURABLE_SCRATCH_CLUSTER_IDENTITY")
        identity()
        pg("createdb",[*connection,"--template=template0",FIXED["database"]],30)
        pg("pg_restore",[*connection,"--exit-on-error","--no-owner","--no-privileges",
                         "--no-tablespaces","-d",FIXED["database"],str(copy)],300)
        identity()
        need(query(FIXED["database"],"SELECT count(*) FROM pg_tables WHERE schemaname='public';")=="29",
             "DURABLE_SCRATCH_RESTORED_TABLES")
        # Check the exact local archive remained unchanged during the restore.
        with copy.open("rb") as f:
            need(hashlib.file_digest(f,"sha256").hexdigest()==archive_hash,
                 "DURABLE_SCRATCH_COPY_CHANGED")
    finally:
        if attempted:
            # Only the uniquely generated data directory is ever stopped.
            try:
                status=pg("pg_ctl",["-D",str(data),"status"],15,False)
                if status.returncode==0:
                    pg("pg_ctl",["-D",str(data),"-m","fast","-w","-t","60","stop"],90)
                status=pg("pg_ctl",["-D",str(data),"status"],15,False)
                safe_cleanup=status.returncode==3
            except Exception:safe_cleanup=False
        if safe_cleanup:
            shutil.rmtree(root)
        else:
            # No cleanup of a possibly still running scratch database.
            raise Refused("DURABLE_SCRATCH_STOP_NOT_PROVEN")
    return 29

def stage_root_file(p,installer,path,raw,mode=0o400):
    """Create only; exact existing bytes may be reused, never overwritten."""
    if os.path.lexists(path):
        need(p.read(path,len(raw),mode)==raw,"DURABLE_STAGED_EVIDENCE_DIFFERS")
    else:
        p.write(path,raw,mode)
    need(p.read(path,len(raw),mode)==raw,"DURABLE_STAGED_EVIDENCE_READBACK")

def stage_archive(p,installer,stream,digest):
    path=ARCHIVE
    if not os.path.lexists(path):
        # Stream rather than read an entire sensitive archive into memory.
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            with os.fdopen(fd,"wb") as out:
                stream.seek(0)
                h=hashlib.sha256();total=0
                for block in iter(lambda:stream.read(1048576),b""):
                    total+=len(block);need(total<=ARCHIVE_MAX,"DURABLE_ARCHIVE_STAGE_BOUND")
                    h.update(block);out.write(block)
                need(total>5 and h.hexdigest()==digest,"DURABLE_ARCHIVE_STAGE_HASH")
                out.flush();os.fchown(out.fileno(),0,0);os.fchmod(out.fileno(),0o400)
                os.fsync(out.fileno())
            p.fsync_dir(path.parent)
        except BaseException:
            path.unlink()
            raise
    with installer.trusted_open(path,ARCHIVE_MAX,0o400) as f:
        need(os.fstat(f.fileno()).st_gid==0 and hashlib.file_digest(f,"sha256").hexdigest()==digest,
             "DURABLE_ARCHIVE_STAGED_DIFFERS")

def prepare_restore_witness():
    """Owner-operated preparation only. No service start except scratch PG."""
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "DURABLE_PREPARE_ELITE_ROOT")
    # This script must be run from a separately reviewed, pinned root-owned
    # /run file, not a mutable checkout or arbitrary browser input.
    own=Path(__file__)
    need(own.parent==Path("/run") and
         re.fullmatch("kmj-mail-durable-prepare-[A-Za-z0-9]+[.]py",own.name),
         "DURABLE_PREPARE_PINNED_RUN_FILE")
    p,raw_profile=inspect_profile()
    p.read(own,262144,0o600)
    installer=p.old("elite-private-runtime-install.py")
    boot=p.old("elite-private-bootstrap-supervisor.py")
    proof=inspect_original_host()
    # Read-only host preflight has already correlated the original profile,
    # qualification, exact signed binary, active static candidate and PG.
    pid=proof["candidate_pid"]
    boot.ports_free({SCRATCH_PORT})
    root_directory(BACKUP,0o700)
    with installer.trusted_open(BACKUP/"SHA256SUMS",4096) as sums:
        hashes=checksum_manifest(sums.read(4097))
    with installer.trusted_open(BACKUP/"config.tar.gz",ARCHIVE_MAX) as cfg:
        need(hashlib.file_digest(cfg,"sha256").hexdigest()==hashes["config.tar.gz"],
             "DURABLE_BACKUP_CONFIG_CHECKSUM")
    with installer.trusted_open(BACKUP/"mail-engine.dump",ARCHIVE_MAX) as dump:
        need(dump.read(5)==b"PGDMP","DURABLE_BACKUP_FORMAT")
        dump.seek(0)
        need(hashlib.file_digest(dump,"sha256").hexdigest()==hashes["mail-engine.dump"],
             "DURABLE_BACKUP_ARCHIVE_CHECKSUM")
        restored=scratch_restore(dump,hashes["mail-engine.dump"])
        # Revalidate the original live state after the scratch cluster stopped.
        after=inspect_original_host()
        need(after["candidate_pid"]==pid and
             after["original_evidence_pins"]==proof["original_evidence_pins"] and
             after["owner_public_key_sha256"]==proof["owner_public_key_sha256"],
             "DURABLE_PREPARE_ORIGINAL_CHANGED")
        original=p.read(p.RUNTIME.parent/"steady-policy.json",16384,0o440)
        need(hashlib.sha256(original).hexdigest()==proof["original_evidence_pins"]["original_policy_sha256"],
             "DURABLE_PREPARE_POLICY_CHANGED")
        for directory in (DURABLE_DIR,ARCHIVE.parent):
            if not os.path.lexists(directory):p.mkdir(directory,0o700)
            root_directory(directory,0o700)
        stage_root_file(p,installer,DURABLE_DIR/"original-steady-policy.json",original)
        stage_archive(p,installer,dump,hashes["mail-engine.dump"])
        witness={"schema":1,"scope":RESTORE_SCOPE,"host":FIXED["host"],
                 "source_sha":SOURCE,"database":FIXED["database"],"postgres_major":16,
                 "archive_sha256":hashes["mail-engine.dump"],
                 "qualification_evidence_sha256":proof["original_evidence_pins"]["qualification_evidence_sha256"],
                 "source_public_tables":29,"restored_public_tables":restored,
                 "archive_checksum_verified":True,"isolated_restore_verified":True,
                 "verified_at_epoch":int(time.time())}
        target=DURABLE_DIR/"restore-witness.json"
        if os.path.lexists(target):
            old=p.read(target,8192,0o400)
            old_doc=strict(old)
            # On a retry retain the earlier actual proof only if every
            # non-time identity and qualification pin is identical.
            need(type(old_doc) is dict and dict(witness,verified_at_epoch=old_doc.get("verified_at_epoch"))==old_doc,
                 "DURABLE_EXISTING_RESTORE_WITNESS_DIFFERS")
            receipt=old
        else:receipt=p.canonical(witness)
        restore_witness_pin(receipt,witness["qualification_evidence_sha256"],int(time.time()))
        stage_root_file(p,installer,target,receipt)
        check_restore_archive(installer,receipt)
    return {"schema":"KMJ_PRIVATE_DURABLE_RESTORE_PREPARED_V1",
            "source_sha":SOURCE,"candidate_pid":pid,"archive_sha256":witness["archive_sha256"],
            "restore_witness_sha256":hashlib.sha256(receipt).hexdigest(),
            "source_public_tables":29,"restored_public_tables":29,
            "scratch_stopped_and_removed":True,"original_policy_preserved":True,
            "grant_signed":False,"startup_enabled":False,"production_cutover":False}

def main():
    try:
        if sys.argv[1:]==["--authorize-systemd-start"]:
            authorize_systemd_start()
        elif sys.argv[1:]==["--prepare-original-restore-witness"]:
            print(json.dumps(prepare_restore_witness(),sort_keys=True),flush=True)
        else:
            need(sys.argv[1:]==["--inspect-original-evidence"],"DURABLE_PREFLIGHT_FIXED_OPERATION")
            print(json.dumps(inspect_original_host(),sort_keys=True),flush=True)
        return 0
    except Refused as exc:
        print("KMJ_DURABLE_ORIGINAL_PREFLIGHT=BLOCKED_"+str(exc),flush=True)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        print("KMJ_DURABLE_ORIGINAL_PREFLIGHT=BLOCKED_LOCAL_EVIDENCE",flush=True)
    except Exception:
        # Pinned legacy helpers have their own Refused exception types.
        # Do not disclose paths, command stderr or credential-bearing details.
        print("KMJ_DURABLE_ORIGINAL_PREFLIGHT=BLOCKED_LEGACY_VERIFICATION",flush=True)
    return 2

if __name__=="__main__":sys.exit(main())
