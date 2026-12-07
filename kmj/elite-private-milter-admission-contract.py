#!/usr/bin/python3
"""Exact private SMTP Milter admission contract and read-only ELITE preflight.

Preserve the original signed durable grant, original profile and recovery
evidence. A separate signed extension must bind both old authority and the
new launch/guard/drop-in/registry bytes. This file never installs a unit,
renews a grant, mutates the registry, restarts a service or opens public SMTP.
"""
import hashlib
import copy
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import tempfile
import time
import types

BASE=Path("/usr/local/libexec/kmj-mail-engine")
ORIGINAL_GUARD=BASE/"elite-private-production-durable.py"
ORIGINAL_GUARD_BLOB="3479eba491989870d1147cd844b4ee681115b03d"
INSTREAM="elite-mail-native-instream-repair.py"
INSTREAM_BLOB="e837e5edca8744022a4706be179752c3c85814f3"
FIXED={
    "schema":1,"scope":"ELITE_PRIVATE_NATIVE_MILTER_START_ONLY",
    "host":"KMJ-elite","source_sha":"052c22c7e25eb66057a0c99593dc7804e4aadf2a",
    "binary_sha256":"dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33",
    "database":"kmj_mail_engine_production",
    "bind_ports":[3527,3993,38443],"connect_ports":[55433,7357],
    "public_cutover":False,
}
HASH_FIELDS=frozenset({
    "original_grant_sha256","original_signature_sha256","owner_public_key_sha256",
    "original_profile_sha256","original_guard_sha256","original_unit_sha256",
    "original_dropin_sha256","restore_witness_sha256","registry_contract_sha256",
    "new_launch_sha256","new_guard_sha256","new_dropin_sha256",
    "scanner_bridge_plan_sha256",
})
MAX_GRANT=30*86400
START_WINDOW=3600
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(doc):return (json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode()
def strict(raw):
    need(type(raw) is bytes and 0<len(raw)<=8192,"MILTER_ADMISSION_JSON_BOUND")
    def unique(pairs):
        d={}
        for k,v in pairs:
            need(k not in d,"MILTER_ADMISSION_DUPLICATE_KEY")
            d[k]=v
        return d
    try:return json.loads(raw,object_pairs_hook=unique,
        parse_constant=lambda _:(_ for _ in ()).throw(Refused("MILTER_ADMISSION_NONFINITE")))
    except (UnicodeError,json.JSONDecodeError,RecursionError):
        raise Refused("MILTER_ADMISSION_JSON") from None
def same(a,b):
    return type(a) is type(b) and (all(same(x,y) for x,y in zip(a,b)) and len(a)==len(b)
        if type(a) is list else a==b)
def registry_contract():
    return {"MtaMilter":{"host":"127.0.0.1","port":7357,
        "stages":{"data":True},"enable":{"else":"true"},
        "tempFailOnError":True,"protocolVersion":"v6","useTls":False,
        "allowInvalidCerts":False,"connectTimeout":"5s","commandTimeout":"15s",
        "dataTimeout":"60s","maxResponseSize":65536},
        "MtaStageData":{"maxMessageSize":{"else":str(20*1024*1024)}}}
def expected_grant(hashes):
    need(type(hashes) is dict and set(hashes)==HASH_FIELDS,"MILTER_ADMISSION_PIN_SET")
    need(all(type(v) is str and re.fullmatch("[a-f0-9]{64}",v) for v in hashes.values()),
         "MILTER_ADMISSION_HASH")
    need(hashes["registry_contract_sha256"]==sha(canonical(registry_contract())),
         "MILTER_ADMISSION_REGISTRY_PIN")
    return dict(copy.deepcopy(FIXED),**hashes)
def validate_grant(raw,expected,now,original_not_after):
    need(type(expected) is dict and set(expected)==set(FIXED)|HASH_FIELDS,
         "MILTER_ADMISSION_OBSERVED_FIELDS")
    need(all(same(expected[k],v) for k,v in expected_grant(
        {k:expected[k] for k in HASH_FIELDS}).items()),"MILTER_ADMISSION_FIXED_SCOPE")
    grant=strict(raw)
    need(type(grant) is dict and set(grant)==set(expected)|{"issued_at","not_after"}
         and all(same(grant[k],v) for k,v in expected.items()),"MILTER_ADMISSION_GRANT_DRIFT")
    issued,until=grant["issued_at"],grant["not_after"]
    need(all(type(v) is int for v in (issued,until,now,original_not_after)) and
         0<issued<=now and now+START_WINDOW<=until<=min(issued+MAX_GRANT,original_not_after),
         "MILTER_ADMISSION_WINDOW")
    return grant
def verify_signed_extension(admission,public_key,raw,signature,expected,now,original_not_after):
    grant=validate_grant(raw,expected,now,original_not_after)
    need(type(public_key) is bytes and 0<len(public_key)<=4096 and
         sha(public_key)==expected["owner_public_key_sha256"] and
         type(signature) is bytes and len(signature)==64,"MILTER_ADMISSION_KEY_OR_SIGNATURE")
    with tempfile.TemporaryFile() as key,tempfile.TemporaryFile() as doc,tempfile.TemporaryFile() as sig:
        for stream,data in ((key,public_key),(doc,raw),(sig,signature)):
            stream.write(data);stream.flush();stream.seek(0)
        admission.verify_signature(key,doc,sig)
    return grant
def trusted_module(path,pin,mode):
    for parent in reversed(path.parents):
        st=parent.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
             "MILTER_ADMISSION_TRUSTED_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1
             and stat.S_IMODE(st.st_mode)==mode and 0<st.st_size<=262144,
             "MILTER_ADMISSION_TRUSTED_SOURCE")
        raw=f.read(262145)
    need(len(raw)==st.st_size and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==pin,
         "MILTER_ADMISSION_SOURCE_PIN")
    m=types.ModuleType(path.stem.replace("-","_"));m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m,raw
def original_authority():
    d,guard=trusted_module(ORIGINAL_GUARD,ORIGINAL_GUARD_BLOB,0o444)
    p,profile=d.inspect_profile()
    boot=p.old("elite-private-bootstrap-supervisor.py")
    installer=p.old("elite-private-runtime-install.py")
    admission=installer.load_admission()
    d.root_directory(d.DURABLE_DIR,0o700)
    base=p.read(p.STEADY_PATH,65536,0o644)
    drop=p.read(d.DROPIN,65536,0o644)
    need(base==p.steady_unit().encode() and drop==d.DURABLE_DROPIN.encode(),
         "MILTER_ADMISSION_ORIGINAL_UNIT")
    read=lambda name,bound,mode:p.read(p.ETC/name,bound,mode)
    cfg=read("config.json",8192,0o600)
    accounts=read("accounts.json",16384,0o600)
    bootstrap=read("bootstrap-evidence.json",32768,0o600)
    qual=read("qualification-evidence.json",32768,0o600)
    original=p.read(d.DURABLE_DIR/"original-steady-policy.json",16384,0o400)
    restore=p.read(d.DURABLE_DIR/"restore-witness.json",8192,0o400)
    grant=p.read(d.DURABLE_DIR/"grant.json",8192,0o400)
    sig=p.read(d.DURABLE_DIR/"grant.sig",64,0o400)
    now=int(time.time())
    with admission.trusted_file(admission.KEY,4096) as key:pub=key.read(4097)
    need(sha(pub)==d.historical_owner_key(p,installer,now),"MILTER_ADMISSION_HISTORICAL_KEY")
    d.authorize_start_transaction(admission,(profile,cfg,accounts,bootstrap,qual,original),
        pub,base,drop,guard,restore,grant,sig,now)
    d.check_restore_archive(installer,restore)
    doc=d.strict(cfg)
    need(doc==p.config(doc["authSecret"]["secret"]),"MILTER_ADMISSION_CONFIG")
    p.verify_pg_isolation(doc["authSecret"]["secret"])
    acct=pwd.getpwnam(p.USER)
    with installer.trusted_open(p.RUNTIME,d.BINARY_BYTES,0o550) as f:
        st=os.fstat(f.fileno())
        need(st.st_gid==acct.pw_gid and st.st_size==d.BINARY_BYTES and
             hashlib.file_digest(f,"sha256").hexdigest()==d.BINARY,"MILTER_ADMISSION_BINARY")
    need(p.unit_identity(boot)["ActiveState"]=="inactive" and not os.path.lexists(p.ETC/"recovery-admin"),
         "MILTER_ADMISSION_RECOVERY_STATE")
    return d,p,boot,{"original_grant_sha256":sha(grant),"original_signature_sha256":sha(sig),
        "owner_public_key_sha256":sha(pub),"original_profile_sha256":sha(profile),
        "original_guard_sha256":sha(guard),"original_unit_sha256":sha(base),
        "original_dropin_sha256":sha(drop),"restore_witness_sha256":sha(restore)},d.strict(grant)["not_after"]
def host_preflight():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "MILTER_ADMISSION_ELITE_ROOT")
    own=Path(__file__)
    ds=own.parent.lstat()
    need(own.is_absolute() and stat.S_ISDIR(ds.st_mode) and ds.st_uid==0 and
         stat.S_IMODE(ds.st_mode)==0o700,"MILTER_ADMISSION_PRIVATE_REVIEW")
    m,_=trusted_module(own.with_name(INSTREAM),INSTREAM_BLOB,0o600)
    modules={n:m.source(own.with_name(n),pin) for n,pin in m.PINS.items()}
    helper=modules["elite-mail-native-milter-shared-temp-repair.py"]
    retarget=modules["elite-mail-native-milter-bridge-retarget.py"]
    bridge=modules["elite-mail-clamav-loopback-bridge-install.py"]
    scanner=modules["elite-mail-native-scanner-install.py"]
    front=modules["original-elite-mail-public-frontdoor-contract.py"]
    dataqa=modules["elite-mail-native-milter-data-qa.py"]
    import fcntl
    bridge.trusted_dir(retarget.ETC)
    fd=os.open(retarget.ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        d,p,boot,pins,until=original_authority()
        pid=d.verify_active_durable_candidate(p,boot)
        baseline=bridge.protected()
        files,_=m.verify_new(helper,retarget,bridge,scanner,front,dataqa)
        uid=pwd.getpwnam(p.USER).pw_uid
        for path,(_,target) in retarget.target_files(bridge,bridge.contract(),uid).items():
            need(helper.read_fixed(path,0o644,65536)==target,"MILTER_ADMISSION_BRIDGE_TARGET")
            files[path]=(target,0o644)
        fence=bridge.read_root(bridge.RULES,65536)
        need(fence==bridge.fence_rules(uid),"MILTER_ADMISSION_FENCE_FILE")
        bridge.verify_fence(uid);bridge.uid_probe(p.USER,"allowed")
        bridge.verify_bridge_units(True);bridge.uid_probe("nobody","denied")
        need(bridge.protected()==baseline and d.verify_active_durable_candidate(p,boot)==pid,
             "MILTER_ADMISSION_CANDIDATE_DRIFT")
        pins["scanner_bridge_plan_sha256"]=sha(canonical(
            {str(path):sha(raw) for path,(raw,_) in files.items()}|{str(bridge.RULES):sha(fence)}))
        pins["registry_contract_sha256"]=sha(canonical(registry_contract()))
        return {"scope":"READ_ONLY_PRIVATE_MILTER_ADMISSION_PREFLIGHT",
            "original_signed_grant_verified":True,"restore_archive_verified":True,
            "candidate_pid":pid,"scanner_and_private_bridge_verified":True,
            "original_grant_not_after":until,"observed_pins":pins,
            "old_connect_ports":[55433],"proposed_connect_ports":[55433,7357],
            "new_launch_guard_dropin_required":True,"registry_mutation":False,
            "native_smtp_data_verified":False,"public_cutover":False}
    finally:os.close(fd)
if __name__=="__main__":
    import sys
    try:
        need(sys.argv[1:]==["--preflight"],"MILTER_ADMISSION_READ_ONLY")
        print(json.dumps(host_preflight(),sort_keys=True),flush=True)
    except BaseException as e:
        reason=str(e)
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason=type(e).__name__.upper()
        print("KMJ_MILTER_ADMISSION_BLOCKED="+reason,flush=True)
        sys.exit(2)
