#!/usr/bin/python3
"""Read-only Elite staging renewal evidence, never admission or execution.

Only root-owned fixed staging files and explicitly scoped prepared bundle/backup
paths are read. Historical validity is not current authority. The caller must
obtain a separate independent review and owner-signed physical rotation grant.
No service, database, registry, credential or TLS file mutation.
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

HERE=Path(__file__).resolve().parent
def module(name):
    path=HERE/(name+".py")
    spec=importlib.util.spec_from_file_location(name.replace("-","_"),path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
renew=module("elite-private-staging-renewal-contract")
pre=module("elite-private-runtime-preflight")
ETC=Path("/etc/kmj-mail-engine/staging")
RUNTIME=Path("/opt/kmj-mail-engine/staging/releases")/renew.SOURCE
CANDIDATE=Path("/var/lib/kmj-mail-engine/staging/candidates")/renew.SOURCE
HOST="mail.kmj-elite-staging.test"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","OPENSSL_CONF":"/dev/null"}
HEX=re.compile(r"[a-f0-9]{64}")
MAX_BACKUP=8*1024**3
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def safe_parents(path):
    need(path.is_absolute(),"EVIDENCE_PATH")
    for p in path.parents:
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "EVIDENCE_PARENT")
def opened(path,limit,mode,gid=None):
    safe_parents(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and
             stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=limit and
             (gid is None or s.st_gid==gid),"EVIDENCE_FILE_METADATA")
        return os.fdopen(fd,"rb")
    except BaseException:
        os.close(fd);raise
def read(path,limit,mode,gid=None):
    with opened(path,limit,mode,gid) as f:
        s=os.fstat(f.fileno());raw=f.read(limit+1)
        need(len(raw)==s.st_size,"EVIDENCE_FILE_DRIFT")
        return raw
def digest_file(path,limit,mode,*,gid=None,header=None,size=None):
    with opened(path,limit,mode,gid) as f:
        s=os.fstat(f.fileno())
        need(size is None or s.st_size==size,"EVIDENCE_FILE_SIZE")
        if header is not None:
            need(f.read(len(header))==header,"EVIDENCE_FILE_HEADER");f.seek(0)
        digest=hashlib.file_digest(f,"sha256").hexdigest()
        t=os.fstat(f.fileno())
        need((s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_size,t.st_mtime_ns,t.st_ctime_ns),
             "EVIDENCE_FILE_DRIFT")
        return digest
def bundle_paths(bundle,backup):
    need(type(bundle) is Path or isinstance(bundle,Path),"EVIDENCE_PATH")
    need(bundle.parent==Path("/root") and re.fullmatch(r"kmj-staging-tls-renewal-[a-z0-9_]{8,32}",bundle.name),
         "EVIDENCE_BUNDLE_SCOPE")
    need(backup.name=="staging.pgdump" and backup.parent.parent==Path("/root") and
         re.fullmatch(r"kmj-staging-backup-[a-z0-9_]{8,32}",backup.parent.name),
         "EVIDENCE_BACKUP_SCOPE")
    for d in (bundle,backup.parent):
        safe_parents(d)
        s=d.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0 and
             stat.S_IMODE(s.st_mode)==0o700,"EVIDENCE_DIRECTORY_SCOPE")
    need({x.name for x in bundle.iterdir()}=={"ca.pem","server.pem","server.key"},
         "EVIDENCE_BUNDLE_FILE_SET")
def openssl(args,raw=None):
    p=subprocess.run(["/usr/bin/openssl",*args],input=raw,
        stdin=subprocess.DEVNULL if raw is None else None,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,env=ENV)
    need(p.returncode==0 and len(p.stdout)<=32768,"EVIDENCE_TLS_OPENSSL")
    return p.stdout
def pair(ca,cert,key,*,historical):
    # Anonymous local file descriptors, no private material in argv or logs.
    import tempfile
    with tempfile.TemporaryFile() as c,tempfile.TemporaryFile() as l:
        for f,b in ((c,ca),(l,cert)):
            f.write(b);f.flush();f.seek(0)
        for flag,value in (("-verify_hostname",HOST),("-verify_ip","127.0.0.1")):
            args=["/usr/bin/openssl","verify","-CAfile",f"/proc/self/fd/{c.fileno()}",
                  "-purpose","sslserver",flag,value]
            if historical:args.append("-no_check_time")
            p=subprocess.run([*args,f"/proc/self/fd/{l.fileno()}"],pass_fds=(c.fileno(),l.fileno()),
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,env=ENV)
            need(p.returncode==0,"EVIDENCE_TLS_CHAIN")
            c.seek(0);l.seek(0)
    public=openssl(["x509","-pubkey","-noout"],cert)
    need(public==openssl(["pkey","-pubout"],key),"EVIDENCE_TLS_KEYPAIR")
    san=openssl(["x509","-noout","-ext","subjectAltName"],cert).decode("ascii").splitlines()
    need(len(san)==2 and {x.strip() for x in san[1].split(",")}==
         {"DNS:"+HOST,"IP Address:127.0.0.1"},"EVIDENCE_TLS_SAN")
    if not historical:
        for raw in (ca,cert):openssl(["x509","-noout","-checkend","86400"],raw)
    return {"ca_sha256":renew.sha(ca),"leaf_sha256":renew.sha(cert),
            "key_sha256":renew.sha(key),"leaf_der_sha256":renew.sha(openssl(["x509","-outform","DER"],cert))}
def snapshot():
    units=("kmj-mail-engine-staging.service","kmj-mail-engine-recovery.service",
           "kmj-mail-engine-qualification.service","kmj-mail-engine-production-candidate.service",
           "kmj-mail-engine-production-candidate-recovery.service","postfix.service",
           "opendkim.service","postgresql@16-kmjmailprd.service")
    out={}
    for unit in units:
        p=subprocess.run(["/usr/bin/systemctl","show",unit,"-p","LoadState","-p","ActiveState",
             "-p","SubState","-p","MainPID","-p","InvocationID"],capture_output=True,timeout=10,env=ENV)
        need(p.returncode==0 and len(p.stdout)<2048,"EVIDENCE_UNIT_QUERY")
        d=dict(line.split("=",1) for line in p.stdout.decode("ascii").splitlines())
        need(d.get("LoadState")=="loaded","EVIDENCE_UNIT_MISSING")
        out[unit]=d
    for unit in units[:3]:
        need(out[unit]["ActiveState"] in ("inactive","failed") and out[unit]["MainPID"]=="0",
             "EVIDENCE_STAGING_NOT_QUIESCENT")
    for unit in (units[3],units[6],units[7]):
        need(out[unit]["ActiveState"]=="active" and out[unit]["SubState"]=="running" and
             int(out[unit]["MainPID"])>1,"EVIDENCE_INCUMBENT_STATE")
    need(out[units[4]]["ActiveState"]=="inactive" and out[units[4]]["MainPID"]=="0" and
         out[units[5]]["ActiveState"]=="active","EVIDENCE_INCUMBENT_STATE")
    return out
def collect(bundle,backup,expected_backup,expected_ca,expected_leaf):
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "EVIDENCE_ELITE_ROOT")
    need(all(type(v) is str and HEX.fullmatch(v) for v in (expected_backup,expected_ca,expected_leaf)),
         "EVIDENCE_EXPECTED_PIN")
    bundle_paths(bundle,backup);before=snapshot()
    stg=pwd.getpwnam("kmjmailstg")
    need(stg.pw_uid>0 and stg.pw_gid>0,"EVIDENCE_STAGING_ACCOUNT")
    manifest=read(CANDIDATE/"manifest.json",8192,0o400,0)
    historical=renew.historical_manifest(manifest,int(time.time()))
    sig=read(CANDIDATE/"manifest.sig",64,0o400,0)
    # Original admission allows a public key of mode 0400/0444/0600/0644.
    kp=ETC/"owner-ed25519.pub";mode=stat.S_IMODE(kp.lstat().st_mode)
    need(mode in (0o400,0o444,0o600,0o644),"EVIDENCE_OWNER_KEY_MODE")
    key=read(kp,4096,mode,0);renew.verify_signature_bytes(key,manifest,sig)
    runtime_sha=digest_file(RUNTIME/"kmj-mail-engine",renew.BINARY_BYTES,0o550,gid=stg.pw_gid,size=renew.BINARY_BYTES)
    need(runtime_sha==renew.BINARY,"EVIDENCE_RUNTIME_PIN")
    cfg=read(ETC/"config.json",8192,0o600,0)
    receipt_raw=read(RUNTIME/"activation.json",8192,0o440,stg.pw_gid)
    receipt=renew.strict(receipt_raw)
    need(type(receipt.get("issued_at")) is int and receipt["issued_at"]<=int(time.time()),
         "EVIDENCE_RECEIPT_TIME")
    pre.inspect_receipt(receipt_raw,receipt["issued_at"])
    pre.inspect_config(cfg,receipt["config_sha256"])
    old=pair(*(read(ETC/"tls"/n,16384,0o600,0) for n in ("ca.pem","server.pem","server.key")),historical=True)
    new=pair(*(read(bundle/n,16384,0o600,0) for n in ("ca.pem","server.pem","server.key")),historical=False)
    need(new["ca_sha256"]==expected_ca and new["leaf_sha256"]==expected_leaf and
         all(new[k]!=old[k] for k in ("ca_sha256","leaf_sha256","key_sha256")),
         "EVIDENCE_REPLACEMENT_PIN")
    backup_sha=digest_file(backup,MAX_BACKUP,0o600,gid=0,header=b"PGDMP")
    need(backup_sha==expected_backup,"EVIDENCE_BACKUP_PIN")
    need(snapshot()==before,"EVIDENCE_SERVICE_DRIFT")
    return {"schema":"KMJ_STAGING_LOCAL_RENEWAL_EVIDENCE_V1","source_sha":renew.SOURCE,
      "historical_manifest_sha256":historical["historical_manifest_sha256"],
      "historical_manifest_expired":historical["historical_manifest_expired"],
      "historical_signature_sha256":renew.sha(sig),"historical_signature_verified":True,
      "owner_public_key_sha256":renew.sha(key),"independent_owner_key_pin_verified":False,
      "binary_sha256":runtime_sha,"config_sha256":renew.sha(cfg),
      "activation_receipt_sha256":renew.sha(receipt_raw),
      "historical_tls":old,"replacement_tls":new,"staging_backup_sha256":backup_sha,
      "backup_restore_verified_by_this_helper":False,"registry_projection_verified":False,
      "physical_writer_exclusion_verified":False,"live_requalification_verified":False,
      "service_start_authorized":False,"host_mutation":False,"public_cutover":False}
if __name__=="__main__":
    try:
        need(len(sys.argv)==7 and sys.argv[1]=="--inspect-local-evidence-only","EVIDENCE_ARGUMENTS")
        print(json.dumps(collect(Path(sys.argv[2]),Path(sys.argv[3]),*sys.argv[4:]),sort_keys=True))
    except Exception as e:
        print("KMJ_STAGING_LOCAL_RENEWAL_EVIDENCE=BLOCKED_"+(str(e) if isinstance(e,Refused) else type(e).__name__),flush=True)
        raise SystemExit(2)
