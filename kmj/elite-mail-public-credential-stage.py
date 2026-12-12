#!/usr/bin/python3
"""Owner-signed initial public TLS credential staging, not public cutover.

No existing credential replacement, registry changes, network access, live
mail restart or incumbent stop. The transient rehearsal is network-denied.
Renewal requires a separate reviewed operation; no automatic rotation here.
"""
import fcntl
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

DIR=Path("/etc/kmj-mail-engine/public-proxy")
BASE=Path("/usr/local/libexec/kmj-mail-engine")
ADMISSION=Path("/etc/kmj-mail-engine/production-candidate/native-milter-admission")
OWNER=Path("/etc/kmj-mail-engine/staging/owner-ed25519.pub")
LIVE=Path("/etc/letsencrypt/live/mail.kmjtechno.com")
ARCHIVE=Path("/etc/letsencrypt/archive/mail.kmjtechno.com")
PINS={"elite-private-milter-requalification.py":"53f9772571e8f269c2ae5731227a09fd299e9081",
      "elite-private-milter-install.py":"3d3ab5029d5e07fe11bb94cdca542595bf72acb1",
      "elite-mail-public-native-prebind.py":"2bfd24324cc4215cfac6eb42219eed4eb1146c3d"}
SCOPE="OWNER_INITIAL_PUBLIC_TLS_CREDENTIAL_STAGE_ONLY"
WINDOW=900
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C","SYSTEMD_PAGER":"cat"}
HEX=re.compile("[a-f0-9]{64}")

class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def canonical(doc):return (json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode()
def strict(raw):
    need(type(raw) is bytes and 0<len(raw)<=32768,"TLS_STAGE_JSON_BOUND")
    def pairs(rows):
        d={}
        for k,v in rows:
            need(k not in d,"TLS_STAGE_JSON_DUPLICATE");d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,
        parse_constant=lambda _:(_ for _ in ()).throw(Refused("TLS_STAGE_JSON_NONFINITE")))
def parents(path):
    for p in reversed(path.parents):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "TLS_STAGE_PARENT")
def directory(path,private=False):
    parents(path);s=path.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0 and
         not s.st_mode&0o022 and (not private or stat.S_IMODE(s.st_mode)==0o700),
         "TLS_STAGE_DIRECTORY")
def read(path,modes,bound=65536):
    parents(path)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1
             and stat.S_IMODE(s.st_mode) in modes and 0<s.st_size<=bound,
             "TLS_STAGE_FILE")
        raw=f.read(bound+1);after=os.fstat(f.fileno())
    fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_mode","st_uid","st_gid","st_nlink")
    need(len(raw)==s.st_size and all(getattr(s,k)==getattr(after,k) for k in fields),
         "TLS_STAGE_FILE_DRIFT")
    return raw
def fsync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def write_new(path,raw,mode=0o400):
    parents(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
    fsync_dir(path.parent)
    need(read(path,(mode,),max(len(raw),1))==raw,"TLS_STAGE_WRITE_READBACK")
def run(args,code,timeout=30):
    p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL,env=ENV,timeout=timeout,check=False)
    need(p.returncode==0 and len(p.stdout)<=262144,code)
    return p.stdout
def generation(cert,key):
    need(cert.parent==key.parent==ARCHIVE,"TLS_STAGE_CERTBOT_ARCHIVE")
    c=re.fullmatch(r"fullchain([1-9][0-9]{0,8})\.pem",cert.name)
    k=re.fullmatch(r"privkey([1-9][0-9]{0,8})\.pem",key.name)
    need(c is not None and k is not None and c[1]==k[1],"TLS_STAGE_CERTBOT_GENERATION")
    return int(c[1])
def source():
    directory(LIVE);directory(ARCHIVE)
    links=[LIVE/"fullchain.pem",LIVE/"privkey.pem"]
    for p in links:
        s=p.lstat();need(stat.S_ISLNK(s.st_mode) and s.st_uid==0,"TLS_STAGE_CERTBOT_LINK")
    cp,kp=[p.resolve(strict=True) for p in links]
    n=generation(cp,kp)
    cert=read(cp,(0o400,0o444,0o600,0o644))
    key=read(kp,(0o400,0o600))
    openssl="/usr/bin/openssl"
    public=run([openssl,"x509","-in",str(cp),"-pubkey","-noout"],"TLS_STAGE_CERT")
    key_public=run([openssl,"pkey","-in",str(kp),"-pubout","-passin","pass:"],"TLS_STAGE_KEY")
    need(public==key_public,"TLS_STAGE_KEYPAIR")
    run([openssl,"verify","-CAfile","/etc/ssl/certs/ca-certificates.crt",
        "-untrusted",str(cp),"-verify_hostname","mail.kmjtechno.com",
        "-purpose","sslserver",str(cp)],"TLS_STAGE_PUBLIC_TRUST")
    run([openssl,"x509","-in",str(cp),"-checkend","86400","-noout"],"TLS_STAGE_CERT_EXPIRY")
    der=run([openssl,"x509","-in",str(cp),"-outform","DER"],"TLS_STAGE_LEAF")
    need([p.resolve(strict=True) for p in links]==[cp,kp] and
         read(cp,(0o400,0o444,0o600,0o644))==cert and read(kp,(0o400,0o600))==key,
         "TLS_STAGE_SOURCE_ROTATED")
    return {"generation":n,"cert_sha256":sha(cert),"key_sha256":sha(key),"leaf_sha256":sha(der)},cert,key
def package(attempt):
    directory(attempt,True)
    need(attempt.parent==Path("/root") and re.fullmatch(r"kmj-mail-public-stage\.[A-Za-z0-9]{6,32}",attempt.name),
         "TLS_STAGE_ATTEMPT")
    out={}
    for name,pin in PINS.items():
        raw=read(attempt/name,(0o600,),262144)
        need(blob(raw)==pin,"TLS_STAGE_REVIEWED_MODULE")
        out[name]=raw
    return out
def authority(attempt):
    # Exact reviewed helper verifies original signed admission and live private
    # process. Prepare mode performs no SMTP or registry write.
    raw=run(["/usr/bin/python3","-I","-B",str(attempt/"elite-private-milter-requalification.py"),
        "--prepare-quiescent-staging-authorization","--confirm",
        "OWNER_PREPARE_PRIVATE_QUIESCENT_QA"],"TLS_STAGE_ORIGINAL_AUTHORITY",120)
    lines=raw.splitlines()
    need(len(lines)==2 and lines[0]==b"KMJ_MAIL_PRODUCTION_CANDIDATE_PG_ISOLATION=PASS",
         "TLS_STAGE_AUTHORITY_FORMAT")
    q=strict(lines[1]);grant=read(ADMISSION/"grant.json",(0o400,),8192)
    key=read(OWNER,(0o400,0o444,0o600,0o644),4096)
    need(q.get("scope")=="OWNER_PRIVATE_SMTP_QA_WITH_QUIESCENT_STAGING_V1" and
         q.get("historical_grant_sha256")==sha(grant) and
         strict(grant).get("owner_public_key_sha256")==sha(key),"TLS_STAGE_OWNER_PIN")
    return {k:v for k,v in q.items() if k not in ("issued_at","expires_at")},key
def request(own,auth,key,pins,now):
    return {"schema":"KMJ_PUBLIC_TLS_CREDENTIAL_STAGE_V1","scope":SCOPE,
        "host":"KMJ-elite","driver_sha256":sha(own),"modules":PINS,
        "authority":auth,"owner_public_key_sha256":sha(key),"certificate":pins,
        "issued_at":now,"expires_at":now+WINDOW,"public_cutover":False}
def validate_grant(raw,expected,now):
    d=strict(raw)
    need(type(d) is dict and set(d)==set(expected) and
         all(type(d[k]) is type(v) and d[k]==v for k,v in expected.items()
             if k not in ("issued_at","expires_at")),"TLS_STAGE_GRANT_DRIFT")
    issued,expires=d["issued_at"],d["expires_at"]
    need(type(issued) is type(expires) is int and 0<issued<=now<expires<=issued+WINDOW,
         "TLS_STAGE_GRANT_EXPIRED")
    return d
def absent(path):
    need(not os.path.lexists(path),"TLS_STAGE_EXISTING_ARTIFACT")
def signature(attempt,key,raw,sig):
    # Key is pinned by the original verified authority. Recheck all input bytes
    # around OpenSSL; no secret or private key is passed to this verifier.
    need(len(sig)==64 and read(OWNER,(0o400,0o444,0o600,0o644),4096)==key,
         "TLS_STAGE_SIGNATURE_SCOPE")
    run(["/usr/bin/openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",str(OWNER),
        "-in",str(attempt/"stage-request.json"),"-sigfile",str(attempt/"stage-request.sig")],
        "TLS_STAGE_SIGNATURE")
    need(read(OWNER,(0o400,0o444,0o600,0o644),4096)==key and
         read(attempt/"stage-request.json",(0o400,),32768)==raw and
         read(attempt/"stage-request.sig",(0o400,),64)==sig,"TLS_STAGE_SIGNATURE_DRIFT")
def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "TLS_STAGE_ROOT_HOST")
    need(sys.argv[1:] in (["--prepare"],["--stage","--confirm","OWNER_STAGE_PUBLIC_TLS_CREDENTIALS_ONLY"]),
         "TLS_STAGE_OPERATION")
    own=Path(__file__).absolute();attempt=own.parent
    own_raw=read(own,(0o600,),262144);modules=package(attempt)
    pins,cert,key_bytes=source();auth,owner=authority(attempt)
    expected=request(own_raw,auth,owner,pins,int(time.time()))
    if sys.argv[1:]==["--prepare"]:
        write_new(attempt/"stage-request.json",canonical(expected))
        print("TLS_STAGE_REQUEST=PREPARED_NOT_AUTHORIZED",flush=True);return
    raw=read(attempt/"stage-request.json",(0o400,),32768)
    sig=read(attempt/"stage-request.sig",(0o400,),64)
    grant=validate_grant(raw,expected,int(time.time()))
    signature(attempt,owner,raw,sig)
    # Separate root-local lock. The operation never stops or starts mail,
    # modifies a registry, or touches the incumbent TLS files.
    parent=DIR.parent;directory(parent)
    lock=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if not os.path.lexists(DIR):
            DIR.mkdir(mode=0o700);fsync_dir(parent)
        directory(DIR,True);directory(BASE)
        cert_path=DIR/"kmj-public-fullchain.pem";key_path=DIR/"kmj-public-privkey.pem"
        helper=BASE/"elite-mail-public-native-prebind.py";helper_raw=modules[helper.name]
        absent(cert_path);absent(key_path)
        if os.path.lexists(helper):need(read(helper,(0o444,),262144)==helper_raw,"TLS_STAGE_HELPER_COLLISION")
        def guard():
            need(time.time()<grant["expires_at"] and package(attempt)==modules and
                 read(own,(0o600,),262144)==own_raw and authority(attempt)==(auth,owner)
                 and source()==(pins,cert,key_bytes),"TLS_STAGE_AUTHORITY_DRIFT")
            signature(attempt,owner,raw,sig)
            return True
        guard()
        write_new(attempt/"stage-intent.json",canonical({"schema":"KMJ_TLS_STAGE_INTENT_V1",
            "grant_sha256":sha(raw),"public_cutover":False}))
        if not os.path.lexists(helper):write_new(helper,helper_raw,0o444)
        write_new(cert_path,cert);write_new(key_path,key_bytes)
        m=types.ModuleType("reviewed_prebind");m.__file__=str(helper)
        exec(compile(helper_raw,str(helper),"exec"),m.__dict__)
        need(m.certificate_pins(cert,key_bytes)=={k:v for k,v in pins.items() if k!="generation"},
             "TLS_STAGE_CERT_PIN_READBACK")
        result=m.rehearse_credentials(guard,expected_helper_sha256=sha(helper_raw),
             expected_cert_sha256=pins["cert_sha256"],expected_key_sha256=pins["key_sha256"])
        need(result=={"scope":"ACTUAL_TRANSIENT_SYSTEMD_CREDENTIAL_ACCESS_ONLY",
            "service_uid_read_only_credentials_verified":True,"candidate_unit_credentials_verified":False,
            "native_restart_verified":False,"public_cutover":False,"production_ready":False}
            and guard(),"TLS_STAGE_REHEARSAL_RECEIPT")
        receipt={"schema":"KMJ_INITIAL_PUBLIC_TLS_CREDENTIAL_STAGE_COMPLETE_V1",
            "grant_sha256":sha(raw),"leaf_sha256":pins["leaf_sha256"],
            "certificate_generation":pins["generation"],"credential_rehearsal":result,
            "native_registry_changed":False,"renewal_verified":False,"public_cutover":False,
            "production_ready":False}
        write_new(attempt/"stage-completion.json",canonical(receipt))
        print(json.dumps(receipt,sort_keys=True),flush=True)
        print("TLS_CREDENTIAL_STAGE=PASS",flush=True)
    finally:os.close(lock)
if __name__=="__main__":
    try:main()
    except Exception as e:
        reason=str(e) if type(e) is Refused else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason="TLS_STAGE_REFUSED"
        print("TLS_CREDENTIAL_STAGE_BLOCKED="+reason,flush=True)
        print("NO_AUTOMATIC_RETRY_PRESERVE_EVIDENCE",flush=True)
        sys.exit(2)
