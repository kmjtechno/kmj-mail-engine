#!/usr/bin/python3
"""One-use independently reviewed staging recovery projection driver.

Prepare creates only a root-only unsigned observation request. Observe requires
its fresh owner Ed25519 signature and exact merged independent review. It may
start/stop the pre-existing private staging recovery unit, with its existing
native runtime and confinement. It sends ONLY SystemSettings/get and
Certificate/get. No registry set, new admission, TLS install, receipt renewal,
DB restore, public service or production change. A native recovery start can
perform its own internal database activity; this is not a DB read-only promise.
"""
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import stat
import subprocess
import sys
import time
import types
from urllib.request import Request,urlopen

HERE=Path(__file__).resolve().parent
REPO="kmjtechno/kmj-mail-engine"
VERIFIER_HEAD="c54b48709b7e43636a9365a312a8d9c489d6a266"
VERIFIER_SHA="956448ceb58320794384772d1e0fb284691ca3246d2d88e7444a4551bc5ca895"
BASE=Path("/usr/local/libexec/kmj-mail-engine")
ETC=Path("/etc/kmj-mail-engine/staging")
SCOPE="KMJ_STAGING_RECOVERY_READ_ONLY_OBSERVATION_V1"
MAX_WINDOW=900
KEY_SHA="187d0e53e2eac18d48c2e85df5225bb97a57bd114646a7809885222bc30d2382"
FILES=("elite-private-staging-recovery-observation.py","elite-private-staging-renewal-evidence.py",
       "elite-private-staging-renewal-contract.py","elite-private-staging-tls-rotation.py",
       "elite-private-runtime-preflight.py","elite-staging-admission.py")
HEX=re.compile(r"[a-f0-9]{64}")
ATTEMPT=re.compile(r"kmj-stage-observe-[a-f0-9]{32}")
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(d):return (json.dumps(d,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def load(path,raw):
    m=types.ModuleType(path.stem.replace("-","_"));m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m
def trusted(path,limit,mode=None):
    need(path.is_absolute(),"OBS_PATH")
    for p in path.parents:
        s=p.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,"OBS_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and
             not s.st_mode&0o7022 and 0<s.st_size<=limit and
             (mode is None or stat.S_IMODE(s.st_mode)==mode),"OBS_FILE")
        raw=f.read(limit+1);need(len(raw)==s.st_size,"OBS_FILE_DRIFT");return raw
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def write_new(path,raw,mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        os.fchmod(f.fileno(),mode);f.write(raw);f.flush();os.fsync(f.fileno())
    syncdir(path.parent)
def reviewed(pr,head):
    need(type(pr) is int and pr>111 and re.fullmatch("[a-f0-9]{40}",head),"OBS_REVIEW_ID")
    base="https://raw.githubusercontent.com/"+REPO+"/"
    url=base+VERIFIER_HEAD+"/kmj/elite-private-bootstrap-resume.py"
    with urlopen(Request(url,headers={"User-Agent":"KMJ-Staging-Observation"}),timeout=20) as r:
        raw=r.read(262145)
    need(len(raw)<=262144 and sha(raw)==VERIFIER_SHA,"OBS_VERIFIER_PIN")
    verifier=load(BASE/"elite-private-bootstrap-resume.py",raw)
    review=verifier.verify_merged_approval(pr,head)
    need(review["head"]==head and review["pr"]==pr,"OBS_REVIEW_DRIFT")
    pins={}
    for name in FILES:
        local=trusted(HERE/name,262144,0o600)
        remote=verifier.fetch(base+head+"/kmj/"+name,262144)
        need(local==remote,"OBS_EXACT_REVIEWED_SOURCE")
        pins[name]=sha(local)
    # Original approved recovery launcher, confinement, unit and transport.
    v=verifier.verify_merged_approval(29,verifier.ORIGINAL_HEAD)
    need(v["review_id"]>=6202172208,"OBS_HISTORICAL_REVIEW")
    original=verifier.ORIGINAL_ARTIFACTS
    modules={}
    for name,digest in original.items():
        if name=="elite-private-reviewed-deploy.py":continue
        if name.endswith(".service.example"):
            path=Path("/etc/systemd/system")/name.removeprefix("elite-private-").replace(".service.example",".service")
            path=path.with_name("kmj-mail-engine-"+path.name)
            mode=0o644
        elif name=="elite-private-runtime-preflight.py":
            path=BASE.parent/"kmj-mail-engine-staging-runtime-preflight.py";mode=0o444
        else:path=BASE/name;mode=0o444
        data=trusted(path,262144,mode)
        need(sha(data)==digest,"OBS_INSTALLED_ORIGINAL_DRIFT")
        modules[name]=data
    return verifier,review,pins,modules
def local_module(name):
    path=HERE/(name+".py")
    spec=importlib.util.spec_from_file_location(name.replace("-","_"),path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def request(*,attempt,pr,head,review_sha,source_pins,evidence_sha,issued,expires):
    need(ATTEMPT.fullmatch(attempt) and type(pr) is int and pr>111 and
         re.fullmatch("[a-f0-9]{40}",head) and type(issued) is type(expires) is int and
         0<issued<expires<=issued+MAX_WINDOW,"OBS_REQUEST_WINDOW")
    need(type(source_pins) is dict and set(source_pins)==set(FILES) and
         all(type(x) is str and HEX.fullmatch(x) for x in
             [review_sha,evidence_sha,*source_pins.values()]),"OBS_REQUEST_PINS")
    return {"schema":SCOPE,"attempt":attempt,"host":"KMJ-elite","pr":pr,"head":head,
            "review_sha256":review_sha,"source_pins":dict(source_pins),
            "local_evidence_sha256":evidence_sha,"owner_public_key_sha256":KEY_SHA,
            "issued_at":issued,"expires_at":expires,
            "registry_methods":["SystemSettings/get","Certificate/get"],
            "recovery_port":28444,"registry_write_authorized":False,"public_cutover":False}
def verify_request(raw,sig,key,expected,now,renew):
    need(type(now) is int and expected["issued_at"]<=now<expected["expires_at"],
         "OBS_REQUEST_EXPIRED")
    need(sha(key)==KEY_SHA and raw==canonical(expected),"OBS_REQUEST_DRIFT")
    renew.verify_signature_bytes(key,raw,sig)
def exact_attempt(path):
    need(path.parent==Path("/root") and ATTEMPT.fullmatch(path.name),"OBS_ATTEMPT")
    s=path.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0 and
         stat.S_IMODE(s.st_mode)==0o700,"OBS_ATTEMPT_DIR")
def read_projection(call,guard,rotation,expected_leaf):
    props=["id","defaultHostname","defaultCertificateId","includeSecrets"]
    need(guard() is True,"OBS_GUARD")
    reply=call("SystemSettings","get",{"properties":props})
    sysrow=rotation.one(reply,set(props))
    need(sysrow["defaultHostname"]==rotation.HOST and sysrow["includeSecrets"] is False,
         "OBS_SYSTEM_SCOPE")
    def read():return rotation.observe(call,guard,system_id=sysrow["id"],
                                       certificate_id=sysrow["defaultCertificateId"])
    a=read();b=read()
    need(a==b and a["leaf_der_sha256"]==expected_leaf,"OBS_PROJECTION_DRIFT")
    return a
def read_only_call(orchestration,transport):
    props=["id","defaultHostname","defaultCertificateId","includeSecrets"]
    def call(obj,op,args):
        need(op=="get" and type(args) is dict,"OBS_READ_ONLY")
        if obj=="SystemSettings":
            need(args.get("properties")==props and set(args) in
                 ({"properties"},{"ids","properties"}),"OBS_SYSTEM_PROJECTION")
            if "ids" in args:
                need(type(args["ids"]) is list and len(args["ids"])==1 and
                     re.fullmatch("[A-Za-z0-9_-]{1,255}",args["ids"][0]),"OBS_SYSTEM_ID")
        elif obj=="Certificate":
            need(args=={"properties":["id","certificate"]},"OBS_CERT_PROJECTION")
        else:raise Refused("OBS_METHOD_SCOPE")
        return orchestration.call(transport,obj,op,args)
    return call
def pg_scope(cfg,*,idle):
    port=cfg.get("port")
    need(cfg.get("database")=="kmj_mail_engine_staging" and
         cfg.get("authUsername")=="kmj_mail_engine_staging_svc" and cfg.get("host")=="127.0.0.1" and
         type(port) is int and 1<=port<=65535 and port!=55433,"OBS_STAGING_DB_SCOPE")
    sql="""SELECT EXISTS(SELECT 1 FROM pg_database d JOIN pg_roles r ON d.datdba=r.oid
        WHERE d.datname='kmj_mail_engine_staging' AND r.rolname='kmj_mail_engine_staging_svc'
        AND d.datallowconn AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolcreatedb
        AND NOT r.rolcreaterole AND NOT r.rolreplication AND NOT r.rolbypassrls)
        AND NOT EXISTS(SELECT 1 FROM pg_stat_activity
        WHERE (datname='kmj_mail_engine_staging' OR usename='kmj_mail_engine_staging_svc')
        AND """+("TRUE" if idle else """(datname IS DISTINCT FROM 'kmj_mail_engine_staging'
        OR usename IS DISTINCT FROM 'kmj_mail_engine_staging_svc'
        OR client_addr IS DISTINCT FROM '127.0.0.1'::inet)""")+");"
    env={"PATH":"/usr/bin:/bin","LC_ALL":"C","PGCONNECT_TIMEOUT":"4",
         "PGPASSFILE":"/dev/null","PGSERVICEFILE":"/dev/null",
         "PGOPTIONS":"-c default_transaction_read_only=on -c statement_timeout=5000"}
    p=subprocess.run(["/usr/sbin/runuser","-u","postgres","--","/usr/bin/psql",
        "-h","/var/run/postgresql","-p",str(port),"-d","postgres",
        "-X","-w","-qAt","-v","ON_ERROR_STOP=1","-c",sql],
        env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
    need(p.returncode==0 and p.stdout.strip()==b"t","OBS_STAGING_DB_SESSION_DRIFT")
def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "OBS_ELITE_ROOT")
    need(len(sys.argv)==10 and sys.argv[1] in ("--prepare","--observe"),"OBS_ARGS")
    mode=sys.argv[1];pr=int(sys.argv[2]);head=sys.argv[3];attempt=Path(sys.argv[4])
    bundle,backup=Path(sys.argv[5]),Path(sys.argv[6]);expected_pins=sys.argv[7:10]
    verifier,review,source_pins,modules=reviewed(pr,head)
    ev=local_module("elite-private-staging-renewal-evidence")
    renew=ev.renew
    evidence=ev.collect(bundle,backup,*expected_pins)
    need(evidence["owner_public_key_sha256"]==KEY_SHA,"OBS_REVIEWED_OWNER_KEY_PIN")
    review_sha=sha(canonical(review));evidence_sha=sha(canonical(evidence))
    if mode=="--prepare":
        need(attempt.parent==Path("/root") and ATTEMPT.fullmatch(attempt.name),"OBS_ATTEMPT")
        now=int(time.time());os.mkdir(attempt,0o700);exact_attempt(attempt);syncdir(attempt.parent)
        doc=request(attempt=attempt.name,pr=pr,head=head,review_sha=review_sha,
                    source_pins=source_pins,evidence_sha=evidence_sha,issued=now,expires=now+MAX_WINDOW)
        write_new(attempt/"observation-request.json",canonical(doc),0o400)
        print("KMJ_STAGING_OBSERVATION_REQUEST=READY_UNSIGNED")
        print("REQUEST_SHA256="+sha(canonical(doc)));return
    exact_attempt(attempt)
    raw=trusted(attempt/"observation-request.json",16384,0o400)
    sig=trusted(attempt/"observation-request.sig",64,0o400)
    doc=renew.strict(raw)
    expected=request(attempt=attempt.name,pr=pr,head=head,review_sha=review_sha,source_pins=source_pins,
                     evidence_sha=evidence_sha,issued=doc["issued_at"],expires=doc["expires_at"])
    key_path=ETC/"owner-ed25519.pub"
    key=trusted(key_path,4096)
    verify_request(raw,sig,key,expected,int(time.time()),renew)
    need(int(time.time())+180<expected["expires_at"],"OBS_TOO_NEAR_EXPIRY")
    # Serialize only this staging operation; never hold a production lock.
    fd=os.open(ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        write_new(attempt/"observation-used.json",canonical({"request_sha256":sha(raw),"used_at":int(time.time())}),0o400)
        boot=load(BASE/"elite-private-bootstrap-supervisor.py",modules["elite-private-bootstrap-supervisor.py"])
        orchestration=boot.load("elite-private-recovery-orchestration.py",modules["elite-private-recovery-orchestration.py"])
        transport=boot.load("elite-private-recovery-transport.py",modules["elite-private-recovery-transport.py"])
        contract=boot.load("elite-private-bootstrap-contract.py",modules["elite-private-bootstrap-contract.py"])
        cfg=boot.root_read(boot.CONFIG,8192,0o600)
        need(sha(cfg)==evidence["config_sha256"],"OBS_CONFIG_DRIFT")
        verifier.read_persisted(boot,cfg,contract)
        cfgdoc=renew.strict(cfg)
        pg_scope(cfgdoc,idle=True)
        before=ev.snapshot()
        need(before[boot.UNIT]["ActiveState"]=="inactive","OBS_RECOVERY_NOT_INACTIVE")
        boot.identity(boot.show(boot.UNIT));boot.ports_free(boot.PORTS);boot.existing_mail()
        need(not os.path.lexists(boot.CREDENTIAL),"OBS_EXISTING_CREDENTIAL")
        probe=boot.run(["/usr/bin/python3","-I","-B",str(BASE/"elite-private-network-probe.py"),"--verify-host-only"],timeout=100)
        need(probe.returncode==0 and b"KMJ_MAIL_NETWORK_ENFORCEMENT=LANDLOCK_SECCOMP_AND_HOST_IP_FILTER_PASS" in probe.stdout.splitlines(),
             "OBS_NETWORK_ENFORCEMENT")
        need(int(time.time())+140<expected["expires_at"] and ev.snapshot()==before,"OBS_PRESTART_DRIFT")
        pg_scope(cfgdoc,idle=True)
        # A fresh scope-only recovery password, never output or retained after
        # verified stop. Existing staging accounts, DB and TLS are not edited.
        password=secrets.token_urlsafe(48)
        boot.write_new(boot.CREDENTIAL,(password+"\n").encode("ascii"))
        attempted=False;stopped=False
        try:
            attempted=True;pid=boot.start()
            def guard():
                need(int(time.time())<expected["expires_at"] and boot.current_pid()==pid,
                     "OBS_LEASE_EXPIRED_OR_PID_DRIFT")
                need(sha(boot.root_read(boot.CONFIG,8192,0o600))==evidence["config_sha256"],
                     "OBS_CONFIG_DRIFT")
                for unit in ("kmj-mail-engine-staging.service","kmj-mail-engine-qualification.service"):
                    s=boot.show(unit);need(s["ActiveState"] in ("inactive","failed") and s["MainPID"]=="0","OBS_STAGING_WRITER_DRIFT")
                boot.existing_mail()
                pg_scope(cfgdoc,idle=False)
                for unit in ("kmj-mail-engine-production-candidate.service","kmj-mail-engine-production-candidate-recovery.service"):
                    s=boot.show(unit)
                    need(s["MainPID"]==before[unit]["MainPID"] and s["ActiveState"]==before[unit]["ActiveState"],
                         "OBS_PRODUCTION_DRIFT")
                return True
            rotation=local_module("elite-private-staging-tls-rotation")
            wire=transport.RecoveryTransport(password,lambda local,remote:
                guard() is True and boot.peer_guard(pid,local,remote) is True)
            projection=read_projection(read_only_call(orchestration,wire),guard,rotation,
                                       evidence["historical_tls"]["leaf_der_sha256"])
        finally:
            if attempted:
                boot.stop();stopped=True
            if stopped:
                need(boot.root_read(boot.CREDENTIAL,130,0o600)==(password+"\n").encode("ascii"),
                     "OBS_CREDENTIAL_DRIFT")
                boot.CREDENTIAL.unlink();boot.syncdir(boot.CREDENTIAL.parent)
        pg_scope(cfgdoc,idle=True)
        after=ev.snapshot()
        need(all(after[u]==before[u] for u in before if u!=boot.UNIT),"OBS_INCUMBENT_DRIFT")
        result={"schema":"KMJ_STAGING_CERTIFICATE_REGISTRY_PROJECTION_V1",
                "request_sha256":sha(raw),"projection":projection,
                "certificate_registry_projection_sha256":sha(canonical(projection)),
                "recovery_stopped":True,"registry_write_performed":False,
                "physical_writer_exclusion_verified":False,"live_tls_verified":False,
                "current_activation_receipt_issued":False,"public_cutover":False}
        write_new(attempt/"projection.json",canonical(result),0o400)
        print(json.dumps(result,sort_keys=True))
    finally:os.close(fd)
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("KMJ_STAGING_OBSERVATION=BLOCKED_"+(str(e) if isinstance(e,Refused) else type(e).__name__),flush=True)
        raise SystemExit(2)
