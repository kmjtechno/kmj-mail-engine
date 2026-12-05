#!/usr/bin/python3
"""Reviewed fixed Elite staging bootstrap supervisor; not a production deploy.

Requires existing signed admission, exact root-installed modules/unit, separate
owner review policy, dedicated empty database and unused private ports. No
arbitrary commands, paths, units or database selection. Never creates an
activation receipt. Failure stops only the recovery unit, retains DB/data,
and removes only the short-lived credential created by this invocation.
"""
import hashlib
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

SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BASE=Path("/usr/local/libexec/kmj-mail-engine")
SELF=BASE/"elite-private-bootstrap-supervisor.py"
ETC=Path("/etc/kmj-mail-engine/staging")
POLICY=ETC/"approved-private-recovery.json"
CONFIG=ETC/"config.json"
CREDENTIAL=ETC/"recovery-admin"
ACCOUNTS=ETC/"qualification-accounts.json"
EVIDENCE=ETC/"bootstrap-evidence.json"
TLS=ETC/"tls"
DATA=Path("/var/lib/kmj-mail-engine/staging/data")
RECOVERY_CONFIG=DATA/"recovery-config.json"
RUNTIME=Path("/opt/kmj-mail-engine/staging/releases")/SOURCE/"kmj-mail-engine"
UNIT="kmj-mail-engine-recovery.service"
STEADY="kmj-mail-engine-staging.service"
UNIT_PATH=Path("/etc/systemd/system")/UNIT
DB="kmj_mail_engine_staging"
ROLE="kmj_mail_engine_staging_svc"
PORT=28444
PORTS={2527,1993,28443,28444}
FILES=("elite-private-runtime-install.py","elite-private-bootstrap-contract.py",
       "elite-private-recovery-orchestration.py","elite-private-recovery-transport.py",
       "elite-private-recovery-launch.py","elite-private-tls.py",
       "elite-private-network-confinement.py")
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}
SC="/usr/bin/systemctl"
SS="/usr/bin/ss"
class Refused(ValueError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)
def parents(path):
    for p in reversed(path.parents):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "UNTRUSTED_ROOT_PARENT")
def root_read(path,limit,mode=None):
    parents(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1
             and not s.st_mode&0o7022 and 0<s.st_size<=limit and
             (mode is None or stat.S_IMODE(s.st_mode)==mode),"UNTRUSTED_ROOT_FILE")
        raw=f.read(limit+1)
        need(len(raw)==s.st_size,"ROOT_FILE_READ_MISMATCH")
        return raw
def strict(raw):
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"DUPLICATE_JSON_FIELD");out[k]=v
        return out
    return json.loads(raw.decode("utf-8"),object_pairs_hook=unique)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def run(args,timeout=15,env=None,input=None):
    return subprocess.run(args,env=ENV if env is None else env,
        input=input,stdin=subprocess.DEVNULL if input is None else None,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
def show(unit):
    keys=("LoadState","ActiveState","SubState","MainPID","FragmentPath","DropInPaths",
          "UnitFileState","User","Group","NeedDaemonReload")
    p=run([SC,"show",unit,*[x for k in keys for x in ("-p",k)]])
    need(p.returncode==0 and len(p.stdout)<8192,"SYSTEMD_QUERY_FAILED")
    return dict(line.split("=",1) for line in p.stdout.decode().splitlines() if "=" in line)
def identity(s):
    need(s.get("LoadState")=="loaded" and s.get("FragmentPath")==str(UNIT_PATH)
         and not s.get("DropInPaths") and s.get("NeedDaemonReload")=="no"
         and s.get("UnitFileState") in ("static","disabled")
         and s.get("User")=="kmjmailstg" and s.get("Group")=="kmjmailstg",
         "RECOVERY_UNIT_IDENTITY_INVALID")
def existing_mail():
    for unit in ("postfix.service","opendkim.service"):
        need(run([SC,"is-active",unit]).stdout.strip()==b"active","EXISTING_MAIL_NOT_ACTIVE")
def sockets(established=False):
    args=[SS,"-H","-tnp","state","established"] if established else [SS,"-H","-ltnp"]
    p=run(args);need(p.returncode==0 and len(p.stdout)<1048576,"SOCKET_INVENTORY_FAILED")
    return p.stdout.decode().splitlines()
def socket_rows(lines):
    out=[]
    for line in lines:
        # ss may omit state in filtered output. Extract endpoint tokens before
        # the process column; accept only exact numeric IPv4/IPv6 addresses.
        prefix=line.split("users:",1)[0]
        endpoints=[]
        for token in prefix.split():
            if re.fullmatch(r"(?:[0-9.]+|\[[0-9A-Fa-f:%]+\]|\*):(?:[0-9]+|\*)",token):
                endpoints.append(token)
        if len(endpoints)==2:
            out.append((endpoints[0],endpoints[1],
                        {int(x) for x in re.findall(r"pid=([0-9]+)",line)}))
    return out
def ports_free(ports):
    rows=socket_rows(sockets())
    need(not any(int(a.rsplit(":",1)[1]) in ports for a,_,_ in rows
                 if a.rsplit(":",1)[1].isdigit()),"PRIVATE_PORT_IN_USE")
def current_pid():
    s=show(UNIT);identity(s)
    need(s.get("ActiveState")=="active","RECOVERY_NOT_ACTIVE")
    pid=int(s["MainPID"])
    need(pid>1 and Path(f"/proc/{pid}").stat().st_uid==pwd.getpwnam("kmjmailstg").pw_uid
         and os.readlink(f"/proc/{pid}/exe")==str(RUNTIME),"RECOVERY_PID_IDENTITY")
    return pid
def peer_guard(expected_pid,local,remote):
    need(local[0]=="127.0.0.1" and remote==("127.0.0.1",PORT),"PEER_NOT_LOOPBACK")
    expected_local=f"{remote[0]}:{remote[1]}";expected_peer=f"{local[0]}:{local[1]}"
    for _ in range(20):
        need(current_pid()==expected_pid,"RECOVERY_PID_CHANGED")
        match=[p for a,b,p in socket_rows(sockets(True)) if a==expected_local and b==expected_peer]
        if match==[{expected_pid}]:return True
        time.sleep(.05)
    return False
def start():
    identity(show(UNIT));need(show(UNIT).get("ActiveState")=="inactive","RECOVERY_NOT_INACTIVE")
    ports_free(PORTS)
    p=run([SC,"start",UNIT],timeout=105);need(p.returncode==0,"RECOVERY_START_FAILED")
    pid=current_pid()
    rows=socket_rows(sockets())
    mine=[a for a,_,pids in rows if pid in pids]
    need(mine==[f"127.0.0.1:{PORT}"],"RECOVERY_LISTENER_MISMATCH")
    return pid
def stop():
    identity(show(UNIT));p=run([SC,"stop",UNIT],timeout=40)
    need(p.returncode==0 and show(UNIT).get("ActiveState")=="inactive","RECOVERY_STOP_FAILED")
    ports_free({PORT})
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def write_new(path,data):
    parents(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as f:
            os.fchmod(f.fileno(),0o600);f.write(data);f.flush();os.fsync(f.fileno())
        syncdir(path.parent)
    except BaseException:
        path.unlink();raise
def load(name,raw):
    module=types.ModuleType(name.replace("-","_").removesuffix(".py"))
    module.__file__=str(BASE/name)
    exec(compile(raw,module.__file__,"exec"),module.__dict__)
    return module
def verify_policy():
    p=strict(root_read(POLICY,16384,0o600));now=int(time.time())
    need(type(p) is dict and set(p)=={"schema","scope","source_sha","modules",
         "unit_sha256","config_sha256","issued_at","expires_at"}
         and type(p["schema"]) is int and p["schema"]==1
         and p["scope"]=="REVIEWED_SIGNED_PRIVATE_RECOVERY_ONLY" and p["source_sha"]==SOURCE
         and type(p["issued_at"]) is int and type(p["expires_at"]) is int
         and p["issued_at"]<=now<p["expires_at"]<=p["issued_at"]+3600
         and type(p["modules"]) is dict and set(p["modules"])==set(FILES),
         "INDEPENDENT_ROOT_REVIEW_POLICY_REQUIRED")
    modules={}
    for name in FILES:
        raw=root_read(BASE/name,131072)
        need(sha(raw)==p["modules"][name],"MODULE_REVIEW_HASH_MISMATCH")
        modules[name]=raw
    need(sha(root_read(UNIT_PATH,65536,0o644))==p["unit_sha256"],"RECOVERY_UNIT_HASH_MISMATCH")
    cfg=root_read(CONFIG,8192,0o600)
    need(sha(cfg)==p["config_sha256"],"APPROVED_CONFIG_HASH_MISMATCH")
    installer=load(FILES[0],modules[FILES[0]])
    with installer.trusted_open(installer.CANDIDATE/"manifest.json",8192,0o400) as f:
        manifest=installer.verify_manifest_pins(f.read(),now)
    need(p["expires_at"]<=manifest["expires_at"],"REVIEW_EXCEEDS_ADMISSION_EXPIRY")
    signed=installer.load_admission().admit(SOURCE)
    need(signed.get("owner_signature_verified") is True and signed.get("binary_verified") is True
         and signed.get("source_sha")==SOURCE and signed.get("binary_sha256")==installer.BINARY,
         "SIGNED_ADMISSION_REQUIRED")
    with installer.trusted_open(RUNTIME,installer.BYTES,0o550) as f:
        s=os.fstat(f.fileno())
        need(s.st_gid==pwd.getpwnam("kmjmailstg").pw_gid and s.st_size==installer.BYTES
             and hashlib.file_digest(f,"sha256").hexdigest()==installer.BINARY,
             "IMMUTABLE_RUNTIME_MISMATCH")
    return p,modules,cfg
def sql(statement,db="postgres"):
    need(db in ("postgres",DB),"FIXED_DB_ONLY")
    env=dict(ENV,PGHOST="/var/run/postgresql",PGCONNECT_TIMEOUT="4",
        PGPASSFILE="/dev/null",PGSERVICEFILE="/dev/null",
        PGOPTIONS="-c default_transaction_read_only=on -c statement_timeout=5000")
    p=run(["/usr/sbin/runuser","-u","postgres","--","/usr/bin/psql","-X","-q","-t","-A",
        "-w","-v","ON_ERROR_STOP=1","-d",db],env=env,input=(statement+"\n").encode())
    need(p.returncode==0 and len(p.stdout)<16384,"PRIVATE_DB_READONLY_QUERY_FAILED")
    return p.stdout.decode().strip()
def verify_empty_database():
    need(sql(f"""SELECT EXISTS(SELECT 1 FROM pg_database d JOIN pg_roles r ON d.datdba=r.oid
         WHERE d.datname='{DB}' AND r.rolname='{ROLE}' AND d.datallowconn AND r.rolcanlogin
         AND NOT r.rolsuper AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolinherit
         AND NOT r.rolreplication AND NOT r.rolbypassrls AND d.datconnlimit=8 AND r.rolconnlimit=4)
         AND NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname='{DB}')
         AND NOT EXISTS(SELECT 1 FROM pg_hba_file_rules WHERE error IS NOT NULL);""")=="t",
         "PRIVATE_DB_ROLE_OR_CONNECTIONS_UNEXPECTED")
    need(sql("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
             "WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND "
             "n.nspname NOT LIKE 'pg_toast%' AND c.relkind IN ('r','p','m','f');",DB)=="0",
         "PRIVATE_DATABASE_NOT_EMPTY")
def persisted_config(original,contract):
    s=DATA.lstat();acct=pwd.getpwnam("kmjmailstg")
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==acct.pw_uid and s.st_gid==acct.pw_gid
         and stat.S_IMODE(s.st_mode)==0o700,"SERVICE_DATA_DIRECTORY")
    fd=os.open(RECOVERY_CONFIG,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==acct.pw_uid and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=8192,"PERSISTED_CONFIG_METADATA")
        raw=f.read(8193)
    # Fail closed if upstream serialization differs; qualify the actual schema
    # in a disposable runtime before relaxing any field-level comparison.
    need(contract.datastore(raw,sha(raw))==contract.datastore(original,sha(original)),
         "PERSISTED_CONFIG_NOT_APPROVED_DATASTORE")
def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
         and Path(__file__).resolve()==SELF and sys.argv[1:]==["--bootstrap-signed-private-only"],
         "REVIEWED_INSTALLED_ELITE_ROOT_PROFILE_REQUIRED")
    root_read(SELF,131072)
    p,modules,cfg=verify_policy()
    contract=load(FILES[1],modules[FILES[1]])
    orchestration=load(FILES[2],modules[FILES[2]])
    transport=load(FILES[3],modules[FILES[3]])
    tls=load(FILES[5],modules[FILES[5]])
    contract.datastore(cfg,p["config_sha256"])
    existing_mail();identity(show(UNIT))
    need(show(UNIT).get("ActiveState")=="inactive" and show(STEADY).get("ActiveState")=="inactive",
         "PRIVATE_UNITS_NOT_INACTIVE")
    ports_free(PORTS);verify_empty_database()
    for path in (CREDENTIAL,ACCOUNTS,TLS,RECOVERY_CONFIG,EVIDENCE):
        need(not os.path.lexists(path),"EXISTING_RECOVERY_STATE_NO_OVERWRITE")
    password,alpha,beta=(secrets.token_urlsafe(48) for _ in range(3))
    need(len({password,alpha,beta})==3,"SYNTHETIC_SECRET_COLLISION")
    write_new(CREDENTIAL,(password+"\n").encode())
    attempted=False;stopped=False
    try:
        write_new(ACCOUNTS,(json.dumps({"domain":contract.DOMAIN,"alpha":alpha,"beta":beta},
            separators=(",",":"))+"\n").encode())
        parents(TLS);TLS.mkdir(mode=0o700);syncdir(ETC)
        tls.generate(TLS)
        attempted=True
        pid=start()
        client=transport.RecoveryTransport(password,lambda local,remote:peer_guard(pid,local,remote))
        first=orchestration.initial_bootstrap(client,cfg,p["config_sha256"])
        stop();stopped=True
        persisted_config(cfg,contract)
        need(int(time.time())<p["expires_at"],"RECOVERY_REVIEW_EXPIRED")
        # Second recovery instance reads the persisted native config.
        stopped=False;pid=start()
        client=transport.RecoveryTransport(password,lambda local,remote:peer_guard(pid,local,remote))
        second=orchestration.provision_registry(client,first["bootstrap_id"],
            root_read(TLS/"server.pem",16384,0o600).decode(),
            root_read(TLS/"server.key",16384,0o600).decode(),alpha,beta)
        stop();stopped=True
        need(second["registry_readback_verified"] is True,"REGISTRY_READBACK_FAILED")
        existing_mail();ports_free(PORTS)
        # Root-owned evidence exists only after actual registry readback and
        # verified recovery shutdown. No credentials or private key included.
        write_new(EVIDENCE,(json.dumps({"schema":1,"scope":"ACTUAL_PRIVATE_REGISTRY_BOOTSTRAP",
            "source_sha":SOURCE,"config_sha256":sha(cfg),
            "accounts_sha256":sha(root_read(ACCOUNTS,8192,0o600)),
            "ca_sha256":sha(root_read(TLS/"ca.pem",16384,0o600)),
            "domain_id":second["domain_id"],"account_ids":second["account_ids"],
            "listener_ids":second["listener_ids"],"registry_readback_verified":True,
            "recovery_stopped":True,"issued_at":int(time.time())},
            sort_keys=True,separators=(",",":"))+"\n").encode())
        print("KMJ_MAIL_PRIVATE_BOOTSTRAP="+json.dumps({
            "status":"PRIVATE_REGISTRY_BOOTSTRAPPED_RECOVERY_STOPPED",
            "source_sha":SOURCE,"registry_readback_verified":True,
            "private_tls_material_prepared":True,"recovery_stopped":True,
            "actual_protocol_sessions_verified":False,"activation_receipt_created":False,
            "production_cutover":False},sort_keys=True,separators=(",",":")))
    except BaseException:
        if attempted and not stopped:
            try:stop();stopped=True
            except BaseException:print("KMJ_MAIL_RECOVERY_ROLLBACK=MANUAL_STOP_REQUIRED",flush=True)
        print("KMJ_MAIL_RECOVERY_ROLLBACK=PRIVATE_DATA_RETAINED_NO_AUTOMATIC_DB_DELETE",flush=True)
        raise
    finally:
        if not attempted or stopped:
            CREDENTIAL.unlink();syncdir(ETC)
        else:
            print("KMJ_MAIL_RECOVERY_CREDENTIAL_RETAINED_UNTIL_VERIFIED_STOP",flush=True)
if __name__=="__main__":
    try:main()
    except BaseException as e:
        print("KMJ_MAIL_PRIVATE_BOOTSTRAP=BLOCKED_"+(str(e) if isinstance(e,Refused)
            else "LOCAL_OR_REGISTRY_FAILURE"),flush=True)
        sys.exit(2)
