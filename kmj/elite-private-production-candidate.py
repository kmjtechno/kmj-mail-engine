#!/usr/bin/python3
"""Owner-run, reviewed real-domain candidate preparation, NOT public cutover.

Reuse the exact signed staging binary without touching the live staging DB,
Postfix, OpenDKIM, Nginx, MX, or Main Platform. A separate local PG16 cluster
and service identity prevent changes to shared cluster HBA or live mail.
Only a loopback recovery listener is started; it is stopped after registry
readback. A private candidate may then run and qualify its local protocols.
No customer mail import or durable/public activation authorization.
"""
import base64
import hashlib
import http.client
from http.client import HTTPSConnection
import imaplib
import smtplib
import ssl
from email import policy, message_from_bytes
from email.message import EmailMessage
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import time
import types
from urllib.request import Request,urlopen

REPO="kmjtechno/kmj-mail-engine"
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BINARY_SHA="dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33"
BINARY_BYTES=92545472
REVIEW_HEAD="c54b48709b7e43636a9365a312a8d9c489d6a266"
REVIEW_SHA="956448ceb58320794384772d1e0fb284691ca3246d2d88e7444a4551bc5ca895"
BASE=Path("/usr/local/libexec/kmj-mail-engine")
SELF=BASE/"elite-private-production-candidate.py"
ETC=Path("/etc/kmj-mail-engine/production-candidate")
DATA=Path("/var/lib/kmj-mail-engine/production-candidate")
RUNTIME=Path("/opt/kmj-mail-engine/production-candidate/releases")/SOURCE/"kmj-mail-engine"
STAGING=Path("/opt/kmj-mail-engine/staging/releases")/SOURCE/"kmj-mail-engine"
USER="kmjmailprd"
DB="kmj_mail_engine_production"
ROLE="kmj_mail_engine_production_svc"
CLUSTER="kmjmailprd"
PGPORT=55433
RECOVERY_PORT=38444
PORTS={"smtp":3527,"imap":3993,"http":38443}
ALL_PORTS={PGPORT,RECOVERY_PORT,*PORTS.values()}
DOMAIN="kmjtechno.com"
HOST="mail."+DOMAIN
ACCOUNTS=("info","mail-pilot","qa-private")
TEST_ACCOUNTS=("mail-pilot","qa-private")
CA=ETC/"tls"/"ca.pem"
MAIL="urn:ietf:params:jmap:mail"
UNIT="kmj-mail-engine-production-candidate-recovery.service"
UNIT_PATH=Path("/etc/systemd/system")/UNIT
STEADY_UNIT="kmj-mail-engine-production-candidate.service"
STEADY_PATH=UNIT_PATH.with_name(STEADY_UNIT)
PGCONF=Path("/etc/postgresql/16")/CLUSTER
PGDATA=Path("/var/lib/postgresql/16")/CLUSTER
CORE="urn:ietf:params:jmap:core"
REG="urn:stalwart:jmap"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}
SC="/usr/bin/systemctl"
PINNED={
 "elite-private-runtime-install.py":"0c7dae7fb8768f26f1d5e47da85d2b6cfa35a317551594006981b379603c1402",
 "elite-private-network-confinement.py":"6123f2833fb407b1bad9e7961fb5cf6d64fc33bca3d2bfdb4349113e538c3b4c",
 "elite-private-bootstrap-supervisor.py":"622833098e0d4ee113399e3abdb10185dddfa37794ed2ba0fe364d3099604270",
 "elite-private-bootstrap-contract.py":"b8634918146b05f4cb260ed762cc00effcd7e126931f34b3b2f607c6d54d3025",
 "elite-private-recovery-launch.py":"37fb6fcac626a94466d28492b97d55db72dfcf667ef24ff4018d7f4a203a9071"}
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(obj):return (json.dumps(obj,sort_keys=True,separators=(",",":"))+"\n").encode()
def strict(raw):
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"DUPLICATE_FIELD");out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(Refused("INVALID_CONSTANT")))
def parents(path):
    for p in reversed(path.parents):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,"UNTRUSTED_PARENT")
def read(path,maximum,mode=None):
    parents(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and
             not s.st_mode&0o7022 and 0<s.st_size<=maximum and
             (mode is None or stat.S_IMODE(s.st_mode)==mode),"UNTRUSTED_FILE")
        raw=f.read(maximum+1);need(len(raw)==s.st_size,"FILE_READ")
        return raw
def run(args,*,data=None,timeout=60,env=None):
    return subprocess.run(args,input=data,stdin=subprocess.DEVNULL if data is None else None,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV if env is None else env,timeout=timeout)
def checked(args,code,**kw):
    p=run(args,**kw);need(p.returncode==0,code);return p.stdout
def module(name,raw):
    m=types.ModuleType(name.replace("-","_"));m.__file__=str(BASE/name)
    exec(compile(raw,m.__file__,"exec"),m.__dict__);return m
def old(name):
    raw=read(BASE/name,262144,0o444)
    need(sha(raw)==PINNED[name],"REVIEWED_ORIGINAL_MODULE_DRIFT")
    return module(name,raw)
def fetch(url,maximum=262144):
    with urlopen(Request(url,headers={"User-Agent":"KMJ-Production-Candidate"}),timeout=20) as r:
        raw=r.read(maximum+1)
    need(0<len(raw)<=maximum,"REVIEW_DOWNLOAD_BOUND");return raw
def verify_review(pr,head,own):
    need(type(pr) is int and pr>32 and re.fullmatch("[a-f0-9]{40}",head),"REVIEW_ID_REQUIRED")
    raw=fetch("https://raw.githubusercontent.com/"+REPO+"/"+REVIEW_HEAD+"/kmj/elite-private-bootstrap-resume.py")
    need(sha(raw)==REVIEW_SHA,"REVIEW_VERIFIER_DRIFT")
    verifier=module("elite-private-bootstrap-resume.py",raw)
    record=verifier.verify_merged_approval(pr,head)
    exact=verifier.fetch("https://raw.githubusercontent.com/"+REPO+"/"+head+"/kmj/"+SELF.name,262144)
    need(sha(exact)==sha(own),"EXACT_REVIEWED_SOURCE_REQUIRED")
    return record
def fsync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def mkdir(path,mode=0o700,gid=0,uid=0):
    parents(path)
    path.mkdir(mode=0o700)
    os.chown(path,uid,gid,follow_symlinks=False);os.chmod(path,mode,follow_symlinks=False)
    fsync_dir(path.parent)
def write(path,raw,mode=0o600,gid=0):
    parents(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(raw);f.flush();os.fchown(f.fileno(),0,gid);os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
        fsync_dir(path.parent)
    except BaseException:
        path.unlink();raise
def verify_live(boot):
    boot.existing_mail()
    s=boot.show(boot.STEADY)
    need(s.get("ActiveState")=="active" and int(s["MainPID"])>1
         and os.readlink("/proc/"+s["MainPID"]+"/exe")==str(STAGING),"PRIVATE_STAGING_NOT_LIVE")
    boot.ports_free(ALL_PORTS)
    need(not any(os.path.lexists(p) for p in (ETC,DATA,RUNTIME.parents[2],PGCONF,PGDATA,SELF,UNIT_PATH,STEADY_PATH)),
         "EXISTING_CANDIDATE_STATE_NO_OVERWRITE")
    try:pwd.getpwnam(USER)
    except KeyError:pass
    else:raise Refused("CANDIDATE_USER_ALREADY_EXISTS")
def config(password):
    need(type(password) is str and re.fullmatch("[A-Za-z0-9_-]{32,128}",password),"INVALID_SECRET")
    return {"@type":"PostgreSql","host":"127.0.0.1","port":PGPORT,"database":DB,
        "authUsername":ROLE,"authSecret":{"@type":"Value","secret":password},
        "poolMaxConnections":4,"useTls":False,"allowInvalidCerts":False}
def bootstrap_props(cfg):
    return {"defaultHostname":HOST,"defaultDomain":DOMAIN,"requestTlsCertificate":False,
        "generateDkimKeys":False,"dataStore":cfg,"blobStore":{"@type":"Default"},
        "searchStore":{"@type":"Default"},"inMemoryStore":{"@type":"Default"},
        "directory":{"@type":"Internal"},"dnsServer":{"@type":"Manual"},
        "tracer":{"@type":"Log","path":str(DATA/"logs"),"prefix":"candidate.log","ansi":False,"enable":True}}
def listener_props():
    return {"kmj-prod-"+p:{"name":"kmj-prod-"+p,"protocol":p,"bind":{f"127.0.0.1:{port}":True},
             "useTls":True,"implicitTls":p!="smtp","socketReusePort":False,"maxConnections":32}
            for p,port in PORTS.items()}
def account_props(domain_id,passwords):
    need(type(passwords) is dict and set(passwords)==set(ACCOUNTS) and len(set(passwords.values()))==len(ACCOUNTS),
         "CANDIDATE_ACCOUNT_SET")
    need(all(type(p) is str and re.fullmatch("[A-Za-z0-9_-]{32,128}",p) for p in passwords.values()),
         "CANDIDATE_ACCOUNT_SECRET")
    return {name:{"@type":"User","name":name,"domainId":domain_id,"roles":{"@type":"User"},
                 "credentials":{"0":{"@type":"Password","secret":passwords[name]}}} for name in ACCOUNTS}
def hba_text():
    return (f"local all postgres peer\n"
            f"host {DB} {ROLE} 127.0.0.1/32 scram-sha-256\n"
            "local replication all reject\nlocal all all reject\n"
            "host replication all 0.0.0.0/0 reject\nhost replication all ::/0 reject\n"
            "host all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n")
def pgsql(statement,db="postgres"):
    need(db in ("postgres",DB),"FIXED_CANDIDATE_DATABASE")
    return checked(["/usr/sbin/runuser","-u","postgres","--","/usr/bin/psql","-X","-w","-q","-At",
         "-h","/var/run/postgresql","-p",str(PGPORT),"-v","ON_ERROR_STOP=1","-d",db],
         "CANDIDATE_SQL_FAILED",data=(statement+"\n").encode(),timeout=30).decode().strip()
def create_cluster(password):
    checked(["/usr/bin/pg_createcluster","--port",str(PGPORT),"--start-conf=manual","16",CLUSTER,
        "--","--auth-local=peer","--auth-host=scram-sha-256"],"CANDIDATE_CLUSTER_CREATE_FAILED",timeout=150)
    # Only files inside the newly created dedicated cluster are changed.
    for name in ("postgresql.conf","pg_hba.conf"):
        p=PGCONF/name;s=p.lstat()
        need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not s.st_mode&0o002,"CLUSTER_CONFIG_IDENTITY")
    with (PGCONF/"postgresql.conf").open("a",encoding="ascii") as f:
        f.write("\n# KMJ production candidate only\nlisten_addresses = '127.0.0.1'\n"
                "max_connections = 16\nshared_buffers = '128MB'\npassword_encryption = 'scram-sha-256'\n")
        f.flush();os.fsync(f.fileno())
    with (PGCONF/"pg_hba.conf").open("w",encoding="ascii") as f:
        f.write(hba_text());f.flush();os.fsync(f.fileno())
    checked(["/usr/bin/pg_ctlcluster","16",CLUSTER,"start"],"CANDIDATE_CLUSTER_START_FAILED",timeout=90)
    need(pgsql("SHOW port;")==str(PGPORT) and pgsql("SHOW data_directory;")==str(PGDATA),
         "CANDIDATE_CLUSTER_TARGET_MISMATCH")
    need(pgsql("SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL;")=="0","CANDIDATE_HBA_INVALID")
    # Secret is generated on host, passed only via private stdin, not argv/logs.
    pgsql("SET log_statement='none'; SET log_min_error_statement='panic'; "
          f"CREATE ROLE {ROLE} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE "
          f"NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4 PASSWORD '{password}';")
    pgsql(f"CREATE DATABASE {DB} OWNER {ROLE} CONNECTION LIMIT 8;")
    pgsql(f"REVOKE CONNECT ON DATABASE {DB} FROM PUBLIC;")
    need(pgsql("SELECT count(*) FROM pg_tables WHERE schemaname='public';",DB)=="0","CANDIDATE_DB_NOT_EMPTY")
    print("KMJ_MAIL_PRODUCTION_CANDIDATE_DATABASE=CREATED_ISOLATED_CLUSTER",flush=True)
def probe_child(good,bad,forbidden):
    import errno
    acct=pwd.getpwnam(USER)
    need(os.getuid()==os.geteuid()==acct.pw_uid and os.getgid()==os.getegid()==acct.pw_gid,
         "CANDIDATE_PROBE_UID")
    network=old("elite-private-network-confinement.py")
    abi=network.restrict_network((RECOVERY_PORT,*PORTS.values()),(good,))
    def refused(fn):
        try:fn()
        except OSError as e:need(e.errno in (errno.EACCES,errno.EPERM,errno.EAFNOSUPPORT),"PROBE_DENIAL_ERRNO")
        else:raise Refused("CANDIDATE_PROBE_POLICY_BYPASS")
    sockets=[]
    try:
        for port in (RECOVERY_PORT,*PORTS.values()):
            s=socket.socket();sockets.append(s);s.bind(("127.0.0.1",port));s.listen(1)
        with socket.socket() as s:refused(lambda:s.bind(("127.0.0.1",forbidden)))
        with socket.socket() as s:refused(lambda:s.connect(("127.0.0.1",bad)))
        with socket.create_connection(("127.0.0.1",good),timeout=3):pass
        with socket.socket() as s:
            s.settimeout(2)
            try:s.connect(("127.0.0.2",good))
            except OSError:pass
            else:raise Refused("CANDIDATE_IP_FILTER_BYPASS")
        refused(lambda:socket.socket(socket.AF_INET,socket.SOCK_DGRAM).close())
        refused(lambda:socket.socket(socket.AF_INET6,socket.SOCK_STREAM).close())
    finally:
        for s in sockets:s.close()
    need(abi>=4,"CANDIDATE_LANDLOCK_ABI")
    print("KMJ_PRODUCTION_CANDIDATE_NETWORK_PROBE=PASS",flush=True)
def probe_network():
    def listen(address,port):
        s=socket.socket()
        try:s.bind((address,port));s.listen(4);return s
        except BaseException:s.close();raise
    good=listen("127.0.0.1",0);bad=listen("127.0.0.1",0)
    g=good.getsockname()[1];b=bad.getsockname()[1]
    denied=listen("127.0.0.2",g)
    name="kmj-mail-production-candidate-probe-"+secrets.token_hex(6)+".service"
    try:
        with socket.create_connection(("127.0.0.2",g),timeout=3):pass
        x,_=denied.accept();x.close()
        with socket.socket() as s:s.bind(("127.0.0.1",0));f=s.getsockname()[1]
        need(len({g,b,f,*ALL_PORTS})==len(ALL_PORTS)+3,"CANDIDATE_PROBE_PORT_COLLISION")
        out=checked(["/usr/bin/systemd-run","--unit="+name,"--wait","--pipe","--collect","--service-type=exec",
            "-p","User="+USER,"-p","Group="+USER,"-p","NoNewPrivileges=yes",
            "-p","CapabilityBoundingSet=","-p","AmbientCapabilities=","-p","PrivateTmp=yes",
            "-p","ProtectSystem=strict","-p","ProtectHome=yes","-p","PrivateDevices=yes",
            "-p","RestrictAddressFamilies=AF_UNIX AF_INET","-p","IPAddressDeny=any",
            "-p","IPAddressAllow=127.0.0.1/32","-p","RuntimeMaxSec=20","-p","KillMode=control-group",
            "/usr/bin/python3","-I","-B",str(SELF),"--probe-child",str(g),str(b),str(f)],
            "CANDIDATE_HOST_NETWORK_PROBE_FAILED",timeout=45)
        need(b"KMJ_PRODUCTION_CANDIDATE_NETWORK_PROBE=PASS" in out.splitlines(),"CANDIDATE_HOST_PROBE_EVIDENCE")
        good.settimeout(2);conn,_=good.accept();conn.close()
        for s in (bad,denied):
            s.setblocking(False)
            try:conn,_=s.accept()
            except BlockingIOError:pass
            else:conn.close();raise Refused("CANDIDATE_FORBIDDEN_ENDPOINT_CONNECTED")
    finally:
        run([SC,"stop",name],timeout=20)
        for s in (good,bad,denied):s.close()
    print("KMJ_MAIL_PRODUCTION_CANDIDATE_NETWORK=PASS",flush=True)
def verify_pg_isolation(password):
    import tempfile
    need(pgsql("SELECT EXISTS(SELECT 1 FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba "
        "JOIN pg_authid a ON a.oid=r.oid WHERE d.datname='"+DB+"' AND r.rolname='"+ROLE+"' "
        "AND d.datconnlimit=8 AND r.rolconnlimit=4 AND r.rolcanlogin AND NOT r.rolsuper "
        "AND NOT r.rolinherit AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication "
        "AND NOT r.rolbypassrls AND a.rolpassword LIKE 'SCRAM-SHA-256$%' "
        "AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid OR roleid=r.oid) "
        "AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(d.datacl,acldefault('d',d.datdba))) x "
        "WHERE x.grantee=0 AND x.privilege_type='CONNECT'));")=="t","CANDIDATE_PG_ROLE_DRIFT")
    with tempfile.TemporaryDirectory(dir="/run",prefix="kmj-mail-prod-pg-") as d:
        pp=Path(d)/"pgpass"
        write(pp,f"127.0.0.1:{PGPORT}:*:{ROLE}:{password}\n".encode())
        env=dict(ENV,PGPASSFILE=str(pp),PGCONNECT_TIMEOUT="4",PGOPTIONS="-c default_transaction_read_only=on")
        def query(host,db):
            return run(["/usr/bin/psql","-X","-w","-q","-At","-h",host,"-p",str(PGPORT),
                        "-U",ROLE,"-d",db,"-c","SELECT current_database(),current_user,host(inet_client_addr());"],
                       env=env,timeout=8)
        p=query("127.0.0.1",DB)
        need(p.returncode==0 and p.stdout.decode().strip()==f"{DB}|{ROLE}|127.0.0.1","CANDIDATE_PG_SCRAM_LOGIN")
        for host,db in (("127.0.0.1","postgres"),("127.0.0.1","template1"),("/var/run/postgresql",DB)):
            p=query(host,db)
            need(p.returncode!=0 and b"pg_hba.conf rejects connection" in p.stderr,"CANDIDATE_PG_ISOLATION")
    print("KMJ_MAIL_PRODUCTION_CANDIDATE_PG_ISOLATION=PASS",flush=True)
def recovery_unit():
    return f"""[Unit]
Description=KMJ Mail Engine real-domain candidate recovery (not public)
After=postgresql@16-{CLUSTER}.service
ConditionPathExists={ETC}/recovery-admin
[Service]
Type=notify
User={USER}
Group={USER}
WorkingDirectory={DATA}/data
ExecStart=/usr/bin/python3 -I -B {SELF} --recovery-child
LoadCredential=config.json:{ETC}/config.json
LoadCredential=recovery-admin:{ETC}/recovery-admin
NotifyAccess=main
Restart=no
TimeoutStartSec=90
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=true
CapabilityBoundingSet=
AmbientCapabilities=
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
PrivateDevices=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET
IPAddressDeny=any
IPAddressAllow=127.0.0.1/32
SocketBindDeny=any
SocketBindAllow=ipv4:tcp:{RECOVERY_PORT}
ReadWritePaths={DATA}/data {DATA}/logs
"""
def credential(name,acct,unit=UNIT):
    need(unit in (UNIT,STEADY_UNIT),"FIXED_CANDIDATE_UNIT")
    directory=Path("/run/credentials")/unit
    need(os.environ.get("CREDENTIALS_DIRECTORY")==str(directory),"CANDIDATE_CREDENTIAL_DIRECTORY")
    guard=old("elite-private-recovery-launch.py")
    fd=os.open(directory/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and
             0<s.st_size<=8192 and guard.private_credential_access(f.fileno(),s,acct.pw_uid),
             "CANDIDATE_CREDENTIAL_ACCESS")
        return f.read(8193)
def recovery_child():
    acct=pwd.getpwnam(USER)
    need(os.getuid()==os.geteuid()==acct.pw_uid and os.getgid()==os.getegid()==acct.pw_gid,
         "CANDIDATE_NONROOT_IDENTITY")
    need(Path(__file__).resolve()==SELF,"INSTALLED_REVIEWED_PROFILE_REQUIRED")
    policy=strict(read(RUNTIME.parent/"recovery-policy.json",16384,0o440))
    now=int(time.time())
    need(type(policy) is dict and set(policy)=={"scope","source_sha","binary_sha256","config_sha256","profile_sha256","issued_at","expires_at"}
         and policy["scope"]=="REVIEWED_PRIVATE_REAL_DOMAIN_CANDIDATE_RECOVERY"
         and policy["source_sha"]==SOURCE and policy["binary_sha256"]==BINARY_SHA
         and policy["profile_sha256"]==sha(read(SELF,262144,0o444))
         and type(policy["issued_at"]) is int and type(policy["expires_at"]) is int
         and policy["issued_at"]<=now<policy["expires_at"]<=policy["issued_at"]+3600,
         "CANDIDATE_RECOVERY_AUTHORIZATION")
    cfg=credential("config.json",acct)
    need(sha(cfg)==policy["config_sha256"],"CANDIDATE_CONFIG_PIN")
    parsed=strict(cfg);need(parsed==config(parsed["authSecret"]["secret"]),"CANDIDATE_CONFIG_SCHEMA")
    password=credential("recovery-admin",acct).decode("ascii").strip()
    need(re.fullmatch("[A-Za-z0-9_-]{32,128}",password),"RECOVERY_ADMIN_SECRET")
    fd=os.open(RUNTIME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno());need(s.st_uid==0 and s.st_gid==acct.pw_gid and s.st_nlink==1
          and stat.S_IMODE(s.st_mode)==0o550 and s.st_size==BINARY_BYTES and
          hashlib.file_digest(f,"sha256").hexdigest()==BINARY_SHA,"CANDIDATE_BINARY_PIN")
    net=old("elite-private-network-confinement.py")
    net.restrict_network((RECOVERY_PORT,),(PGPORT,))
    env=dict(ENV,HOME=str(DATA/"data"),STALWART_HOSTNAME=HOST,
         STALWART_RECOVERY_MODE="1",STALWART_RECOVERY_MODE_BIND="127.0.0.1",
         STALWART_RECOVERY_MODE_PORT=str(RECOVERY_PORT),STALWART_RECOVERY_ADMIN="admin:"+password,
         STALWART_PUBLIC_URL=f"https://127.0.0.1:{PORTS['http']}")
    if "NOTIFY_SOCKET" in os.environ:env["NOTIFY_SOCKET"]=os.environ["NOTIFY_SOCKET"]
    os.execve(RUNTIME,[str(RUNTIME),"--config",str(DATA/"data"/"recovery-config.json")],env)
def unit_identity(boot,active=False):
    need(read(UNIT_PATH,65536,0o644)==recovery_unit().encode(),"CANDIDATE_UNIT_FILE_DRIFT")
    s=boot.show(UNIT)
    need(s.get("LoadState")=="loaded" and s.get("FragmentPath")==str(UNIT_PATH) and not s.get("DropInPaths")
         and s.get("NeedDaemonReload")=="no" and s.get("User")==USER and s.get("Group")==USER
         and s.get("UnitFileState")=="static","CANDIDATE_RECOVERY_UNIT_IDENTITY")
    if active:
        pid=int(s["MainPID"]);need(s["ActiveState"]=="active" and pid>1 and
            Path(f"/proc/{pid}").stat().st_uid==pwd.getpwnam(USER).pw_uid and
            os.readlink(f"/proc/{pid}/exe")==str(RUNTIME),"CANDIDATE_RECOVERY_PID")
        rows=boot.socket_rows(boot.sockets())
        need([a for a,_,p in rows if pid in p]==[f"127.0.0.1:{RECOVERY_PORT}"],"CANDIDATE_RECOVERY_LISTENER")
        return pid
    return s
def start_recovery(boot):
    need(unit_identity(boot)["ActiveState"]=="inactive","CANDIDATE_RECOVERY_NOT_INACTIVE")
    boot.ports_free({RECOVERY_PORT,*PORTS.values()})
    # Previous recovery TCP sessions may leave TIME_WAIT.
    deadline=time.monotonic()+90
    while True:
        rows=checked(["/usr/bin/ss","-H","-tan","state","time-wait",f"sport = :{RECOVERY_PORT}"],"CANDIDATE_TIMEWAIT_QUERY")
        if not rows.strip():break
        need(time.monotonic()<deadline,"CANDIDATE_TIMEWAIT")
        time.sleep(2)
    checked([SC,"start",UNIT],"CANDIDATE_RECOVERY_START",timeout=105)
    return unit_identity(boot,True)
def stop_recovery(boot):
    unit_identity(boot);checked([SC,"stop",UNIT],"CANDIDATE_RECOVERY_STOP",timeout=45)
    need(unit_identity(boot)["ActiveState"]=="inactive","CANDIDATE_RECOVERY_STOP_NOT_PROVEN")
    boot.ports_free({RECOVERY_PORT,*PORTS.values()})
def registry(boot,pid,password,obj,op,args):
    need((obj,op) in {("Bootstrap","get"),("Bootstrap","set"),("Domain","get"),("Domain","set"),("MtaStageRcpt","get"),("MtaStageRcpt","set"),("Account","get"),
         ("Account","set"),("Certificate","get"),("Certificate","set"),("SystemSettings","get"),
         ("SystemSettings","set"),("NetworkListener","get"),("NetworkListener","set")},
         "FIXED_CANDIDATE_REGISTRY_METHOD")
    class Guard(http.client.HTTPConnection):
        def connect(self):
            super().connect()
            local=self.sock.getsockname();remote=self.sock.getpeername()
            need(local[0]=="127.0.0.1" and remote==("127.0.0.1",RECOVERY_PORT),"CANDIDATE_RECOVERY_PEER")
            for _ in range(20):
                need(unit_identity(boot,True)==pid,"CANDIDATE_RECOVERY_PID_CHANGED")
                expected=[p for a,b,p in boot.socket_rows(boot.sockets(True))
                    if a==f"127.0.0.1:{RECOVERY_PORT}" and b==f"127.0.0.1:{local[1]}"]
                if expected==[{pid}]:return
                time.sleep(.05)
            self.close();raise Refused("CANDIDATE_CONNECTED_PEER_NOT_PROVEN")
    request={"using":[CORE,REG],"methodCalls":[[f"x:{obj}/{op}",args,"kmj-prod"]]}
    conn=Guard("127.0.0.1",RECOVERY_PORT,timeout=20)
    try:
        conn.request("POST","/jmap/",canonical(request),{"Authorization":"Basic "+base64.b64encode(
             ("admin:"+password).encode()).decode(),"Content-Type":"application/json","Accept":"application/json",
             "Accept-Encoding":"identity","Connection":"close"})
        r=conn.getresponse()
        need(r.status==200 and r.getheader("Content-Type","").split(";")[0].strip()=="application/json"
             and r.getheader("Content-Encoding","identity")=="identity","CANDIDATE_REGISTRY_HTTP")
        raw=r.read(262145);need(0<len(raw)<=262144,"CANDIDATE_REGISTRY_BOUND")
        rows=strict(raw).get("methodResponses")
        need(type(rows) is list and len(rows)==1 and type(rows[0]) is list and len(rows[0])==3
             and rows[0][0]==f"x:{obj}/{op}" and rows[0][2]=="kmj-prod" and type(rows[0][1]) is dict,
             "CANDIDATE_REGISTRY_RESPONSE")
        result=rows[0][1]
        need(not any(result.get(k) for k in ("notCreated","notUpdated","notDestroyed","notFound")),"CANDIDATE_REGISTRY_REJECTED")
        return result
    finally:conn.close()
def oid(x):
    need(type(x) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",x),"CANDIDATE_REGISTRY_ID");return x
def rows(result,count):
    r=result.get("list");need(type(r) is list and len(r)==count and all(type(x) is dict for x in r),"CANDIDATE_READBACK_COUNT")
    return r
def created(result,names):
    r=result.get("created");need(type(r) is dict and set(r)==set(names),"CANDIDATE_CREATE_NOT_EXACT")
    out={k:oid(v.get("id")) for k,v in r.items()};need(len(set(out.values()))==len(out),"CANDIDATE_ID_COLLISION");return out
def updated(result,id):
    need(type(result.get("updated")) is dict and set(result["updated"])=={id},"CANDIDATE_UPDATE_NOT_EXACT")
def provision(call,bootstrap_id,passwords,cert,key):
    d=rows(call("Domain","get",{"properties":["id","name"]}),1)[0]
    need(d.get("name")==DOMAIN,"CANDIDATE_REAL_DOMAIN");did=oid(d.get("id"))
    domain_settings={"allowRelaying":False,"certificateManagement":{"@type":"Manual"},
        "dkimManagement":{"@type":"Manual"},"dnsManagement":{"@type":"Manual"},"catchAllAddress":None}
    updated(call("Domain","set",{"update":{did:domain_settings}}),did)
    observed_domain=rows(call("Domain","get",{"ids":[did],"properties":["id","name",*domain_settings]}),1)[0]
    need(observed_domain.get("id")==did and observed_domain.get("name")==DOMAIN and
         all(k in observed_domain and observed_domain[k]==v for k,v in domain_settings.items()),"CANDIDATE_DOMAIN_POLICY")
    rcpt=rows(call("MtaStageRcpt","get",{"properties":["id","allowRelaying"]}),1)[0]
    rid=oid(rcpt.get("id"))
    updated(call("MtaStageRcpt","set",{"update":{rid:{"allowRelaying":{"else":"false"}}}}),rid)
    relay=rows(call("MtaStageRcpt","get",{"ids":[rid],"properties":["id","allowRelaying"]}),1)[0]
    expression=relay.get("allowRelaying")
    need(relay.get("id")==rid and type(expression) is dict and expression.get("else")=="false"
         and not expression.get("match"),"CANDIDATE_EXTERNAL_RELAY_NOT_DISABLED")
    native=rows(call("Account","get",{"properties":["id","name","domainId","roles","@type","description"]}),1)[0]
    need(native.get("name")=="admin" and native.get("domainId")==did and native.get("roles")=={"@type":"Admin"}
         and native.get("@type")=="User" and native.get("description")=="System administrator","CANDIDATE_NATIVE_ADMIN")
    rows(call("Certificate","get",{"properties":["id"]}),0)
    rows(call("NetworkListener","get",{"properties":["id"]}),0)
    cid=created(call("Certificate","set",{"create":{"private":{"certificate":{"@type":"Text","value":cert},
         "privateKey":{"@type":"Text","secret":key}}}}),("private",))["private"]
    aids=created(call("Account","set",{"create":account_props(did,passwords)}),ACCOUNTS)
    identity={"defaultHostname":HOST,"defaultDomainId":did,"defaultCertificateId":cid,"maxConnections":64}
    updated(call("SystemSettings","set",{"update":{bootstrap_id:identity}}),bootstrap_id)
    observed=rows(call("SystemSettings","get",{"ids":[bootstrap_id],"properties":["id",*identity]}),1)[0]
    need(observed.get("id")==bootstrap_id and all(observed.get(k)==v for k,v in identity.items()),"CANDIDATE_IDENTITY_READBACK")
    wanted=listener_props()
    ids=created(call("NetworkListener","set",{"create":wanted}),wanted)
    actual={oid(r.get("id")):r for r in rows(call("NetworkListener","get",
        {"properties":["id",*next(iter(wanted.values()))]}),3)}
    need(set(actual)==set(ids.values()),"CANDIDATE_LISTENER_IDS")
    for name,spec in wanted.items():
        need(all(type(actual[ids[name]].get(k)) is type(v) and actual[ids[name]].get(k)==v for k,v in spec.items()),
             "CANDIDATE_LISTENER_DRIFT")
    observed={oid(r.get("id")):r for r in rows(call("Account","get",
        {"properties":["id","name","domainId","roles","@type","description"]}),len(ACCOUNTS)+1)}
    need(set(observed)=={oid(native["id"]),*aids.values()},"CANDIDATE_ACCOUNT_IDS")
    need(observed[oid(native["id"])]==native,"CANDIDATE_NATIVE_ADMIN_DRIFT")
    for name,aid in aids.items():
        row=observed[aid];need(row.get("name")==name and row.get("domainId")==did and
            row.get("roles")=={"@type":"User"} and row.get("@type")=="User","CANDIDATE_ACCOUNT_DRIFT")
    return {"domain_id":did,"account_ids":aids,"listener_ids":ids,"certificate_id":cid}
def private_tls():
    d=ETC/"tls";mkdir(d)
    def cmd(*args):
        checked(["/usr/bin/openssl",*args],"CANDIDATE_TLS_FAILED",timeout=40)
    # Only a private backend CA; never read or replace the public SMTP key.
    cmd("req","-x509","-newkey","rsa:3072","-nodes","-keyout",str(d/"ca.key"),
        "-out",str(d/"ca.pem"),"-days","365","-sha256","-subj","/CN=KMJ Production Candidate Private CA",
        "-addext","basicConstraints=critical,CA:TRUE,pathlen:0","-addext","keyUsage=critical,keyCertSign,cRLSign")
    cmd("req","-new","-newkey","rsa:2048","-nodes","-keyout",str(d/"server.key"),
        "-out",str(d/"server.csr"),"-sha256","-subj","/CN="+HOST)
    write(d/"server.ext",("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:"+HOST+"\n").encode())
    cmd("x509","-req","-in",str(d/"server.csr"),"-CA",str(d/"ca.pem"),"-CAkey",str(d/"ca.key"),
        "-CAcreateserial","-days","90","-sha256","-extfile",str(d/"server.ext"),"-out",str(d/"server.pem"))
    cmd("verify","-CAfile",str(d/"ca.pem"),"-purpose","sslserver","-verify_hostname",HOST,str(d/"server.pem"))
    cmd("verify","-CAfile",str(d/"ca.pem"),"-purpose","sslserver","-verify_ip","127.0.0.1",str(d/"server.pem"))
    for p in d.iterdir():os.chmod(p,0o600)
    return read(d/"server.pem",16384,0o600).decode(),read(d/"server.key",16384,0o600).decode()
def smtp_tls(ctx):
    s=smtplib.SMTP("127.0.0.1",PORTS["smtp"],timeout=12)
    try:
        need(s.ehlo("kmj-qualification.test")[0]==250 and s.has_extn("starttls"),"SMTP_STARTTLS_REQUIRED")
        need(s.starttls(context=ctx)[0]==220 and s.ehlo("kmj-qualification.test")[0]==250,"SMTP_TLS_FAILED")
        need(s.has_extn("auth"),"SMTP_AUTH_MISSING")
        return s
    except BaseException:s.close();raise
def jmap_http(ctx,user,password,path,body=None):
    need(user in tuple(name+"@"+DOMAIN for name in ACCOUNTS) and
         ((path=="/jmap/session" and body is None) or (path=="/jmap/" and type(body) is dict)),
         "FIXED_PRIVATE_JMAP_REQUEST")
    token=base64.b64encode((user+":"+password).encode("ascii")).decode("ascii")
    conn=HTTPSConnection("127.0.0.1",PORTS["http"],context=ctx,timeout=10)
    try:
        conn.request("GET" if body is None else "POST",path,
             None if body is None else json.dumps(body).encode(),
             {"Authorization":"Basic "+token,"Accept":"application/json","Content-Type":"application/json",
              "Accept-Encoding":"identity"})
        r=conn.getresponse()
        need(r.status==200 and r.getheader("Content-Type","").split(";",1)[0].lower().strip()=="application/json"
             and r.getheader("Content-Encoding","identity").lower()=="identity","JMAP_HTTP")
        raw=r.read(1048577);need(0<len(raw)<=1048576,"JMAP_RESPONSE_SIZE")
        return strict(raw)
    finally:conn.close()
def call(ctx,user,password,method,args):
    d=jmap_http(ctx,user,password,"/jmap/",{"using":[CORE,MAIL],"methodCalls":[[method,args,"kmj-qual"]]})
    rows=d.get("methodResponses")
    need(type(rows) is list and len(rows)==1 and type(rows[0]) is list and len(rows[0])==3
         and rows[0][2]=="kmj-qual" and type(rows[0][1]) is dict,"JMAP_ENVELOPE")
    return rows[0][0],rows[0][1]
MAX_MAILBOX=128
MAX_MESSAGE=65536
ID_RE=re.compile("[A-Za-z0-9_-]{1,255}")
UID_RE=re.compile(rb"[1-9][0-9]*")

def imap_ids(c):
    # A selected mailbox can have a stale sequence/UID view until NOOP.
    need(c.noop()[0]=="OK","IMAP_NOOP")
    typ,data=c.uid("SEARCH",None,"ALL")
    need(typ=="OK" and type(data) is list and len(data)==1 and type(data[0]) is bytes,
         "IMAP_SEARCH")
    ids=data[0].split()
    need(len(ids)<=MAX_MAILBOX and len(set(ids))==len(ids)
         and all(UID_RE.fullmatch(i) for i in ids),"IMAP_MAILBOX_BOUND")
    return ids

def imap_message(c,uid):
    # Fetch only a bounded synthetic message; never print content.
    typ,data=c.uid("FETCH",uid,"(RFC822.SIZE)")
    need(typ=="OK" and type(data) is list and len(data)==1 and type(data[0]) is bytes,
         "IMAP_SIZE")
    size=re.findall(rb"RFC822[.]SIZE ([0-9]+)",data[0],flags=re.I)
    need(len(size)==1 and 0<int(size[0])<=MAX_MESSAGE,"IMAP_MESSAGE_BOUND")
    typ,data=c.uid("FETCH",uid,"(BODY.PEEK[])")
    payload=[x[1] for x in data if type(x) is tuple and len(x)==2 and type(x[1]) is bytes]
    need(typ=="OK" and len(payload)==1 and len(payload[0])==int(size[0]),"IMAP_FETCH")
    return message_from_bytes(payload[0],policy=policy.default)

def check_imap_witness(c,own,foreign,recipient,sender):
    msg,nonce=own
    other_id=str(foreign[0]["Message-ID"])
    own_id=str(msg["Message-ID"])
    cache={}
    deadline=time.monotonic()+60
    while True:
        ids=imap_ids(c)
        for uid in ids:
            if uid not in cache:cache[uid]=imap_message(c,uid)
        visible=[cache[uid] for uid in ids]
        need(not any(str(m["Message-ID"])==other_id for m in visible),"IMAP_CROSS_ACCOUNT_LEAK")
        matches=[m for m in visible if str(m["Message-ID"])==own_id]
        need(len(matches)<=1,"IMAP_DUPLICATE_WITNESS")
        if matches:
            observed=matches[0];body=observed.get_body(preferencelist=("plain",))
            need(str(observed["Subject"])==str(msg["Subject"])
                 and str(observed["From"])==sender and str(observed["To"])==recipient
                 and body is not None and body.get_content().strip()=="KMJ synthetic private qualification "+nonce,
                 "IMAP_WITNESS_MISMATCH")
            return
        if time.monotonic()>=deadline:
            raise Refused("IMAP_INBOX_EMPTY_AFTER_DELIVERY" if not ids else "IMAP_EXACT_WITNESS_NOT_IN_INBOX")
        time.sleep(1)

def jmap_messages(ctx,user,password,aid):
    m,d=call(ctx,user,password,"Email/query",
             {"accountId":aid,"limit":MAX_MAILBOX+1,"calculateTotal":True})
    ids=d.get("ids")
    need(m=="Email/query" and d.get("accountId")==aid and type(ids) is list
         and type(d.get("total")) is int and d["total"]==len(ids)<=MAX_MAILBOX
         and d.get("position")==0 and all(type(i) is str and ID_RE.fullmatch(i) for i in ids)
         and len(set(ids))==len(ids),"JMAP_COMPLETE_MAILBOX_BOUND")
    out=[]
    for start in range(0,len(ids),20):
        part=ids[start:start+20]
        m,d=call(ctx,user,password,"Email/get",{"accountId":aid,"ids":part,
            "properties":["id","subject","messageId","from","to"]})
        rows=d.get("list")
        need(m=="Email/get" and d.get("accountId")==aid and d.get("notFound")==[]
             and type(rows) is list and len(rows)==len(part)
             and all(type(x) is dict and type(x.get("id")) is str for x in rows)
             and {x["id"] for x in rows}==set(part),"JMAP_GET")
        out.extend(rows)
    return out

def check_jmap_witness(ctx,user,password,aid,own,foreign,sender):
    msg,nonce=own
    own_id=nonce+"@"+DOMAIN
    other_id=foreign[1]+"@"+DOMAIN
    deadline=time.monotonic()+60
    while True:
        rows=jmap_messages(ctx,user,password,aid)
        need(all(x.get("messageId") is None or
                 (type(x["messageId"]) is list and all(type(i) is str for i in x["messageId"]))
                 for x in rows),"JMAP_MESSAGE_ID_SCHEMA")
        need(not any(other_id in (x.get("messageId") or []) for x in rows),"JMAP_CROSS_ACCOUNT_LEAK")
        matches=[x for x in rows if own_id in (x.get("messageId") or [])]
        need(len(matches)<=1,"JMAP_DUPLICATE_WITNESS")
        if matches:
            item=matches[0]
            need(item.get("messageId")==[own_id] and item.get("subject")==str(msg["Subject"])
                 and type(item.get("from")) is list and len(item["from"])==1
                 and type(item["from"][0]) is dict and item["from"][0].get("email")==sender
                 and type(item.get("to")) is list and len(item["to"])==1
                 and type(item["to"][0]) is dict and item["to"][0].get("email")==user,
                 "JMAP_WITNESS_MISMATCH")
            return item["id"]
        if time.monotonic()>=deadline:raise Refused("JMAP_EXACT_WITNESS_MISSING")
        time.sleep(1)

def qualify_mail(accounts,alive):
    ctx=ssl.create_default_context(cafile=str(CA));ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    names=TEST_ACCOUNTS;users={k:k+"@"+DOMAIN for k in names}
    witness={}
    with smtp_tls(ctx) as s:
        code,_=s.mail(users["mail-pilot"])
        if code==250:code,_=s.rcpt("blocked@example.test")
        need(500<=code<=599,"UNAUTHENTICATED_RELAY_NOT_DENIED")
        s.rset()
    for sender,recipient in (("mail-pilot","qa-private"),("qa-private","mail-pilot")):
        alive()
        with smtp_tls(ctx) as s:
            try:s.auth("PLAIN",lambda challenge=None:"\0"+users[sender]+"\0"+accounts[recipient])
            except smtplib.SMTPAuthenticationError as e:need(e.smtp_code==535,"SMTP_WRONG_CREDENTIAL_ERROR")
            else:raise Refused("SMTP_WRONG_CREDENTIAL_ACCEPTED")
        nonce=secrets.token_hex(16)
        msg=EmailMessage(policy=policy.SMTP)
        msg["From"]=users[sender];msg["To"]=users[recipient]
        msg["Subject"]="KMJ private witness "+nonce
        msg["Message-ID"]="<"+nonce+"@"+DOMAIN+">"
        msg.set_content("KMJ synthetic private qualification "+nonce)
        with smtp_tls(ctx) as s:
            need(s.login(users[sender],accounts[sender])[0]==235,"SMTP_AUTH_FAILED")
            code,_=s.mail(users[recipient])
            need(500<=code<=599,"CROSS_ACCOUNT_SENDER_NOT_DENIED")
            need(s.rset()[0]==250,"SMTP_RESET")
            need(s.mail(users[sender])[0]==250,"SMTP_MAIL")
            need(500<=s.rcpt("blocked@example.test")[0]<=599,"AUTHENTICATED_EXTERNAL_RELAY_NOT_DENIED")
            need(s.rset()[0]==250,"SMTP_RESET")
            need(not s.sendmail(users[sender],[users[recipient]],msg.as_bytes()),"SMTP_DELIVERY_FAILED")
        witness[recipient]=(msg,nonce)
    print("KMJ_MAIL_PRODUCTION_CANDIDATE_SMTP_AUTHENTICATED_ACCEPTANCE=PASS",flush=True)
    jmap={}
    for name in names:
        alive();other="qa-private" if name=="mail-pilot" else "mail-pilot"
        with imaplib.IMAP4_SSL("127.0.0.1",PORTS["imap"],ssl_context=ctx,timeout=12) as c:
            need(c.login(users[name],accounts[name])[0]=="OK","IMAP_LOGIN")
            need(c.select("INBOX",readonly=True)[0]=="OK","IMAP_INBOX")
            check_imap_witness(c,witness[name],witness[other],users[name],users[other])
        print("KMJ_MAIL_PRODUCTION_CANDIDATE_IMAP_EXACT_WITNESS="+name.upper()+"_PASS",flush=True)
        session=jmap_http(ctx,users[name],accounts[name],"/jmap/session")
        caps=session.get("capabilities",{});aid=session.get("primaryAccounts",{}).get(MAIL)
        own=session.get("accounts",{})
        need(CORE in caps and MAIL in caps and type(aid) is str and ID_RE.fullmatch(aid)
             and type(own) is dict and set(own)=={aid} and type(own[aid]) is dict
             and own[aid].get("isPersonal") is True and MAIL in own[aid].get("accountCapabilities",{}),
             "JMAP_ACCOUNT_IDENTITY")
        eid=check_jmap_witness(ctx,users[name],accounts[name],aid,witness[name],witness[other],users[other])
        jmap[name]=(aid,eid)
        print("KMJ_MAIL_PRODUCTION_CANDIDATE_JMAP_EXACT_WITNESS="+name.upper()+"_PASS",flush=True)
    need(jmap["mail-pilot"][0]!=jmap["qa-private"][0],"JMAP_ACCOUNT_COLLISION")
    for name,other in (("mail-pilot","qa-private"),("qa-private","mail-pilot")):
        m,d=call(ctx,users[name],accounts[name],"Email/get",
                 {"accountId":jmap[other][0],"ids":[jmap[other][1]],"properties":["id","subject"]})
        need(m=="error" and d.get("type") in ("forbidden","accountNotFound") and
             not any(k in d for k in ("list","ids","notFound")),"JMAP_CROSS_ACCOUNT_NOT_DENIED")
    # Real production-address mailbox must remain empty: qualification only
    # uses the two private QA accounts, never synthetic data in info@.
    with imaplib.IMAP4_SSL("127.0.0.1",PORTS["imap"],ssl_context=ctx,timeout=12) as c:
        need(c.login("info@"+DOMAIN,accounts["info"])[0]=="OK","REAL_MAILBOX_IMAP_LOGIN")
        need(c.select("INBOX",readonly=True)[0]=="OK" and imap_ids(c)==[],"REAL_MAILBOX_NOT_EMPTY")
    session=jmap_http(ctx,"info@"+DOMAIN,accounts["info"],"/jmap/session")
    aid=session.get("primaryAccounts",{}).get(MAIL)
    need(type(aid) is str and ID_RE.fullmatch(aid) and set(session.get("accounts",{}))=={aid}
         and aid not in {x[0] for x in jmap.values()},"REAL_MAILBOX_JMAP_IDENTITY")
    need(jmap_messages(ctx,"info@"+DOMAIN,accounts["info"],aid)==[],"REAL_MAILBOX_NOT_EMPTY")
    print("KMJ_MAIL_PRODUCTION_CANDIDATE_INFO_MAILBOX=EMPTY_SCOPED_LOGIN_PASS",flush=True)
    alive()

def steady_unit():
    return recovery_unit().replace(
        "real-domain candidate recovery (not public)","private real-domain candidate (not public)"
    ).replace(
        f"ConditionPathExists={ETC}/recovery-admin",f"ConditionPathExists={ETC}/bootstrap-evidence.json"
    ).replace("--recovery-child","--steady-child").replace(
        f"LoadCredential=recovery-admin:{ETC}/recovery-admin\n",""
    ).replace(
        f"SocketBindAllow=ipv4:tcp:{RECOVERY_PORT}",
        "\n".join(f"SocketBindAllow=ipv4:tcp:{p}" for p in PORTS.values())
    )
def steady_policy(profile_sha,config_sha,bootstrap_sha,now):
    return {"scope":"REVIEWED_PRIVATE_REAL_DOMAIN_CANDIDATE_ONLY",
        "source_sha":SOURCE,"binary_sha256":BINARY_SHA,
        "profile_sha256":profile_sha,"config_sha256":config_sha,
        "bootstrap_evidence_sha256":bootstrap_sha,"issued_at":now,"expires_at":now+3600}
def inspect_steady_policy(doc,own_sha,config_sha,now):
    need(type(doc) is dict and set(doc)=={"scope","source_sha","binary_sha256","profile_sha256",
         "config_sha256","bootstrap_evidence_sha256","issued_at","expires_at"}
         and doc["scope"]=="REVIEWED_PRIVATE_REAL_DOMAIN_CANDIDATE_ONLY"
         and doc["source_sha"]==SOURCE and doc["binary_sha256"]==BINARY_SHA
         and doc["profile_sha256"]==own_sha and doc["config_sha256"]==config_sha
         and type(doc["bootstrap_evidence_sha256"]) is str and re.fullmatch("[a-f0-9]{64}",doc["bootstrap_evidence_sha256"])
         and type(doc["issued_at"]) is int and type(doc["expires_at"]) is int
         and doc["issued_at"]<=now<doc["expires_at"]<=doc["issued_at"]+3600,"CANDIDATE_STEADY_POLICY")
def steady_child():
    acct=pwd.getpwnam(USER)
    need(os.getuid()==os.geteuid()==acct.pw_uid and os.getgid()==os.getegid()==acct.pw_gid
         and Path(__file__).resolve()==SELF,"CANDIDATE_NONROOT_IDENTITY")
    cfg=credential("config.json",acct,STEADY_UNIT)
    inspect_steady_policy(strict(read(RUNTIME.parent/"steady-policy.json",16384,0o440)),
                          sha(read(SELF,262144,0o444)),sha(cfg),int(time.time()))
    parsed=strict(cfg);need(parsed==config(parsed["authSecret"]["secret"]),"CANDIDATE_CONFIG_SCHEMA")
    parents(RUNTIME)
    fd=os.open(RUNTIME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_gid==acct.pw_gid and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==0o550 and s.st_size==BINARY_BYTES
             and hashlib.file_digest(f,"sha256").hexdigest()==BINARY_SHA,"CANDIDATE_BINARY_PIN")
    net=old("elite-private-network-confinement.py")
    net.restrict_network(tuple(PORTS.values()),(PGPORT,))
    env=dict(ENV,HOME=str(DATA/"data"),STALWART_HOSTNAME=HOST,
             STALWART_PUBLIC_URL=f"https://127.0.0.1:{PORTS['http']}")
    if "NOTIFY_SOCKET" in os.environ:env["NOTIFY_SOCKET"]=os.environ["NOTIFY_SOCKET"]
    cred=Path("/run/credentials")/STEADY_UNIT/"config.json"
    os.execve(RUNTIME,[str(RUNTIME),"--config",str(cred)],env)
def steady_identity(boot,active=False):
    need(read(STEADY_PATH,65536,0o644)==steady_unit().encode(),"CANDIDATE_STEADY_UNIT_DRIFT")
    s=boot.show(STEADY_UNIT)
    need(s.get("LoadState")=="loaded" and s.get("FragmentPath")==str(STEADY_PATH)
         and not s.get("DropInPaths") and s.get("NeedDaemonReload")=="no"
         and s.get("User")==USER and s.get("Group")==USER and s.get("UnitFileState")=="static",
         "CANDIDATE_STEADY_UNIT_IDENTITY")
    if active:
        pid=int(s["MainPID"])
        need(s["ActiveState"]=="active" and s["SubState"]=="running" and pid>1
             and Path(f"/proc/{pid}").stat().st_uid==pwd.getpwnam(USER).pw_uid
             and os.readlink(f"/proc/{pid}/exe")==str(RUNTIME),"CANDIDATE_STEADY_PROCESS")
        observed=[(a,p) for a,_,p in boot.socket_rows(boot.sockets()) if pid in p]
        need(len(observed)==3 and {a for a,p in observed}=={f"127.0.0.1:{port}" for port in PORTS.values()}
             and all(p=={pid} for a,p in observed),"CANDIDATE_STEADY_LISTENER")
        return pid
    return s
def activate_private_candidate(boot,own,raw,passwords,review):
    # Start only the separate candidate; production routing and durable restart
    # remain prohibited. Actual protocol receipt is created only after tests.
    boot.existing_mail()
    need(boot.show(boot.STEADY)["ActiveState"]=="active" and
         unit_identity(boot)["ActiveState"]=="inactive","CANDIDATE_ACTIVATION_BOUNDARY")
    boot.ports_free({RECOVERY_PORT,*PORTS.values()})
    evidence=read(ETC/"bootstrap-evidence.json",32768,0o600)
    obj=strict(evidence)
    need(obj.get("scope")=="ACTUAL_PRIVATE_REAL_DOMAIN_REGISTRY" and obj.get("source_sha")==SOURCE
         and obj.get("review")==review and obj.get("config_sha256")==sha(raw)
         and obj.get("accounts_sha256")==sha(read(ETC/"accounts.json",16384,0o600))
         and obj.get("ca_sha256")==sha(read(CA,16384,0o600))
         and obj.get("registry_readback_verified") is True and obj.get("recovery_stopped") is True,
         "CANDIDATE_BOOTSTRAP_EVIDENCE")
    acct=pwd.getpwnam(USER)
    doc=steady_policy(sha(own),sha(raw),sha(evidence),int(time.time()))
    write(RUNTIME.parent/"steady-policy.json",canonical(doc),0o440,acct.pw_gid)
    write(STEADY_PATH,steady_unit().encode(),0o644)
    checked([SC,"daemon-reload"],"CANDIDATE_STEADY_DAEMON_RELOAD")
    need(steady_identity(boot)["ActiveState"]=="inactive","CANDIDATE_ALREADY_ACTIVE")
    attempted=False
    try:
        attempted=True
        checked([SC,"start",STEADY_UNIT],"CANDIDATE_STEADY_START",timeout=105)
        pid=steady_identity(boot,True)
        def alive():need(steady_identity(boot,True)==pid,"CANDIDATE_STEADY_PID_CHANGED")
        qualify_mail(passwords,alive)
        alive();boot.existing_mail()
        need(boot.show(boot.STEADY)["ActiveState"]=="active","ORIGINAL_STAGING_CHANGED")
        write(ETC/"qualification-evidence.json",canonical({
            "scope":"ACTUAL_PRIVATE_REAL_DOMAIN_CANDIDATE_PROTOCOLS","source_sha":SOURCE,
            "bootstrap_evidence_sha256":sha(evidence),"policy_sha256":sha(canonical(doc)),
            "review":review,"actual_smtp_imap_jmap":True,"cross_account_isolation":True,
            "unauthenticated_and_authenticated_external_relay_denied":True,"real_info_mailbox_empty":True,
            "private_service_active":True,"automatic_start_enabled":False,"production_cutover":False,
            "issued_at":int(time.time())}))
        print("KMJ_MAIL_PRODUCTION_CANDIDATE=PRIVATE_REAL_DOMAIN_CANDIDATE_LIVE",flush=True)
    except BaseException:
        if attempted:
            try:
                steady_identity(boot);checked([SC,"stop",STEADY_UNIT],"CANDIDATE_STEADY_STOP",timeout=45)
                need(steady_identity(boot)["ActiveState"]=="inactive","CANDIDATE_STEADY_STOP_NOT_PROVEN")
                print("KMJ_MAIL_PRODUCTION_CANDIDATE_ROLLBACK=PRIVATE_SERVICE_STOPPED_DATA_RETAINED",flush=True)
            except BaseException:print("KMJ_MAIL_PRODUCTION_CANDIDATE_ROLLBACK=MANUAL_REVIEW_REQUIRED",flush=True)
        raise
def prepare(pr,head,own):
    review=verify_review(pr,head,own)
    boot=old("elite-private-bootstrap-supervisor.py")
    install=old("elite-private-runtime-install.py")
    signed=install.load_admission().admit(SOURCE)
    need(signed.get("owner_signature_verified") is True and signed.get("binary_verified") is True
         and signed.get("source_sha")==SOURCE and signed.get("binary_sha256")==BINARY_SHA,"SIGNED_BINARY_REQUIRED")
    verify_live(boot)
    need(boot.sql("SELECT count(*) FROM pg_roles WHERE rolname=\'"+ROLE+"\';")=="0","SHARED_CLUSTER_ROLE_COLLISION")
    for exe in ("/usr/bin/pg_createcluster","/usr/bin/pg_ctlcluster","/usr/lib/postgresql/16/bin/initdb"):
        need(os.path.isfile(exe) and os.access(exe,os.X_OK),"EXISTING_PG16_TOOLS_REQUIRED")
    # Require original root-owned staging runtime and compare its exact bytes.
    with install.trusted_open(STAGING,BINARY_BYTES,0o550) as f:
        need(os.fstat(f.fileno()).st_size==BINARY_BYTES and hashlib.file_digest(f,"sha256").hexdigest()==BINARY_SHA,
             "ORIGINAL_RUNTIME_HASH")
    print("KMJ_MAIL_PRODUCTION_CANDIDATE_REVIEW=PASS",flush=True)
    previous=os.umask(0o077)
    started=False;stopped=False
    try:
        checked(["/usr/sbin/useradd","--system","--user-group","--no-create-home","--home-dir",str(DATA/"data"),
                 "--shell","/usr/sbin/nologin",USER],"CANDIDATE_SERVICE_USER")
        acct=pwd.getpwnam(USER);need(acct.pw_uid>0 and acct.pw_gid>0,"CANDIDATE_NONROOT_USER")
        mkdir(ETC);mkdir(DATA,0o751)
        mkdir(DATA/"data",0o700,acct.pw_gid,acct.pw_uid);mkdir(DATA/"logs",0o700,acct.pw_gid,acct.pw_uid)
        mkdir(RUNTIME.parents[2],0o751);mkdir(RUNTIME.parents[1],0o751);mkdir(RUNTIME.parent,0o750,acct.pw_gid)
        with install.trusted_open(STAGING,BINARY_BYTES,0o550) as f:install.copy_verified(f,RUNTIME,acct.pw_gid)
        password=secrets.token_urlsafe(48);admin=secrets.token_urlsafe(48)
        passwords={name:secrets.token_urlsafe(48) for name in ACCOUNTS}
        cfg=config(password);raw=canonical(cfg)
        write(ETC/"config.json",raw);write(ETC/"recovery-admin",(admin+"\n").encode())
        write(ETC/"accounts.json",canonical({"domain":DOMAIN,"accounts":passwords}))
        write(SELF,own,0o444)
        # Separate temporary recovery authorization, never durable or public.
        now=int(time.time())
        write(RUNTIME.parent/"recovery-policy.json",canonical({"scope":"REVIEWED_PRIVATE_REAL_DOMAIN_CANDIDATE_RECOVERY",
          "source_sha":SOURCE,"binary_sha256":BINARY_SHA,"config_sha256":sha(raw),"profile_sha256":sha(own),
          "issued_at":now,"expires_at":now+3600}),0o440,acct.pw_gid)
        write(ETC/"review.json",canonical(review))
        write(UNIT_PATH,recovery_unit().encode(),0o644)
        checked([SC,"daemon-reload"],"CANDIDATE_DAEMON_RELOAD")
        probe_network()
        create_cluster(password)
        verify_pg_isolation(password)
        cert,key=private_tls()
        started=True;pid=start_recovery(boot)
        call=lambda obj,op,args:registry(boot,pid,admin,obj,op,args)
        bid=oid(rows(call("Bootstrap","get",{}),1)[0].get("id"))
        updated(call("Bootstrap","set",{"update":{bid:bootstrap_props(cfg)}}),bid)
        stop_recovery(boot);stopped=True
        path=DATA/"data"/"recovery-config.json"
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==acct.pw_uid and s.st_nlink==1
                and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=8192,"CANDIDATE_PERSISTED_CONFIG_FILE")
            native=strict(f.read(8193))
        need(native==dict(cfg,connectTimeout=15000,responseTimeout=120000,poolRecyclingMethod="fast",options=None),
             "CANDIDATE_NATIVE_CONFIG_DRIFT")
        stopped=False;pid=start_recovery(boot)
        # First bootstrap may be persisted before the registry singleton becomes visible.
        ids=provision(call,bid,passwords,cert,key)
        stop_recovery(boot);stopped=True
        boot.existing_mail()
        need(boot.show(boot.STEADY)["ActiveState"]=="active","ORIGINAL_STAGING_SERVICE_CHANGED")
        write(ETC/"bootstrap-evidence.json",canonical({"scope":"ACTUAL_PRIVATE_REAL_DOMAIN_REGISTRY",
            "source_sha":SOURCE,"review":review,"config_sha256":sha(raw),
            "accounts_sha256":sha(read(ETC/"accounts.json",16384,0o600)),
            "ca_sha256":sha(read(ETC/"tls"/"ca.pem",16384,0o600)),**ids,
            "registry_readback_verified":True,"recovery_stopped":True,"issued_at":int(time.time())}))
        (ETC/"recovery-admin").unlink();fsync_dir(ETC)
        print("KMJ_MAIL_PRODUCTION_CANDIDATE_REGISTRY=REAL_DOMAIN_ACCOUNTS_VERIFIED_RECOVERY_STOPPED",flush=True)
        activate_private_candidate(boot,own,raw,passwords,review)
        print("KMJ_MAIL_PRODUCTION_CANDIDATE="+json.dumps({"domain":DOMAIN,"mailboxes":list(ACCOUNTS),
             "signed_binary_reused":True,"dedicated_database":True,"registry_readback_verified":True,
             "existing_mail_unchanged":True,"production_cutover":False,"automatic_start_enabled":False,
             "legacy_mime_imported":False},sort_keys=True),flush=True)
    except BaseException:
        if started and not stopped:
            try:stop_recovery(boot)
            except BaseException:print("KMJ_MAIL_CANDIDATE_RECOVERY_STOP=MANUAL_REVIEW_REQUIRED",flush=True)
        print("KMJ_MAIL_CANDIDATE_PARTIAL_STATE=RETAINED_NO_AUTOMATIC_DELETE",flush=True)
        raise
    finally:os.umask(previous)
def main():
    if len(sys.argv)==5 and sys.argv[1]=="--probe-child":
        need(Path(__file__).resolve()==SELF,"INSTALLED_REVIEWED_PROFILE_REQUIRED")
        probe_child(*map(int,sys.argv[2:]));return
    if sys.argv[1:]==["--steady-child"]:
        steady_child();return
    if sys.argv[1:]==["--recovery-child"]:
        recovery_child();return
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
         and len(sys.argv)==4 and sys.argv[1]=="--prepare-reviewed-production-candidate",
         "FIXED_ELITE_OWNER_SCOPE")
    p=Path(__file__).resolve()
    need(p.parent==Path("/run") and re.fullmatch("kmj-mail-prod-[A-Za-z0-9]+[.]py",p.name),"FIXED_REVIEWED_DOWNLOAD")
    prepare(int(sys.argv[2]),sys.argv[3],read(p,262144,0o600))
if __name__=="__main__":
    try:main()
    except BaseException as e:
        print("KMJ_MAIL_PRODUCTION_CANDIDATE=BLOCKED_"+(str(e) if isinstance(e,Refused) else type(e).__name__),flush=True)
        sys.exit(2)
