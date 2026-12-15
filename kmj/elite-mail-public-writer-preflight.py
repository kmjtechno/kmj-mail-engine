#!/usr/bin/python3
"""Fixed, read-only physical writer admission preflight.

This collector correlates the dedicated native recovery process, PostgreSQL
client backends and kernel TCP socket owners. It is not an exclusive writer
lease. Observation cannot prevent a future connection, SQL superuser action,
cgroup change or a kernel policy change. A separately signed root driver must
enforce isolation and repeat these checks around each mutation. Never opens a
listener, modifies PostgreSQL, installs firewall rules or restarts a service.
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

SOURCE = "052c22c7e25eb66057a0c99593dc7804e4aadf2a"
ACCOUNT = "kmjmailprd"
DATABASE = "kmj_mail_engine_production"
ROLE = "kmj_mail_engine_production_svc"
DB_PORT = 55433
RECOVERY_PORT = 38444
RECOVERY = "kmj-mail-engine-production-candidate-recovery.service"
STEADY = "kmj-mail-engine-production-candidate.service"
WRITER = "kmj-mail-public-writer.scope"
CGROOT = Path("/sys/fs/cgroup/system.slice")
PGDATA = "/var/lib/postgresql/16/kmjmailprd"
HBA = Path("/etc/postgresql/16/kmjmailprd/pg_hba.conf")
BINARY = Path("/opt/kmj-mail-engine/production-candidate/releases") / SOURCE / "kmj-mail-engine"
BINARY_SHA = "dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33"
HBA_TEXT = (
    "local all postgres peer\n"
    f"host {DATABASE} {ROLE} 127.0.0.1/32 scram-sha-256\n"
    "local replication all reject\nlocal all all reject\n"
    "host replication all 0.0.0.0/0 reject\nhost replication all ::/0 reject\n"
    "host all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n"
).encode("ascii")
MAX_OUTPUT = 262144
MAX_SESSIONS = 4
ENV = {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C",
       "SYSTEMD_PAGER":"cat","PGCONNECT_TIMEOUT":"4",
       "PGOPTIONS":"-c default_transaction_read_only=on -c statement_timeout=5000"}

# No SQL text, application names, passwords, mail rows or addresses from
# customer mail are selected. The sole database connection is to postgres,
# not to the candidate database. A live prepared transaction is a blocker.
SQL = f"""BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT json_build_object(
 'database',current_database(),
 'role',current_user,
 'socket',inet_client_addr() IS NULL,
 'read_only',current_setting('transaction_read_only'),
 'port',current_setting('port'),
 'data_directory',current_setting('data_directory'),
 'hba_file',current_setting('hba_file'),
 'listen_addresses',current_setting('listen_addresses'),
 'loaded_at',floor(extract(epoch FROM pg_conf_load_time()))::bigint,
 'hba_errors',(SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL),
 'role_ok',EXISTS(SELECT 1 FROM pg_database d JOIN pg_roles r ON d.datdba=r.oid
   WHERE d.datname='{DATABASE}' AND r.rolname='{ROLE}' AND r.rolcanlogin
   AND NOT r.rolsuper AND NOT r.rolinherit AND NOT r.rolcreatedb
   AND NOT r.rolcreaterole AND NOT r.rolreplication AND NOT r.rolbypassrls
   AND d.datconnlimit=8 AND r.rolconnlimit=4
   AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid OR roleid=r.oid)
   AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(d.datacl,acldefault('d',d.datdba))) x
     WHERE x.grantee=0 AND x.privilege_type='CONNECT')),
 'prepared',(SELECT count(*) FROM pg_prepared_xacts WHERE database='{DATABASE}'),
 'sessions',(SELECT COALESCE(json_agg(json_build_object(
   'pid',pid,'role',usename,'address',host(client_addr),'port',client_port,
   'type',backend_type) ORDER BY pid),'[]'::json)
   FROM pg_stat_activity WHERE datname='{DATABASE}'));
ROLLBACK;
"""

class Refused(RuntimeError):
    pass

def need(ok, code):
    if not ok:
        raise Refused(code)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def strict(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_OUTPUT, "WRITER_PREFLIGHT_BOUND")
    def unique(items):
        d={}
        for k,v in items:
            need(k not in d,"WRITER_PREFLIGHT_DUPLICATE")
            d[k]=v
        return d
    def invalid(_):
        raise Refused("WRITER_PREFLIGHT_NONFINITE")
    try:
        return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
    except (ValueError,UnicodeError,RecursionError):
        raise Refused("WRITER_PREFLIGHT_JSON") from None

def pid_value(v):
    return type(v) is int and 1 < v < 2**31

def port_value(v):
    return type(v) is int and 0 < v <= 65535

def run(argv, *, data=None):
    # Only fixed commands below. subprocess.run kills and reaps its child
    # on timeout, unlike an unhandled Popen.communicate timeout.
    try:
        proc=subprocess.run(argv,input=data,stdin=subprocess.DEVNULL if data is None else None,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,timeout=12,check=False)
        need(proc.returncode==0 and len(proc.stdout)<=MAX_OUTPUT,"WRITER_PREFLIGHT_COMMAND")
        return proc.stdout
    except (OSError,subprocess.TimeoutExpired):
        raise Refused("WRITER_PREFLIGHT_COMMAND") from None

def read_hba():
    # Every directory must be a real directory, not an attacker-controlled
    # symlink. PostgreSQL's own dedicated config directory may be postgres-owned.
    postgres=pwd.getpwnam("postgres").pw_uid
    for p in HBA.parents:
        st=p.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid in (0,postgres)
             and not st.st_mode&0o022,"WRITER_PREFLIGHT_HBA_PARENT")
    fd=os.open(HBA,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid in (0,postgres)
             and st.st_nlink==1 and not st.st_mode&0o022
             and 0<st.st_size<=8192,"WRITER_PREFLIGHT_HBA_FILE")
        raw=f.read(8193)
        end=os.fstat(f.fileno())
        need(raw==HBA_TEXT and len(raw)==st.st_size
             and (st.st_mtime_ns,st.st_ctime_ns)==(end.st_mtime_ns,end.st_ctime_ns),
             "WRITER_PREFLIGHT_HBA_DRIFT")
    return (sha(raw),st.st_mtime_ns//1_000_000_000,st.st_dev,st.st_ino)

def identity(pid, unit, uid):
    need(pid_value(pid),"WRITER_PREFLIGHT_PID")
    p=Path("/proc")/str(pid)
    raw=(p/"stat").read_bytes()
    fields=raw.rsplit(b")",1)[-1].split()
    ids=[x.split()[1:] for x in (p/"status").read_bytes().splitlines() if x.startswith(b"Uid:")]
    need(len(raw)<=8192 and len(fields)>19 and fields[19].isdigit()
         and ids==[[str(uid).encode()]*4]
         and (p/"cgroup").read_bytes()==f"0::/system.slice/{unit}\n".encode(),
         "WRITER_PREFLIGHT_PROCESS_IDENTITY")
    cg=(CGROOT/unit).lstat()
    need(stat.S_ISDIR(cg.st_mode) and cg.st_uid==0 and not cg.st_mode&0o022,
         "WRITER_PREFLIGHT_CGROUP_IDENTITY")
    return (pid,int(fields[19]),cg.st_dev,cg.st_ino)

def systemd(unit):
    need(unit in (RECOVERY,STEADY),"WRITER_PREFLIGHT_UNIT")
    fields=("Id","LoadState","ActiveState","SubState","MainPID","ControlPID","NeedDaemonReload","ControlGroup")
    raw=run(["/usr/bin/systemctl","show","--all","--no-pager","--property="+",".join(fields),"--",unit])
    out={}
    for line in raw.decode("ascii").splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in fields and k not in out,"WRITER_PREFLIGHT_UNIT_FIELDS")
        out[k]=v
    need(set(out)==set(fields) and out["Id"]==unit and out["LoadState"]=="loaded"
         and out["ControlPID"]=="0" and out["NeedDaemonReload"]=="no","WRITER_PREFLIGHT_UNIT_STATE")
    return out

def native_processes(uid):
    result=set()
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():continue
        try:raw=(p/"status").read_bytes()
        except (FileNotFoundError,ProcessLookupError):continue
        ids=[x.split()[1:] for x in raw.splitlines() if x.startswith(b"Uid:")]
        need(len(raw)<=65536 and len(ids)==1 and len(ids[0])==4
             and all(v.isdigit() for v in ids[0]),"WRITER_PREFLIGHT_UID_SCAN")
        if uid in map(int,ids[0]):
            result.add(int(p.name))
    return result

def database(raw, hba_mtime):
    d=strict(raw)
    fields={"database","role","socket","read_only","port","data_directory","hba_file",
            "listen_addresses","loaded_at","hba_errors","role_ok","prepared","sessions"}
    need(type(d) is dict and set(d)==fields
         and d["database"]=="postgres" and d["role"]=="postgres" and d["socket"] is True
         and d["read_only"]=="on" and d["port"]==str(DB_PORT)
         and d["data_directory"]==PGDATA and d["hba_file"]==str(HBA)
         and d["listen_addresses"]=="127.0.0.1" and d["role_ok"] is True
         and type(d["loaded_at"]) is int and d["loaded_at"]>=hba_mtime
         and type(d["hba_errors"]) is int and d["hba_errors"]==0
         and type(d["prepared"]) is int and d["prepared"]==0
         and type(d["sessions"]) is list and 1<=len(d["sessions"])<=MAX_SESSIONS,
         "WRITER_PREFLIGHT_DATABASE_IDENTITY")
    result={}
    ports=set()
    for row in d["sessions"]:
        need(type(row) is dict and set(row)=={"pid","role","address","port","type"}
             and pid_value(row["pid"]) and row["role"]==ROLE
             and row["address"]=="127.0.0.1" and port_value(row["port"])
             and row["port"] not in (DB_PORT,RECOVERY_PORT)
             and row["type"]=="client backend" and row["pid"] not in result
             and row["port"] not in ports,"WRITER_PREFLIGHT_FOREIGN_DATABASE_SESSION")
        result[row["pid"]]=row["port"]
        ports.add(row["port"])
    return result

def socket_rows(raw):
    need(type(raw) is bytes and len(raw)<=MAX_OUTPUT,"WRITER_PREFLIGHT_SOCKET_BOUND")
    out=[]
    for line in raw.decode("ascii").splitlines():
        fields=line.split("users:",1)[0].split()
        endpoints=[x for x in fields if re.fullmatch(r"(?:[0-9.]+|\[[0-9A-Fa-f:%]+\]|\*):(?:[0-9]+|\*)",x)]
        need(len(endpoints)==2,"WRITER_PREFLIGHT_SOCKET_FORMAT")
        a,b=endpoints
        pids=[int(x) for x in re.findall(r"pid=([0-9]+)",line)]
        need(pids and all(pid_value(x) for x in pids),"WRITER_PREFLIGHT_SOCKET_OWNER")
        out.append((a,b,frozenset(pids)))
    return out

def correlate(rows, sessions, recovery_pid, writer_pid):
    """Require both TCP directions and exact owners; no count-only inference."""
    need(pid_value(recovery_pid) and pid_value(writer_pid) and recovery_pid!=writer_pid,
         "WRITER_PREFLIGHT_SOCKET_SCOPE")
    db=f"127.0.0.1:{DB_PORT}"
    recovery=f"127.0.0.1:{RECOVERY_PORT}"
    expected=set()
    for pid,port in sessions.items():
        client=f"127.0.0.1:{port}"
        expected.add((client,db,frozenset((recovery_pid,))))
        expected.add((db,client,frozenset((pid,))))
    observed=set()
    writer_connections=set()
    for a,b,owners in rows:
        need(a.startswith("127.0.0.1:") and b.startswith("127.0.0.1:")
             and a!=b,"WRITER_PREFLIGHT_NONLOOPBACK")
        item=(a,b,owners)
        need(item not in observed,"WRITER_PREFLIGHT_DUPLICATE_SOCKET")
        observed.add(item)
        if a==recovery:
            need(owners==frozenset((recovery_pid,)) and b!=db,
                 "WRITER_PREFLIGHT_FOREIGN_RECOVERY_CONNECTION")
            writer_connections.add(b)
        elif b==recovery:
            need(owners==frozenset((writer_pid,)) and a!=db,
                 "WRITER_PREFLIGHT_FOREIGN_RECOVERY_CONNECTION")
            writer_connections.add(a)
        else:
            need(item in expected,"WRITER_PREFLIGHT_FOREIGN_DATABASE_SOCKET")
    for peer in writer_connections:
        expected.add((peer,recovery,frozenset((writer_pid,))))
        expected.add((recovery,peer,frozenset((recovery_pid,))))
    need(observed==expected and len(writer_connections)<=1,
         "WRITER_PREFLIGHT_SOCKET_CORRELATION")
    return len(writer_connections)

def capture():
    """Fixed Elite read-only observation. Caller must independently enforce
    and verify an active physical fence; no returned field grants authority.
    """
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "WRITER_PREFLIGHT_ELITE_ROOT")
    try:
        account=pwd.getpwnam(ACCOUNT)
        need(account.pw_uid!=0 and pwd.getpwuid(account.pw_uid).pw_name==ACCOUNT
             and all(x.pw_name==ACCOUNT for x in pwd.getpwall() if x.pw_uid==account.pw_uid),
             "WRITER_PREFLIGHT_NATIVE_UID")
        writer_pid=os.getpid()
        def process_snapshot():
            steady=systemd(STEADY);recovery=systemd(RECOVERY)
            need(steady["ActiveState"]=="inactive" and steady["SubState"]=="dead"
                 and steady["MainPID"]=="0" and recovery["ActiveState"]=="active"
                 and recovery["SubState"]=="running" and recovery["MainPID"].isdigit()
                 and recovery["ControlGroup"]==f"/system.slice/{RECOVERY}",
                 "WRITER_PREFLIGHT_LIFECYCLE")
            pid=int(recovery["MainPID"])
            w=identity(writer_pid,WRITER,0)
            r=identity(pid,RECOVERY,account.pw_uid)
            need(native_processes(account.pw_uid)=={pid},"WRITER_PREFLIGHT_FOREIGN_NATIVE_PROCESS")
            exe=Path("/proc")/str(pid)/"exe"
            need(os.readlink(exe)==str(BINARY),"WRITER_PREFLIGHT_BINARY_PATH")
            with exe.open("rb") as f:
                st=os.fstat(f.fileno())
                need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_gid==account.pw_gid
                     and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o550
                     and 0<st.st_size<=512*1024*1024
                     and hashlib.file_digest(f,"sha256").hexdigest()==BINARY_SHA,
                     "WRITER_PREFLIGHT_BINARY_DIGEST")
            return (w,r)
        def observation():
            hba=read_hba()
            processes=process_snapshot()
            recovery_pid=processes[1][0]
            sessions=database(run(["/usr/sbin/runuser","-u","postgres","--",
                "/usr/bin/psql","-X","-w","-q","-At","-h","/var/run/postgresql",
                "-p",str(DB_PORT),"-v","ON_ERROR_STOP=1","-d","postgres"],
                data=SQL.encode()),hba[1])
            listeners=socket_rows(run(["/usr/bin/ss","-H","-n","-l","-t","-p",
                "( sport = :55433 or sport = :38444 )"]))
            need(len(listeners)==2 and
                 {x[0] for x in listeners}=={f"127.0.0.1:{DB_PORT}",f"127.0.0.1:{RECOVERY_PORT}"}
                 and all(x[2]==frozenset((recovery_pid,)) for x in listeners
                         if x[0]==f"127.0.0.1:{RECOVERY_PORT}"),
                 "WRITER_PREFLIGHT_LISTENER_SCOPE")
            postgres_uid=pwd.getpwnam("postgres").pw_uid
            for a,b,owners in listeners:
                if a==f"127.0.0.1:{DB_PORT}":
                    need(len(owners)==1 and all((Path("/proc")/str(pid)).stat().st_uid==postgres_uid
                         for pid in owners),"WRITER_PREFLIGHT_DB_LISTENER_OWNER")
            rows=socket_rows(run(["/usr/bin/ss","-H","-n","-t","-p","state","established",
                "( sport = :55433 or dport = :55433 or sport = :38444 or dport = :38444 )"]))
            connected=correlate(rows,sessions,recovery_pid,writer_pid)
            need(process_snapshot()==processes and read_hba()==hba,"WRITER_PREFLIGHT_OBSERVATION_DRIFT")
            return hba,processes,sessions,connected
        first=observation()
        second=observation()
        need(first==second,"WRITER_PREFLIGHT_UNSTABLE")
        return {"schema":"KMJ_PUBLIC_WRITER_PREFLIGHT_V1",
                "source_sha":SOURCE,"hba_exact":True,"database_identity_verified":True,
                "recovery_identity_verified":True,"socket_ownership_correlated":True,
                "database_session_count":len(second[2]),"writer_connection_count":second[3],
                "double_snapshot_matched":True,
                "physical_fence_verified":False,"physical_writer_exclusion_verified":False,
                "signed_live_authority_verified":False,"registry_write_authorized":False,
                "public_cutover":False,"production_ready":False,"host_mutation":False}
    except (OSError,ValueError,TypeError,UnicodeError,RecursionError):
        raise Refused("WRITER_PREFLIGHT_READ_REFUSED") from None

def fence_plan(native_uid):
    """Fixed review/syntax-check candidate only; never applies nftables.
    cgroup path references are resolved by the kernel/nft runtime. A separately
    signed driver must pin the actual cgroup instances and verify live policy,
    negative probes, peer identity and the privileged PostgreSQL trust boundary.
    """
    need(type(native_uid) is int and 0<native_uid<2**32-1 and native_uid!=65534,
         "WRITER_PREFLIGHT_FENCE_UID")
    table="kmj_mail_writer_maintenance"
    prefix=f"add rule inet {table} output "
    # Only a new connection from the exact root writer scope can acquire
    # this dedicated connection mark. Never overwrite a nonzero mark.
    # An Elite driver must separately prove the mark is exclusively reserved
    # and absent from pre-existing connections and competing mark setters.
    writer=(f'oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 '
            f'tcp dport {RECOVERY_PORT} meta skuid 0 '
            f'socket cgroupv2 level 2 "system.slice/{WRITER}" ')
    return (f"create table inet {table}\n"
        f"add chain inet {table} output {{ type filter hook output priority -155; policy accept; }}\n"
        f"add chain inet {table} input {{ type filter hook input priority -155; policy accept; }}\n"
        +prefix+f'oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {DB_PORT} meta skuid {native_uid} socket cgroupv2 level 2 "system.slice/{RECOVERY}" accept\n'
        +prefix+writer+f"ct direction original ct state new ct mark 0x00000000 ct mark set {WRITER_CONNTRACK_MARK} accept\n"
        +prefix+writer+f"ct direction original ct mark {WRITER_CONNTRACK_MARK} accept\n"
        +prefix+f"fib daddr type local tcp dport {{ {RECOVERY_PORT}, {DB_PORT} }} drop\n"
        +f'add rule inet {table} input iifname != "lo" tcp dport {{ {RECOVERY_PORT}, {DB_PORT} }} drop\n'
        ).encode("ascii")


WRITER_CONNTRACK_MARK = "0x4b4d4a01"
MAINTENANCE_TABLE = "kmj_mail_writer_maintenance"
EGRESS_TABLE = "kmj_mail_public_egress"


def expected_fence_readback(native_uid):
    """Strict textual readback for the reviewed numeric nft rendering.

    Some nft builds render cgroup expressions differently. Those builds must
    fail closed until a reviewed renderer fixture is added; never normalize
    away predicates, priority, object names, rule ordering or verdicts.
    """
    plan = fence_plan(native_uid).decode("ascii").splitlines()
    need(len(plan)==8 and plan[0]==f"create table inet {MAINTENANCE_TABLE}",
         "WRITER_PREFLIGHT_FENCE_PLAN")
    lines=[f"table inet {MAINTENANCE_TABLE} {{"]
    for chain in ("output","input"):
        prefix=f"add chain inet {MAINTENANCE_TABLE} {chain} "
        header=[line[len(prefix):] for line in plan if line.startswith(prefix)]
        need(len(header)==1 and header[0].startswith("{ ") and header[0].endswith(" }"),
             "WRITER_PREFLIGHT_FENCE_PLAN")
        lines.extend((f"chain {chain} {{", header[0][2:-2]))
        prefix=f"add rule inet {MAINTENANCE_TABLE} {chain} "
        # nft -n renders RTN_LOCAL as numeric 2 (actual hosted kernel readback).
        # Translate this single known constant only; all other tokens stay exact.
        lines.extend(line[len(prefix):]
                     .replace("fib daddr type local tcp", "fib daddr type 2 tcp")
                     .replace("ct direction original ct", "ct direction 0 ct")
                     .replace("ct state new ct", "ct state 0x8 ct")
                     for line in plan if line.startswith(prefix))
        lines.append("}")
    lines.append("}")
    return ("\n".join(lines)+"\n").encode("ascii")


def normalized_nft(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_OUTPUT,
         "WRITER_PREFLIGHT_FENCE_READBACK_BOUND")
    try:
        return tuple(" ".join(line.split()) for line in raw.decode("ascii").splitlines() if line.strip())
    except UnicodeError:
        raise Refused("WRITER_PREFLIGHT_FENCE_READBACK_FORMAT") from None


def verify_fence_readback(raw, native_uid):
    need(normalized_nft(raw)==normalized_nft(expected_fence_readback(native_uid)),
         "WRITER_PREFLIGHT_FENCE_READBACK_DRIFT")
    return True


def cgroup_pin(unit):
    need(unit in (RECOVERY,WRITER), "WRITER_PREFLIGHT_CGROUP_SCOPE")
    p=CGROOT/unit
    s=p.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0
         and not s.st_mode&0o022 and s.st_ino>0,
         "WRITER_PREFLIGHT_CGROUP_IDENTITY")
    return (s.st_dev,s.st_ino)


def observe_maintenance_fence(*, expected_plan_sha256, expected_recovery_cgroup,
                              expected_writer_cgroup):
    """Observe an already-installed maintenance table, without installing it.

    Pins must originate in separately verified owner authority. A matching
    table is only one component; neither packet-path behavior nor exclusion
    against PostgreSQL superusers is established by this observation.
    """
    need(os.getuid()==os.geteuid()==0
         and socket.gethostname().split(".")[0]=="KMJ-elite",
         "WRITER_PREFLIGHT_ELITE_ROOT")
    need(type(expected_plan_sha256) is str
         and re.fullmatch("[a-f0-9]{64}",expected_plan_sha256)
         and all(type(v) is tuple and len(v)==2 and
                 all(type(i) is int and i>0 for i in v)
                 for v in (expected_recovery_cgroup,expected_writer_cgroup))
         and expected_recovery_cgroup!=expected_writer_cgroup,
         "WRITER_PREFLIGHT_FENCE_PINS")
    try:
        uid=pwd.getpwnam(ACCOUNT).pw_uid
        def pins():
            need(sha(fence_plan(uid))==expected_plan_sha256
                 and pwd.getpwnam(ACCOUNT).pw_uid==uid
                 and cgroup_pin(RECOVERY)==expected_recovery_cgroup
                 and cgroup_pin(WRITER)==expected_writer_cgroup,
                 "WRITER_PREFLIGHT_FENCE_PIN_DRIFT")
            identity(os.getpid(),WRITER,0)
        pins()
        argv=["/usr/sbin/nft","-n","-y","list","table","inet",MAINTENANCE_TABLE]
        first=run(argv)
        verify_fence_readback(first,uid)
        pins()
        second=run(argv)
        verify_fence_readback(second,uid)
        need(first==second,"WRITER_PREFLIGHT_FENCE_READBACK_DRIFT")
        pins()
        return {"schema":"KMJ_PUBLIC_WRITER_MAINTENANCE_READBACK_V1",
                "plan_sha256":expected_plan_sha256,"table_sha256":sha(second),
                "exact_maintenance_table_observed":True,
                "cgroup_pins_matched":True,"negative_probes_verified":False,
                "physical_writer_exclusion_verified":False,
                "signed_live_authority_verified":False,
                "registry_write_authorized":False,"host_mutation":False,
                "public_cutover":False,"production_ready":False}
    except (OSError,ValueError,TypeError,UnicodeError):
        raise Refused("WRITER_PREFLIGHT_FENCE_OBSERVATION_REFUSED") from None


def recovery_egress_reply_plan(native_uid):
    """Source-only narrow exception for a NEW signed egress policy.

    A TCP SYN-ACK may not have a full socket for reply-side cgroup matching.
    Require the conntrack mark acquired by the original root writer cgroup,
    exact native UID, loopback, recovery source port and reply state instead.
    The historical egress policy drops recovery-port replies. An accept in
    the earlier maintenance hook cannot override its later drop. Do not
    remove, flush or alter the installed historical fence to work around
    this. The proposed reply-only rule is not an installation instruction:
    the persistent policy pins, exact predecessor, owner signature and
    atomic restore transaction must be reviewed and qualified together.
    """
    fence_plan(native_uid)
    return (f'oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 '
            f'tcp sport {RECOVERY_PORT} meta skuid {native_uid} '
            f'ct mark {WRITER_CONNTRACK_MARK} '
            'ct direction reply ct state established accept\n').encode("ascii")


def egress_compatibility(historical_plan, expected_sha256, native_uid):
    """Identify the exact known old policy's conflict, never approve a write.

    The caller must independently validate the historical signed policy and
    its live readback. A plan pin alone is not live authority or observation.
    """
    need(type(historical_plan) is bytes and 0<len(historical_plan)<=MAX_OUTPUT
         and type(expected_sha256) is str and re.fullmatch("[a-f0-9]{64}",expected_sha256)
         and sha(historical_plan)==expected_sha256,
         "WRITER_PREFLIGHT_EGRESS_PIN")
    fence_plan(native_uid)
    try:
        lines=historical_plan.decode("ascii").splitlines()
    except UnicodeError:
        raise Refused("WRITER_PREFLIGHT_EGRESS_FORMAT") from None
    prefix=f"add rule inet {EGRESS_TABLE} candidate_output meta skuid {native_uid} "
    reply=prefix+"ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport { 3527, 3528, 3529, 3530, 3993, 3994, 38443 } ct direction reply ct state established accept"
    need(len(lines)==9 and lines[0]==f"create table inet {EGRESS_TABLE}"
         and lines[1]==f"add chain inet {EGRESS_TABLE} candidate_output {{ type filter hook output priority -154; policy accept; }}"
         and lines[2]==reply and lines[-1]==prefix+"drop"
         and lines[3]==prefix+"ip daddr 127.0.0.1 tcp dport { 55433, 7357 } accept"
         and lines[4]==prefix+"ip daddr 127.0.0.53 tcp dport 53 accept"
         and lines[5]==prefix+"meta nfproto ipv4 fib daddr type != unicast drop"
         and re.fullmatch(re.escape(prefix)+"ip daddr \\{ [0-9./, ]{1,65536} \\} drop",lines[6])
         and lines[7]==prefix+"meta nfproto ipv4 tcp dport 25 accept",
         "WRITER_PREFLIGHT_EGRESS_UNKNOWN_PREDECESSOR")
    return {"schema":"KMJ_PUBLIC_WRITER_EGRESS_COMPATIBILITY_V1",
            "historical_policy_sha256":expected_sha256,
            "candidate_reply_rule_sha256":sha(recovery_egress_reply_plan(native_uid)),
            "state":"RECOVERY_REPLY_BLOCKED_BY_HISTORICAL_EGRESS_POLICY",
            "new_owner_signed_policy_required":True,
            "exclusive_conntrack_mark_reservation_required":True,"live_policy_verified":False,
            "physical_writer_exclusion_verified":False,
            "registry_write_authorized":False,"host_mutation":False,
            "public_cutover":False,"production_ready":False}
