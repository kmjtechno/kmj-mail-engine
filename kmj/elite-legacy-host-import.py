#!/usr/bin/python3
"""Owner-signed, fixed-scope local legacy snapshot import on KMJ-elite.

Explicit temporary freeze of legacy Platform mail-table writes and an exact
candidate-only network writer fence are required. No public listener change,
Postfix stop, DNS change, registry/admin mutation, legacy deletion, dispatch
or public readiness claim. The root operator downloads exact reviewed
dependencies into a new root-only attempt directory, prepares a request,
signs locally and runs the import inside the fixed systemd scope.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import resource
import selectors
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import time
import types

PINS={
    "elite-legacy-source-snapshot":"be61418831de9db3dc4c01d0aaa3d8fe8eeaabb9",
    "elite-legacy-mail-migration-contract":"4a638e38aa4db25fec3b2a3b68e52b22d1da6678",
    "elite-legacy-native-archive-contract":"b64bb3f32d977f36e1f7c26871db472566f5f667",
    "elite-legacy-native-archive-import":"b6b5806023c3dc90b82aea848bf218ef5da4540e",
    "elite-legacy-mail-import-orchestration":"8bb8593de6916390deae8f104f91cfdc108a660a",
    "elite-legacy-migration-io":"2a286a79189eafd1281826c168b9111f690abc1f",
    "elite-private-milter-requalification":"53f9772571e8f269c2ae5731227a09fd299e9081",
    "elite-private-milter-install":"3d3ab5029d5e07fe11bb94cdca542595bf72acb1",
    "elite-mail-public-frontdoor-host-preflight":"46f18e5b53504fe0cd82166c86ea810ad5b48df1",
    "elite-mail-native-scanner-install":"229ff7a3581f32234c8a4c55722ba48e61ac2aa8",
}
DB="kmj_platform_final_cutover_20261011"
APP_CURRENT=Path("/home/kmjprod/current/apps/platform")
PLATFORM_SOURCE_PINS={
    "app/Console/Commands/LegacyMailSnapshotCommand.php":"f82bd036bb45b473f080a8e6c5b8b4b90773ae31",
    "app/Services/Mail/LegacyMailSnapshot.php":"0dd028b148ffcc099fd167669f3e6364b13bb66b",
    "app/Services/Mail/LegacyMailSnapshotFile.php":"e0801a38b4b3722d5b8cbfe9cbc9f63e2cf72303",
}
SCOPE="OWNER_FREEZE_LEGACY_MAIL_WRITES_AND_PRIVATE_IMPORT_V1"
SCOPE_UNIT="kmj-mail-legacy-import.scope"
CGROUP="/system.slice/"+SCOPE_UNIT
CANDIDATE_CGROUP="/system.slice/kmj-mail-engine-production-candidate.service"
TABLE="kmj_mail_legacy_writer"
NFT="/usr/sbin/nft"
PSQL="/usr/lib/postgresql/16/bin/psql"
ROOT=Path("/etc/kmj-mail-engine/production-candidate")
ADMISSION=ROOT/"native-milter-admission"
MAX_SOURCE_ARCHIVE=8*1024*1024*1024
MAX_WINDOW=1800
FREEZE_SECONDS=900
# Preserve the signed 15-minute freeze; reserve time for complete readback.
BATCH_FINAL_RESERVE=300
BATCH_MAX_NEW=3
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C",
     "SYSTEMD_PAGER":"cat","PGOPTIONS":"-c statement_timeout=30000"}
HEX=re.compile("[a-f0-9]{64}")
TABLE_RE=re.compile("kmj_mail_[a-z0-9_]+")
class Refused(RuntimeError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def strict(raw):
    def unique(pairs):
        d={}
        for k,v in pairs:
            need(k not in d,"IMPORT_DUPLICATE_JSON")
            d[k]=v
        return d
    def invalid(_):raise Refused("IMPORT_NONFINITE_JSON")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
def canonical(doc):
    return (json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def directory(path):
    for p in (*reversed(path.parents),path):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "IMPORT_ROOT_DIRECTORY")
    s=path.lstat()
    need(s.st_gid==0 and stat.S_IMODE(s.st_mode)==0o700,"IMPORT_DIRECTORY_MODE")
def trusted(path,modes,maximum):
    for p in reversed(path.parents):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "IMPORT_ROOT_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    f=os.fdopen(fd,"rb")
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1
             and stat.S_IMODE(s.st_mode) in modes and 0<s.st_size<=maximum,
             "IMPORT_ROOT_FILE")
        return f
    except BaseException:
        f.close();raise
def read(path,maximum=262144,modes=(0o600,0o400)):
    with trusted(path,modes,maximum) as f:
        raw=f.read(maximum+1)
        need(len(raw)==os.fstat(f.fileno()).st_size,"IMPORT_FILE_SIZE")
        return raw
def file_digest(path,maximum):
    with trusted(path,(0o600,0o400),maximum) as f:
        st=os.fstat(f.fileno())
        digest=hashlib.file_digest(f,"sha256").hexdigest()
        after=os.fstat(f.fileno())
        fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_mode","st_uid","st_gid","st_nlink")
        need(all(getattr(after,k)==getattr(st,k) for k in fields),"IMPORT_FILE_DRIFT")
        return digest
def write_new(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fchmod(f.fileno(),0o400);os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def run(args,reason,*,data=None,timeout=15,maximum=262144):
    p=subprocess.run(args,input=data,stdin=None if data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,timeout=timeout,check=False)
    need(p.returncode==0 and len(p.stdout)<=maximum,reason)
    return p.stdout
def load_package(attempt):
    modules={}
    for name,pin in PINS.items():
        path=attempt/(name+".py");raw=read(path)
        need(blob(raw)==pin,"IMPORT_REVIEWED_DEPENDENCY")
        module=types.ModuleType(name);module.__file__=str(path)
        sys.modules[name]=module
        exec(compile(raw,str(path),"exec"),module.__dict__)
        modules[name]=module
    return modules
def source_paths(attempt,backup_name):
    source=attempt.parent
    need(source.parent==Path("/root") and re.fullmatch(r"kmj-mail-migration\.[A-Za-z0-9]{6,32}",source.name)
         and re.fullmatch(r"import-attempt\.[A-Za-z0-9]{6,32}",attempt.name)
         and re.fullmatch(r"backup-restore\.[A-Za-z0-9]{6,32}",backup_name),
         "IMPORT_FIXED_PATH_SCOPE")
    directory(source);directory(attempt)
    backup=source/backup_name;directory(backup)
    return source,backup
def manifest_tables(raw):
    rows=raw.decode("ascii","strict").splitlines()
    need(3<=len(rows)<=100,"IMPORT_SOURCE_TABLE_BOUND")
    names=[]
    for row in rows:
        parts=row.split(" ")
        need(len(parts)==2 and TABLE_RE.fullmatch(parts[0]) and HEX.fullmatch(parts[1]),
             "IMPORT_SOURCE_MANIFEST")
        names.append(parts[0])
    need(len(set(names))==len(names) and
         {"kmj_mail_inbound_quarantine","kmj_mail_external_inbox","kmj_mail_messages"}<=set(names),
         "IMPORT_SOURCE_MANIFEST_SCOPE")
    return tuple(names)
def psql_args():
    return ["/usr/sbin/runuser","-u","postgres","--",PSQL,"-X","-w","-q","-A","-t",
            "-h","/var/run/postgresql","-p","5432","-d",DB,"-v","ON_ERROR_STOP=1"]
def source_query(sql):
    return run([*psql_args(),"-c",sql],"IMPORT_SOURCE_QUERY",timeout=40).decode("ascii","strict").strip()
def current_manifest(tables):
    need(source_query("SELECT current_database() || '|' || current_setting('port') || '|' || "
                      "(inet_server_addr() IS NULL)::text;")==DB+"|5432|true",
         "IMPORT_SOURCE_DATABASE")
    actual=source_query("SELECT tablename FROM pg_tables WHERE schemaname='public' "
                        "AND left(tablename,9)='kmj_mail_' ORDER BY tablename;").splitlines()
    need(tuple(actual)==tables,"IMPORT_SOURCE_TABLE_DRIFT")
    result=[]
    for table in tables:
        need(TABLE_RE.fullmatch(table),"IMPORT_SOURCE_TABLE")
        sql=('COPY (SELECT to_jsonb(t)::text FROM public."'+table+
             '" t ORDER BY to_jsonb(t)::text COLLATE "C") TO STDOUT')
        # Stream rows to the digest; no mail content in output or arguments.
        with subprocess.Popen([*psql_args(),"-c",sql],stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV) as proc:
            digest=hashlib.sha256();total=0
            try:
                for block in iter(lambda:proc.stdout.read(1048576),b""):
                    total+=len(block);need(total<=MAX_SOURCE_ARCHIVE,"IMPORT_SOURCE_HASH_BOUND")
                    digest.update(block)
                need(proc.wait(timeout=40)==0,"IMPORT_SOURCE_HASH")
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
        result.append(table+" "+digest.hexdigest()+"\n")
    return "".join(result).encode()
def source_evidence(source,backup,m):
    raw=read(source/"snapshot.json",96*1024*1024)
    doc=m["elite-legacy-source-snapshot"].strict(raw)
    bundle=m["elite-legacy-source-snapshot"].admit(
        raw,sha(raw),doc["owner_id"],m["elite-legacy-mail-migration-contract"],
        m["elite-legacy-native-archive-contract"])
    manifest=read(backup/"source.manifest")
    need(read(backup/"restored.manifest")==manifest,"IMPORT_SOURCE_RESTORE_MANIFEST")
    tables=manifest_tables(manifest)
    archive=backup/"platform.pgdump"
    claim=read(backup/"backup.sha256",4096).decode("ascii","strict").rstrip("\n")
    digest=file_digest(archive,MAX_SOURCE_ARCHIVE)
    need(claim==digest+"  "+str(archive),"IMPORT_SOURCE_BACKUP_DIGEST")
    return bundle,manifest,tables,digest

def platform_source():
    app=APP_CURRENT.resolve(strict=True)
    need(app.parent.name=="apps" and app.name=="platform" and
         app.parent.parent.parent==Path("/home/kmjprod/releases") and
         re.fullmatch(r"platform-[a-f0-9]{12}",app.parent.parent.name),
         "IMPORT_PLATFORM_RELEASE_SCOPE")
    owner=pwd.getpwnam("kmjprod")
    for name,pin in PLATFORM_SOURCE_PINS.items():
        path=app/name
        need(path.resolve(strict=True)==path,"IMPORT_PLATFORM_SOURCE_LINK")
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            s=os.fstat(f.fileno());raw=f.read(262145)
            need(stat.S_ISREG(s.st_mode) and s.st_uid in (0,owner.pw_uid)
                 and not s.st_mode&0o022 and s.st_nlink==1 and
                 len(raw)==s.st_size<=262144 and blob(raw)==pin,
                 "IMPORT_PLATFORM_SOURCE_PIN")
    need((app/"artisan").is_file() and not (app/"artisan").is_symlink(),
         "IMPORT_PLATFORM_ARTISAN")
    return app,owner

def verify_frozen_snapshot(attempt,bundle):
    # Re-export privately under the actual source-table locks. The initial
    # snapshot and dump were captured at different times; equal manifests
    # alone cannot prove that earlier exported MIME reflects the locked DB.
    app,owner=platform_source()
    command=["/usr/bin/setpriv","--reuid=kmjprod","--regid="+str(owner.pw_gid),
             "--init-groups","/usr/bin/php"]
    identity_code=('require "vendor/autoload.php"; $a=require "bootstrap/app.php"; '
        '$a->make(Illuminate\\Contracts\\Console\\Kernel::class)->bootstrap(); '
        '$c=Illuminate\\Support\\Facades\\DB::connection(); '
        '$h=$c->getConfig("host"); $p=$c->getConfig("port"); '
        '$r=$c->selectOne("SELECT current_database() AS db, current_setting(\'port\') AS port"); '
        'if(!is_string($h)||!in_array($h,["127.0.0.1","localhost","/var/run/postgresql"],true)'
        '|| (string)$p!=="5432" || $r->db!=="'+DB+'" || (string)$r->port!=="5432") exit(2); '
        'echo "SOURCE_DB_OK";')
    proc=subprocess.run([*command,"-r",identity_code],cwd=app,env=ENV,
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        timeout=30,check=False)
    need(proc.returncode==0 and proc.stdout==b"SOURCE_DB_OK","IMPORT_PLATFORM_SOURCE_DB")
    dest=attempt/"frozen-snapshot.json"
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    os.close(fd)
    # Static shell only opens the inherited descriptor before dropping UID.
    # The filename and numeric GID are positional arguments, never code.
    script=('exec /usr/bin/setpriv --reuid=kmjprod --regid="$2" --init-groups '
            '/usr/bin/php artisan kmj:mail:legacy-snapshot '
            '--confirm=OWNER_EXPORT_LEGACY_MAIL_LOCAL_ONLY 3<>"$1"')
    proc=subprocess.run(["/bin/bash","-c",script,"kmj-frozen-snapshot",
        str(dest),str(owner.pw_gid)],cwd=app,env=ENV,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=120,check=False)
    need(proc.returncode==0 and b"KMJ_LEGACY_SNAPSHOT=LOCAL_EXPORT_ONLY" in proc.stdout
         and len(proc.stdout)<=4096,"IMPORT_PLATFORM_SNAPSHOT_RECHECK")
    need(file_digest(dest,96*1024*1024)==bundle.snapshot_sha256 and platform_source()[0]==app,
         "IMPORT_FROZEN_SNAPSHOT_CHANGED")
    return True

class SourceFreeze:
    """Hold exact legacy-mail table SHARE locks, never write source rows.
    A signed grant explicitly admits this bounded temporary write freeze.
    NOWAIT on admission; server timeout releases the lock if the driver dies.
    """
    def __init__(self,tables):
        need(3<=len(tables)<=100 and len(set(tables))==len(tables)
             and all(TABLE_RE.fullmatch(t) for t in tables),"IMPORT_SOURCE_LOCK_SCOPE")
        self.tables=tables;self.proc=None;self.pid=None
    def __enter__(self):
        names=", ".join('public."'+t+'"' for t in self.tables)
        need(all(TABLE_RE.fullmatch(t) for t in self.tables),"IMPORT_SOURCE_LOCK_SCOPE")
        self.proc=subprocess.Popen(psql_args(),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,env=ENV)
        try:
            self.proc.stdin.write(("BEGIN;\nSET LOCAL lock_timeout='1s';\n"
                "SET LOCAL idle_in_transaction_session_timeout='900s';\nLOCK TABLE "+names+
                " IN SHARE MODE NOWAIT;\nSELECT pg_backend_pid();\n").encode())
            self.proc.stdin.flush()
            with selectors.DefaultSelector() as selector:
                selector.register(self.proc.stdout,selectors.EVENT_READ)
                need(bool(selector.select(10)),"IMPORT_SOURCE_LOCK_TIMEOUT")
            line=self.proc.stdout.readline(32).strip()
            need(re.fullmatch(rb"[1-9][0-9]{0,9}",line),"IMPORT_SOURCE_LOCK_REFUSED")
            self.pid=int(line);self.deadline=time.monotonic()+FREEZE_SECONDS-10
            self.check()
            return self
        except BaseException:
            self.close();raise
    def check(self):
        need(self.pid is not None and self.proc.poll() is None
             and time.monotonic()<self.deadline,"IMPORT_SOURCE_FREEZE_LOST")
        sql=("SELECT c.relname FROM pg_locks l JOIN pg_class c ON c.oid=l.relation "
             "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE l.pid="+str(self.pid)+
             " AND l.granted AND l.mode='ShareLock' AND n.nspname='public' "
             "AND left(c.relname,9)='kmj_mail_' ORDER BY c.relname;")
        need(tuple(source_query(sql).splitlines())==self.tables and self.proc.poll() is None,
             "IMPORT_SOURCE_LOCK_DRIFT")
        return True
    def close(self):
        if self.proc is None:return
        try:
            if self.proc.poll() is None:
                try:self.proc.stdin.write(b"ROLLBACK;\n\\q\n");self.proc.stdin.flush()
                except (OSError,ValueError):pass
                try:self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=10)
        finally:
            self.proc.stdin.close();self.proc.stdout.close()
        if self.pid is not None:
            need(source_query("SELECT count(*) FROM pg_stat_activity WHERE pid="+str(self.pid)+";")=="0",
                 "IMPORT_SOURCE_FREEZE_RELEASE_UNVERIFIED")
    def __exit__(self,*_):self.close()

def cgroup(pid):
    text=(Path("/proc")/str(pid)/"cgroup").read_text()
    need(len(text)<4096 and text.startswith("0::/") and text.count("\n")==1,
         "IMPORT_CGROUP_V2")
    return text[3:].strip()
def fence_rules(uid):
    need(type(uid) is int and 0<uid<2**32-1,"IMPORT_CANDIDATE_UID")
    return (f"create table inet {TABLE}\n"
        f"add chain inet {TABLE} out {{ type filter hook output priority -152; policy accept; }}\n"
        f"add chain inet {TABLE} inbound {{ type filter hook input priority -152; policy accept; }}\n"
        f"add rule inet {TABLE} out ip daddr 127.0.0.1 tcp dport 38443 meta skuid 0 "
        f'socket cgroupv2 level 2 "{CGROUP[1:]}" accept\n'
        f"add rule inet {TABLE} out ip daddr 127.0.0.1 tcp dport {{ 3527, 3993, 38443, 38444 }} reject with tcp reset\n"
        f"add rule inet {TABLE} out ip daddr 127.0.0.1 tcp dport 55433 meta skuid {uid} "
        f'socket cgroupv2 level 2 "{CANDIDATE_CGROUP[1:]}" accept\n'
        f"add rule inet {TABLE} out ip daddr 127.0.0.1 tcp dport 55433 reject with tcp reset\n"
        f'add rule inet {TABLE} inbound iifname != "lo" ip daddr 127.0.0.1 tcp dport '
        "{ 3527, 3993, 38443, 38444, 55433 } drop\n").encode("ascii")
def existing_clients():
    return run(["/usr/bin/ss","-H","-tnp","state","established",
        "( dport = :3527 or dport = :3993 or dport = :38443 or dport = :38444 )"],
        "IMPORT_EXISTING_CLIENT_QUERY")
def pg_clients(pid):
    raw=run(["/usr/bin/ss","-H","-tnp","state","established","( dport = :55433 )"],
            "IMPORT_PG_CLIENT_QUERY").decode()
    return all(set(re.findall(r"\bpid=([0-9]+)(?=[,)\s])",line))=={str(pid)}
               for line in raw.splitlines())
def table_present():
    return ("table inet "+TABLE).encode() in run([NFT,"list","tables"],"IMPORT_NFT_LIST").splitlines()
def verify_fence_shape(raw):
    rows=strict(raw).get("nftables")
    need(type(rows) is list and all(type(r) is dict and len(r)==1
         and next(iter(r)) in ("metainfo","table","chain","rule") for r in rows),
         "IMPORT_FENCE_SHAPE")
    table=[r["table"] for r in rows if "table" in r]
    chains=[r["chain"] for r in rows if "chain" in r]
    rules=[r["rule"] for r in rows if "rule" in r]
    need(len(table)==1 and table[0].get("family")=="inet" and table[0].get("name")==TABLE
         and len(chains)==2 and len(rules)==5,"IMPORT_FENCE_SHAPE")
    need({(c.get("name"),c.get("hook"),c.get("type"),c.get("prio"),c.get("policy"))
          for c in chains}=={("out","output","filter",-152,"accept"),
                             ("inbound","input","filter",-152,"accept")}
         and all(x.get("family")=="inet" and x.get("table")==TABLE for x in chains+rules)
         and [r.get("chain") for r in rules]==["out"]*4+["inbound"],
         "IMPORT_FENCE_CHAIN")
    expressions=[r.get("expr") for r in rules]
    need(all(type(e) is list and len(e)>=2 and all(type(x) is dict and len(x)==1 for x in e)
             for e in expressions),"IMPORT_FENCE_EXPRESSION")
    need([list(e[-1])[0] for e in expressions]==["accept","reject","accept","reject","drop"]
         and all(e[-1].get("reject")=={"type":"tcp reset"} for e in (expressions[1],expressions[3])),
         "IMPORT_FENCE_VERDICT")
    return sha(raw)
class WriterFence:
    def __init__(self,attempt,pid,uid):
        self.attempt=attempt;self.pid=pid;self.uid=uid;self.raw=None
    def observe(self):
        return run([NFT,"-j","-nn","list","table","inet",TABLE],"IMPORT_FENCE_READBACK")
    def __enter__(self):
        need(cgroup(os.getpid())==CGROUP and cgroup(self.pid)==CANDIDATE_CGROUP
             and not table_present() and not existing_clients() and pg_clients(self.pid),
             "IMPORT_FENCE_PRECONDITION")
        rules=fence_rules(self.uid)
        run([NFT,"-c","-f","-"],"IMPORT_FENCE_UNSUPPORTED",data=rules)
        write_new(self.attempt/"fence-intent.json",canonical({"rules_sha256":sha(rules),
                  "scope":CGROUP,"candidate_pid":self.pid,"public_cutover":False}))
        run([NFT,"-f","-"],"IMPORT_FENCE_INSTALL",data=rules)
        raw=self.observe();verify_fence_shape(raw);self.raw=raw
        write_new(self.attempt/"fence-readback.json",raw)
        try:
            need(not existing_clients() and pg_clients(self.pid),"IMPORT_FENCE_ACTIVE_CLIENT")
            # Independent root process outside the admitted scope must be refused.
            probe=("import socket,sys\n"
                   "for p in (3527,3993,38443,55433):\n"
                   " try:\n  c=socket.create_connection(('127.0.0.1',p),timeout=2);c.close()\n"
                   " except ConnectionRefusedError: continue\n"
                   " except OSError: sys.exit(2)\n"
                   " else: sys.exit(3)\n"
                   "print('OUTSIDE_SCOPE_DENIED')\n")
            result=run(["/usr/bin/systemd-run","--quiet","--wait","--pipe","--collect",
                "--unit=kmj-mail-legacy-import-denial-probe.service",
                "/usr/bin/python3","-I","-B","-c",probe],"IMPORT_FENCE_OUTSIDE_PROBE",timeout=20)
            need(result.strip()==b"OUTSIDE_SCOPE_DENIED","IMPORT_FENCE_OUTSIDE_PROBE")
            with socket.create_connection(("127.0.0.1",38443),timeout=3):pass
            self.check()
            return self
        except BaseException:
            self.close();raise
    def check(self):
        need(self.raw is not None and cgroup(os.getpid())==CGROUP
             and cgroup(self.pid)==CANDIDATE_CGROUP and self.observe()==self.raw,
             "IMPORT_FENCE_DRIFT")
        return True
    def close(self):
        # Never delete a preexisting or altered table. If installation/readback
        # was uncertain, retain the intent and table for owner recovery.
        self.check()
        run([NFT,"delete","table","inet",TABLE],"IMPORT_FENCE_REMOVE")
        need(not table_present(),"IMPORT_FENCE_RELEASE")
        write_new(self.attempt/"fence-released.json",canonical({"released":True,
                  "fence_sha256":sha(self.raw),"public_cutover":False}))
    def __exit__(self,*_):self.close()

def request(expected,*,bundle,manifest,backup_digest,backup_name,driver,until,now):
    return {"schema":1,"scope":SCOPE,"host":"KMJ-elite","candidate_pid":expected["candidate_pid"],
        "candidate_instance_sha256":expected["candidate_instance_sha256"],
        "staging_state_sha256":expected["staging_state_sha256"],
        "historical_grant_sha256":expected["historical_grant_sha256"],
        "historical_registry_sha256":expected["historical_registry_sha256"],
        "historical_activation_sha256":expected["historical_activation_sha256"],
        "snapshot_sha256":bundle.snapshot_sha256,"source_manifest_sha256":sha(manifest),
        "source_backup_sha256":backup_digest,"backup_name":backup_name,
        "inbox_plan_sha256":bundle.inbox.source_sha256,
        "archive_plan_sha256":bundle.archive.digest_sha256,
        "originals":len(bundle.inbox.messages),"archive_copies":len(bundle.archive.messages),
        "driver_sha256":sha(driver),"dependencies":PINS,"platform_source_pins":PLATFORM_SOURCE_PINS,
        "local_source_restore_owner_witness":True,"temporary_source_write_freeze":True,
        "public_cutover":False,"issued_at":now,"expires_at":min(now+MAX_WINDOW,until)}
def validate_grant(raw,expected,now):
    doc=strict(raw)
    need(type(doc) is dict and set(doc)==set(expected) and
         all(type(doc[k]) is type(v) and doc[k]==v for k,v in expected.items()
             if k not in ("issued_at","expires_at")),"IMPORT_GRANT_DRIFT")
    issued,expires=doc["issued_at"],doc["expires_at"]
    need(type(issued) is int and type(expires) is int and
         0<issued<=now<expires<=min(issued+MAX_WINDOW,expected["expires_at"]),
         "IMPORT_GRANT_EXPIRED")
    return doc
def target_backup(attempt,d,p):
    size=p.pgsql("SELECT pg_database_size(current_database());",p.DB)
    limit=d.ARCHIVE_MAX
    need(size.isdigit() and 0<int(size)<=limit and shutil.disk_usage(attempt).free>=3*limit
         and shutil.disk_usage("/var/tmp").free>=2*limit,"IMPORT_TARGET_BACKUP_CAPACITY")
    dest=attempt/"pre-import.pgdump"
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as out:
        def cap():resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit))
        proc=subprocess.run(["/usr/sbin/runuser","-u","postgres","--",
          "/usr/lib/postgresql/16/bin/pg_dump","-w","-Fc","-h","/var/run/postgresql",
          "-p",str(p.PGPORT),"-d",p.DB],stdin=subprocess.DEVNULL,stdout=out,
          stderr=subprocess.DEVNULL,timeout=300,env=ENV,preexec_fn=cap)
        need(proc.returncode==0,"IMPORT_TARGET_BACKUP")
        out.flush();os.fchmod(out.fileno(),0o400);os.fsync(out.fileno())
    with trusted(dest,(0o400,),limit) as f:
        need(f.read(5)==b"PGDMP","IMPORT_TARGET_BACKUP_FORMAT");f.seek(0)
        digest=hashlib.file_digest(f,"sha256").hexdigest()
        need(d.scratch_restore(f,digest)==29,"IMPORT_TARGET_BACKUP_RESTORE")
    write_new(attempt/"target-restore.json",canonical({"archive_sha256":digest,
              "restored_tables":29,"public_cutover":False}))
    return digest

class WriteBudget:
    """Admit at most three new messages per signed attempt, before final reserve.

    Check only at a reconciled boundary before upload. No interruption of
    in-flight writes and no extension to either source or signed lease.
    """
    def __init__(self,freeze,expires_at):
        self.freeze=freeze;self.expires_at=expires_at;self.started=0
    def __call__(self):
        self.freeze.check()
        remaining=min(self.freeze.deadline-time.monotonic(),self.expires_at-time.time())
        if self.started>=BATCH_MAX_NEW or remaining<=BATCH_FINAL_RESERVE:return False
        self.started+=1
        print("LEGACY_IMPORT_WRITE_SLOT="+str(self.started),flush=True)
        return True

def progress_status(result,signed):
    originals=result["exact_originals_verified"];archives=result["exact_archive_copies_verified"]
    complete=result["complete"]
    new=result["inbox"]["newly_imported"]+result["archive"]["newly_imported"]
    need(type(originals) is type(archives) is type(new) is int and
         0<=originals<=signed["originals"] and 0<=archives<=signed["archive_copies"] and
         0<=new<=BATCH_MAX_NEW and type(complete) is bool and
         result["remaining_originals"]==signed["originals"]-originals and
         result["remaining_archive_copies"]==signed["archive_copies"]-archives and
         complete==(originals==signed["originals"] and archives==signed["archive_copies"]),
         "IMPORT_FINAL_TARGET_RECONCILIATION")
    need(complete or new>0,"IMPORT_PARTIAL_NO_PROGRESS")
    return complete

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare",action="store_true")
    mode.add_argument("--import-private",action="store_true")
    parser.add_argument("--backup-name",required=True)
    parser.add_argument("--confirm",required=True)
    args=parser.parse_args()
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
         and args.confirm==("OWNER_PREPARE_LOCAL_LEGACY_IMPORT" if args.prepare else
                            "OWNER_TEMPORARILY_FREEZE_LEGACY_MAIL_WRITES_AND_IMPORT"),
         "IMPORT_OWNER_SCOPE")
    own=Path(__file__).absolute();attempt=own.parent
    source,backup=source_paths(attempt,args.backup_name)
    driver=read(own);m=load_package(attempt)
    i=m["elite-private-milter-install"];r=m["elite-private-milter-requalification"]
    pre=m["elite-mail-public-frontdoor-host-preflight"];av=m["elite-mail-native-scanner-install"]
    # Read-only exact historical authority; no repeated SMTP QA or registry change.
    observed=r.requalify(i,mode="prepare",own_path=attempt/"elite-private-milter-requalification.py")
    bundle,manifest,tables,backup_digest=source_evidence(source,backup,m)
    need(current_manifest(tables)==manifest and platform_source()[0].is_dir(),
         "IMPORT_SOURCE_CHANGED_SINCE_SNAPSHOT")
    mods,files=i.package(i.SOURCES);a=mods[i.CONTRACT][0];g=mods[i.GUARD][0]
    d,p,boot,pins,until=a.original_authority()
    grant=i.read(ADMISSION/"grant.json",0o400,8192)
    until=min(until,a.strict(grant)["not_after"])
    now=int(time.time());need(until>now,"IMPORT_ORIGINAL_AUTHORITY_EXPIRED")
    expected=request(observed,bundle=bundle,manifest=manifest,backup_digest=backup_digest,
                     backup_name=args.backup_name,driver=driver,until=until,now=now)
    if args.prepare:
        write_new(attempt/"import-request.json",canonical(expected))
        print("LEGACY_IMPORT_REQUEST=PREPARED_NOT_AUTHORIZED")
        return
    need(cgroup(os.getpid())==CGROUP,"IMPORT_FIXED_SYSTEMD_SCOPE")
    raw=read(attempt/"import-request.json",32768,(0o400,))
    sig=read(attempt/"import-request.sig",64,(0o400,))
    signed=validate_grant(raw,expected,now)
    key=pre.trusted_bytes(pre.OWNER_PUBLIC_KEY,(0o400,0o444,0o600,0o644),4096)
    need(sha(key)==pins["owner_public_key_sha256"],"IMPORT_OWNER_KEY_PIN")
    pre.verify_owner_signature(key,raw,sig)
    lock=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        pid=signed["candidate_pid"];instance=signed["candidate_instance_sha256"]
        b,_=i.load(i.SOURCES/i.BRIDGE,"e2fee936f31a57e88f25f4a68df7b6095f08d8db")
        baseline,stage=r.quiescent_incumbent(b,p)
        def authority():
            need(time.time()<signed["expires_at"] and r.verify_running(i,g,p,boot,pid)==pid
                 and r.process_instance(pid)==instance and read(own)==driver
                 and read(attempt/"import-request.json",32768,(0o400,))==raw
                 and read(attempt/"import-request.sig",64,(0o400,))==sig
                 and r.quiescent_incumbent(b,p)==(baseline,stage)
                 and stage==signed["staging_state_sha256"],"IMPORT_CURRENT_AUTHORITY_LOST")
            for name,field,bound in (("grant.json","historical_grant_sha256",8192),
                    ("registry-receipt.json","historical_registry_sha256",8192),
                    ("activation.json","historical_activation_sha256",16384)):
                need(sha(i.read(ADMISSION/name,0o400,bound))==signed[field],
                     "IMPORT_HISTORICAL_AUTHORITY_DRIFT")
            return True
        need(authority() and pre.candidate_identity(pid),"IMPORT_CANDIDATE_IDENTITY")
        accounts_raw=p.read(ROOT/"accounts.json",16384,0o600)
        ca=p.read(p.CA,16384,0o600)
        bootstrap=p.strict(p.read(ROOT/"bootstrap-evidence.json",32768,0o600))
        need(sha(accounts_raw)==bootstrap["accounts_sha256"] and sha(ca)==bootstrap["ca_sha256"],
             "IMPORT_CREDENTIAL_AUTHORITY")
        accounts=p.strict(accounts_raw)
        need(set(accounts)=={"domain","accounts"} and accounts["domain"]==p.DOMAIN,
             "IMPORT_OWNER_ACCOUNT")
        p.account_props("placeholder",accounts["accounts"])
        password=accounts["accounts"]["info"]
        leaf=p.read(ROOT/"tls"/"server.pem",16384,0o600).decode("ascii")
        leaf_sha=sha(ssl.PEM_cert_to_DER_cert(leaf))
        uid=pwd.getpwnam(p.USER).pw_uid
        with WriterFence(attempt,pid,uid) as fence:
            digest=target_backup(attempt,d,p)
            need(authority() and fence.check(),"IMPORT_TARGET_AUTHORITY")
            with SourceFreeze(tables) as freeze:
                need(current_manifest(tables)==manifest and verify_frozen_snapshot(attempt,bundle)
                     and freeze.check(),"IMPORT_SOURCE_CHANGED_AFTER_FREEZE")
                def lease():
                    return authority() and fence.check() and freeze.check()
                def target():
                    return r.process_instance(pid)==instance and cgroup(pid)==CANDIDATE_CGROUP
                mail=m["elite-legacy-mail-migration-contract"]
                archive=m["elite-legacy-native-archive-contract"]
                io=m["elite-legacy-migration-io"]
                inbox=io.PrivateTransport(mail,password,ca.decode("ascii"),leaf_sha,lease,target,"inbox")
                arch=io.PrivateTransport(mail,password,ca.decode("ascii"),leaf_sha,lease,target,"archive")
                scanner_pid,_=av.process(av.CLAMD,"/usr/sbin/clamd")
                scanner_instance=r.process_instance(scanner_pid)
                scanned=set()
                def scan(payload):
                    need(lease() and av.process(av.CLAMD,"/usr/sbin/clamd")[0]==scanner_pid
                         and r.process_instance(scanner_pid)==scanner_instance,"IMPORT_SCANNER_DRIFT")
                    h=sha(payload)
                    if h not in scanned:
                        need(av.scan(scanner_pid,payload)==b"stream: OK","IMPORT_SCAN_NOT_CLEAN")
                        need(lease() and av.process(av.CLAMD,"/usr/sbin/clamd")[0]==scanner_pid
                             and r.process_instance(scanner_pid)==scanner_instance,"IMPORT_SCANNER_DRIFT")
                        scanned.add(h)
                    return {"status":"CLEAN","sha256":h}
                # All bytes pass strict native scan before any mailbox mutation.
                for item in (*bundle.inbox.messages,*bundle.archive.messages):scan(item.mime)
                need(lease(),"IMPORT_WRITER_LEASE")
                write_new(attempt/"import-intent.json",canonical({"grant_sha256":sha(raw),
                    "target_backup_sha256":digest,"snapshot_sha256":bundle.snapshot_sha256,
                    "public_cutover":False}))
                arch.session()
                folder=arch.ensure_legacy_archive()
                result=m["elite-legacy-mail-import-orchestration"].import_combined(
                    mail,archive,m["elite-legacy-native-archive-import"],
                    m["elite-legacy-source-snapshot"],bundle,inbox,arch,scan,lease,
                    before_write=WriteBudget(freeze,signed["expires_at"]))
                need(lease() and current_manifest(tables)==manifest and lease(),
                     "IMPORT_FINAL_SOURCE_RECONCILIATION")
                need(pre.candidate_identity(pid),"IMPORT_FINAL_TARGET_RECONCILIATION")
                complete=progress_status(result,signed)
                result.update(scope=("ACTUAL_PRIVATE_LEGACY_IMPORT_ONLY" if complete else
                                     "ACTUAL_PRIVATE_LEGACY_IMPORT_PARTIAL_ONLY"),
                    source_manifest_sha256=sha(manifest),source_backup_sha256=backup_digest,
                    target_backup_sha256=digest,grant_sha256=sha(raw),
                    archive_folder_created=folder["created"],production_ready=False,
                    public_cutover=False)
                write_new(attempt/("import-result.json" if complete else "import-partial-result.json"),
                          canonical(result))
        # Do not print success until both source locks and the fence are gone.
        # A partial receipt cannot be confused with complete migration.
        write_new(attempt/("import-completion.json" if complete else "import-partial-completion.json"),
                  canonical({
            "schema":("KMJ_LEGACY_PRIVATE_IMPORT_COMPLETE_V1" if complete else
                      "KMJ_LEGACY_PRIVATE_IMPORT_PARTIAL_V1"),
            "result_sha256":sha(canonical(result)),"grant_sha256":sha(raw),
            "source_locks_released":True,"private_writer_fence_released":True,
            "public_cutover":False,"production_ready":False}))
        print(json.dumps(result,sort_keys=True))
        print("LEGACY_PRIVATE_IMPORT="+("PASS" if complete else "PARTIAL_VERIFIED"),flush=True)
    finally:os.close(lock)
if __name__=="__main__":
    try:main()
    except BaseException as e:
        reason=str(e)
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason=type(e).__name__.upper()
        print("LEGACY_PRIVATE_IMPORT_BLOCKED="+reason,flush=True)
        print("NO_AUTOMATIC_RETRY_PRESERVE_EVIDENCE",flush=True)
        sys.exit(2)
