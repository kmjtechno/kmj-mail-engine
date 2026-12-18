#!/usr/bin/python3
"""Root-only signed staging writer lease, invoked by reviewed rotation driver.

API traffic is restricted to the writer scope and the dedicated staging UID's
shared-PostgreSQL TCP traffic to the recovery cgroup. Other DB users are not
fenced. Privileged PostgreSQL/root administrators remain a trusted boundary.
No production table, service, public port or database ACL is modified.
"""
import hashlib,json,os,pwd,re,secrets,socket,stat,subprocess,sys,time
from pathlib import Path
CG=Path("/sys/fs/cgroup/system.slice")
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def run(argv,data=None,timeout=15):
    p=subprocess.run(argv,input=data,stdin=subprocess.DEVNULL if data is None else None,
      stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,
      env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","PGOPTIONS":"-c default_transaction_read_only=on -c statement_timeout=5000","PGCONNECT_TIMEOUT":"4","PGPASSFILE":"/dev/null","PGSERVICEFILE":"/dev/null"})
    need(p.returncode==0 and len(p.stdout)<=262144,"STAGING_LEASE_COMMAND")
    return p.stdout
def cgroup(unit):
    s=(CG/unit).lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0 and not s.st_mode&0o022,"STAGING_LEASE_CGROUP")
    return (s.st_dev,s.st_ino)
def process(pid,uid,unit):
    p=Path("/proc")/str(pid)
    raw=(p/"stat").read_bytes();fields=raw.rsplit(b")",1)[-1].split()
    ids=[l.split()[1:] for l in (p/"status").read_bytes().splitlines() if l.startswith(b"Uid:")]
    need(len(fields)>19 and fields[19].isdigit() and ids==[[str(uid).encode()]*4]
         and (p/"cgroup").read_bytes()==f"0::/system.slice/{unit}\n".encode(),"STAGING_LEASE_PROCESS")
    return (pid,int(fields[19]),cgroup(unit))
def uid_processes(uid):
    out=set()
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():continue
        try:raw=(p/"status").read_bytes()
        except (FileNotFoundError,ProcessLookupError):continue
        ids=[l.split()[1:] for l in raw.splitlines() if l.startswith(b"Uid:")]
        need(len(ids)==1 and len(ids[0])==4 and all(x.isdigit() for x in ids[0]),"STAGING_LEASE_UID_SCAN")
        if uid in map(int,ids[0]):out.add(int(p.name))
    return out
def hba_block(db,role):
    return [["host",[db],[role],"127.0.0.1","255.255.255.255","scram-sha-256"],
        ["local",["replication"],[role],None,None,"reject"],
        ["local",["all"],[role],None,None,"reject"],
        ["host",["replication"],[role],"all",None,"reject"],
        ["host",["all"],[role],"all",None,"reject"]]

def verify_hba_prefix(rows):
    """Allow only complete, disjoint Main Platform rehearsal blocks before
    the exact staging block. PostgreSQL first-match ordering matters: never
    search for the staging block behind arbitrary rules or regex/group users.
    The staging block denies every remaining local/host match for its role.
    Later unrelated rules cannot override it. No config edits or reloads.
    """
    need(type(rows) is list and 5<=len(rows)<=2048,"STAGING_LEASE_HBA_BOUND")
    staging=hba_block("kmj_mail_engine_staging","kmj_mail_engine_staging_svc")
    seen=set()
    for offset in range(0,len(rows)-4,5):
        block=rows[offset:offset+5]
        if block==staging:return offset+1
        first=block[0]
        need(type(first) is list and len(first)==6 and type(first[1]) is list
             and len(first[1])==1 and type(first[1][0]) is str,
             "STAGING_LEASE_HBA_UNSAFE_PRECEDENCE")
        name=first[1][0]
        need(re.fullmatch(r"kmj_rehearsal_[a-f0-9]{12}",name) is not None
             and name not in seen and block==hba_block(name,name),
             "STAGING_LEASE_HBA_UNSAFE_PRECEDENCE")
        seen.add(name)
    raise Refused("STAGING_LEASE_HBA_STAGING_BLOCK_MISSING")

def db_sessions(port,idle=False):
    need(type(port) is int and 0<port<=65535 and port!=55433,"STAGING_LEASE_DB_PORT")
    sql="""SELECT json_build_object('port',current_setting('port'),'read_only',current_setting('transaction_read_only'),
    'role_ok',EXISTS(SELECT 1 FROM pg_database d JOIN pg_roles r ON d.datdba=r.oid JOIN pg_authid a ON a.oid=r.oid
    WHERE d.datname='kmj_mail_engine_staging' AND r.rolname='kmj_mail_engine_staging_svc'
    AND d.datallowconn AND NOT d.datistemplate AND d.datconnlimit=8 AND r.rolconnlimit=4
    AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolinherit AND NOT r.rolcreatedb AND NOT r.rolcreaterole
    AND NOT r.rolreplication AND NOT r.rolbypassrls AND a.rolpassword LIKE 'SCRAM-SHA-256$%'
    AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid OR roleid=r.oid)
    AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(d.datacl,acldefault('d',d.datdba))) x
        WHERE x.grantee<>r.oid AND x.privilege_type='CONNECT')),
    'prepared',(SELECT count(*) FROM pg_prepared_xacts WHERE database='kmj_mail_engine_staging'),
    'hba_errors',(SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL),
    'hba',(SELECT COALESCE(json_agg(json_build_array(type,database,user_name,address,netmask,auth_method) ORDER BY rule_number),'[]'::json)
        FROM (SELECT * FROM pg_hba_file_rules ORDER BY rule_number LIMIT 2049) h),
    'sessions',(SELECT COALESCE(json_agg(json_build_array(pid,datname,usename,host(client_addr),client_port,backend_type) ORDER BY pid),'[]'::json)
        FROM pg_stat_activity WHERE datname='kmj_mail_engine_staging' OR usename='kmj_mail_engine_staging_svc'));"""
    raw=run(["/usr/sbin/runuser","-u","postgres","--","/usr/bin/psql","-X","-w","-qAt","-h","/var/run/postgresql","-p",str(port),"-d","postgres","-v","ON_ERROR_STOP=1","-c",sql])
    d=json.loads(raw)
    role="kmj_mail_engine_staging_svc";db="kmj_mail_engine_staging"
    need(d["port"]==str(port) and d["read_only"]=="on" and d["role_ok"] is True
         and d["prepared"]==d["hba_errors"]==0,"STAGING_LEASE_DB_POLICY")
    verify_hba_prefix(d["hba"])
    rows=d["sessions"]
    need(type(rows) is list and (len(rows)==0 if idle else 1<=len(rows)<=4),"STAGING_LEASE_DB_SESSIONS")
    out={}
    for row in rows:
        need(type(row) is list and len(row)==6 and type(row[0]) is int and row[0]>1
             and row[1:4]==[db,role,"127.0.0.1"] and type(row[4]) is int and 0<row[4]<=65535
             and row[5]=="client backend" and row[0] not in out and row[4] not in out.values(),"STAGING_LEASE_DB_SESSION")
        out[row[0]]=row[4]
    return out
def correlate(boot,port,pid,writer,sessions):
    db=f"127.0.0.1:{port}";rec="127.0.0.1:28444"
    raw=run(["/usr/bin/ss","-H","-n","-t","-p","state","established",
        f"( sport = :{port} or dport = :{port} or sport = :28444 or dport = :28444 )"])
    rows=boot.socket_rows(raw.decode("ascii").splitlines())
    relevant=[];expected=[]
    for backend,cp in sessions.items():
        peer=f"127.0.0.1:{cp}"
        expected.extend([(peer,db,{pid}),(db,peer,{backend})])
    for a,b,owners in rows:
        if a==rec or b==rec:
            need((a==rec and owners=={pid}) or (b==rec and owners=={writer}),"STAGING_LEASE_FOREIGN_API")
            relevant.append((a,b,owners))
        elif pid in owners or (a,b) in [(a,b) for a,b,_ in expected]:
            need((a,b,owners) in expected,"STAGING_LEASE_FOREIGN_DB")
            relevant.append((a,b,owners))
    need(all(relevant.count(x)==1 for x in expected),"STAGING_LEASE_DB_SOCKET")
    api=[x for x in relevant if x[0]==rec or x[1]==rec]
    need(len(api) in (0,2) and (not api or api[0][0]==api[1][1] and api[0][1]==api[1][0]),"STAGING_LEASE_API_SOCKET")
def negative_probe(port,user):
    # Fixed transient service outside writer/recovery cgroups; no credential.
    need(user in ("root","kmjmailstg") and type(port) is int and 0<port<=65535,"STAGING_LEASE_PROBE_SCOPE")
    code="import socket,sys\ns=socket.socket();s.settimeout(1.5)\ntry:s.connect(('127.0.0.1',int(sys.argv[1])))\nexcept (TimeoutError,ConnectionRefusedError):sys.exit(0)\nelse:sys.exit(19)"
    run(["/usr/bin/systemd-run","--unit=kmj-staging-lease-probe-"+secrets.token_hex(6)+".service",
         "--wait","--pipe","--collect","--service-type=exec","-p","User="+user,
         "-p","NoNewPrivileges=yes","-p","CapabilityBoundingSet=","-p","RuntimeMaxSec=8",
         "/usr/bin/python3","-I","-B","-c",code,str(port)],timeout=15)
class Lease:
    def __init__(self,boot,fence,port,journal,authority,expected_api_sha,expected_db_sha):
        need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite","STAGING_LEASE_HOST")
        self.boot=boot;self.f=fence;self.port=port;self.journal=journal;self.authority=authority
        self.uid=pwd.getpwnam("kmjmailstg").pw_uid
        self.writer=process(os.getpid(),0,fence.SCOPE)
        self.api_sha=expected_api_sha;self.db_sha=expected_db_sha
        need(fence.digest()==self.api_sha and sha(fence.db_plan(self.uid,port))==self.db_sha,"STAGING_LEASE_SIGNED_PLAN")
        self.api=False;self.db=False;self.recovery=None;self.probes=False
    def nft(self,*args,data=None):return run(["/usr/sbin/nft",*args],data)
    def no_tables(self):
        raw=self.nft("list","tables").decode("ascii").splitlines()
        need(not any(x.strip() in ("table inet "+self.f.TABLE,"table inet "+self.f.DB_TABLE) for x in raw),"STAGING_LEASE_EXISTING_TABLE")
    def install_api(self):
        need(self.authority() is True and process(os.getpid(),0,self.f.SCOPE)==self.writer,"STAGING_LEASE_AUTHORITY")
        self.no_tables();db_sessions(self.port,idle=True)
        need(uid_processes(self.uid)==set(),"STAGING_LEASE_STAGING_UID_BUSY")
        self.boot.ports_free(self.boot.PORTS)
        self.journal({"phase":"API_FENCE_INTENT","plan_sha256":self.api_sha})
        self.nft("-c","-f","-",data=self.f.plan());self.nft("-f","-",data=self.f.plan())
        self.api=True;self.check_api()
    def check_api(self):
        need(self.api and process(os.getpid(),0,self.f.SCOPE)==self.writer,"STAGING_LEASE_WRITER_DRIFT")
        self.f.verify(self.nft("-n","-y","list","table","inet",self.f.TABLE),self.api_sha)
    def install_db(self,pid):
        self.check_api();need(self.authority() is True,"STAGING_LEASE_AUTHORITY")
        self.recovery=process(pid,self.uid,self.f.RECOVERY)
        need(uid_processes(self.uid)=={pid},"STAGING_LEASE_UID_DRIFT")
        correlate(self.boot,self.port,pid,os.getpid(),db_sessions(self.port))
        self.journal({"phase":"DB_FENCE_INTENT","plan_sha256":self.db_sha})
        batch=self.f.db_plan(self.uid,self.port)
        self.nft("-c","-f","-",data=batch);self.nft("-f","-",data=batch);self.db=True
        self.f.db_verify(self.nft("-n","-y","list","table","inet",self.f.DB_TABLE),self.uid,self.port,self.db_sha)
        negative_probe(28444,"root");negative_probe(self.port,"kmjmailstg")
        self.probes=True
        self.guard()
    def guard(self):
        need(self.authority() is True and self.probes and self.recovery is not None,"STAGING_LEASE_NOT_READY")
        self.check_api()
        pid=self.boot.current_pid()
        need(process(pid,self.uid,self.f.RECOVERY)==self.recovery and uid_processes(self.uid)=={pid},"STAGING_LEASE_RECOVERY_DRIFT")
        self.f.db_verify(self.nft("-n","-y","list","table","inet",self.f.DB_TABLE),self.uid,self.port,self.db_sha)
        correlate(self.boot,self.port,pid,os.getpid(),db_sessions(self.port))
        return True
    def cleanup_after_stop(self):
        # Never remove an unknown/mutated fence or remove while recovery lives.
        need(self.boot.show(self.boot.UNIT)["ActiveState"]=="inactive" and
             self.boot.show(self.boot.UNIT)["MainPID"]=="0","STAGING_LEASE_RECOVERY_NOT_STOPPED")
        self.boot.ports_free({28444});db_sessions(self.port,idle=True)
        if self.db:
            ino=self.recovery[2][1] if self.recovery is not None else None
            self.f.db_verify(self.nft("-n","-y","list","table","inet",self.f.DB_TABLE),self.uid,self.port,self.db_sha,cgroup_ino=ino)
            self.nft("-f","-",data=self.f.db_inverse());self.db=False
        if self.api:
            self.check_api();self.nft("-f","-",data=self.f.inverse());self.api=False
        self.no_tables()
        self.journal({"phase":"EXACT_FENCES_REMOVED_AFTER_RECOVERY_STOP"})
