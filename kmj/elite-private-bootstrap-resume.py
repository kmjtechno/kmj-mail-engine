#!/usr/bin/python3
"""Resume the first failed private Elite bootstrap without deleting any state.

The approved PR29 installer and root policies remain unchanged. This separately
reviewed recovery helper validates their exact bytes and signed admission, the
native persisted datastore defaults, the first bootstrap's actual registry
state, and the exact new independent PR approval/CI. It never calls Bootstrap/set,
never changes the generated administrator, and never resets a database.
"""
import hashlib,json,os,pwd,re,secrets,socket,stat,subprocess,sys,time,types
from pathlib import Path
from urllib.request import Request,urlopen

REPO="kmjtechno/kmj-mail-engine"
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
ORIGINAL_HEAD="3a2bdc5a77191db2431522b5669f763a4f59081a"
BASE=Path("/usr/local/libexec/kmj-mail-engine")
ETC=Path("/etc/kmj-mail-engine/staging")
Q=BASE/"elite-private-qualification.py"
Q_SHA="4bc788730aceb9a6a11b3422f9141701c17e8f780f4a429c28becfb940bb159c"
BOOT=BASE/"elite-private-bootstrap-supervisor.py"
BOOT_SHA="622833098e0d4ee113399e3abdb10185dddfa37794ed2ba0fe364d3099604270"
API="https://api.github.com/repos/"+REPO
FILENAME="elite-private-bootstrap-resume.py"
DEFAULTS={"connectTimeout":15000,"responseTimeout":120000,
          "poolRecyclingMethod":"fast","options":None}
class Refused(ValueError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False)
def strict(raw):
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"DUPLICATE_JSON_KEY");out[k]=v
        return out
    def invalid(_):raise Refused("NONFINITE_JSON")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
def native_datastore(original,persisted):
    """Rust PostgreSqlStore serialization adds exactly these Community defaults.

    Source: structs.rs PostgreSqlStore, structs_impl.rs Default, enums_impl.rs
    PostgreSqlRecyclingMethod, types/duration.rs; exact signed SOURCE above.
    Compare canonical JSON rather than Python bool/int equality.
    """
    need(type(original) is dict and type(persisted) is dict,"DATASTORE_OBJECT_REQUIRED")
    need(not set(original)&set(DEFAULTS),"ORIGINAL_CONFIG_UNEXPECTED_DEFAULTS")
    expected=dict(original,**DEFAULTS)
    need(set(persisted)==set(expected),"PERSISTED_NATIVE_FIELDS_MISMATCH")
    need(canonical(persisted)==canonical(expected),"PERSISTED_NATIVE_VALUE_MISMATCH")
    return True
def read_persisted(boot,cfg,contract):
    s=boot.DATA.lstat();acct=pwd.getpwnam("kmjmailstg")
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==acct.pw_uid and s.st_gid==acct.pw_gid
         and stat.S_IMODE(s.st_mode)==0o700,"PRIVATE_DATA_DIRECTORY")
    boot.parents(boot.DATA)
    fd=os.open(boot.RECOVERY_CONFIG,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==acct.pw_uid and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=8192,"PERSISTED_CONFIG_METADATA")
        raw=f.read(8193);need(len(raw)==s.st_size,"PERSISTED_CONFIG_READ")
    original=contract.datastore(cfg,sha(cfg))
    native_datastore(original,strict(raw))
    print("KMJ_MAIL_NATIVE_PERSISTED_DATASTORE=EXACT_SEMANTIC_MATCH",flush=True)
def singleton_from_initialized_bootstrap(raw,contract):
    """Native Bootstrap/get returns notFound(Id::singleton()) after bootstrap.

    No method error, arbitrary ID, or missing registry state is accepted.
    The next SystemSettings/get must independently confirm that ID.
    """
    d=contract.strict_json(raw);rows=d.get("methodResponses")
    need(type(rows) is list and len(rows)==1 and type(rows[0]) is list and len(rows[0])==3
         and rows[0][0]=="x:Bootstrap/get" and rows[0][2]=="kmj-private"
         and type(rows[0][1]) is dict,"BOOTSTRAP_SINGLETON_ENVELOPE")
    r=rows[0][1];ids=r.get("notFound")
    need(r.get("list")==[] and type(ids) is list and len(ids)==1,"REGISTRY_NOT_INITIALIZED")
    return contract.identifier(ids[0])
def expected_admin(result,contract,domain):
    r=contract.rows(result,1)[0]
    need(r.get("name")=="admin" and r.get("@type")=="User" and r.get("domainId")==domain
         and r.get("roles")=={"@type":"Admin"} and r.get("description")=="System administrator",
         "UNEXPECTED_EXISTING_REGISTRY_ACCOUNT")
    return contract.identifier(r.get("id"))
def provision(transport,contract,orchestration,alpha,beta,cert_pem,key_pem):
    def call(obj,op,args):return orchestration.call(transport,obj,op,args)
    bootid=singleton_from_initialized_bootstrap(transport(json.dumps(
        contract.request("Bootstrap","get",{}),separators=(",",":")).encode()),contract)
    domain=contract.require_domain(call("Domain","get",{"properties":["id","name"]}))
    # Prove the exact post-first-bootstrap state before any new registry write.
    contract.require_empty_listeners(call("NetworkListener","get",{"properties":["id","name"]}))
    contract.rows(call("Certificate","get",{"properties":["id"]}),0)
    admin=expected_admin(call("Account","get",{"properties":["id","@type","name","domainId",
                                                            "roles","description"]}),contract,domain)
    before=contract.rows(call("SystemSettings","get",{"ids":[bootid],"properties":[
        "id","defaultHostname","defaultDomainId","defaultCertificateId"]}),1)[0]
    need(before.get("id")==bootid and before.get("defaultHostname")==contract.HOST
         and before.get("defaultDomainId")==domain and before.get("defaultCertificateId") is None,
         "INITIAL_SYSTEM_IDENTITY_MISMATCH")
    certificate=orchestration.certificate_payload(cert_pem,key_pem)
    print("KMJ_MAIL_RESUME_REGISTRY=FIRST_BOOTSTRAP_STATE_VERIFIED",flush=True)
    cert=contract.created_ids(call("Certificate","set",{"create":{"private":certificate}}),("private",))["private"]
    ids=contract.created_ids(call("Account","set",{"create":contract.accounts(domain,alpha,beta)}),contract.NAMES)
    need(admin not in ids.values(),"NATIVE_ADMIN_COLLISION")
    contract.require_account_readback(call("Account","get",{"ids":list(ids.values()),"properties":
        ["id","@type","name","domainId","roles"]}),ids,domain)
    contract.require_updated(call("SystemSettings","set",{"update":{bootid:contract.identity(domain,cert)}}),bootid)
    contract.require_identity(call("SystemSettings","get",{"ids":[bootid],"properties":
        ["id","defaultHostname","defaultDomainId","defaultCertificateId","maxConnections"]}),domain,cert)
    listeners=contract.listeners()
    listener_ids=contract.created_ids(call("NetworkListener","set",{"create":listeners}),tuple(listeners))
    contract.require_listener_readback(call("NetworkListener","get",{"properties":
        ["id","name","protocol","bind","useTls","implicitTls","socketReusePort","maxConnections"]}),listener_ids)
    observed=contract.rows(call("Account","get",{"properties":["id","@type","name","domainId","roles","description"]}),3)
    native=[r for r in observed if r.get("id")==admin]
    need(expected_admin({"list":native},contract,domain)==admin,"NATIVE_ADMIN_CHANGED")
    need({r.get("id") for r in observed}=={admin,*ids.values()},"FINAL_ACCOUNT_SET_MISMATCH")
    print("KMJ_MAIL_RESUME_REGISTRY=ACTUAL_READBACK_PASS",flush=True)
    return {"domain_id":domain,"account_ids":ids,"listener_ids":listener_ids}
def fetch(url,maximum=4*1024*1024):
    req=Request(url,headers={"User-Agent":"KMJ-Owner-Private-Recovery","Accept":"application/vnd.github+json" if url.startswith(API) else "application/octet-stream"})
    with urlopen(req,timeout=20) as r:
        need(r.geturl().startswith("https://"),"HTTPS_REQUIRED")
        raw=r.read(maximum+1)
    need(0<len(raw)<=maximum,"GITHUB_RESPONSE_SIZE")
    return raw
def api(path):return strict(fetch(API+path))
def verify_review(pr,head,own):
    """Require actual independent approval and complete successful GitHub checks."""
    need(type(pr) is int and pr>29 and re.fullmatch("[a-f0-9]{40}",head),"REVIEW_ID_REQUIRED")
    p=api("/pulls/"+str(pr))
    need(p.get("merged") is True and p.get("head",{}).get("sha")==head
         and p.get("base",{}).get("ref")=="main","EXACT_MERGED_RESUME_PR_REQUIRED")
    author=p.get("user",{}).get("login")
    reviews=api("/pulls/"+str(pr)+"/reviews?per_page=100")
    need(type(reviews) is list and 0<len(reviews)<100,"RESUME_REVIEW_INCOMPLETE")
    approved=[r for r in reviews if r.get("state")=="APPROVED" and r.get("commit_id")==head
              and r.get("user",{}).get("login")=="nskmedia" and author!="nskmedia"]
    need(bool(approved) and not any(r.get("state")=="CHANGES_REQUESTED" and r.get("id",0)>max(a["id"] for a in approved)
         for r in reviews),"INDEPENDENT_RESUME_REVIEW_REQUIRED")
    c=api("/commits/"+head+"/check-runs?filter=latest&per_page=100")
    rows=c.get("check_runs")
    need(type(rows) is list and c.get("total_count")==len(rows) and 0<len(rows)<100
         and all(r.get("head_sha")==head and r.get("status")=="completed" and r.get("conclusion")=="success"
                 and r.get("app",{}).get("slug")=="github-actions" for r in rows),"RESUME_CI_NOT_GREEN")
    names={r.get("name") for r in rows}
    need({"linux-community","policy-regression","source-contract","author-policy","private-runtime-contract"}.issubset(names),
         "RESUME_REQUIRED_CI_MISSING")
    exact=fetch("https://raw.githubusercontent.com/"+REPO+"/"+head+"/kmj/"+FILENAME,262144)
    need(sha(exact)==sha(own),"RESUME_SOURCE_NOT_REVIEWED")
def trusted_read(path,limit,mode=None):
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,"UNTRUSTED_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1
             and not s.st_mode&0o7022 and 0<s.st_size<=limit
             and (mode is None or stat.S_IMODE(s.st_mode)==mode),"UNTRUSTED_FILE")
        raw=f.read(limit+1);need(len(raw)==s.st_size,"FILE_READ");return raw
def load(path,raw):
    m=types.ModuleType(path.stem.replace("-","_"));m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__);return m
def check_tls(boot):
    for name in ("ca.pem","server.pem","server.key"):
        boot.root_read(boot.TLS/name,16384,0o600)
    need(not os.path.lexists(boot.TLS/"ca.key"),"UNEXPECTED_CA_PRIVATE_KEY")
    for flag,value in (("-verify_ip","127.0.0.1"),("-verify_hostname","mail.kmj-elite-staging.test")):
        r=boot.run(["/usr/bin/openssl","verify","-CAfile",str(boot.TLS/"ca.pem"),"-purpose","sslserver",
                    flag,value,str(boot.TLS/"server.pem")])
        need(r.returncode==0,"EXISTING_PRIVATE_TLS_INVALID")
    a=boot.run(["/usr/bin/openssl","x509","-in",str(boot.TLS/"server.pem"),"-pubkey","-noout"])
    b=boot.run(["/usr/bin/openssl","pkey","-in",str(boot.TLS/"server.key"),"-pubout"])
    need(a.returncode==b.returncode==0 and a.stdout==b.stdout and a.stdout,"EXISTING_TLS_KEYPAIR_MISMATCH")
def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
         and len(sys.argv)==4 and sys.argv[1]=="--resume-reviewed-private-bootstrap-only",
         "FIXED_ELITE_OWNER_SCOPE")
    # Owner launches a SHA-256 checked download from a root-only /run path.
    own=trusted_read(Path(__file__).resolve(),262144)
    verify_review(int(sys.argv[2]),sys.argv[3],own)
    qraw=trusted_read(Q,131072,0o444);braw=trusted_read(BOOT,131072,0o444)
    need(sha(qraw)==Q_SHA and sha(braw)==BOOT_SHA,"ORIGINAL_APPROVED_MODULES_CHANGED")
    q=load(Q,qraw);boot=load(BOOT,braw)
    p,raw=q.check_policy(int(time.time()))
    need(raw["bootstrap_sha256"]==braw and raw["qualification_sha256"]==qraw,"ORIGINAL_POLICY_DRIFT")
    bp,modules,cfg=boot.verify_policy()
    need(p["expires_at"]<=bp["expires_at"] and cfg==raw["config_sha256"]
         and p["expires_at"]-int(time.time())>=300,"ORIGINAL_REVIEW_EXPIRED_OR_TOO_NEAR_EXPIRY")
    contract=boot.load(boot.FILES[1],modules[boot.FILES[1]])
    orchestration=boot.load(boot.FILES[2],modules[boot.FILES[2]])
    transport=boot.load(boot.FILES[3],modules[boot.FILES[3]])
    read_persisted(boot,cfg,contract)
    check_tls(boot)
    account_raw=boot.root_read(boot.ACCOUNTS,8192,0o600);accounts=strict(account_raw)
    need(type(accounts) is dict and set(accounts)=={"domain","alpha","beta"}
         and accounts["domain"]==contract.DOMAIN,"EXISTING_SYNTHETIC_ACCOUNT_SCHEMA")
    alpha=contract.valid_secret(accounts["alpha"]);beta=contract.valid_secret(accounts["beta"])
    need(alpha!=beta,"EXISTING_SYNTHETIC_ACCOUNT_COLLISION")
    boot.existing_mail();boot.identity(boot.show(boot.UNIT))
    for unit in (boot.UNIT,boot.STEADY,q.UNIT):
        need(boot.show(unit).get("ActiveState")=="inactive","PRIVATE_UNIT_NOT_INACTIVE")
    boot.ports_free(boot.PORTS)
    need(not any(os.path.lexists(x) for x in (boot.CREDENTIAL,boot.EVIDENCE,q.RECEIPT,q.STEADY_POLICY)),
         "UNEXPECTED_EXISTING_ACTIVATION_STATE")
    # Same actual PostgreSQL security verification as the approved qualification.
    q.pg_isolation(boot,strict(cfg))
    need(int(time.time())<p["expires_at"],"ORIGINAL_REVIEW_EXPIRED")
    password=secrets.token_urlsafe(48)
    boot.write_new(boot.CREDENTIAL,(password+"\n").encode())
    attempted=False;stopped=False
    try:
        attempted=True;pid=boot.start()
        client=transport.RecoveryTransport(password,lambda local,remote:boot.peer_guard(pid,local,remote))
        result=provision(client,contract,orchestration,alpha,beta,
            boot.root_read(boot.TLS/"server.pem",16384,0o600).decode(),
            boot.root_read(boot.TLS/"server.key",16384,0o600).decode())
        boot.stop();stopped=True
        boot.existing_mail();boot.ports_free(boot.PORTS)
        need(int(time.time())<p["expires_at"],"ORIGINAL_REVIEW_EXPIRED")
        e={"schema":1,"scope":"ACTUAL_PRIVATE_REGISTRY_BOOTSTRAP","source_sha":SOURCE,
           "config_sha256":sha(cfg),"accounts_sha256":sha(account_raw),
           "ca_sha256":sha(boot.root_read(boot.TLS/"ca.pem",16384,0o600)),
           "domain_id":result["domain_id"],"account_ids":result["account_ids"],"listener_ids":result["listener_ids"],
           "registry_readback_verified":True,"recovery_stopped":True,"issued_at":int(time.time())}
        boot.write_new(boot.EVIDENCE,(canonical(e)+"\n").encode())
    finally:
        if attempted and not stopped:
            try:boot.stop();stopped=True
            except BaseException:print("KMJ_MAIL_RESUME_STOP=MANUAL_STOP_REQUIRED",flush=True)
        if not attempted or stopped:
            boot.CREDENTIAL.unlink();boot.syncdir(ETC)
        else:print("KMJ_MAIL_RESUME_CREDENTIAL_RETAINED_UNTIL_STOP",flush=True)
    print("KMJ_MAIL_PRIVATE_BOOTSTRAP=PRIVATE_REGISTRY_BOOTSTRAPPED_RECOVERY_STOPPED",flush=True)
    # Invoke unchanged, independently approved qualification and steady activation.
    r=subprocess.run(["/usr/bin/python3","-I","-B",str(Q),"--qualify-and-activate-reviewed-private-only"],
        stdin=subprocess.DEVNULL,env=boot.ENV,timeout=600)
    need(r.returncode==0,"QUALIFICATION_OR_ACTIVATION_FAILED_RETAIN_STATE")
if __name__=="__main__":
    try:main()
    except BaseException as e:
        code=str(e) if isinstance(e,Refused) else type(e).__name__
        # Only categorical output; never include native response or credentials.
        if not re.fullmatch("[A-Za-z0-9_]{1,100}",code):code=type(e).__name__
        print("KMJ_MAIL_BOOTSTRAP_RESUME=BLOCKED_"+code,flush=True);sys.exit(2)
