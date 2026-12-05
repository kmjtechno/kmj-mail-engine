#!/usr/bin/python3
"""Resume the first failed private Elite bootstrap without deleting any state.

The approved PR29 installer and root policies remain unchanged. This separately
reviewed recovery helper validates their exact bytes and signed admission, the
native persisted datastore defaults, the first bootstrap's actual registry
state, and the exact new independent PR approval/CI. It never calls Bootstrap/set,
never changes the generated administrator, and never resets a database.
"""
import hashlib,json,os,pwd,re,secrets,socket,stat,subprocess,sys,time,types,tempfile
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
def validate_checks(c,head):
    """Require complete exact-head successful checks from expected providers.

    GitHub Advanced Security publishes the Trivy check itself; it is not
    necessarily an Actions job. No arbitrary third-party check is trusted.
    """
    rows=c.get("check_runs")
    need(type(rows) is list and type(c.get("total_count")) is int
         and c["total_count"]==len(rows) and 0<len(rows)<100,
         "RESUME_CI_EVIDENCE_INCOMPLETE")
    results={}
    for r in rows:
        name=r.get("name")
        provider=r.get("app",{}).get("slug")
        need(type(name) is str and name not in results and
             r.get("head_sha")==head and r.get("status")=="completed"
             and r.get("conclusion")=="success","RESUME_CI_NOT_GREEN")
        need(provider=="github-actions" or
             (name=="Trivy" and provider=="github-advanced-security"),
             "RESUME_UNEXPECTED_CHECK_PROVIDER")
        results[name]=provider
    required={"linux-community","policy-regression","source-contract","author-policy",
              "private-runtime-contract","private-bootstrap-contract"}
    need(required.issubset(results) and all(results[k]=="github-actions" for k in required),
         "RESUME_REQUIRED_CI_MISSING")
    return results

def verify_merged_approval(pr,head):
    need(type(pr) is int and pr>=29 and re.fullmatch("[a-f0-9]{40}",head),"REVIEW_ID_REQUIRED")
    p=api("/pulls/"+str(pr))
    need(p.get("merged") is True and p.get("head",{}).get("sha")==head
         and p.get("base",{}).get("ref")=="main","EXACT_MERGED_RESUME_PR_REQUIRED")
    author=p.get("user",{}).get("login")
    reviews=api("/pulls/"+str(pr)+"/reviews?per_page=100")
    need(type(reviews) is list and 0<len(reviews)<100,"RESUME_REVIEW_INCOMPLETE")
    approved=[r for r in reviews if r.get("state")=="APPROVED" and r.get("commit_id")==head
              and r.get("user",{}).get("login")=="nskmedia" and author!="nskmedia"
              and type(r.get("id")) is int and r["id"]>0]
    need(bool(approved) and not any(r.get("state")=="CHANGES_REQUESTED"
         and r.get("id",0)>max(a["id"] for a in approved) for r in reviews),
         "INDEPENDENT_RESUME_REVIEW_REQUIRED")
    providers=validate_checks(api("/commits/"+head+"/check-runs?filter=latest&per_page=100"),head)
    return {"pr":pr,"head":head,"review_id":max(r["id"] for r in approved),
            "reviewer":"nskmedia","check_providers":providers}

def verify_review(pr,head,own):
    need(pr>29,"REVIEW_ID_REQUIRED")
    evidence=verify_merged_approval(pr,head)
    exact=fetch("https://raw.githubusercontent.com/"+REPO+"/"+head+"/kmj/"+FILENAME,262144)
    need(sha(exact)==sha(own),"RESUME_SOURCE_NOT_REVIEWED")
    return evidence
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
# Original independently reviewed and installed profile. Renew only its exact
# root policy pins, never replace code, config, runtime, credentials or trust.
ORIGINAL_ARTIFACTS={
    "elite-staging-admission.py":"0c6b9955ec0b4b39b553e9c062a837f9ef5a912b248087e6348ec8f0c7090e8d",
    "elite-private-runtime-install.py":"0c7dae7fb8768f26f1d5e47da85d2b6cfa35a317551594006981b379603c1402",
    "elite-private-bootstrap-contract.py":"b8634918146b05f4cb260ed762cc00effcd7e126931f34b3b2f607c6d54d3025",
    "elite-private-recovery-orchestration.py":"9eca944a548ecd5654472b72d476551cd5aa0baa912937cc78f0522d4c367441",
    "elite-private-recovery-transport.py":"fd705603128af5e6462fd951e8e0bcdb4790984a95ed4e654b8b18405153cf49",
    "elite-private-recovery-launch.py":"37fb6fcac626a94466d28492b97d55db72dfcf667ef24ff4018d7f4a203a9071",
    "elite-private-tls.py":"cde80c1236379c35577874fa647099237eccbb90f6958cb92c98c8ea995894be",
    "elite-private-bootstrap-supervisor.py":BOOT_SHA,
    "elite-private-network-confinement.py":"6123f2833fb407b1bad9e7961fb5cf6d64fc33bca3d2bfdb4349113e538c3b4c",
    "elite-private-network-probe.py":"8f0d78cc1b4cf0abe0ec53b1aca242cea9b39c04355277bd10c017cff1cc345e",
    "elite-private-qualification.py":Q_SHA,
    "elite-private-activate.py":"3fd90eb9b60d328d5a1dccb90ef067179ea8ac508c11230f740c690aac238063",
    "elite-private-runtime-preflight.py":"5df8fd5ef0b05c5a33da40158b1f5dd675592dfb9bfe6f6bb3e8dabad4fc9370",
    "elite-private-recovery.service.example":"39470b8992ba88849e369e3ab35e9e6ac97ecf9091032a61750ca688e225318d",
    "elite-private-qualification.service.example":"912fe599c22861c02f4535129a172418beb59879f99c4da84663338412dc97c1",
    "elite-private-staging.service.example":"9a2644d26c8a748b0903cca6ff327b24b7e393b7beb9b0d4d29acd73aaa40480",
    "elite-private-reviewed-deploy.py":"c2adaf58d8a820bd20593e5f0c7fdc5ee689f614c7b85b0a20fa7041f7d1d897"
}
def fresh_policy(p,now,manifest_expires):
    need(type(now) is int and type(manifest_expires) is int
         and manifest_expires-now>=900,"SIGNED_MANIFEST_TOO_NEAR_EXPIRY")
    return dict(p,issued_at=now,expires_at=min(now+3600,manifest_expires))

QUALIFICATION_ORIGIN=ETC/"qualification-resume-origin.json"

def historical_bootstrap_policy(p,q,boot,preflight,cfg):
    """Keep genuine historical bootstrap evidence tied to its original policy.

    The root-only origin record is only issued after validating the old exact
    policy pins and actual signed bootstrap evidence. Do not rewrite evidence.
    """
    evidence_raw=trusted_read(q.EVIDENCE,16384,0o600)
    evidence=strict(evidence_raw)
    original=p
    if os.path.lexists(QUALIFICATION_ORIGIN):
        record=strict(trusted_read(QUALIFICATION_ORIGIN,32768,0o600))
        need(type(record) is dict and set(record)=={"schema","scope","source_sha",
             "bootstrap_evidence_sha256","original_qualification_policy","created_at"}
             and type(record["schema"]) is int and record["schema"]==1
             and record["scope"]=="ACTUAL_BOOTSTRAP_HISTORICAL_POLICY_LINK"
             and record["source_sha"]==SOURCE and record["bootstrap_evidence_sha256"]==sha(evidence_raw)
             and type(record["created_at"]) is int and record["created_at"]<=int(time.time()),
             "BOOTSTRAP_ORIGIN_RECORD_MISMATCH")
        original=record["original_qualification_policy"]
    mutable={"issued_at","expires_at","recovery_policy_sha256"}
    need(type(original) is dict and set(original)==set(p)
         and canonical({k:v for k,v in original.items() if k not in mutable})==
             canonical({k:v for k,v in p.items() if k not in mutable})
         and type(original["issued_at"]) is int and type(original["expires_at"]) is int
         and type(evidence.get("issued_at")) is int
         and original["issued_at"]<=evidence["issued_at"]<original["expires_at"]<=original["issued_at"]+3600
         and original["issued_at"]<=p["issued_at"]
         and type(original["recovery_policy_sha256"]) is str
         and re.fullmatch("[a-f0-9]{64}",original["recovery_policy_sha256"]),
         "HISTORICAL_BOOTSTRAP_POLICY_MISMATCH")
    q.verify_bootstrap(original,boot,preflight,cfg)
    return original,evidence_raw

def renew_exact_policies(boot,q,resume_review,*,qualification_only=False):
    rr=boot.POLICY;qr=q.POLICY
    old_r=trusted_read(rr,16384,0o600);old_q=trusted_read(qr,16384,0o600)
    r=strict(old_r);p=strict(old_q);now=int(time.time())
    for v in (r,p):
        need(type(v) is dict and type(v.get("issued_at")) is int
             and type(v.get("expires_at")) is int and
             v["issued_at"]<=now and v["issued_at"]<v["expires_at"]<=v["issued_at"]+3600,
             "ORIGINAL_POLICY_TIME_SCHEMA")
    if not qualification_only and min(r["expires_at"],p["expires_at"])-now>=1200:return
    # This is a fresh verification of the exact old merged approval, not
    # a fabricated extension of the expired historical review record.
    original_review=verify_merged_approval(29,ORIGINAL_HEAD)
    record=strict(trusted_read(ETC/"independent-deployment-review.json",32768,0o600))
    need(record.get("schema")==1 and record.get("scope")=="INDEPENDENT_EXACT_HEAD_PRIVATE_DEPLOYMENT_REVIEW"
         and record.get("repository")==REPO and record.get("pull_request")==29
         and record.get("head")==record.get("reviewed_commit")==record.get("ci_head")==ORIGINAL_HEAD
         and record.get("signed_source")==SOURCE and record.get("reviewer")=="nskmedia"
         and record.get("review_id")==6202172208 and original_review["review_id"]>=6202172208
         and record.get("artifacts")==ORIGINAL_ARTIFACTS,"ORIGINAL_REVIEW_RECORD_MISMATCH")
    units={"elite-private-recovery.service.example":boot.UNIT_PATH,
           "elite-private-qualification.service.example":q.UNIT_PATH,
           "elite-private-staging.service.example":q.STEADY_PATH}
    for name,digest in ORIGINAL_ARTIFACTS.items():
        if name=="elite-private-reviewed-deploy.py":continue
        path=units.get(name,BASE/name)
        if name=="elite-private-runtime-preflight.py":path=q.PREFLIGHT
        need(sha(trusted_read(path,262144,0o644 if name in units else 0o444))==digest,
             "ORIGINAL_INSTALLED_ARTIFACT_DRIFT")
    cfg=trusted_read(q.CONFIG,8192,0o600);digest=sha(cfg)
    expect_r={"schema":1,"scope":"REVIEWED_SIGNED_PRIVATE_RECOVERY_ONLY","source_sha":SOURCE,
        "modules":{n:ORIGINAL_ARTIFACTS[n] for n in boot.FILES},
        "unit_sha256":ORIGINAL_ARTIFACTS["elite-private-recovery.service.example"],
        "config_sha256":digest,"issued_at":r["issued_at"],"expires_at":r["expires_at"]}
    expect_q={"schema":1,"scope":"INDEPENDENTLY_REVIEWED_PRIVATE_QUALIFY_AND_ACTIVATE","source_sha":SOURCE,
        "qualification_sha256":Q_SHA,"bootstrap_sha256":BOOT_SHA,
        "activate_sha256":ORIGINAL_ARTIFACTS["elite-private-activate.py"],
        "network_sha256":ORIGINAL_ARTIFACTS["elite-private-network-confinement.py"],
        "probe_sha256":ORIGINAL_ARTIFACTS["elite-private-network-probe.py"],
        "preflight_sha256":ORIGINAL_ARTIFACTS["elite-private-runtime-preflight.py"],
        "qualification_unit_sha256":ORIGINAL_ARTIFACTS["elite-private-qualification.service.example"],
        "steady_unit_sha256":ORIGINAL_ARTIFACTS["elite-private-staging.service.example"],
        "recovery_policy_sha256":sha(old_r),"config_sha256":digest,
        "issued_at":p["issued_at"],"expires_at":p["expires_at"]}
    need(canonical(r)==canonical(expect_r) and canonical(p)==canonical(expect_q),
         "ORIGINAL_POLICY_PINS_CHANGED")
    preflight=load(q.PREFLIGHT,trusted_read(q.PREFLIGHT,131072,0o444))
    preflight.inspect_config(cfg,digest)
    installer=boot.load(boot.FILES[0],trusted_read(BASE/boot.FILES[0],131072,0o444))
    with installer.trusted_open(installer.CANDIDATE/"manifest.json",8192,0o400) as f:
        manifest=installer.verify_manifest_pins(f.read(),int(time.time()))
    signed=installer.load_admission().admit(SOURCE)
    need(signed.get("owner_signature_verified") is True and signed.get("binary_verified") is True
         and signed.get("source_sha")==SOURCE and signed.get("binary_sha256")==installer.BINARY,
         "SIGNED_ADMISSION_REQUIRED")
    with installer.trusted_open(boot.RUNTIME,installer.BYTES,0o550) as f:
        s=os.fstat(f.fileno())
        need(s.st_gid==pwd.getpwnam("kmjmailstg").pw_gid and s.st_size==installer.BYTES
             and hashlib.file_digest(f,"sha256").hexdigest()==installer.BINARY,"SIGNED_RUNTIME_MISMATCH")
    boot.existing_mail();boot.identity(boot.show(boot.UNIT))
    for unit in (boot.UNIT,boot.STEADY,q.UNIT):
        need(boot.show(unit).get("ActiveState")=="inactive","PRIVATE_UNIT_NOT_INACTIVE")
    boot.ports_free(boot.PORTS)
    forbidden=(boot.CREDENTIAL,q.RECEIPT,q.STEADY_POLICY) if qualification_only else (boot.CREDENTIAL,boot.EVIDENCE,q.RECEIPT,q.STEADY_POLICY)
    need(not any(os.path.lexists(x) for x in forbidden),"RENEWAL_REQUIRES_PREACTIVATION_STATE")
    historical=None;evidence_raw=None
    if qualification_only:
        historical,evidence_raw=historical_bootstrap_policy(p,q,boot,preflight,cfg)
    now=int(time.time())
    if min(r["expires_at"],p["expires_at"])-now>=1200:
        return historical
    nr=fresh_policy(r,now,manifest["expires_at"])
    nr_raw=(canonical(nr)+"\n").encode()
    np=fresh_policy(p,now,manifest["expires_at"])
    np["recovery_policy_sha256"]=sha(nr_raw);np_raw=(canonical(np)+"\n").encode()
    # Archive both previous policies, record current remote review evidence,
    # then atomically replace only these two fixed root-owned policy files.
    stamp=str(now)+"-"+secrets.token_hex(6)
    boot.write_new(ETC/("recovery-policy-before-resume-"+stamp+".json"),old_r)
    boot.write_new(ETC/("qualification-policy-before-resume-"+stamp+".json"),old_q)
    audit={"scope":"EXACT_ORIGINAL_PROFILE_REVIEW_REVALIDATED_FOR_RESUME","source_sha":SOURCE,
           "original_review":original_review,"resume_review":resume_review,
           "old_recovery_sha256":sha(old_r),"old_qualification_sha256":sha(old_q),
           "new_recovery_sha256":sha(nr_raw),"new_qualification_sha256":sha(np_raw),
           "issued_at":now,"expires_at":nr["expires_at"]}
    boot.write_new(ETC/("resume-review-renewal-"+stamp+".json"),(canonical(audit)+"\n").encode())
    def replace(path,raw,expected):
        need(trusted_read(path,16384,0o600)==expected,"POLICY_CONCURRENT_CHANGE")
        fd,tmp=tempfile.mkstemp(prefix=".resume-policy-",dir=ETC)
        try:
            with os.fdopen(fd,"wb") as f:
                os.fchmod(f.fileno(),0o600);f.write(raw);f.flush();os.fsync(f.fileno())
            need(trusted_read(path,16384,0o600)==expected,"POLICY_CONCURRENT_CHANGE")
            os.replace(tmp,path);boot.syncdir(ETC)
        finally:
            if os.path.lexists(tmp):os.unlink(tmp)
    if qualification_only and not os.path.lexists(QUALIFICATION_ORIGIN):
        origin={"schema":1,"scope":"ACTUAL_BOOTSTRAP_HISTORICAL_POLICY_LINK","source_sha":SOURCE,
                "bootstrap_evidence_sha256":sha(evidence_raw),"original_qualification_policy":historical,
                "created_at":now}
        boot.write_new(QUALIFICATION_ORIGIN,(canonical(origin)+"\n").encode())
    replace(rr,nr_raw,old_r)
    try:replace(qr,np_raw,old_q)
    except BaseException:
        # If the second rename happened before a directory fsync failure,
        # restore it as well. Never overwrite a concurrently changed policy.
        if trusted_read(qr,16384,0o600)==np_raw:replace(qr,old_q,np_raw)
        replace(rr,old_r,nr_raw)
        raise
    print("KMJ_MAIL_RESUME_POLICY=EXACT_ORIGINAL_REVIEW_REVALIDATED",flush=True)
    return historical

def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
         and len(sys.argv)==4 and sys.argv[1]=="--resume-reviewed-private-bootstrap-only",
         "FIXED_ELITE_OWNER_SCOPE")
    # Owner launches a SHA-256 checked download from a root-only /run path.
    own=trusted_read(Path(__file__).resolve(),262144)
    resume_review=verify_review(int(sys.argv[2]),sys.argv[3],own)
    qraw=trusted_read(Q,131072,0o444);braw=trusted_read(BOOT,131072,0o444)
    need(sha(qraw)==Q_SHA and sha(braw)==BOOT_SHA,"ORIGINAL_APPROVED_MODULES_CHANGED")
    q=load(Q,qraw);boot=load(BOOT,braw)
    renew_exact_policies(boot,q,resume_review)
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
