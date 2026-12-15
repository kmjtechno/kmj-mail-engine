#!/usr/bin/python3
"""Live private staging qualification, receipt publication, then guarded activation.

Never grants its own deployment approval. A separate reviewed root policy pins
this profile's dependencies, units and configuration before bootstrap. Actual
signed runtime, registry, DB auth/isolation, TLS, authenticated delivery and
cross-account isolation are checked before publishing any activation receipt.
No production mail/DNS changes, public listeners, database deletes or autostart.
"""
import base64
import hashlib
from http.client import HTTPSConnection
import imaplib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import smtplib
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import types
from email.message import EmailMessage
from email import policy, message_from_bytes

BASE=Path("/usr/local/libexec/kmj-mail-engine")
SELF=BASE/"elite-private-qualification.py"
ETC=Path("/etc/kmj-mail-engine/staging")
POLICY=ETC/"approved-private-qualification.json"
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
DB="kmj_mail_engine_staging"
ROLE="kmj_mail_engine_staging_svc"
RUNTIME=Path("/opt/kmj-mail-engine/staging/releases")/SOURCE
UNIT="kmj-mail-engine-qualification.service"
STEADY="kmj-mail-engine-staging.service"
UNIT_PATH=Path("/etc/systemd/system")/UNIT
STEADY_PATH=UNIT_PATH.with_name(STEADY)
PREFLIGHT=BASE.parent/"kmj-mail-engine-staging-runtime-preflight.py"
NETWORK=BASE/"elite-private-network-confinement.py"
PROBE=BASE/"elite-private-network-probe.py"
BOOT=BASE/"elite-private-bootstrap-supervisor.py"
ACT=BASE/"elite-private-activate.py"
CONFIG=ETC/"config.json"
EVIDENCE=ETC/"bootstrap-evidence.json"
ACCOUNTS=ETC/"qualification-accounts.json"
CA=ETC/"tls"/"ca.pem"
RECEIPT=RUNTIME/"activation.json"
STEADY_POLICY=ETC/"approved-private-unit.json"
DOMAIN="kmj-elite-staging.test"
MAIL="urn:ietf:params:jmap:mail"
CORE="urn:ietf:params:jmap:core"
PORTS={"smtp":2527,"imap":1993,"jmap":28443}
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}
SC="/usr/bin/systemctl"
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def read(path,limit=131072,mode=None):
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,"UNTRUSTED_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and
             not s.st_mode&0o7022 and 0<s.st_size<=limit and
             (mode is None or stat.S_IMODE(s.st_mode)==mode),"UNTRUSTED_FILE")
        raw=f.read(limit+1);need(len(raw)==s.st_size,"FILE_READ")
        return raw
def strict(raw):
    def unique(pairs):
        d={}
        for k,v in pairs:
            need(k not in d,"DUPLICATE_FIELD");d[k]=v
        return d
    def constant(_):raise Refused("INVALID_JSON_CONSTANT")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=constant)
def load(path,raw):
    m=types.ModuleType(path.stem.replace("-","_"));m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m
def run(args,timeout=20,env=None,input=None):
    return subprocess.run(args,env=ENV if env is None else env,
        input=input,stdin=subprocess.DEVNULL if input is None else None,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
def check_policy(now):
    p=strict(read(POLICY,16384,0o600))
    pins={"qualification_sha256":SELF,"bootstrap_sha256":BOOT,"activate_sha256":ACT,
          "network_sha256":NETWORK,"probe_sha256":PROBE,"preflight_sha256":PREFLIGHT,
          "qualification_unit_sha256":UNIT_PATH,"steady_unit_sha256":STEADY_PATH,
          "recovery_policy_sha256":ETC/"approved-private-recovery.json","config_sha256":CONFIG}
    need(type(p) is dict and set(p)==set(pins)|{"schema","scope","source_sha","issued_at","expires_at"}
         and type(p["schema"]) is int and p["schema"]==1
         and p["scope"]=="INDEPENDENTLY_REVIEWED_PRIVATE_QUALIFY_AND_ACTIVATE"
         and p["source_sha"]==SOURCE and type(p["issued_at"]) is int
         and type(p["expires_at"]) is int and p["issued_at"]<=now<p["expires_at"]<=p["issued_at"]+3600,
         "INDEPENDENT_QUALIFICATION_POLICY_REQUIRED")
    verified={}
    for name,path in pins.items():
        raw=read(path);need(sha(raw)==p[name],"REVIEW_PIN_MISMATCH_"+name.upper())
        verified[name]=raw
    return p,verified
def verify_bootstrap(p,boot,preflight,raw):
    cfg=strict(raw)
    preflight.inspect_config(raw,p["config_sha256"])
    e=strict(read(EVIDENCE,16384,0o600))
    need(type(e) is dict and set(e)=={"schema","scope","source_sha","config_sha256",
          "accounts_sha256","ca_sha256","domain_id","account_ids","listener_ids",
          "registry_readback_verified","recovery_stopped","issued_at"}
         and type(e["schema"]) is int and e["schema"]==1
         and e["scope"]=="ACTUAL_PRIVATE_REGISTRY_BOOTSTRAP" and e["source_sha"]==SOURCE
         and e["config_sha256"]==p["config_sha256"]
         and e["registry_readback_verified"] is True and e["recovery_stopped"] is True
         and type(e["issued_at"]) is int and p["issued_at"]<=e["issued_at"]<=int(time.time()),
         "ACTUAL_BOOTSTRAP_EVIDENCE_REQUIRED")
    account_raw=read(ACCOUNTS,8192,0o600)
    need(sha(account_raw)==e["accounts_sha256"] and sha(read(CA,16384,0o600))==e["ca_sha256"],
         "BOOTSTRAP_EVIDENCE_MATERIAL_MISMATCH")
    accounts=strict(account_raw)
    need(type(accounts) is dict and set(accounts)=={"domain","alpha","beta"} and accounts["domain"]==DOMAIN
         and all(type(accounts[k]) is str and re.fullmatch("[A-Za-z0-9_-]{32,128}",accounts[k])
                 for k in ("alpha","beta")) and accounts["alpha"]!=accounts["beta"],"PRIVATE_ACCOUNT_SCHEMA")
    return cfg,accounts,e
def pg_isolation(boot,cfg):
    rows=json.loads(boot.sql("SELECT COALESCE(json_agg(json_build_array(type,database,user_name,address,netmask,auth_method) ORDER BY rule_number),'[]'::json)::text FROM pg_hba_file_rules WHERE error IS NULL;"))
    # Use the same reviewed first-match proof as the writer lease. The
    # installed historical qualification source remains unchanged; the
    # signed rotation driver loads this exact reviewed source separately.
    import importlib.util
    path=Path(__file__).with_name("elite-private-staging-writer-lease.py")
    spec=importlib.util.spec_from_file_location("staging_writer_hba",path)
    lease=importlib.util.module_from_spec(spec);spec.loader.exec_module(lease)
    lease.verify_hba_prefix(rows)
    need(boot.sql("SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL;")=="0","PRIVATE_HBA_DRIFT")
    need(boot.sql(f"""SELECT EXISTS(SELECT 1 FROM pg_database d JOIN pg_roles r ON d.datdba=r.oid
         JOIN pg_authid a ON a.oid=r.oid WHERE d.datname='{DB}' AND r.rolname='{ROLE}'
         AND d.datallowconn AND r.rolcanlogin AND NOT d.datistemplate AND d.datconnlimit=8 AND r.rolconnlimit=4
         AND NOT r.rolsuper AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolinherit
         AND NOT r.rolreplication AND NOT r.rolbypassrls AND a.rolpassword LIKE 'SCRAM-SHA-256$%'
         AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
         AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(d.datacl,acldefault('d',d.datdba))) x
         WHERE x.grantee=0 AND x.privilege_type='CONNECT')
         AND NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datid=d.oid OR usesysid=r.oid));""")=="t",
         "PRIVATE_PG_ROLE_DRIFT")
    other=json.loads(boot.sql(f"SELECT COALESCE(json_agg(datname),'[]'::json)::text FROM pg_database WHERE datallowconn AND datname<>'{DB}';"))
    need(type(other) is list and len(other)>0 and all(type(x) is str and re.fullmatch("[A-Za-z0-9_.-]{1,63}",x) for x in other),"DATABASE_LIST_INVALID")
    secret=cfg["authSecret"]["secret"];port=cfg["port"]
    with tempfile.TemporaryDirectory(prefix="kmj-mail-pg-qual-",dir="/run") as d:
        pp=Path(d)/"pgpass"
        fd=os.open(pp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"w") as f:f.write(f"127.0.0.1:{port}:*:{ROLE}:{secret}\n")
        def query(host,db):
            env=dict(ENV,PGHOST=host,PGPORT=str(port),PGUSER=ROLE,PGDATABASE=db,
                PGPASSFILE=str(pp),PGCONNECT_TIMEOUT="4",PGOPTIONS="-c default_transaction_read_only=on")
            return run(["/usr/bin/psql","-X","-w","-q","-t","-A","-v","ON_ERROR_STOP=1","-c",
                "SELECT current_database(),current_user,host(inet_client_addr());"],env=env,timeout=8)
        r=query("127.0.0.1",DB)
        need(r.returncode==0 and r.stdout.decode().strip()==f"{DB}|{ROLE}|127.0.0.1","ACTUAL_SCRAM_LOGIN_FAILED")
        for name in other:
            r=query("127.0.0.1",name)
            need(r.returncode!=0 and b"pg_hba.conf rejects connection" in r.stderr,"CROSS_DB_NOT_DENIED")
        r=query("/var/run/postgresql",DB)
        need(r.returncode!=0 and b"pg_hba.conf rejects connection" in r.stderr,"PG_SOCKET_NOT_DENIED")
    return len(other)
def smtp_tls(ctx):
    s=smtplib.SMTP("127.0.0.1",PORTS["smtp"],timeout=12)
    try:
        need(s.ehlo("kmj-qualification.test")[0]==250 and s.has_extn("starttls"),"SMTP_STARTTLS_REQUIRED")
        need(s.starttls(context=ctx)[0]==220 and s.ehlo("kmj-qualification.test")[0]==250,"SMTP_TLS_FAILED")
        need(s.has_extn("auth"),"SMTP_AUTH_MISSING")
        return s
    except BaseException:s.close();raise
def http(ctx,user,password,path,body=None):
    need(user in ("alpha@"+DOMAIN,"beta@"+DOMAIN) and
         ((path=="/jmap/session" and body is None) or (path=="/jmap/" and type(body) is dict)),
         "FIXED_PRIVATE_JMAP_REQUEST")
    token=base64.b64encode((user+":"+password).encode("ascii")).decode("ascii")
    conn=HTTPSConnection("127.0.0.1",PORTS["jmap"],context=ctx,timeout=10)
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
    d=http(ctx,user,password,"/jmap/",{"using":[CORE,MAIL],"methodCalls":[[method,args,"kmj-qual"]]})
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
    names=("alpha","beta");users={k:k+"@"+DOMAIN for k in names}
    witness={}
    with smtp_tls(ctx) as s:
        code,_=s.mail(users["alpha"])
        if code==250:code,_=s.rcpt("blocked@example.test")
        need(500<=code<=599,"UNAUTHENTICATED_RELAY_NOT_DENIED")
        s.rset()
    for sender,recipient in (("alpha","beta"),("beta","alpha")):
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
            need(not s.sendmail(users[sender],[users[recipient]],msg.as_bytes()),"SMTP_DELIVERY_FAILED")
        witness[recipient]=(msg,nonce)
    print("KMJ_MAIL_SMTP_AUTHENTICATED_ACCEPTANCE=PASS",flush=True)
    jmap={}
    for name in names:
        alive();other="beta" if name=="alpha" else "alpha"
        with imaplib.IMAP4_SSL("127.0.0.1",PORTS["imap"],ssl_context=ctx,timeout=12) as c:
            need(c.login(users[name],accounts[name])[0]=="OK","IMAP_LOGIN")
            need(c.select("INBOX",readonly=True)[0]=="OK","IMAP_INBOX")
            check_imap_witness(c,witness[name],witness[other],users[name],users[other])
        print("KMJ_MAIL_IMAP_EXACT_WITNESS="+name.upper()+"_PASS",flush=True)
        session=http(ctx,users[name],accounts[name],"/jmap/session")
        caps=session.get("capabilities",{});aid=session.get("primaryAccounts",{}).get(MAIL)
        own=session.get("accounts",{})
        need(CORE in caps and MAIL in caps and type(aid) is str and ID_RE.fullmatch(aid)
             and type(own) is dict and set(own)=={aid} and type(own[aid]) is dict
             and own[aid].get("isPersonal") is True and MAIL in own[aid].get("accountCapabilities",{}),
             "JMAP_ACCOUNT_IDENTITY")
        eid=check_jmap_witness(ctx,users[name],accounts[name],aid,witness[name],witness[other],users[other])
        jmap[name]=(aid,eid)
        print("KMJ_MAIL_JMAP_EXACT_WITNESS="+name.upper()+"_PASS",flush=True)
    need(jmap["alpha"][0]!=jmap["beta"][0],"JMAP_ACCOUNT_COLLISION")
    for name,other in (("alpha","beta"),("beta","alpha")):
        m,d=call(ctx,users[name],accounts[name],"Email/get",
                 {"accountId":jmap[other][0],"ids":[jmap[other][1]],"properties":["id","subject"]})
        need(m=="error" and d.get("type") in ("forbidden","accountNotFound") and
             not any(k in d for k in ("list","ids","notFound")),"JMAP_CROSS_ACCOUNT_NOT_DENIED")
    alive()

def wait_private_timewait():
    deadline=time.monotonic()+90
    while True:
        r=run(["/usr/bin/ss","-H","-tan","state","time-wait",
               "( sport = :28444 or sport = :2527 or sport = :1993 or sport = :28443 )"])
        need(r.returncode==0,"PRIVATE_TIME_WAIT_QUERY")
        if not r.stdout.strip():return
        need(time.monotonic()<deadline,"PRIVATE_TIME_WAIT_NOT_DRAINED")
        time.sleep(2)
def identity(boot):
    s=boot.show(UNIT)
    need(s.get("LoadState")=="loaded" and s.get("FragmentPath")==str(UNIT_PATH) and not s.get("DropInPaths")
         and s.get("NeedDaemonReload")=="no" and s.get("User")=="kmjmailstg" and s.get("Group")=="kmjmailstg"
         and s.get("UnitFileState") in ("static","disabled"),"QUALIFICATION_UNIT_IDENTITY")
    return s
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def create_json(path,obj,gid,mode):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write((json.dumps(obj,sort_keys=True,separators=(",",":"))+"\n").encode())
            f.flush();os.fchown(f.fileno(),0,gid);os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
        syncdir(path.parent)
    except BaseException:path.unlink();raise
def reviewed_qualification_resume():
    # The current host has the old PR29 qualification file and policy pins.
    # Run the newly reviewed code from a root-owned temporary file, never
    # overwrite the old installed profile or fabricate its approval.
    need(len(sys.argv)==4 and sys.argv[1]=="--resume-reviewed-private-qualification-only",
         "FIXED_QUALIFICATION_RESUME_OPERATION")
    own_path=Path(__file__).resolve()
    need(own_path.parent==Path("/run") and re.fullmatch(r"kmj-mail-qualify-[A-Za-z0-9]+[.]py",own_path.name),
         "FIXED_ROOT_RESUME_DOWNLOAD_PATH")
    own=read(own_path,262144,0o600)
    pr=int(sys.argv[2]);head=sys.argv[3]
    need(pr>31 and re.fullmatch("[a-f0-9]{40}",head),"REVIEW_ID_REQUIRED")
    old_q=read(SELF,131072,0o444);old_boot=read(BOOT,131072,0o444)
    need(sha(old_q)=="4bc788730aceb9a6a11b3422f9141701c17e8f780f4a429c28becfb940bb159c"
         and sha(old_boot)=="622833098e0d4ee113399e3abdb10185dddfa37794ed2ba0fe364d3099604270",
         "ORIGINAL_APPROVED_PROFILE_DRIFT")
    # Verify the new exact merged approval with the previously reviewed,
    # byte-pinned PR31 GitHub validator before executing any new remote helper.
    from urllib.request import Request,urlopen
    url="https://raw.githubusercontent.com/kmjtechno/kmj-mail-engine/c54b48709b7e43636a9365a312a8d9c489d6a266/kmj/elite-private-bootstrap-resume.py"
    with urlopen(Request(url,headers={"User-Agent":"KMJ-Qualification-Resume"}),timeout=20) as resp:
        verifier_raw=resp.read(262145)
    need(len(verifier_raw)<=262144 and sha(verifier_raw)=="956448ceb58320794384772d1e0fb284691ca3246d2d88e7444a4551bc5ca895",
         "ORIGINAL_REVIEW_VERIFIER_PIN")
    verifier=load(BASE/"elite-private-bootstrap-resume.py",verifier_raw)
    evidence=verifier.verify_merged_approval(pr,head)
    root="https://raw.githubusercontent.com/kmjtechno/kmj-mail-engine/"+head+"/kmj/"
    exact=verifier.fetch(root+"elite-private-qualification.py",262144)
    need(sha(exact)==sha(own),"QUALIFICATION_RESUME_SOURCE_NOT_REVIEWED")
    # The same independently reviewed commit contains the renewal helper.
    renewal=load(BASE/"elite-private-bootstrap-resume.py",
                 verifier.fetch(root+"elite-private-bootstrap-resume.py",262144))
    historical=renewal.renew_exact_policies(load(BOOT,old_boot),load(SELF,old_q),
                                           evidence,qualification_only=True)
    need(type(historical) is dict,"BOOTSTRAP_HISTORY_NOT_VERIFIED")
    print("KMJ_MAIL_QUALIFICATION_RESUME=EXACT_REVIEW_AND_BOOTSTRAP_VERIFIED",flush=True)
    return historical

def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "FIXED_REVIEWED_ELITE_ROOT_SCOPE")
    historical=None
    if sys.argv[1:2]==["--resume-reviewed-private-qualification-only"]:
        historical=reviewed_qualification_resume()
    else:
        need(Path(__file__).resolve()==SELF and sys.argv[1:]==["--qualify-and-activate-reviewed-private-only"],
             "FIXED_REVIEWED_ELITE_ROOT_SCOPE")
    p,raw=check_policy(int(time.time()))
    boot=load(BOOT,raw["bootstrap_sha256"]);act=load(ACT,raw["activate_sha256"])
    preflight=load(PREFLIGHT,raw["preflight_sha256"])
    bp,_,cfgraw=boot.verify_policy()
    need(p["expires_at"]<=bp["expires_at"] and cfgraw==raw["config_sha256"],"ADMISSION_OR_CONFIG_DRIFT")
    cfg,accounts,e=verify_bootstrap(historical if historical is not None else p,boot,preflight,cfgraw)
    need(not os.path.lexists(RECEIPT) and not os.path.lexists(STEADY_POLICY),"ACTIVATION_STATE_ALREADY_EXISTS")
    boot.existing_mail();act.require_service_identity(boot.show(STEADY))
    need(boot.show(STEADY).get("ActiveState")=="inactive" and boot.show(boot.UNIT).get("ActiveState")=="inactive"
         and identity(boot).get("ActiveState")=="inactive","PRIVATE_UNIT_NOT_INACTIVE")
    boot.ports_free(boot.PORTS)
    other=pg_isolation(boot,cfg)
    print("KMJ_MAIL_PERMANENT_PG_ISOLATION=PASS",flush=True)
    # Verify the exact installed network module against actual host controls.
    wait_private_timewait()
    probe=run(["/usr/bin/python3","-I","-B",str(PROBE),"--verify-host-only"],timeout=100)
    need(probe.returncode==0 and b"KMJ_MAIL_NETWORK_ENFORCEMENT=LANDLOCK_SECCOMP_AND_HOST_IP_FILTER_PASS" in probe.stdout.splitlines(),"NETWORK_ENFORCEMENT_NOT_PROVEN")
    print("KMJ_MAIL_PERMANENT_NETWORK_ENFORCEMENT=PASS",flush=True)
    need(int(time.time())<p["expires_at"],"REVIEW_EXPIRED_BEFORE_QUALIFICATION")
    attempted=False;stopped=False
    try:
        attempted=True
        r=run([SC,"start",UNIT],timeout=105)
        need(r.returncode==0,"QUALIFICATION_START_FAILED")
        s=identity(boot);pid=int(s["MainPID"]);acct=pwd.getpwnam("kmjmailstg")
        def alive():
            s=identity(boot)
            need(s.get("ActiveState")=="active" and s.get("SubState")=="running" and
                 int(s["MainPID"])==pid and pid>1 and Path(f"/proc/{pid}").stat().st_uid==acct.pw_uid and
                 os.readlink(f"/proc/{pid}/exe")==str(RUNTIME/"kmj-mail-engine"),"QUALIFICATION_PROCESS_IDENTITY")
            act.validate_socket_rows(act.listener_rows(),pid)
        alive()
        qualify_mail(accounts,alive)
        print("KMJ_MAIL_PERMANENT_PROTOCOL_QUALIFICATION=PASS",flush=True)
        boot.existing_mail()
    finally:
        if attempted:
            identity(boot)
            r=run([SC,"stop",UNIT],timeout=40)
            need(r.returncode==0 and identity(boot).get("ActiveState")=="inactive","QUALIFICATION_STOP_NOT_VERIFIED")
            boot.ports_free(boot.PORTS);stopped=True
    wait_private_timewait()
    need(stopped and int(time.time())<p["expires_at"],"QUALIFICATION_NOT_COMPLETE")
    boot.existing_mail()
    now=int(time.time())
    receipt={"schema":1,"scope":"ELITE_PRIVATE_STAGING_RUNTIME_READY","source_sha":SOURCE,
        "manifest_sha256":preflight.MANIFEST_SHA,"binary_sha256":preflight.BINARY_SHA,
        "binary_bytes":preflight.BINARY_BYTES,"ci_run_id":preflight.CI_RUN,"admission_method":"OWNER_ED25519_VERIFIED",
        "config_sha256":p["config_sha256"],"bind_address":"127.0.0.1","ports":PORTS,
        "database":DB,"role":ROLE,"pg_scram_verified":True,"cross_db_denied":True,
        "registry_initialized":True,"tls_qualified":True,"listeners_qualified":True,
        "issued_at":now,"expires_at":min(p["expires_at"],now+3600)}
    preflight.inspect_receipt(json.dumps(receipt).encode(),now)
    steady={"schema":1,"scope":"REVIEWED_PRIVATE_STEADY_STATE_ONLY","source_sha":SOURCE,
        "unit_sha256":p["steady_unit_sha256"],"preflight_sha256":p["preflight_sha256"],
        "ca_sha256":e["ca_sha256"],"network_sha256":p["network_sha256"],
        "issued_at":now,"expires_at":receipt["expires_at"]}
    create_json(RECEIPT,receipt,acct.pw_gid,0o440)
    try:create_json(STEADY_POLICY,steady,0,0o600)
    except BaseException:RECEIPT.unlink();syncdir(RECEIPT.parent);raise
    print("KMJ_MAIL_ACTUAL_ACTIVATION_RECEIPT=CREATED_AFTER_PERMANENT_QUALIFICATION",flush=True)
    act.activate()
    print("KMJ_MAIL_PRIVATE_LIVE="+json.dumps({"status":"PRIVATE_STAGING_LIVE",
        "source_sha":SOURCE,"actual_permanent_delivery":True,"imap_isolation":True,"jmap_isolation":True,
        "unauthenticated_relay_denied":True,"cross_db_rejected":other,"public_cutover":False,
        "production_mail_unchanged":True,"automatic_start_enabled":False},sort_keys=True),flush=True)
if __name__=="__main__":
    try:main()
    except BaseException as e:
        # Never emit SMTP responses, secrets, raw config or application logs.
        print("KMJ_MAIL_PERMANENT_QUALIFICATION=BLOCKED_"+(str(e) if isinstance(e,Refused)
            else type(e).__name__),flush=True);sys.exit(2)
