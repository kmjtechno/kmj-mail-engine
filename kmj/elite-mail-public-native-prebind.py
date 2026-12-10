#!/usr/bin/python3
"""Signed native successor prebind: seven loopback ports, NO Internet egress.

This is intentionally a separate stage before public delivery. Preserve
every historic private unit, grant, profile, binary and scanner source.
Only a separate reviewed installer may install the third drop-in and
root-owned credentials, run the recovery transaction and authorize startup.
No standalone host installer, database writes, service stop/start, public
listener start, DNS change, mail submission or retirement in this helper.
Internet SMTP/DNS/HTTPS remains denied by the original address confinement
and the unmodified TCP-only Landlock/seccomp primitive. A separate delivery
profile and actual MTA-STS/DANE/DNSSEC qualification are still mandatory.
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
import sys
import tempfile
import time
import types

BASE=Path("/usr/local/libexec/kmj-mail-engine")
SELF=BASE/"elite-mail-public-native-prebind.py"
DIR=Path("/etc/kmj-mail-engine/public-proxy")
UNIT="kmj-mail-engine-production-candidate.service"
CGROUP="/system.slice/"+UNIT
DROPIN=Path("/etc/systemd/system")/(UNIT+".d")/"98-kmj-public-prebind.conf"
FENCE="kmj-mail-public-proxy-fence.service"
CERT=DIR/"kmj-public-fullchain.pem"
KEY=DIR/"kmj-public-privkey.pem"
CERT_NAME=CERT.name
KEY_NAME=KEY.name
REHEARSAL_UNIT="kmj-mail-public-credential-rehearsal.service"
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BIND=(3527,3528,3529,3530,3993,3994,38443)
CONNECT=(55433,7357)
PUBLIC=(25,465,587,993)
MARKER="public-prebind-start-policy.json"
WINDOW=900
PINS={
    "elite-private-milter-admission-contract.py":"bf7dbabadf48df6652cecc6b23b7c2e7a43c4b4f",
    "elite-private-milter-durable-start.py":"acd30bfbf4cc88a12a5d5197bf50b6ec067f27d9",
    "elite-public-proxy-start-guard.py":"b6898e0fdf92efb4035476b833aadbca9f826629",
    "elite-mail-public-proxy-fence.py":"b1b9f9538b0dea802ccfceef15de4b550da92ede",
    "elite-mail-public-egress-fence.py":"3dd76a02e1f0cac8581a5cd6fec1e30ff78f7493",
    "elite-mail-public-proxy-registry-transaction.py":"9ff91c6aa9b7949123730bf4fb27747f714a580b",
    "elite-mail-public-tls-registry-transaction.py":"9536b98fb7fc308dbbee8f164a3fbdc0fdfc4410",
    "elite-private-milter-registry-transaction.py":"4347b46d2b19c19ed9ac923a2ba337dd38ef5099",
}
HASHES=frozenset(("owner_public_key_sha256","helper_sha256","dropin_sha256",
    "historical_milter_grant_sha256","historical_milter_receipt_sha256",
    "config_sha256","registry_witness_sha256","backup_witness_sha256",
    "private_client_trust_witness_sha256","postfix_instance_sha256",
    "cert_sha256","key_sha256","leaf_sha256","fence_unit_sha256",
    "proxy_fence_readback_sha256","egress_blocks_sha256","egress_rules_sha256"))
HEX=re.compile("[a-f0-9]{64}")
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C",
     "SYSTEMD_PAGER":"cat"}
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(d):return (json.dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode()
def strict(raw,bound=65536):
    need(type(raw) is bytes and 0<len(raw)<=bound,"NATIVE_PREBIND_JSON_BOUND")
    def unique(items):
        d={}
        for k,v in items:
            need(k not in d,"NATIVE_PREBIND_DUPLICATE_JSON");d[k]=v
        return d
    def invalid(_):raise Refused("NATIVE_PREBIND_NONFINITE")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def trusted(path,mode,bound=262144,gid=0):
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "NATIVE_PREBIND_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_gid==gid
             and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==mode
             and 0<s.st_size<=bound,"NATIVE_PREBIND_FILE")
        raw=f.read(bound+1)
    need(len(raw)==s.st_size,"NATIVE_PREBIND_FILE_DRIFT")
    return raw
def module(name):
    need(name in PINS,"NATIVE_PREBIND_MODULE_SCOPE")
    p=BASE/name;raw=trusted(p,0o444)
    need(blob(raw)==PINS[name],"NATIVE_PREBIND_MODULE_PIN")
    m=types.ModuleType(name);m.__file__=str(p);exec(compile(raw,str(p),"exec"),m.__dict__)
    return m
def dropin():
    return ("[Unit]\nBindsTo="+FENCE+"\nAfter="+FENCE+"\n"
        "[Service]\nExecStartPre=\nExecStartPre=+/usr/bin/python3 -I -B "+str(SELF)+" --authorize-systemd-start\n"
        "ExecStart=\nExecStart=/usr/bin/python3 -I -B "+str(SELF)+" --prebind-child\n"
        "Restart=no\nSocketBindAllow=\n"+
        "".join("SocketBindAllow=ipv4:tcp:"+str(port)+"\n" for port in BIND)+
        "LoadCredential="+CERT_NAME+":"+str(CERT)+"\nLoadCredential="+KEY_NAME+":"+str(KEY)+"\n").encode("ascii")
def grant(raw,now,key_hash):
    d=strict(raw,8192)
    need(type(d) is dict and set(d)=={"schema","scope","host","source_sha","issued_at","expires_at",
         "hashes","module_git_blobs","bind_ports","connect_ports","public_cutover",
         "internet_egress_authorized"} and d["schema"]=="KMJ_NATIVE_PREBIND_GRANT_V1"
         and d["scope"]=="OWNER_SIGNED_NATIVE_LOOPBACK_PREBIND_ONLY"
         and d["host"]=="KMJ-elite" and d["source_sha"]==SOURCE and d["module_git_blobs"]==PINS
         and d["bind_ports"]==list(BIND) and d["connect_ports"]==list(CONNECT)
         and all(type(p) is int for p in d["bind_ports"]+d["connect_ports"])
         and d["public_cutover"] is False and d["internet_egress_authorized"] is False,
         "NATIVE_PREBIND_GRANT_SCOPE")
    need(type(now) is int and type(d["issued_at"]) is int and type(d["expires_at"]) is int
         and 0<d["issued_at"]<=now<d["expires_at"]<=d["issued_at"]+WINDOW,
         "NATIVE_PREBIND_GRANT_WINDOW")
    h=d["hashes"]
    need(type(h) is dict and set(h)==HASHES and all(type(v) is str and HEX.fullmatch(v)
         for v in h.values()) and h["owner_public_key_sha256"]==key_hash,
         "NATIVE_PREBIND_GRANT_PINS")
    return d
def registry_readback(call,guard,proxy,tls,milter,*,expected_milter_id,expected_cert_id):
    """Read-only final recovery registry collector for signed host driver.

    The caller must supply an authenticated fixed loopback recovery transport
    with exact socket and current process ownership and a current signed
    maintenance lease. No get of privateKey; no send/set/destroy.
    """
    need(callable(call) and callable(guard) and guard() is True,"NATIVE_PREBIND_REGISTRY_LEASE")
    def read(obj,op,args):
        # All three registry modules use the same object/op/args shape.
        need(op=="get" and obj in ("NetworkListener","Certificate","SystemSettings",
             "MtaMilter","MtaStageData") and guard() is True,
             "NATIVE_PREBIND_REGISTRY_READ_ONLY")
        props=args.get("properties")
        need(type(props) is list and "privateKey" not in props and "secret" not in props,
             "NATIVE_PREBIND_NO_SECRET_EXPORT")
        r=call(obj,op,args)
        need(guard() is True,"NATIVE_PREBIND_REGISTRY_LEASE_LOST")
        return r
    def once():
        state,rows=proxy.observe(read,guard)
        need(len(rows)==7 and {r["name"] for r in rows.values()}==
             set(proxy.private_specs())|set(proxy.proxy_specs()),"NATIVE_PREBIND_REGISTRY_LISTENERS")
        cert_state,cid=tls.public_observation(read,guard)
        need(cid==expected_cert_id,"NATIVE_PREBIND_REGISTRY_CERT")
        filters=milter.all_filters(read)
        need(len(filters)==1 and milter.exact_filter(filters[0])==expected_milter_id,
             "NATIVE_PREBIND_REGISTRY_MILTER")
        stage=milter.effective_stage(read)
        need(milter.target_size_matches(stage["maxMessageSize"]),"NATIVE_PREBIND_REGISTRY_MESSAGE_LIMIT")
        return {"listener_state":state,"listener_rows_sha256":sha(canonical(rows)),
                "certificate_state":cert_state,"certificate_id":cid,"milter_id":expected_milter_id,
                "milter_row_sha256":sha(canonical(filters[0])),"stage_sha256":sha(canonical(stage))}
    observed=once()
    need(once()==observed and guard() is True,"NATIVE_PREBIND_REGISTRY_DRIFT")
    return observed
def evidence(raw,g,kind):
    h=g["hashes"]
    need(kind in ("registry","backup","private_client_trust"),"NATIVE_PREBIND_EVIDENCE_KIND")
    need(sha(raw)==h[kind+"_witness_sha256"],"NATIVE_PREBIND_EVIDENCE_PIN")
    d=strict(raw)
    common={"schema","source_sha","verified_at","public_cutover"}
    need(type(d) is dict and common<=set(d) and d["source_sha"]==SOURCE
         and d["public_cutover"] is False and type(d["verified_at"]) is int
         and g["issued_at"]-(300 if kind=="registry" else 3600)<=d["verified_at"]<=g["issued_at"],
         "NATIVE_PREBIND_EVIDENCE_WINDOW")
    if kind=="registry":
        need(set(d)==common|{"recovery_stopped","recovery_instance_sha256","readback"}
             and d["schema"]=="KMJ_NATIVE_PREBIND_REGISTRY_WITNESS_V1"
             and d["recovery_stopped"] is True and type(d["recovery_instance_sha256"]) is str
             and HEX.fullmatch(d["recovery_instance_sha256"]),"NATIVE_PREBIND_REGISTRY_WITNESS")
        r=d["readback"]
        need(type(r) is dict and set(r)=={"listener_state","listener_rows_sha256",
             "certificate_state","certificate_id","milter_id","milter_row_sha256","stage_sha256"}
             and all(type(v) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",v) for v in r.values())
             and all(HEX.fullmatch(r[k]) for k in ("listener_rows_sha256","milter_row_sha256","stage_sha256")),
             "NATIVE_PREBIND_REGISTRY_WITNESS_FIELDS")
    elif kind=="backup":
        need(set(d)==common|{"restore_verified","production_database_unchanged",
             "native_backup_sha256","isolated_restore_sha256","rollback_executor_sha256"}
             and d["schema"]=="KMJ_NATIVE_PREBIND_BACKUP_WITNESS_V1"
             and d["restore_verified"] is True and d["production_database_unchanged"] is True
             and all(type(d[k]) is str and HEX.fullmatch(d[k]) for k in
                 ("native_backup_sha256","isolated_restore_sha256","rollback_executor_sha256")),
             "NATIVE_PREBIND_BACKUP_WITNESS")
    else:
        need(set(d)==common|{"old_private_ca_preserved","public_hostname_ca_verified",
             "owner_jmap_client_rehearsed","private_imap_client_rehearsed","rollback_rehearsed","leaf_sha256"}
             and d["schema"]=="KMJ_NATIVE_PREBIND_CLIENT_TRUST_WITNESS_V1"
             and d["leaf_sha256"]==h["leaf_sha256"] and all(d[k] is True for k in
                ("old_private_ca_preserved","public_hostname_ca_verified","owner_jmap_client_rehearsed",
                 "private_imap_client_rehearsed","rollback_rehearsed")),
             "NATIVE_PREBIND_PRIVATE_CLIENT_TRUST")
    return d
def run(args,code,*,data=None,timeout=15):
    p=subprocess.run(args,input=data,stdin=None if data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,timeout=timeout,check=False)
    need(p.returncode==0 and len(p.stdout)<=65536,code)
    return p.stdout
def certificate_pins(cert,key):
    # Private key never passed in argv/output, only fixed trusted local files.
    openssl="/usr/bin/openssl"
    need(cert==trusted(CERT,0o400,65536) and key==trusted(KEY,0o400,65536),
         "NATIVE_PREBIND_CERTIFICATE_DRIFT")
    public=run([openssl,"x509","-in",str(CERT),"-pubkey","-noout"],"NATIVE_PREBIND_CERT")
    key_public=run([openssl,"pkey","-in",str(KEY),"-pubout","-passin","pass:"],"NATIVE_PREBIND_KEY")
    need(public==key_public,"NATIVE_PREBIND_KEYPAIR")
    run([openssl,"verify","-CAfile","/etc/ssl/certs/ca-certificates.crt",
        "-untrusted",str(CERT),"-verify_hostname","mail.kmjtechno.com",
        "-purpose","sslserver",str(CERT)],"NATIVE_PREBIND_PUBLIC_TRUST")
    run([openssl,"x509","-in",str(CERT),"-checkend","86400","-noout"],"NATIVE_PREBIND_CERT_EXPIRY")
    der=run([openssl,"x509","-in",str(CERT),"-outform","DER"],"NATIVE_PREBIND_CERT_LEAF")
    need(cert==trusted(CERT,0o400,65536) and key==trusted(KEY,0o400,65536),
         "NATIVE_PREBIND_CERTIFICATE_DRIFT")
    return {"cert_sha256":sha(cert),"key_sha256":sha(key),"leaf_sha256":sha(der)}
def startup(g,p):
    fields=(*g.FIELDS,"BindsTo","Type")
    raw=p.checked([p.SC,"show","--all","--no-pager","--property="+",".join(fields),"--",UNIT],
                  "NATIVE_PREBIND_SYSTEMD",timeout=8)
    d={}
    for line in raw.decode("utf-8","strict").splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in fields and k not in d,"NATIVE_PREBIND_UNIT_FIELDS");d[k]=v
    inv=g.invocation()
    expected={"LoadState":"loaded","FragmentPath":str(p.STEADY_PATH),
        "DropInPaths":" ".join(map(str,(g.OLD_DROP,g.DROPIN,DROPIN))),"NeedDaemonReload":"no",
        "User":p.USER,"Group":p.USER,"ActiveState":"activating","SubState":"start-pre",
        "MainPID":"0","ControlPID":str(os.getpid()),"Restart":"no","NoNewPrivileges":"yes",
        "InvocationID":inv,"Type":"notify"}
    need(set(d)==set(fields) and all(d[k]==v for k,v in expected.items())
         and d["UnitFileState"] in ("static","disabled","enabled")
         and all(x in d[k].split() for k in ("Requires","After") for x in (g.PG,g.BRIDGE))
         and FENCE in d["After"].split() and FENCE in d["BindsTo"].split()
         and g.exact_argv(d["ExecStartPre"],"/usr/bin/python3 -I -B "+str(SELF)+" --authorize-systemd-start")
         and g.exact_argv(d["ExecStart"],"/usr/bin/python3 -I -B "+str(SELF)+" --prebind-child")
         and Path("/proc/self/cgroup").read_text()=="0::"+CGROUP+"\n",
         "NATIVE_PREBIND_EFFECTIVE_SYSTEMD")
    return d
def verify_incumbent(pf,h):
    rows=pf.listeners(pf.run([pf.TOOLS["ss"],"-H","-ltnp"]))
    need(not any(r[1] in (*BIND,38444,465,587,993) for r in rows),"NATIVE_PREBIND_PORT_OCCUPIED")
    proof=pf.verified_postfix_owner(rows)
    need(proof is not None and pf.process_instance(proof[0])==h["postfix_instance_sha256"],
         "NATIVE_PREBIND_INCUMBENT_DRIFT")
    return proof
def marker(own,raw,g,inv,now):
    h=g["hashes"]
    need(type(now) is int and g["issued_at"]<=now<g["expires_at"] and
         type(inv) is str and re.fullmatch("[a-f0-9]{32}",inv) and inv!="0"*32,
         "NATIVE_PREBIND_MARKER_WINDOW")
    return {"schema":"KMJ_NATIVE_PREBIND_INVOCATION_V1","scope":"NATIVE_LOOPBACK_PREBIND_ONLY",
        "helper_sha256":sha(own),"grant_sha256":sha(raw),"invocation":inv,
        "issued_at":now,"expires_at":min(now+300,g["expires_at"]),
        "config_sha256":h["config_sha256"],"cert_sha256":h["cert_sha256"],"key_sha256":h["key_sha256"],
        "bind_ports":list(BIND),"connect_ports":list(CONNECT),
        "internet_egress_authorized":False,"public_cutover":False}
def check_marker(raw,own,inv,now):
    d=strict(raw,8192)
    expected={"schema":"KMJ_NATIVE_PREBIND_INVOCATION_V1","scope":"NATIVE_LOOPBACK_PREBIND_ONLY",
        "helper_sha256":sha(own),"invocation":inv,"bind_ports":list(BIND),"connect_ports":list(CONNECT),
        "internet_egress_authorized":False,"public_cutover":False}
    keys={"grant_sha256","config_sha256","cert_sha256","key_sha256"}
    need(type(d) is dict and set(d)==set(expected)|keys|{"issued_at","expires_at"}
         and all(type(d[k]) is type(v) and d[k]==v for k,v in expected.items())
         and all(type(v) is int for v in d["bind_ports"]+d["connect_ports"])
         and all(type(d[k]) is str and HEX.fullmatch(d[k]) for k in keys)
         and type(d["issued_at"]) is int and type(d["expires_at"]) is int
         and d["issued_at"]<=now<d["expires_at"]<=d["issued_at"]+300,
         "NATIVE_PREBIND_MARKER")
    return d
def authorize():
    need(os.getuid()==os.geteuid()==0 and Path(__file__)==SELF
         and socket.gethostname().split(".")[0]=="KMJ-elite","NATIVE_PREBIND_ELITE_ROOT")
    a=module("elite-private-milter-admission-contract.py");g=module("elite-private-milter-durable-start.py")
    s=module("elite-public-proxy-start-guard.py");pf=s.module("public-proxy-pinned-preflight.py")
    proxy=module("elite-mail-public-proxy-fence.py");egress=module("elite-mail-public-egress-fence.py")
    d,p,boot,pins,until=a.original_authority()
    admission=p.old("elite-private-runtime-install.py").load_admission()
    with admission.trusted_file(admission.KEY,4096) as f:pub=f.read(4097)
    need(sha(pub)==pins["owner_public_key_sha256"],"NATIVE_PREBIND_OWNER_KEY")
    raw=trusted(DIR/"native-prebind-grant.json",0o400,8192);sig=trusted(DIR/"native-prebind-grant.sig",0o400,64)
    doc=grant(raw,int(time.time()),sha(pub));h=doc["hashes"]
    need(len(sig)==64 and doc["expires_at"]<=until,"NATIVE_PREBIND_SIGNATURE_WINDOW")
    with tempfile.TemporaryFile() as k,tempfile.TemporaryFile() as req,tempfile.TemporaryFile() as sign:
        for f,b in ((k,pub),(req,raw),(sign,sig)):
            f.write(b);f.flush();f.seek(0)
        admission.verify_signature(k,req,sign)
    own=trusted(SELF,0o444);drop=trusted(DROPIN,0o644,65536)
    need(sha(own)==h["helper_sha256"] and drop==dropin() and sha(drop)==h["dropin_sha256"],
         "NATIVE_PREBIND_ARTIFACT_PIN")
    # Validate the existing signed Milter extension without editing it.
    old=trusted(g.ADMISSION/"grant.json",0o400,8192);old_sig=trusted(g.ADMISSION/"grant.sig",0o400,64)
    old_receipt=trusted(g.ADMISSION/"registry-receipt.json",0o400,8192)
    old_drop=trusted(g.DROPIN,0o644,65536);old_helper=trusted(g.SELF,0o444)
    need(blob(old_helper)==PINS["elite-private-milter-durable-start.py"] and
         sha(old)==h["historical_milter_grant_sha256"] and
         sha(old_receipt)==h["historical_milter_receipt_sha256"],"NATIVE_PREBIND_HISTORICAL_PIN")
    expected=a.expected_grant(g.complete_pins(a,p,pins,old_helper,old_drop))
    historical=a.verify_signed_extension(admission,pub,old,old_sig,expected,int(time.time()),until)
    need(doc["expires_at"]<=historical["not_after"],"NATIVE_PREBIND_HISTORICAL_WINDOW")
    g.validate_receipt(old_receipt,a,sha(old))
    # Preserve original policy as historical; the new invocation marker is
    # independent and never rewrites original steady-policy.json.
    _,pub_again,_=g.original_policy(d,p,pins,admission,int(time.time()))
    need(pub_again==pub,"NATIVE_PREBIND_ORIGINAL_KEY_DRIFT")
    cfg=p.read(p.ETC/"config.json",8192,0o600)
    need(sha(cfg)==h["config_sha256"],"NATIVE_PREBIND_CONFIG_PIN")
    proofs={kind:trusted(DIR/(kind.replace("_","-")+"-witness.json"),0o400,65536)
            for kind in ("registry","backup","private_client_trust")}
    registry=evidence(proofs["registry"],doc,"registry")
    for kind in ("backup","private_client_trust"):evidence(proofs[kind],doc,kind)
    need(registry["readback"]["milter_id"]==a.strict(old_receipt)["milter_id"],
         "NATIVE_PREBIND_REGISTRY_MILTER_DRIFT")
    cert=trusted(CERT,0o400,65536);key=trusted(KEY,0o400,65536)
    need(all(h[k]==v for k,v in certificate_pins(cert,key).items()),"NATIVE_PREBIND_TLS_PIN")
    state=startup(g,p);incumbent=verify_incumbent(pf,h)
    s.fence_unit(h["fence_unit_sha256"],h["proxy_fence_readback_sha256"],h["egress_rules_sha256"])
    uid=proxy.identity();proxy.verify_dedicated_idle(uid)
    need(sha(proxy.observe(uid))==h["proxy_fence_readback_sha256"],"NATIVE_PREBIND_PROXY_FENCE")
    def stable():
        grant(raw,int(time.time()),sha(pub))
        return (trusted(DIR/"native-prebind-grant.json",0o400,8192)==raw
            and trusted(DIR/"native-prebind-grant.sig",0o400,64)==sig
            and trusted(SELF,0o444)==own and trusted(DROPIN,0o644,65536)==drop
            and trusted(g.ADMISSION/"grant.json",0o400,8192)==old
            and trusted(g.ADMISSION/"grant.sig",0o400,64)==old_sig
            and trusted(g.ADMISSION/"registry-receipt.json",0o400,8192)==old_receipt
            and trusted(g.DROPIN,0o644,65536)==old_drop and trusted(g.SELF,0o444)==old_helper
            and p.read(p.ETC/"config.json",8192,0o600)==cfg
            and trusted(CERT,0o400,65536)==cert and trusted(KEY,0o400,65536)==key
            and all(trusted(DIR/(k.replace("_","-")+"-witness.json"),0o400,65536)==v for k,v in proofs.items())
            and startup(g,p)==state and verify_incumbent(pf,h)==incumbent)
    need(stable(),"NATIVE_PREBIND_FINAL_DRIFT")
    egress.verify_existing(stable,expected_blocks_sha256=h["egress_blocks_sha256"],
                           expected_rules_sha256=h["egress_rules_sha256"])
    need(proxy.identity()==uid and sha(proxy.observe(uid))==h["proxy_fence_readback_sha256"]
         and stable(),"NATIVE_PREBIND_FINAL_FENCE_DRIFT")
    acct=pwd.getpwnam(p.USER);parent=p.RUNTIME.parent;d.root_directory(parent,0o750,acct.pw_gid)
    out=parent/MARKER
    # One claim for this invocation, never overwrite an existing marker.
    # A separately signed installer archives a prior exact marker before
    # a new attempt. No automatic retries or removal of stale evidence.
    p.write(out,canonical(marker(own,raw,doc,g.invocation(),int(time.time()))),0o440,acct.pw_gid)
    print("KMJ_NATIVE_PREBIND_START=SIGNED_LOOPBACK_ONLY",flush=True)
def credential(p,acct,name,unit=UNIT):
    need(name in (CERT_NAME,KEY_NAME) and unit in (UNIT,REHEARSAL_UNIT),
         "NATIVE_PREBIND_CREDENTIAL_SCOPE")
    directory=Path("/run/credentials")/unit
    need(os.environ.get("CREDENTIALS_DIRECTORY")==str(directory),"NATIVE_PREBIND_CREDENTIAL_DIRECTORY")
    guard=p.old("elite-private-recovery-launch.py")
    fd=os.open(directory/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=65536
             and guard.private_credential_access(f.fileno(),s,acct.pw_uid),"NATIVE_PREBIND_CREDENTIAL_ACCESS")
        raw=f.read(65537)
    need(len(raw)==s.st_size,"NATIVE_PREBIND_CREDENTIAL_DRIFT")
    return raw
def credential_rehearsal_child(expected_cert,expected_key):
    need(Path(__file__)==SELF and socket.gethostname().split(".")[0]=="KMJ-elite"
         and type(expected_cert) is str and HEX.fullmatch(expected_cert)
         and type(expected_key) is str and HEX.fullmatch(expected_key),
         "NATIVE_PREBIND_REHEARSAL_CHILD_SCOPE")
    acct=pwd.getpwnam("kmjmailprd")
    need(os.getuid()==os.geteuid()==acct.pw_uid!=0 and os.getgid()==os.getegid()==acct.pw_gid
         and Path("/proc/self/cgroup").read_text()=="0::/system.slice/"+REHEARSAL_UNIT+"\n",
         "NATIVE_PREBIND_REHEARSAL_CHILD_IDENTITY")
    g=module("elite-private-milter-durable-start.py")
    profile=trusted(g.PROFILE,0o444)
    need(sha(profile)==g.PROFILE_SHA,"NATIVE_PREBIND_PROFILE_PIN")
    p=g.module(g.PROFILE,profile)
    need(sha(credential(p,acct,CERT_NAME,REHEARSAL_UNIT))==expected_cert and
         sha(credential(p,acct,KEY_NAME,REHEARSAL_UNIT))==expected_key,
         "NATIVE_PREBIND_REHEARSAL_CREDENTIAL_DRIFT")
    return b"KMJ_CREDENTIAL_REHEARSAL=EXACT_READ_ONLY_ACCESS\n"
def rehearsal_argv(cert_hash,key_hash):
    need(type(cert_hash) is str and HEX.fullmatch(cert_hash) and
         type(key_hash) is str and HEX.fullmatch(key_hash),"NATIVE_PREBIND_REHEARSAL_HASH")
    return ["/usr/bin/systemd-run","--quiet","--wait","--pipe","--collect","--unit="+REHEARSAL_UNIT,
        "--property=Type=exec","--property=User=kmjmailprd","--property=Group=kmjmailprd",
        "--property=NoNewPrivileges=yes","--property=CapabilityBoundingSet=",
        "--property=AmbientCapabilities=","--property=PrivateNetwork=yes",
        "--property=IPAddressDeny=any","--property=SocketBindDeny=any",
        "--property=RestrictAddressFamilies=AF_UNIX","--property=PrivateTmp=yes",
        "--property=PrivateDevices=yes","--property=ProtectSystem=strict",
        "--property=ProtectHome=yes","--property=ProtectKernelTunables=yes",
        "--property=ProtectKernelModules=yes","--property=ProtectControlGroups=yes",
        "--property=UMask=0077","--property=RuntimeMaxSec=30s",
        "--property=LoadCredential="+CERT_NAME+":"+str(CERT),
        "--property=LoadCredential="+KEY_NAME+":"+str(KEY),
        "/usr/bin/python3","-I","-B",str(SELF),"--credential-rehearsal-child",cert_hash,key_hash]
def rehearse_credentials(guard,*,expected_helper_sha256,expected_cert_sha256,expected_key_sha256):
    """Actual transient systemd credential-access QA, not a native restart.

    Invoked by the signed root maintenance driver. It cannot start mail,
    open a network socket, read registry secrets or prove that the final
    candidate's credential namespace already exists. The actual launcher
    independently verifies the final unit's credential paths and contents.
    """
    need(os.getuid()==os.geteuid()==0 and Path(__file__)==SELF
         and socket.gethostname().split(".")[0]=="KMJ-elite"
         and callable(guard) and guard() is True,"NATIVE_PREBIND_REHEARSAL_AUTHORITY")
    cert=trusted(CERT,0o400,65536);key=trusted(KEY,0o400,65536);own=trusted(SELF,0o444)
    need(sha(own)==expected_helper_sha256 and sha(cert)==expected_cert_sha256
         and sha(key)==expected_key_sha256,"NATIVE_PREBIND_REHEARSAL_PINS")
    # Unique fixed transient unit; systemd rejects any existing collision.
    # No external data or key bytes passed as args. Child output is fixed.
    result=run(rehearsal_argv(expected_cert_sha256,expected_key_sha256),
               "NATIVE_PREBIND_REHEARSAL_SYSTEMD",timeout=45)
    need(result==b"KMJ_CREDENTIAL_REHEARSAL=EXACT_READ_ONLY_ACCESS\n"
         and guard() is True and trusted(SELF,0o444)==own
         and trusted(CERT,0o400,65536)==cert and trusted(KEY,0o400,65536)==key,
         "NATIVE_PREBIND_REHEARSAL_DRIFT")
    return {"scope":"ACTUAL_TRANSIENT_SYSTEMD_CREDENTIAL_ACCESS_ONLY",
            "service_uid_read_only_credentials_verified":True,
            "candidate_unit_credentials_verified":False,"native_restart_verified":False,
            "public_cutover":False,"production_ready":False}

def launch():
    need(Path(__file__)==SELF and socket.gethostname().split(".")[0]=="KMJ-elite","NATIVE_PREBIND_INSTALLED_CHILD")
    acct=pwd.getpwnam("kmjmailprd")
    need(os.getuid()==os.geteuid()==acct.pw_uid!=0 and os.getgid()==os.getegid()==acct.pw_gid
         and Path("/proc/self/cgroup").read_text()=="0::"+CGROUP+"\n","NATIVE_PREBIND_CHILD_IDENTITY")
    g=module("elite-private-milter-durable-start.py");own=trusted(SELF,0o444)
    profile=trusted(g.PROFILE,0o444);need(sha(profile)==g.PROFILE_SHA,"NATIVE_PREBIND_PROFILE_PIN")
    p=g.module(g.PROFILE,profile)
    doc=check_marker(trusted(p.RUNTIME.parent/MARKER,0o440,8192,acct.pw_gid),own,g.invocation(),int(time.time()))
    cfg=p.credential("config.json",acct,UNIT)
    parsed=p.strict(cfg)
    need(parsed==p.config(parsed["authSecret"]["secret"]) and sha(cfg)==doc["config_sha256"]
         and sha(credential(p,acct,CERT_NAME))==doc["cert_sha256"]
         and sha(credential(p,acct,KEY_NAME))==doc["key_sha256"],"NATIVE_PREBIND_CREDENTIAL_PIN")
    p.parents(p.RUNTIME)
    with os.fdopen(os.open(p.RUNTIME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_gid==acct.pw_gid and st.st_nlink==1
             and stat.S_IMODE(st.st_mode)==0o550 and st.st_size==p.BINARY_BYTES
             and hashlib.file_digest(f,"sha256").hexdigest()==p.BINARY_SHA,"NATIVE_PREBIND_BINARY")
    # No ports 25/53/443 in connect allowlist, no IPv6 or UDP. The original
    # service's IPAddressDeny=any/Allow=127.0.0.1/32 remains untouched.
    p.old("elite-private-network-confinement.py").restrict_network(BIND,CONNECT)
    env=dict(p.ENV,HOME=str(p.DATA/"data"),STALWART_HOSTNAME=p.HOST,
             STALWART_PUBLIC_URL="https://127.0.0.1:38443")
    if "NOTIFY_SOCKET" in os.environ:env["NOTIFY_SOCKET"]=os.environ["NOTIFY_SOCKET"]
    os.execve(p.RUNTIME,[str(p.RUNTIME),"--config",str(Path("/run/credentials")/UNIT/"config.json")],env)
if __name__=="__main__":
    try:
        if sys.argv[1:]==["--render-dropin"]:print(dropin().decode("ascii"),end="")
        elif sys.argv[1:]==["--authorize-systemd-start"]:authorize()
        elif sys.argv[1:]==["--prebind-child"]:launch()
        elif len(sys.argv)==4 and sys.argv[1]=="--credential-rehearsal-child":
            sys.stdout.buffer.write(credential_rehearsal_child(sys.argv[2],sys.argv[3]));sys.stdout.buffer.flush()
        else:raise Refused("NATIVE_PREBIND_FIXED_OPERATION")
    except Exception as e:
        reason=str(e) if type(e) is Refused else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,110}",reason):reason="NATIVE_PREBIND_REFUSED"
        print("KMJ_NATIVE_PREBIND_BLOCKED="+reason,flush=True);sys.exit(2)
