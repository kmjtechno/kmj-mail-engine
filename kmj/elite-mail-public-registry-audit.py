#!/usr/bin/python3
"""Signed native registry baseline, old-client restart proof and DNS rehearsal.

Only the private candidate is briefly stopped to read the exact registry
through its existing recovery service. No registry SET, no public listener,
no firewall mutation, no new mail or deletion. Incumbent Postfix remains
running. The old signed private service is restored even if readback fails.
All public activation evidence remains explicitly false.
"""
import fcntl
import hashlib
import imaplib
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import sys
import time
import types

PINS={
 "elite-mail-public-credential-stage.py":"f7a98882528c2dd12e112464194ca719b2862fd9",
 "elite-mail-public-signed-preparation.py":"16eb20b90a4df054a0a9c95843b5c21a9ebf2a23",
 "elite-private-milter-requalification.py":"53f9772571e8f269c2ae5731227a09fd299e9081",
 "elite-private-milter-install.py":"3d3ab5029d5e07fe11bb94cdca542595bf72acb1",
 "elite-mail-public-native-prebind.py":"2bfd24324cc4215cfac6eb42219eed4eb1146c3d",
 "elite-mail-public-recovery-transport.py":"ba820e3f737fa5f873c3f515af52112180589957",
 "elite-mail-public-proxy-registry-transaction.py":"9ff91c6aa9b7949123730bf4fb27747f714a580b",
 "elite-mail-public-tls-registry-transaction.py":"9536b98fb7fc308dbbee8f164a3fbdc0fdfc4410",
 "elite-private-milter-registry-transaction.py":"4347b46d2b19c19ed9ac923a2ba337dd38ef5099",
 "elite-mail-public-resolver-qualification.py":"24ab38f9587ec3777f05bc41d9873a2a9e543c16",
 "elite-mail-public-frontdoor-host-preflight.py":"e43f78c94eade150bb6a14b73d78e628b1538124",
 "elite-mail-public-persistent-fence.py":"d76cfe5ac29eb6d12be2144b34c3777f12e25547",
}
BASE=Path("/usr/local/libexec/kmj-mail-engine")
DIR=Path("/etc/kmj-mail-engine/public-proxy")
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
SCOPE="OWNER_NATIVE_REGISTRY_READONLY_RECOVERY_AND_DNS_QA"
CGROUP="/system.slice/kmj-mail-public-registry-audit.scope"
WINDOW=1800
RESERVE=900
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def module(name,path,raw):
    need(name in PINS and blob(raw)==PINS[name],"PUBLIC_AUDIT_MODULE_PIN")
    m=types.ModuleType(name);m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m
def package(attempt):
    need(attempt.parent==Path("/root") and re.fullmatch(
        r"kmj-mail-public-registry-audit\.[A-Za-z0-9]{6,32}",attempt.name),"PUBLIC_AUDIT_ATTEMPT")
    for path in (*reversed(attempt.parents),attempt):
        st=path.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid==st.st_gid==0 and not st.st_mode&0o022,
             "PUBLIC_AUDIT_DIRECTORY")
    need(stat.S_IMODE(attempt.lstat().st_mode)==0o700,"PUBLIC_AUDIT_PRIVATE_DIRECTORY")
    name="elite-mail-public-credential-stage.py";path=attempt/name
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1
             and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=262144,"PUBLIC_AUDIT_SOURCE")
        raw=f.read(262145)
    need(len(raw)==st.st_size,"PUBLIC_AUDIT_SOURCE_DRIFT")
    stage=module(name,path,raw)
    files={n:stage.read(attempt/n,(0o600,),262144) for n in PINS}
    need(files[name]==raw and all(blob(v)==PINS[n] for n,v in files.items()),"PUBLIC_AUDIT_PACKAGE")
    return stage,files
def grant(own,auth,key,prep,old,inc,until,now):
    need(until-now>=RESERVE,"PUBLIC_AUDIT_AUTHORITY_TOO_SHORT")
    return {"schema":"KMJ_PUBLIC_REGISTRY_AUDIT_GRANT_V1","scope":SCOPE,"host":"KMJ-elite",
        "source_sha":SOURCE,"driver_sha256":sha(own),"module_git_blobs":PINS,
        "owner_public_key_sha256":sha(key),"authority":auth,"preparation":prep,
        "old_tls_material":old,"incumbent_instance_sha256":inc,"issued_at":now,
        "expires_at":min(now+WINDOW,until),"registry_write":False,"public_cutover":False}
def validate(stage,raw,expected,now):
    d=stage.strict(raw)
    need(type(d) is dict and set(d)==set(expected) and
         all(type(d[k]) is type(v) and d[k]==v for k,v in expected.items()
             if k not in ("issued_at","expires_at")),"PUBLIC_AUDIT_GRANT_DRIFT")
    issued,expires=d["issued_at"],d["expires_at"]
    need(type(issued) is type(expires) is int and 0<issued<=now<expires<=min(issued+WINDOW,expected["expires_at"])
         and expires-now>=RESERVE,"PUBLIC_AUDIT_GRANT_WINDOW")
    return d
def previous(stage,prepmod,persist,path,key,limit,now):
    need(path.parent==Path("/root") and re.fullmatch(r"kmj-mail-public-prepare\.[A-Za-z0-9]{6,32}",path.name),
         "PUBLIC_AUDIT_PREPARATION_PATH")
    stage.directory(path,True)
    req=stage.read(path/"prepare-request.json",(0o400,),32768)
    sig=stage.read(path/"prepare-request.sig",(0o400,),64)
    prepmod.verify_signature(stage,key,path/"prepare-request.json",path/"prepare-request.sig",req,sig)
    g=stage.strict(req)
    need(g.get("schema")=="KMJ_PUBLIC_PREPARATION_V1" and g.get("scope")==prepmod.SCOPE
         and g.get("host")=="KMJ-elite" and g.get("owner_public_key_sha256")==sha(key)
         and g.get("module_git_blobs")==prepmod.PINS and g.get("driver_sha256")==sha(
             stage.read(path/"elite-mail-public-signed-preparation.py",(0o600,),262144))
         and blob(stage.read(path/"elite-mail-public-signed-preparation.py",(0o600,),262144))
             ==PINS["elite-mail-public-signed-preparation.py"]
         and g.get("public_cutover") is False,"PUBLIC_AUDIT_PREPARATION_GRANT")
    wr=stage.read(path/"native-backup-restore-witness.json",(0o400,),65536)
    pr=stage.read(path/"persistent-fence-policy.json",(0o400,),8192)
    ps=stage.read(path/"persistent-fence-policy.sig",(0o400,),64)
    prepmod.verify_signature(stage,key,path/"persistent-fence-policy.json",path/"persistent-fence-policy.sig",pr,ps)
    policy=persist.policy(pr,now,sha(key));witness=persist.backup_witness(wr,policy)
    for n,raw,mode in (("native-backup-restore-witness.json",wr,0o400),
                       ("persistent-fence-policy.json",pr,0o400),
                       ("persistent-fence-policy.sig",ps,0o400)):
        need(stage.read(DIR/n,(mode,),65536)==raw,"PUBLIC_AUDIT_SEALED_POLICY_DRIFT")
    need(stage.read(persist.UNIT_PATH,(0o644,),65536)==persist.unit()
         and policy["hashes"]["unit_sha256"]==sha(persist.unit()),"PUBLIC_AUDIT_FENCE_UNIT")
    # The original signed preparation already restored this exact archive.
    # Rehash it locally; do not repeat the scratch restore.
    archive=path/"pre-import.pgdump"
    with os.fdopen(os.open(archive,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1
             and stat.S_IMODE(st.st_mode)==0o400 and 5<st.st_size<=limit and f.read(5)==b"PGDMP",
             "PUBLIC_AUDIT_BACKUP_FILE")
        f.seek(0);digest=hashlib.file_digest(f,"sha256").hexdigest()
        after=os.fstat(f.fileno())
        need(all(getattr(st,k)==getattr(after,k) for k in ("st_size","st_mtime_ns","st_ctime_ns")),
             "PUBLIC_AUDIT_BACKUP_DRIFT")
    restored=stage.read(path/"target-restore.json",(0o400,),65536)
    need(digest==witness["native_backup_sha256"] and sha(restored)==witness["isolated_restore_sha256"]
         and stage.strict(restored)=={"archive_sha256":digest,"restored_tables":29,"public_cutover":False},
         "PUBLIC_AUDIT_BACKUP_RECEIPT")
    receipt=stage.read(path/"prepare-completion.json",(0o400,),65536)
    need(stage.strict(receipt)=={"schema":"KMJ_PUBLIC_PREPARATION_COMPLETE_V1","grant_sha256":sha(req),
        "native_backup_sha256":digest,"backup_witness_sha256":sha(wr),"fence_policy_sha256":sha(pr),
        "proxy_uid":policy["proxy_uid"],"fence_unit_sha256":sha(persist.unit()),"fences_activated":False,
        "native_registry_changed":False,"public_cutover":False,"production_ready":False},
         "PUBLIC_AUDIT_PREPARATION_RECEIPT")
    return {"receipt_sha256":sha(receipt),"policy_sha256":sha(pr),"backup_sha256":digest,
            "backup_witness_sha256":sha(wr),"policy_expires_at":policy["expires_at"],
            "certificate":g["certificate"]}
def readonly_baseline(transport,guard,proxy,tls,milter,expected_milter):
    """Pinned Stalwart registry GET is stateless, unlike mailbox JMAP GET.

    Source 052c22c7e25eb66057a0c99593dc7804e4aadf2a:
    crates/jmap/src/registry/get.rs initializes state=None; GetResponse
    omits it on serialization. Never fabricate a state or pass a digest
    as ifInState. Existing CAS write helpers remain fail-closed.
    """
    def call(obj,op,args):
        need(op=="get" and guard() is True,"PUBLIC_AUDIT_READ_ONLY")
        reply=transport.call(obj,op,args)
        need(guard() is True and type(reply) is dict and "state" not in reply
             and type(reply.get("notFound")) is list and not reply["notFound"]
             and not any(reply.get(k) for k in ("notCreated","notUpdated","notDestroyed")),
             "PUBLIC_AUDIT_NATIVE_STATELESS_RESPONSE")
        return reply
    reply=call("NetworkListener","get",{"properties":proxy.PROPS})
    rows=reply.get("list")
    need(type(rows) is list and len(rows)==3 and
         all(type(row) is dict and set(row)==set(proxy.PROPS) for row in rows),
         "PUBLIC_AUDIT_PRIVATE_LISTENERS")
    by_id={proxy.ident(row["id"]):row for row in rows}
    specs=proxy.private_specs()
    names={row["name"]:row for row in rows}
    need(len(by_id)==len(names)==3 and set(names)==set(specs),
         "PUBLIC_AUDIT_PRIVATE_LISTENER_IDENTITY")
    for name,wanted in specs.items():
        row=names[name]
        need(all(proxy.same(row[k],v) for k,v in wanted.items()) and
             row["overrideProxyTrustedNetworks"] in (None,{}) and
             type(row["overrideProxyTrustedNetworks"]) in (dict,type(None)),
             "PUBLIC_AUDIT_PRIVATE_LISTENER_DRIFT")
    def single(obj,args,fields):
        data=call(obj,"get",args).get("list")
        need(type(data) is list and len(data)==1 and type(data[0]) is dict
             and set(data[0])==set(fields),"PUBLIC_AUDIT_SINGLETON_FIELDS")
        return data[0]
    cert=single("Certificate",{"properties":["id","certificate"]},["id","certificate"])
    cid=tls.ident(cert["id"])
    value=cert["certificate"]
    need(type(value) is dict and set(value)=={"@type","value"} and
         value["@type"]=="Text" and tls.leaf(value["value"])==tls.OLD_LEAF,
         "PUBLIC_AUDIT_OLD_CERTIFICATE")
    props=["id","defaultHostname","defaultCertificateId","includeSecrets"]
    settings=single("SystemSettings",{"ids":["singleton"],"properties":props},props)
    need(settings["id"]=="singleton" and settings["defaultHostname"]==tls.HOST
         and settings["defaultCertificateId"]==cid and settings["includeSecrets"] is False,
         "PUBLIC_AUDIT_DEFAULT_CERTIFICATE")
    filters=milter.all_filters(call);stage=milter.effective_stage(call)
    need(len(filters)==1 and milter.exact_filter(filters[0])==expected_milter and
         set(stage)=={"id","maxMessageSize"} and
         milter.target_size_matches(stage["maxMessageSize"]),"PUBLIC_AUDIT_MILTER")
    return {"schema":"KMJ_NATIVE_STATELESS_REGISTRY_READBACK_V1",
        "registry_cas_supported":False,"listener_state":None,"certificate_state":None,
        "listener_rows_sha256":sha(transport_module_canonical(by_id)),
        "certificate_id":cid,"milter_id":expected_milter,
        "milter_row_sha256":sha(transport_module_canonical(filters[0])),
        "stage_sha256":sha(transport_module_canonical(stage))}
def transport_module_canonical(doc):
    import json
    return (json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode()
def old_client_readback(p,accounts,alive):
    ctx=ssl.create_default_context(cafile=str(p.CA));ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    user="info@"+p.DOMAIN
    with imaplib.IMAP4_SSL("127.0.0.1",p.PORTS["imap"],ssl_context=ctx,timeout=12) as c:
        need(c.login(user,accounts["info"])[0]=="OK" and c.select("INBOX",readonly=True)[0]=="OK",
             "PUBLIC_AUDIT_OLD_IMAP")
    need(alive(),"PUBLIC_AUDIT_RESTART_DRIFT")
    session=p.jmap_http(ctx,user,accounts["info"],"/jmap/session")
    aid=session.get("primaryAccounts",{}).get(p.MAIL)
    need(type(aid) is str and p.ID_RE.fullmatch(aid) and set(session.get("accounts",{}))=={aid}
         and p.CORE in session.get("capabilities",{}) and p.MAIL in session.get("capabilities",{}),
         "PUBLIC_AUDIT_OLD_JMAP")
    need(alive(),"PUBLIC_AUDIT_RESTART_DRIFT")
def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "PUBLIC_AUDIT_ROOT_HOST")
    need(len(sys.argv)==3 and sys.argv[1] in ("--prepare","--audit"),"PUBLIC_AUDIT_OPERATION")
    mode=sys.argv[1];prior=Path(sys.argv[2]);own=Path(__file__).absolute();attempt=own.parent
    stage,files=package(attempt);driver=stage.read(own,(0o600,),262144)
    get=lambda n:module(n,attempt/n,files[n])
    prep=get("elite-mail-public-signed-preparation.py");persist=get("elite-mail-public-persistent-fence.py")
    i=get("elite-private-milter-install.py");r=get("elite-private-milter-requalification.py")
    pre=get("elite-mail-public-native-prebind.py");t=get("elite-mail-public-recovery-transport.py")
    proxy=get("elite-mail-public-proxy-registry-transaction.py");tls=get("elite-mail-public-tls-registry-transaction.py")
    milter=get("elite-private-milter-registry-transaction.py");pf=get("elite-mail-public-frontdoor-host-preflight.py")
    auth,key=stage.authority(attempt)
    mods,_=i.package(i.SOURCES);a=mods[i.CONTRACT][0];g=mods[i.GUARD][0]
    d,p,boot,pins,until=a.original_authority()
    oldgrant=i.read(i.ADMISSION/"grant.json",0o400,8192)
    until=min(until,a.strict(oldgrant)["not_after"])
    need(sha(key)==pins["owner_public_key_sha256"],"PUBLIC_AUDIT_OWNER_KEY")
    prepared=previous(stage,prep,persist,prior,key,d.ARCHIVE_MAX,int(time.time()))
    cert,cert_bytes,key_bytes=stage.source()
    need(cert==prepared["certificate"] and pre.certificate_pins(cert_bytes,key_bytes)==
         {k:v for k,v in cert.items() if k!="generation"},"PUBLIC_AUDIT_CERT_DRIFT")
    paths=tuple(i.ETC/"tls"/name for name in ("server.pem","server.key","ca.pem"))
    old={name:sha(pre.trusted(path,0o600,16384)) for name,path in zip(("cert","key","ca"),paths)}
    b,_=i.load(i.SOURCES/i.BRIDGE,"e2fee936f31a57e88f25f4a68df7b6095f08d8db")
    incumbent,stage_hash=r.quiescent_incumbent(b,p)
    def protected():
        states={n:b.unit(n) for n in b.PROTECTED if n!=p.STEADY_UNIT}
        sh=r.quiescent_stage(b,states[r.STAGING_UNIT])
        pid,identity=b.resolve_milter(states[b.MILTER_UNIT])
        conf=sha(b.run(["/usr/sbin/postconf","-h","smtpd_milters"]))
        return (states,conf,pid,identity),sh
    def public_instance():
        rows=pf.listeners(pf.run([pf.TOOLS["ss"],"-H","-ltnp"]))
        proof=pf.verified_postfix_owner(rows)
        need(proof is not None and not any(port in (465,587,993,3528,3529,3530,3994)
                                          for _,port,_ in rows),"PUBLIC_AUDIT_INCUMBENT")
        return pf.process_instance(proof[0])
    inc=public_instance()
    expected=grant(driver,auth,key,prepared,old,inc,min(until,prepared["policy_expires_at"]),int(time.time()))
    req=attempt/"audit-request.json";sigpath=attempt/"audit-request.sig"
    if mode=="--prepare":
        stage.write_new(req,stage.canonical(expected))
        print("PUBLIC_REGISTRY_AUDIT=PREPARED_NOT_AUTHORIZED",flush=True);return
    need(Path("/proc/self/cgroup").read_text()=="0::"+CGROUP+"\n","PUBLIC_AUDIT_SYSTEMD_SCOPE")
    raw=stage.read(req,(0o400,),32768);sig=stage.read(sigpath,(0o400,),64)
    signed=validate(stage,raw,expected,int(time.time()))
    prep.verify_signature(stage,key,req,sigpath,raw,sig)
    # Pin original runtime authority and config before acquiring the same
    # exclusive private maintenance lock used by the historic installer.
    config=p.read(p.ETC/"config.json",8192,0o600)
    account_raw=p.read(p.ETC/"accounts.json",16384,0o600)
    accounts=p.strict(account_raw);p.account_props("placeholder",accounts["accounts"])
    need(set(accounts)=={"domain","accounts"} and accounts["domain"]==p.DOMAIN,"PUBLIC_AUDIT_ACCOUNTS")
    artifacts={name:i.read(i.ADMISSION/name,0o400,bound) for name,bound in
        (("grant.json",8192),("grant.sig",64),("registry-receipt.json",8192),("activation.json",16384))}
    oldpid=auth["candidate_pid"]
    def guard():
        need(time.time()<signed["expires_at"] and protected()==(incumbent,stage_hash)
             and public_instance()==inc and package(attempt)[1]==files and
             stage.read(own,(0o600,),262144)==driver and
             p.read(p.ETC/"config.json",8192,0o600)==config and
             p.read(p.ETC/"accounts.json",16384,0o600)==account_raw and
             all(i.read(i.ADMISSION/name,0o400,len(value))==value for name,value in artifacts.items()),
             "PUBLIC_AUDIT_LEASE_DRIFT")
        prep.verify_signature(stage,key,req,sigpath,raw,sig)
        return True
    lock=os.open(i.ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(guard() and r.verify_running(i,g,p,boot,oldpid)==oldpid and
             r.process_instance(oldpid)==auth["candidate_instance_sha256"] and
             pf.candidate_identity(oldpid),"PUBLIC_AUDIT_PRESTOP_IDENTITY")
        # Verify actual old certificate/key and CA material without exporting it.
        t.load_old_tls_material(pre,tls,guard,cert_sha256=old["cert"],
            key_sha256=old["key"],ca_sha256=old["ca"])
        stage.write_new(attempt/"audit-intent.json",stage.canonical({
            "schema":"KMJ_PUBLIC_REGISTRY_AUDIT_INTENT_V1","grant_sha256":sha(raw),
            "candidate_pid":oldpid,"public_cutover":False}))
        observed=None;recovery_instance=None;newpid=None
        try:
            p.checked([p.SC,"stop",p.STEADY_UNIT],"PUBLIC_AUDIT_STOP_PRIVATE",timeout=45)
            need(guard(),"PUBLIC_AUDIT_STOP_LEASE")
            recovery=i.Recovery(p,boot)
            with recovery:
                pid=p.unit_identity(boot,True)
                tr=t.Transport(p,boot,pid,recovery.password,guard,proxy,tls,milter,"unresolved",write=False)
                recovery_instance=t.instance(pid)
                expected_milter=a.strict(artifacts["registry-receipt.json"])["milter_id"]
                observed=readonly_baseline(tr,guard,proxy,tls,milter,expected_milter)
                need(readonly_baseline(tr,guard,proxy,tls,milter,expected_milter)==observed,
                     "PUBLIC_AUDIT_BASELINE_DRIFT")
                # A stateless GET is readback evidence only, not a CAS witness.
                need(observed["registry_cas_supported"] is False and guard(),
                     "PUBLIC_AUDIT_STATELESS_BOUNDARY")
                stage.write_new(attempt/"registry-readback.json",t.canonical(observed))
        finally:
            # Only original steady service can be started, and only after
            # recovery cleanup is proven. The historical startup guard
            # independently verifies the original signatures and profile.
            need(p.unit_identity(boot)["ActiveState"]=="inactive" and
                 not os.path.lexists(p.ETC/"recovery-admin"),"PUBLIC_AUDIT_RECOVERY_CLEANUP_REQUIRED")
            state=boot.show(p.STEADY_UNIT)
            if state["ActiveState"]=="inactive":
                p.checked([p.SC,"start",p.STEADY_UNIT],"PUBLIC_AUDIT_RESTORE_PRIVATE",timeout=210)
            newpid=r.verify_running(i,g,p,boot)
            need(protected()==(incumbent,stage_hash) and public_instance()==inc,
                 "PUBLIC_AUDIT_INCUMBENT_RESTART_DRIFT")
            def alive():
                return r.verify_running(i,g,p,boot,newpid)==newpid and pf.candidate_identity(newpid)
            old_client_readback(p,accounts["accounts"],alive)
            print("ORIGINAL_PRIVATE_CLIENT_RESTART=VERIFIED",flush=True)
        need(observed is not None and newpid!=oldpid and guard(),"PUBLIC_AUDIT_COMPLETION")
        receipt={"schema":"KMJ_PUBLIC_PRIVATE_REGISTRY_BASELINE_V2","source_sha":SOURCE,
            "grant_sha256":sha(raw),"preparation_receipt_sha256":prepared["receipt_sha256"],
            "baseline_sha256":sha(t.canonical(observed)),"recovery_instance_sha256":recovery_instance,
            "old_candidate_pid":oldpid,"restored_candidate_pid":newpid,
            "restored_instance_sha256":r.process_instance(newpid),"old_private_tls_material_verified":True,
            "old_private_imap_jmap_verified":True,"registry_changed":False,
            "registry_cas_supported":False,
            "public_cutover":False,"production_ready":False,"verified_at":int(time.time())}
        stage.write_new(attempt/"audit-completion.json",stage.canonical(receipt))
        print(stage.canonical(receipt).decode().strip(),flush=True)
        print("PUBLIC_REGISTRY_BASELINE=PASS",flush=True)
        # Actual resolver test is independent. Do not claim DNSBL/DANE/MTA-STS
        # or external delivery from these TCP DNSSEC/NSS observations.
        name="elite-mail-public-resolver-qualification.py";target=BASE/name
        need(guard(),"PUBLIC_AUDIT_RESOLVER_LEASE")
        prep.install_exact(stage,target,files[name],0o444)
        resolver=module(name,target,files[name])
        result=resolver.rehearse(guard,expected_helper_sha256=sha(files[name]))
        stage.write_new(attempt/"resolver-qualification.json",stage.canonical(result))
        print(stage.canonical(result).decode().strip(),flush=True)
        print("PUBLIC_TCP_RESOLVER_QUALIFICATION=PASS",flush=True)
    finally:os.close(lock)
if __name__=="__main__":
    try:main()
    except Exception as e:
        reason=str(e)
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason=type(e).__name__.upper()
        print("PUBLIC_REGISTRY_AUDIT_BLOCKED="+reason,flush=True)
        print("NO_AUTOMATIC_RETRY_PRESERVE_EVIDENCE",flush=True)
        sys.exit(2)
