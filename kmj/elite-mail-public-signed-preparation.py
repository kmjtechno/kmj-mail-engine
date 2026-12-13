#!/usr/bin/python3
"""Signed pre-cutover preparation: real backup/restore, exact fence policy staging.

Never changes nftables, registry, DNS, active units or public listeners. A
separate signed maintenance transaction must stop the private candidate,
activate the exact persistent fences, transition the registry and restart.
No existing file or account is replaced and ambiguous failures are retained.
"""
import fcntl
import hashlib
import os
from pathlib import Path
import pwd
import grp
import re
import socket
import sys
import time
import types

PINS={
 "elite-mail-public-credential-stage.py":"f7a98882528c2dd12e112464194ca719b2862fd9",
 "elite-private-milter-requalification.py":"53f9772571e8f269c2ae5731227a09fd299e9081",
 "elite-private-milter-install.py":"3d3ab5029d5e07fe11bb94cdca542595bf72acb1",
 "elite-legacy-host-import.py":"6bdc5adf99ba6d7988f9c8dd0748acf0c5e69d57",
 "elite-mail-public-native-prebind.py":"2bfd24324cc4215cfac6eb42219eed4eb1146c3d",
 "elite-mail-public-proxy-fence.py":"b1b9f9538b0dea802ccfceef15de4b550da92ede",
 "elite-mail-public-egress-fence.py":"3dd76a02e1f0cac8581a5cd6fec1e30ff78f7493",
 "elite-mail-public-persistent-fence.py":"d76cfe5ac29eb6d12be2144b34c3777f12e25547",
}
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
SCOPE="OWNER_PREPARE_PUBLIC_MAIL_BACKUP_AND_FENCE_POLICY_ONLY"
WINDOW=1800
DIR=Path("/etc/kmj-mail-engine/public-proxy")
BASE=Path("/usr/local/libexec/kmj-mail-engine")
UNIT=Path("/etc/systemd/system/kmj-mail-public-proxy-fence.service")
ACCOUNT="kmjmailproxy"
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def package(attempt):
    for p in (*reversed(attempt.parents),attempt):
        s=p.lstat()
        import stat
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0 and not s.st_mode&0o022,
             "PUBLIC_PREP_PARENT")
    need(attempt.parent==Path("/root") and
         re.fullmatch(r"kmj-mail-public-prepare\.[A-Za-z0-9]{6,32}",attempt.name) and
         attempt.stat().st_mode&0o777==0o700,"PUBLIC_PREP_ATTEMPT")
    # Bootstrap only the already reviewed credential-stage library after
    # checking its exact immutable blob in this root-only directory.
    import stat
    p=attempt/"elite-mail-public-credential-stage.py"
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1
             and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=262144,"PUBLIC_PREP_SOURCE")
        raw=f.read(262145)
    need(len(raw)==st.st_size and blob(raw)==PINS[p.name],"PUBLIC_PREP_SOURCE_PIN")
    stage=types.ModuleType("credential_stage");stage.__file__=str(p)
    exec(compile(raw,str(p),"exec"),stage.__dict__)
    files={name:stage.read(attempt/name,(0o600,),262144) for name in PINS}
    need(files[p.name]==raw and all(blob(v)==PINS[k] for k,v in files.items()),
         "PUBLIC_PREP_PACKAGE_PIN")
    return stage,files
def load(name,path,files):
    raw=files[name];need(blob(raw)==PINS[name],"PUBLIC_PREP_MODULE_PIN")
    m=types.ModuleType(name);m.__file__=str(path/name)
    exec(compile(raw,m.__file__,"exec"),m.__dict__)
    return m
def request(own,auth,key,cert,prior,until,now):
    need(type(until) is int and until>now,"PUBLIC_PREP_AUTHORITY_EXPIRED")
    return {"schema":"KMJ_PUBLIC_PREPARATION_V1","scope":SCOPE,
        "host":"KMJ-elite","driver_sha256":sha(own),"module_git_blobs":PINS,
        "authority":auth,"owner_public_key_sha256":sha(key),"certificate":cert,
        "prior_stage_receipt_sha256":prior,"issued_at":now,
        "expires_at":min(now+WINDOW,until),"public_cutover":False}
def validate(stage,raw,expected,now):
    d=stage.strict(raw)
    need(type(d) is dict and set(d)==set(expected) and
         all(type(d[k]) is type(v) and d[k]==v for k,v in expected.items()
             if k not in ("issued_at","expires_at")),"PUBLIC_PREP_GRANT_DRIFT")
    issued,expires=d["issued_at"],d["expires_at"]
    need(type(issued) is type(expires) is int and 0<issued<=now<expires<=min(issued+WINDOW,expected["expires_at"]),
         "PUBLIC_PREP_GRANT_WINDOW")
    return d
def verify_signature(stage,key,request_path,sig_path,raw,sig):
    need(len(sig)==64 and stage.read(stage.OWNER,(0o400,0o444,0o600,0o644),4096)==key,
         "PUBLIC_PREP_SIGNATURE_SCOPE")
    stage.run(["/usr/bin/openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",str(stage.OWNER),
               "-in",str(request_path),"-sigfile",str(sig_path)],"PUBLIC_PREP_SIGNATURE")
    need(stage.read(request_path,(0o400,),32768)==raw and stage.read(sig_path,(0o400,),64)==sig
         and stage.read(stage.OWNER,(0o400,0o444,0o600,0o644),4096)==key,"PUBLIC_PREP_SIGNATURE_DRIFT")
def prior_stage(stage,path,key,cert):
    need(path.parent==Path("/root") and re.fullmatch(r"kmj-mail-public-stage\.[A-Za-z0-9]{6,32}",path.name),
         "PUBLIC_PREP_PRIOR_STAGE_PATH")
    stage.directory(path,True)
    raw=stage.read(path/"stage-request.json",(0o400,),32768)
    sig=stage.read(path/"stage-request.sig",(0o400,),64)
    verify_signature(stage,key,path/"stage-request.json",path/"stage-request.sig",raw,sig)
    g=stage.strict(raw)
    need(g.get("schema")=="KMJ_PUBLIC_TLS_CREDENTIAL_STAGE_V1" and
         g.get("scope")==stage.SCOPE and g.get("host")=="KMJ-elite" and
         g.get("owner_public_key_sha256")==sha(key) and g.get("certificate")==cert and
         g.get("public_cutover") is False,"PUBLIC_PREP_PRIOR_STAGE_GRANT")
    receipt=stage.read(path/"stage-completion.json",(0o400,),65536)
    d=stage.strict(receipt)
    need(d=={"schema":"KMJ_INITIAL_PUBLIC_TLS_CREDENTIAL_STAGE_COMPLETE_V1",
         "grant_sha256":sha(raw),"leaf_sha256":cert["leaf_sha256"],
         "certificate_generation":cert["generation"],"credential_rehearsal":{
             "scope":"ACTUAL_TRANSIENT_SYSTEMD_CREDENTIAL_ACCESS_ONLY",
             "service_uid_read_only_credentials_verified":True,"candidate_unit_credentials_verified":False,
             "native_restart_verified":False,"public_cutover":False,"production_ready":False},
         "native_registry_changed":False,"renewal_verified":False,"public_cutover":False,
         "production_ready":False},"PUBLIC_PREP_PRIOR_STAGE_RECEIPT")
    return sha(receipt)
def lookup_account():
    try:u=pwd.getpwnam(ACCOUNT)
    except KeyError:u=None
    try:g=grp.getgrnam(ACCOUNT)
    except KeyError:g=None
    need((u is None)==(g is None),"PUBLIC_PREP_PROXY_ACCOUNT_COLLISION")
    return u is not None
def install_exact(stage,path,raw,mode):
    if os.path.lexists(path):
        need(stage.read(path,(mode,),262144)==raw,"PUBLIC_PREP_ARTIFACT_COLLISION")
    else:stage.write_new(path,raw,mode)
def policy(persist,proxy,egress,key,helper,backup,until,now):
    uid=proxy.identity();native=egress.identity()
    proxy.verify_dedicated_idle(uid)
    blocks=egress.read_blocks()
    doc={"schema":"KMJ_PUBLIC_PERSISTENT_FENCE_POLICY_V1",
        "scope":"OWNER_SIGNED_EXACT_MAIL_FENCES_ONLY","host":"KMJ-elite","source_sha":SOURCE,
        "issued_at":now,"expires_at":min(now+persist.WINDOW,until),
        "proxy_uid":uid,"native_uid":native,"module_git_blobs":persist.PINS,
        "restore_missing_tables_authorized":True,"public_cutover":False,
        "hashes":{"owner_public_key_sha256":sha(key),"helper_sha256":sha(helper),
                  "unit_sha256":sha(persist.unit()),"proxy_rules_sha256":sha(proxy.rules(uid)),
                  "egress_rules_sha256":sha(egress.rules(native,blocks)),
                  "egress_blocks_sha256":sha(egress.canonical(list(blocks))),
                  "backup_restore_witness_sha256":sha(backup)}}
    raw=persist.canonical(doc);persist.policy(raw,now,sha(key));persist.backup_witness(backup,doc)
    return doc
def backup_witness(stage,digest,restore,now):
    r=stage.strict(restore)
    need(type(digest) is str and re.fullmatch("[a-f0-9]{64}",digest) and
         r=={"archive_sha256":digest,"restored_tables":29,"public_cutover":False},
         "PUBLIC_PREP_RESTORE_RECEIPT")
    return {"schema":"KMJ_PUBLIC_NATIVE_BACKUP_WITNESS_V1",
            "scope":"ACTUAL_ISOLATED_NATIVE_BACKUP_RESTORE_ONLY","source_sha":SOURCE,
            "native_backup_sha256":digest,"isolated_restore_sha256":sha(restore),
            "verified_at":now,"restore_verified":True,"production_database_unchanged":True,
            "public_cutover":False}
def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "PUBLIC_PREP_ROOT_HOST")
    need(len(sys.argv)==3 and sys.argv[1] in ("--prepare","--stage","--seal-fence-policy"),
         "PUBLIC_PREP_OPERATION")
    mode=sys.argv[1];prior=Path(sys.argv[2]);own=Path(__file__).absolute();attempt=own.parent
    stage,files=package(attempt);driver=stage.read(own,(0o600,),262144)
    i=load("elite-private-milter-install.py",attempt,files)
    backup=load("elite-legacy-host-import.py",attempt,files)
    prebind=load("elite-mail-public-native-prebind.py",attempt,files)
    proxy=load("elite-mail-public-proxy-fence.py",attempt,files)
    egress=load("elite-mail-public-egress-fence.py",attempt,files)
    persist=load("elite-mail-public-persistent-fence.py",attempt,files)
    def current():
        auth,key=stage.authority(attempt)
        mods,_=i.package(i.SOURCES);a=mods[i.CONTRACT][0]
        d,p,boot,pins,until=a.original_authority()
        until=min(until,a.strict(i.read(i.ADMISSION/"grant.json",0o400,8192))["not_after"])
        need(sha(key)==pins["owner_public_key_sha256"],"PUBLIC_PREP_OWNER_KEY")
        cert,cert_bytes,key_bytes=stage.source()
        need(prebind.certificate_pins(cert_bytes,key_bytes)=={k:v for k,v in cert.items() if k!="generation"},
             "PUBLIC_PREP_STAGED_CERT_DRIFT")
        proof=prior_stage(stage,prior,key,cert)
        return auth,key,cert,proof,until,d,p
    auth,key,cert,proof,until,d,p=current()
    expected=request(driver,auth,key,cert,proof,until,int(time.time()))
    req=attempt/"prepare-request.json";sigpath=attempt/"prepare-request.sig"
    if mode=="--prepare":
        stage.write_new(req,stage.canonical(expected))
        print("PUBLIC_PREPARATION_REQUEST=PREPARED_NOT_AUTHORIZED",flush=True);return
    raw=stage.read(req,(0o400,),32768);sig=stage.read(sigpath,(0o400,),64)
    signed=validate(stage,raw,expected,int(time.time()))
    verify_signature(stage,key,req,sigpath,raw,sig)
    def guard():
        need(time.time()<signed["expires_at"] and package(attempt)[1]==files and
             stage.read(own,(0o600,),262144)==driver and current()[:5]==(auth,key,cert,proof,until),
             "PUBLIC_PREP_AUTHORITY_DRIFT")
        verify_signature(stage,key,req,sigpath,raw,sig)
        return True
    # Separate preparation lock; original private authority also takes its
    # own lock. The actual registry/activation transaction is not here.
    lock=os.open(DIR,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        stage.directory(DIR,True);stage.directory(BASE);guard()
        policy_path=attempt/"persistent-fence-policy.json"
        witness=attempt/"native-backup-restore-witness.json"
        if mode=="--stage":
            for path in (attempt/"pre-import.pgdump",attempt/"target-restore.json",
                         witness,policy_path,DIR/witness.name,DIR/policy_path.name,
                         DIR/"persistent-fence-policy.sig",UNIT):
                stage.absent(path)
            need(not proxy.table_present() and not egress.table_present(),"PUBLIC_PREP_FENCE_ALREADY_EXISTS")
            stage.write_new(attempt/"prepare-intent.json",stage.canonical({
                "schema":"KMJ_PUBLIC_PREPARE_INTENT_V1","grant_sha256":sha(raw),"public_cutover":False}))
            digest=backup.target_backup(attempt,d,p)
            restored=stage.read(attempt/"target-restore.json",(0o400,),65536)
            need(backup.file_digest(attempt/"pre-import.pgdump",d.ARCHIVE_MAX)==digest and guard(),
                 "PUBLIC_PREP_BACKUP_DRIFT")
            wr=stage.canonical(backup_witness(stage,digest,restored,int(time.time())))
            stage.write_new(witness,wr)
            print("PUBLIC_NATIVE_BACKUP_RESTORE=PASS",flush=True)
            if not lookup_account():
                stage.run(["/usr/sbin/useradd","--system","--user-group","--no-create-home",
                           "--home-dir","/nonexistent","--shell","/usr/sbin/nologin",ACCOUNT],
                          "PUBLIC_PREP_PROXY_ACCOUNT_CREATE")
            uid=proxy.identity();proxy.verify_dedicated_idle(uid);guard()
            for name in ("elite-mail-public-proxy-fence.py","elite-mail-public-egress-fence.py",
                         "elite-mail-public-persistent-fence.py"):
                install_exact(stage,BASE/name,files[name],0o444)
            # The historical admission contract must already exist with the
            # exact reviewed pin; never install over or edit it.
            old=stage.read(BASE/"elite-private-milter-admission-contract.py",(0o444,),262144)
            need(blob(old)==persist.PINS["elite-private-milter-admission-contract.py"],
                 "PUBLIC_PREP_ADMISSION_PIN")
            doc=policy(persist,proxy,egress,key,files["elite-mail-public-persistent-fence.py"],
                       wr,until,int(time.time()))
            stage.write_new(policy_path,persist.canonical(doc))
            print("PUBLIC_PERSISTENT_FENCE_POLICY=PREPARED_NOT_AUTHORIZED",flush=True);return
        wr=stage.read(witness,(0o400,),65536)
        restored=stage.read(attempt/"target-restore.json",(0o400,),65536)
        digest=backup.file_digest(attempt/"pre-import.pgdump",d.ARCHIVE_MAX)
        wd=stage.strict(wr)
        need(wd==backup_witness(stage,digest,restored,wd["verified_at"]),"PUBLIC_PREP_BACKUP_WITNESS_DRIFT")
        pr=stage.read(policy_path,(0o400,),8192)
        ps=stage.read(attempt/"persistent-fence-policy.sig",(0o400,),64)
        verify_signature(stage,key,policy_path,attempt/"persistent-fence-policy.sig",pr,ps)
        doc=persist.policy(pr,int(time.time()),sha(key));persist.backup_witness(wr,doc)
        need(doc==policy(persist,proxy,egress,key,files["elite-mail-public-persistent-fence.py"],
                        wr,until,doc["issued_at"]) and guard(),"PUBLIC_PREP_POLICY_DRIFT")
        need(not proxy.table_present() and not egress.table_present(),"PUBLIC_PREP_FENCE_ALREADY_EXISTS")
        for name in ("elite-mail-public-proxy-fence.py","elite-mail-public-egress-fence.py",
                     "elite-mail-public-persistent-fence.py"):
            need(stage.read(BASE/name,(0o444,),262144)==files[name],"PUBLIC_PREP_HELPER_DRIFT")
        for path in (DIR/witness.name,DIR/policy_path.name,DIR/"persistent-fence-policy.sig",UNIT):
            stage.absent(path)
        stage.write_new(attempt/"seal-intent.json",stage.canonical({"schema":"KMJ_PUBLIC_FENCE_SEAL_INTENT_V1",
            "policy_sha256":sha(pr),"public_cutover":False}))
        stage.write_new(DIR/witness.name,wr)
        stage.write_new(DIR/policy_path.name,pr)
        stage.write_new(DIR/"persistent-fence-policy.sig",ps)
        stage.write_new(UNIT,persist.unit(),0o644)
        need(guard(),"PUBLIC_PREP_FINAL_AUTHORITY")
        receipt={"schema":"KMJ_PUBLIC_PREPARATION_COMPLETE_V1","grant_sha256":sha(raw),
                 "native_backup_sha256":digest,"backup_witness_sha256":sha(wr),
                 "fence_policy_sha256":sha(pr),"proxy_uid":doc["proxy_uid"],
                 "fence_unit_sha256":sha(persist.unit()),"fences_activated":False,
                 "native_registry_changed":False,"public_cutover":False,"production_ready":False}
        stage.write_new(attempt/"prepare-completion.json",stage.canonical(receipt))
        print(stage.canonical(receipt).decode().strip(),flush=True)
        print("PUBLIC_SIGNED_PREPARATION=PASS",flush=True)
    finally:os.close(lock)
if __name__=="__main__":
    try:main()
    except Exception as e:
        reason=str(e)
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason=type(e).__name__.upper()
        print("PUBLIC_SIGNED_PREPARATION_BLOCKED="+reason,flush=True)
        print("NO_AUTOMATIC_RETRY_PRESERVE_EVIDENCE",flush=True)
        sys.exit(2)
