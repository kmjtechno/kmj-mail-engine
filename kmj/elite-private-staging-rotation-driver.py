#!/usr/bin/python3
"""Owner-signed, independently reviewed staging-only TLS rotation + requalification.

Never use this source without protected exact-head review and a fresh one-use
owner signature. No production changes. On uncertain registry write or
publication, retain intent/old material and stop; never blind retry/rollback.
"""
import fcntl,hashlib,os,pwd,re,secrets,socket,stat,sys,tempfile,time
from pathlib import Path
import importlib.util
HERE=Path(__file__).resolve().parent
def load(name):
    p=HERE/(name+".py");s=importlib.util.spec_from_file_location(name.replace("-","_"),p)
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
obs=load("elite-private-staging-recovery-observation")
ev=load("elite-private-staging-renewal-evidence")
renew=ev.renew
rot=load("elite-private-staging-tls-rotation")
fence=load("elite-private-staging-writer-fence")
lease=load("elite-private-staging-writer-lease")
BASE=obs.BASE;ETC=obs.ETC
PR112_HEAD="4bbbebf81cd026919c0305ba748b52565707d311"
NEW_FILES=("elite-private-staging-rotation-driver.py","elite-private-staging-writer-fence.py",
           "elite-private-staging-writer-lease.py","elite-private-qualification.py","elite-private-bootstrap-resume.py")
OBS_DIR=Path("/root/kmj-stage-observe-49022cac2f2e16c366c3a581054ef8db")
OBS_SHA="fd6e810ea5bffd75efa8b8820c5b1b27f14d171bad4d3c069943c9d0f3e68561"
PROJECTION_SHA="76cb1ec2710d8cbe9c24b311fff9a8e7984e24989927507914247314312c675a"
BACKUP_SHA="61201db79765c21fcfe4541bc61a8f745e50f6f6aad3cf8966599770efeb92dc"
CA_SHA="14aceadbd98a8fdae28974de88284d8ea65c433be8e5a3ff454f0fc72798d51a"
LEAF_SHA="0e0f8ad3c27c1a09fb25b6fdb15d2311830b692a79c4fe5930021599678322ec"
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def strict(raw):return renew.strict(raw)
def canon(doc):return renew.canonical(doc)
def exact_attempt(p):
    need(p.parent==Path("/root") and re.fullmatch(r"kmj-stage-renew-[a-f0-9]{32}",p.name),"ROTATION_ATTEMPT")
    s=p.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0 and stat.S_IMODE(s.st_mode)==0o700,"ROTATION_ATTEMPT_DIR")
def historical_projection(key,evidence):
    obs.exact_attempt(OBS_DIR)
    raw=obs.trusted(OBS_DIR/"observation-request.json",16384,0o400)
    sig=obs.trusted(OBS_DIR/"observation-request.sig",64,0o400)
    need(sha(raw)==OBS_SHA,"ROTATION_OBSERVATION_REQUEST_DRIFT")
    renew.verify_signature_bytes(key,raw,sig)
    doc=strict(raw)
    expected=obs.request(attempt=OBS_DIR.name,pr=112,head=PR112_HEAD,
        review_sha=doc["review_sha256"],source_pins=doc["source_pins"],evidence_sha=doc["local_evidence_sha256"],
        issued=doc["issued_at"],expires=doc["expires_at"])
    need(raw==canon(expected),"ROTATION_OBSERVATION_SCOPE")
    used=strict(obs.trusted(OBS_DIR/"observation-used.json",4096,0o400))
    need(used.get("request_sha256")==OBS_SHA and doc["issued_at"]<=used["used_at"]<doc["expires_at"],"ROTATION_OBSERVATION_USED")
    raw_result=obs.trusted(OBS_DIR/"projection.json",16384,0o400);result=strict(raw_result)
    p=result["projection"]
    need(result.get("schema")=="KMJ_STAGING_CERTIFICATE_REGISTRY_PROJECTION_V1" and
         result.get("request_sha256")==OBS_SHA and result.get("recovery_stopped") is True and
         result.get("registry_write_performed") is False and result.get("public_cutover") is False and
         result.get("certificate_registry_projection_sha256")==sha(canon(p))==PROJECTION_SHA and
         p=={"system_id":"singleton","certificate_id":"jr7qngcsaaqa","hostname":rot.HOST,
             "leaf_der_sha256":evidence["historical_tls"]["leaf_der_sha256"],"secret_export_enabled":False},
         "ROTATION_HISTORICAL_PROJECTION")
    return p,sha(raw_result)
def reviewed(pr,head):
    verifier,prior,old_pins,modules=obs.reviewed(112,PR112_HEAD)
    need(type(pr) is int and pr>112 and re.fullmatch("[a-f0-9]{40}",head),"ROTATION_REVIEW_ID")
    current=verifier.verify_merged_approval(pr,head)
    need(current["check_providers"].get("staging-writer-kernel")=="github-actions","ROTATION_KERNEL_CHECK_REQUIRED")
    pins=dict(old_pins)
    for n in NEW_FILES:
        raw=obs.trusted(HERE/n,262144,0o600)
        remote=verifier.fetch("https://raw.githubusercontent.com/"+obs.REPO+"/"+head+"/kmj/"+n,262144)
        need(raw==remote,"ROTATION_REVIEWED_SOURCE_DRIFT");pins[n]=sha(raw)
    return verifier,current,pins,modules
def verify_quiescent_units(boot,qualification,act):
    recovery=boot.show(boot.UNIT)
    boot.identity(recovery)
    need(recovery["ActiveState"]=="inactive" and recovery["MainPID"]=="0",
         "ROTATION_RECOVERY_NOT_INACTIVE")
    qstate=qualification.identity(boot)
    need(qstate["ActiveState"]=="inactive" and qstate["MainPID"]=="0",
         "ROTATION_QUAL_UNIT_NOT_INACTIVE")
    steady=act.show(boot.STEADY)
    act.require_service_identity(steady)
    need(steady["ActiveState"] in ("inactive","failed") and steady["MainPID"]=="0",
         "ROTATION_STEADY_NOT_QUIESCENT")
    boot.ports_free(boot.PORTS)
    need(not os.path.lexists(boot.CREDENTIAL),"ROTATION_EXISTING_RECOVERY_CREDENTIAL")
    return True

def capture(pr,head,bundle,archive):
    verifier,review,source_pins,modules=reviewed(pr,head)
    evidence=ev.collect(bundle,archive,BACKUP_SHA,CA_SHA,LEAF_SHA)
    key=obs.trusted(ETC/"owner-ed25519.pub",4096)
    need(sha(key)==obs.KEY_SHA==evidence["owner_public_key_sha256"],"ROTATION_OWNER_KEY")
    projection,projection_file_sha=historical_projection(key,evidence)
    boot=obs.load(BASE/"elite-private-bootstrap-supervisor.py",modules["elite-private-bootstrap-supervisor.py"])
    q=obs.load(BASE/"elite-private-qualification.py",modules["elite-private-qualification.py"])
    act=obs.load(BASE/"elite-private-activate.py",modules["elite-private-activate.py"])
    raw_cfg=boot.root_read(boot.CONFIG,8192,0o600);cfg=strict(raw_cfg)
    need(sha(raw_cfg)==evidence["config_sha256"],"ROTATION_CONFIG")
    p=strict(obs.trusted(q.POLICY,16384,0o600))
    pre=ev.pre
    history=load("elite-private-bootstrap-resume")
    historical,bootstrap_raw=history.historical_bootstrap_policy(p,q,boot,pre,raw_cfg)
    contract=boot.load("elite-private-bootstrap-contract.py",modules["elite-private-bootstrap-contract.py"])
    verifier.read_persisted(boot,raw_cfg,contract)
    # Recheck existing synthetic accounts and original CA before rotation.
    _,accounts,bootstrap=q.verify_bootstrap(historical,boot,pre,raw_cfg)
    port=cfg["port"];uid=pwd.getpwnam("kmjmailstg").pw_uid
    need(port==5432,"ROTATION_QUALIFICATION_DB_PORT_REVIEW_REQUIRED")
    lease.db_sessions(port,idle=True)
    need(lease.uid_processes(uid)==set(),"ROTATION_STAGING_UID_BUSY")
    # Prove the corrected live authentication behavior before any registry
    # write, not only after rotation. Use the new exact reviewed helper.
    qualification=load("elite-private-qualification")
    qualification.pg_isolation(boot,cfg)
    verify_quiescent_units(boot,qualification,act)
    def filehash(path,mode=0o600):return sha(obs.trusted(path,262144,mode))
    origin=history.QUALIFICATION_ORIGIN
    origin_sha=filehash(origin) if os.path.lexists(origin) else sha(canon({"verified_original_qualification_policy":historical}))
    # Owner's actual 29/29 isolated restore terminal receipt. It is explicitly
    # an owner-reported restore witness; the archive bytes are rehashed locally.
    backup_witness={"scope":"OWNER_REPORTED_ACTUAL_ISOLATED_STAGING_RESTORE",
        "archive_sha256":BACKUP_SHA,"source_tables":29,"restored_tables":29,"mailbox_content_parity_claimed":False}
    context={"scope":"STAGING_ONE_CERTIFICATE_ROTATE_REQUALIFY_ONLY","review":review,"source_pins":source_pins,
             "observation_request_sha256":OBS_SHA,"observation_file_sha256":projection_file_sha,
             "projection_sha256":PROJECTION_SHA,"api_fence_sha256":fence.digest(),
             "db_fence_sha256":sha(fence.db_plan(uid,port)),"staging_uid":uid,"staging_pg_port":port,
             "local_evidence_sha256":sha(canon(evidence)),"backup_witness":backup_witness,"public_cutover":False}
    pins={k:evidence[k] for k in ("historical_manifest_sha256","historical_signature_sha256",
        "owner_public_key_sha256","binary_sha256","config_sha256","activation_receipt_sha256")}
    pins.update(ca_sha256=evidence["historical_tls"]["ca_sha256"],
      historical_leaf_sha256=evidence["historical_tls"]["leaf_sha256"],
      historical_key_sha256=evidence["historical_tls"]["key_sha256"],
      replacement_ca_sha256=evidence["replacement_tls"]["ca_sha256"],
      replacement_leaf_sha256=evidence["replacement_tls"]["leaf_sha256"],
      replacement_key_sha256=evidence["replacement_tls"]["key_sha256"],
      steady_policy_sha256=filehash(q.STEADY_POLICY),qualification_policy_sha256=filehash(q.POLICY),
      recovery_policy_sha256=filehash(boot.POLICY),bootstrap_evidence_sha256=sha(bootstrap_raw),
      qualification_origin_sha256=origin_sha,staging_unit_sha256=sha(modules["elite-private-staging.service.example"]),
      qualification_unit_sha256=sha(modules["elite-private-qualification.service.example"]),
      preflight_sha256=sha(modules["elite-private-runtime-preflight.py"]),
      network_sha256=sha(modules["elite-private-network-confinement.py"]),
      review_evidence_sha256=sha(canon(context)),renewal_driver_sha256=source_pins[NEW_FILES[0]],
      staging_backup_witness_sha256=sha(canon(backup_witness)),certificate_registry_projection_sha256=PROJECTION_SHA)
    need(set(pins)==renew.PINS,"ROTATION_PIN_SET")
    return context,pins,evidence,key,projection,boot,q,act,cfg,accounts,modules
def journal_for(attempt):
    counter=0
    def journal(row):
        nonlocal counter
        need(type(row) is dict and counter<64,"ROTATION_JOURNAL_BOUND")
        counter+=1
        obs.write_new(attempt/f"event-{counter:03d}.json",canon(row),0o400)
        return True
    return journal
def publish(attempt,journal,items):
    # First archive every old byte and stage every new byte. Replace only
    # exact previous contents and retain all old files for manual recovery.
    prepared=[]
    try:
        for label,path,old,new,gid,mode in items:
            need(ev.read(path,16384,mode,gid)==old,"ROTATION_PUBLICATION_DRIFT")
            obs.write_new(attempt/(label+".old"),old,0o400)
            obs.write_new(attempt/(label+".new"),new,0o400)
            fd,tmp=tempfile.mkstemp(prefix=".kmj-stage-renew-",dir=path.parent)
            prepared.append((label,path,Path(tmp),old,new,gid,mode))
            with os.fdopen(fd,"wb") as f:
                f.write(new);f.flush();os.fchown(f.fileno(),0,gid);os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
        journal({"phase":"PUBLICATION_INTENT","files":[{"label":x[0],"old_sha256":sha(x[3]),"new_sha256":sha(x[4])} for x in prepared]})
        for label,path,tmp,old,new,gid,mode in prepared:
            need(ev.read(path,16384,mode,gid)==old,"ROTATION_PUBLICATION_DRIFT")
            os.replace(tmp,path);obs.syncdir(path.parent)
            need(ev.read(path,16384,mode,gid)==new,"ROTATION_PUBLICATION_READBACK")
            journal({"phase":"PUBLISHED","label":label,"sha256":sha(new)})
    finally:
        for _,_,tmp,*_ in prepared:
            if os.path.lexists(tmp):tmp.unlink()
def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite","ROTATION_ROOT")
    need(len(sys.argv)==7 and sys.argv[1] in ("--prepare","--rotate-and-qualify"),"ROTATION_ARGUMENTS")
    mode=sys.argv[1];pr=int(sys.argv[2]);head=sys.argv[3];attempt=Path(sys.argv[4])
    bundle=Path(sys.argv[5]);archive=Path(sys.argv[6])
    context,pins,evidence,key,projection,boot,q,act,cfg,accounts,modules=capture(pr,head,bundle,archive)
    if mode=="--prepare":
        need(attempt.parent==Path("/root") and re.fullmatch(r"kmj-stage-renew-[a-f0-9]{32}",attempt.name),"ROTATION_ATTEMPT")
        os.mkdir(attempt,0o700);exact_attempt(attempt);obs.syncdir(attempt.parent)
        now=int(time.time());doc=renew.request(pins,attempt=attempt.name,issued=now,expires=now+3600)
        obs.write_new(attempt/"rotation-context.json",canon(context),0o400)
        obs.write_new(attempt/"renewal-request.json",canon(doc),0o400)
        print("KMJ_STAGING_RENEWAL_REQUEST=READY_UNSIGNED");print("REQUEST_SHA256="+sha(canon(doc)));return
    exact_attempt(attempt)
    need(obs.trusted(attempt/"rotation-context.json",32768,0o400)==canon(context),"ROTATION_CONTEXT_DRIFT")
    raw=obs.trusted(attempt/"renewal-request.json",16384,0o400)
    sig=obs.trusted(attempt/"renewal-request.sig",64,0o400)
    manifest=ev.read(ev.CANDIDATE/"manifest.json",8192,0o400,0)
    msig=ev.read(ev.CANDIDATE/"manifest.sig",64,0o400,0)
    result=renew.verify(raw,sig,key,historical_raw=manifest,historical_sig=msig,
        trusted_key_sha=obs.KEY_SHA,observed_pins=pins,expected_attempt=attempt.name,now=int(time.time()))
    doc=strict(raw);need(doc["expires_at"]-int(time.time())>=900,"ROTATION_TOO_NEAR_EXPIRY")
    def authority():
        need(int(time.time())<doc["expires_at"] and
             obs.trusted(attempt/"renewal-request.json",16384,0o400)==raw and
             obs.trusted(attempt/"renewal-request.sig",64,0o400)==sig and
             obs.trusted(ETC/"owner-ed25519.pub",4096)==key and
             sha(boot.root_read(boot.CONFIG,8192,0o600))==pins["config_sha256"],"ROTATION_AUTHORITY_DRIFT")
        return True
    fd=os.open(ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        # Refuse a duplicate attempt and retain every intent on uncertain state.
        obs.write_new(attempt/"renewal-used.json",canon({"request_sha256":sha(raw),"used_at":int(time.time())}),0o400)
        journal=journal_for(attempt);before=ev.snapshot()
        def incumbent():
            for unit in ("kmj-mail-engine-production-candidate.service","kmj-mail-engine-production-candidate-recovery.service","postfix.service","opendkim.service","postgresql@16-kmjmailprd.service"):
                s=boot.show(unit)
                need(all(s[k]==before[unit][k] for k in ("ActiveState","SubState","MainPID")),"ROTATION_INCUMBENT_DRIFT")
            return True
        def guarded_authority():
            authority();incumbent()
            for unit in (boot.STEADY,q.UNIT):
                s=boot.show(unit);need(s["ActiveState"] in ("inactive","failed") and s["MainPID"]=="0","ROTATION_STAGING_WRITER_DRIFT")
            return True
        # Verify real host confinement with the previously approved probe.
        p=boot.run(["/usr/bin/python3","-I","-B",str(BASE/"elite-private-network-probe.py"),"--verify-host-only"],timeout=100)
        need(p.returncode==0 and b"KMJ_MAIL_NETWORK_ENFORCEMENT=LANDLOCK_SECCOMP_AND_HOST_IP_FILTER_PASS" in p.stdout.splitlines(),"ROTATION_CONFINEMENT")
        need(guarded_authority() is True and not os.path.lexists(boot.CREDENTIAL),"ROTATION_PRESTART")
        native=lease.Lease(boot,fence,cfg["port"],journal,guarded_authority,
                           context["api_fence_sha256"],context["db_fence_sha256"])
        password=secrets.token_urlsafe(48);started=False;credential=False;stopped=False
        new_ca,new_leaf,new_key=[ev.read(bundle/n,16384,0o600,0) for n in ("ca.pem","server.pem","server.key")]
        need([sha(x) for x in (new_ca,new_leaf,new_key)]==[pins["replacement_ca_sha256"],pins["replacement_leaf_sha256"],pins["replacement_key_sha256"]],"ROTATION_NEW_MATERIAL")
        for label,n,h in (("rollback-ca","ca.pem",pins["ca_sha256"]),("rollback-leaf","server.pem",pins["historical_leaf_sha256"]),("rollback-key","server.key",pins["historical_key_sha256"])):
            old=ev.read(ETC/"tls"/n,16384,0o600,0);need(sha(old)==h,"ROTATION_ROLLBACK_MATERIAL")
            obs.write_new(attempt/(label+".pem"),old,0o400)
        journal({"phase":"OLD_TLS_MATERIAL_PRESERVED"})
        try:
            native.install_api()
            boot.write_new(boot.CREDENTIAL,(password+"\n").encode());credential=True
            started=True;pid=boot.start()
            native.install_db(pid)
            wire=boot.load("elite-private-recovery-transport.py",modules["elite-private-recovery-transport.py"])
            orchestration=boot.load("elite-private-recovery-orchestration.py",modules["elite-private-recovery-orchestration.py"])
            transport=wire.RecoveryTransport(password,lambda local,remote:native.guard() is True and boot.peer_guard(pid,local,remote) is True)
            get=obs.read_only_call(orchestration,transport)
            def call(obj,op,args):
                if op=="get":return get(obj,op,args)
                need(obj=="Certificate" and op=="set" and set(args)=={"update"} and
                     set(args["update"])=={projection["certificate_id"]} and
                     args["update"][projection["certificate_id"]]==rot.fields(new_leaf.decode("ascii"),new_key.decode("ascii"),
                        leaf_sha=evidence["replacement_tls"]["leaf_der_sha256"],pem_sha=pins["replacement_leaf_sha256"],key_sha=pins["replacement_key_sha256"]),
                     "ROTATION_EXACT_WRITE_SCOPE")
                return orchestration.call(transport,obj,op,args)
            report=rot.rotate(call,native.guard,journal,system_id=projection["system_id"],certificate_id=projection["certificate_id"],
               prior_projection_sha=PROJECTION_SHA,prior_leaf_sha=projection["leaf_der_sha256"],
               new_leaf_sha=evidence["replacement_tls"]["leaf_der_sha256"],new_pem=new_leaf.decode("ascii"),
               new_key=new_key.decode("ascii"),new_pem_sha=pins["replacement_leaf_sha256"],new_key_sha=pins["replacement_key_sha256"],
               signed_request_sha=result["request_sha256"],rollback_material_verified=True)
            journal({"phase":"REGISTRY_ROTATED","report":report})
        finally:
            if started:boot.stop()
            stopped=True
            if credential:
                need(boot.root_read(boot.CREDENTIAL,130,0o600)==(password+"\n").encode(),"ROTATION_CREDENTIAL_DRIFT")
                boot.CREDENTIAL.unlink();boot.syncdir(boot.CREDENTIAL.parent)
            if native.api or native.db:native.cleanup_after_stop()
        need(stopped and authority() and incumbent(),"ROTATION_RECOVERY_CLEANUP")
        # Real staging TLS and synthetic SMTP/IMAP/JMAP requalification.
        qualified=load("elite-private-qualification")
        qualified.CA=bundle/"ca.pem"
        # The original PG helper is tied to the default cluster. Fail closed
        # rather than querying the wrong cluster if the installed port differs.
        need(cfg["port"]==5432,"ROTATION_QUALIFICATION_DB_PORT_REVIEW_REQUIRED")
        qualified.pg_isolation(boot,cfg)
        qualified.wait_private_timewait()
        need(guarded_authority() and qualified.identity(boot)["ActiveState"]=="inactive","ROTATION_QUAL_UNIT")
        boot.ports_free(boot.PORTS)
        try:
            p=boot.run([boot.SC,"start",qualified.UNIT],timeout=105);need(p.returncode==0,"ROTATION_QUAL_START")
            s=qualified.identity(boot);pid=int(s["MainPID"])
            def alive():
                authority();incumbent()
                cur=qualified.identity(boot)
                need(cur["ActiveState"]=="active" and cur["SubState"]=="running" and int(cur["MainPID"])==pid and
                     pid>1 and Path(f"/proc/{pid}").stat().st_uid==native.uid and
                     os.readlink(f"/proc/{pid}/exe")==str(boot.RUNTIME) and lease.uid_processes(native.uid)=={pid},
                     "ROTATION_QUAL_PID")
                act.validate_socket_rows(act.listener_rows(),pid)
            alive();qualified.qualify_mail(accounts,alive);alive()
            # Explicit live leaf check, not just a matching CA chain.
            import ssl
            ctx=ssl.create_default_context(cafile=str(qualified.CA))
            with socket.create_connection(("127.0.0.1",28443),timeout=10) as s:
                with ctx.wrap_socket(s,server_hostname=rot.HOST) as tls:
                    need(sha(tls.getpeercert(binary_form=True))==evidence["replacement_tls"]["leaf_der_sha256"],"ROTATION_LIVE_LEAF")
        finally:
            qualified.identity(boot)
            p=boot.run([boot.SC,"stop",qualified.UNIT],timeout=40)
            need(p.returncode==0 and qualified.identity(boot)["ActiveState"]=="inactive","ROTATION_QUAL_STOP")
            boot.ports_free(boot.PORTS)
        journal({"phase":"ACTUAL_PRIVATE_PROTOCOL_QUALIFICATION_PASS","public_cutover":False})
        qualified.wait_private_timewait();need(guarded_authority(),"ROTATION_PREPUBLICATION")
        acct=pwd.getpwnam("kmjmailstg");now=int(time.time());expires=min(now+3600,doc["expires_at"])
        need(expires-now>=180,"ROTATION_RECEIPT_WINDOW")
        old_receipt=ev.read(q.RECEIPT,8192,0o440,acct.pw_gid)
        old_policy=ev.read(q.STEADY_POLICY,8192,0o600,0)
        need(sha(old_receipt)==pins["activation_receipt_sha256"] and sha(old_policy)==pins["steady_policy_sha256"],"ROTATION_OLD_RECEIPT")
        # Construct new receipts only after the real native qualification.
        # The fresh signed grant binds historical artifact provenance and
        # current authorization; the old expired receipt is not authority.
        receipt={"schema":1,"scope":"ELITE_PRIVATE_STAGING_RUNTIME_READY",
            "source_sha":renew.SOURCE,"manifest_sha256":renew.ORIGINAL_MANIFEST,
            "binary_sha256":renew.BINARY,"binary_bytes":renew.BINARY_BYTES,"ci_run_id":renew.CI,
            "admission_method":"OWNER_ED25519_VERIFIED","config_sha256":pins["config_sha256"],
            "bind_address":"127.0.0.1","ports":qualified.PORTS,"database":qualified.DB,"role":qualified.ROLE,
            "pg_scram_verified":True,"cross_db_denied":True,"registry_initialized":True,
            "tls_qualified":True,"listeners_qualified":True,"issued_at":now,"expires_at":expires}
        ev.pre.inspect_receipt(canon(receipt),now)
        policy={"schema":1,"scope":"REVIEWED_PRIVATE_STEADY_STATE_ONLY","source_sha":renew.SOURCE,
            "unit_sha256":pins["staging_unit_sha256"],"preflight_sha256":pins["preflight_sha256"],
            "ca_sha256":pins["replacement_ca_sha256"],"network_sha256":pins["network_sha256"],
            "issued_at":now,"expires_at":expires}
        items=[]
        for label,n,new,h in (("ca","ca.pem",new_ca,pins["ca_sha256"]),
            ("leaf","server.pem",new_leaf,pins["historical_leaf_sha256"]),
            ("key","server.key",new_key,pins["historical_key_sha256"])):
            path=ETC/"tls"/n;old=ev.read(path,16384,0o600,0);need(sha(old)==h,"ROTATION_OLD_TLS")
            items.append((label,path,old,new,0,0o600))
        items.extend([("activation",q.RECEIPT,old_receipt,canon(receipt),acct.pw_gid,0o440),
                      ("steady-policy",q.STEADY_POLICY,old_policy,canon(policy),0,0o600)])
        publish(attempt,journal,items)
        need(guarded_authority(),"ROTATION_PREACTIVATE")
        if boot.show(boot.STEADY)["ActiveState"]=="failed":
            act.require_service_identity(boot.show(boot.STEADY))
            p=boot.run([boot.SC,"reset-failed",boot.STEADY]);need(p.returncode==0,"ROTATION_RESET_STAGING_FAILED")
        act.activate();need(incumbent(),"ROTATION_INCUMBENT_CHANGED")
        journal({"phase":"STAGING_ACTIVATED","receipt_sha256":sha(canon(receipt)),"public_cutover":False})
        print("KMJ_STAGING_SIGNED_ROTATION_AND_REQUALIFICATION=PASS")
    finally:os.close(fd)
if __name__=="__main__":
    try:main()
    except Exception as e:
        reason=str(e)
        # Never print arbitrary subprocess errors or credentials.
        print("KMJ_STAGING_ROTATION=BLOCKED_"+(reason if re.fullmatch(r"[A-Z0-9_]{3,150}",reason) else type(e).__name__),flush=True)
        raise SystemExit(2)
