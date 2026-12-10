#!/usr/bin/python3
"""Fixed, identity-checked native registry transport for signed prebind recovery.

Library only: the separately signed root maintenance driver must own the
exclusive recovery lease, fresh backup/restore, certificate rehearsal,
rollback executor and current review. The transport cannot stop/start any
service, read private keys from the registry, publish mail or open public
listeners. Reuse the existing reviewed recovery lifecycle without modifying
its historical Milter-only source. Uncertain writes are never replayed.
"""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import time
import types

BASE=Path("/usr/local/libexec/kmj-mail-engine")
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
PORT=38444
RECOVERY="kmj-mail-engine-production-candidate-recovery.service"
CANDIDATE="kmj-mail-engine-production-candidate.service"
PINS={
    "elite-private-milter-install.py":"3d3ab5029d5e07fe11bb94cdca542595bf72acb1",
    "elite-mail-public-native-prebind.py":"e65bb42a7a271b09087adce06678d82b959f3270",
    "elite-mail-public-proxy-registry-transaction.py":"9ff91c6aa9b7949123730bf4fb27747f714a580b",
    "elite-mail-public-tls-registry-transaction.py":"9536b98fb7fc308dbbee8f164a3fbdc0fdfc4410",
    "elite-private-milter-registry-transaction.py":"4347b46d2b19c19ed9ac923a2ba337dd38ef5099",
}
HEX=re.compile("[a-f0-9]{64}")
ID=re.compile("[A-Za-z0-9_-]{1,255}")
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def canonical(d):return (json.dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode()
def strict(raw):
    need(type(raw) is bytes and 0<len(raw)<=262144,"PUBLIC_RECOVERY_RESPONSE_BOUND")
    def unique(items):
        d={}
        for k,v in items:
            need(k not in d,"PUBLIC_RECOVERY_DUPLICATE_JSON");d[k]=v
        return d
    def invalid(_):raise Refused("PUBLIC_RECOVERY_NONFINITE_JSON")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
def module(name):
    need(name in PINS,"PUBLIC_RECOVERY_MODULE_SCOPE")
    path=BASE/name
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "PUBLIC_RECOVERY_SOURCE_PARENT")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==0o444 and 0<s.st_size<=262144,
             "PUBLIC_RECOVERY_SOURCE_FILE")
        raw=f.read(262145)
    need(len(raw)==s.st_size and blob(raw)==PINS[name],"PUBLIC_RECOVERY_SOURCE_PIN")
    m=types.ModuleType(name);m.__file__=str(path);exec(compile(raw,str(path),"exec"),m.__dict__)
    return m
def guard_ok(guard):
    need(callable(guard) and guard() is True,"PUBLIC_RECOVERY_SIGNED_LEASE")
def instance(pid):
    need(type(pid) is int and pid>1,"PUBLIC_RECOVERY_PID")
    path=Path("/proc")/str(pid)
    raw=(path/"stat").read_bytes();fields=raw.rsplit(b")",1)[-1].split()
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    need(len(raw)<=8192 and len(fields)>19 and fields[19].isdigit()
         and re.fullmatch("[a-f0-9-]{36}",boot)
         and (path/"cgroup").read_text()=="0::/system.slice/"+RECOVERY+"\n",
         "PUBLIC_RECOVERY_PROCESS_INSTANCE")
    return sha(boot.encode()+b":"+fields[19])
def allowed(obj,op,args,proxy,tls,milter,cert_id,*,write):
    need(type(args) is dict and type(cert_id) is str and ID.fullmatch(cert_id),
         "PUBLIC_RECOVERY_ARGUMENTS")
    if op=="get":
        props={
            "NetworkListener":list(proxy.PROPS),
            "Certificate":["id","certificate"],
            "SystemSettings":["id","defaultHostname","defaultCertificateId","includeSecrets"],
            "MtaMilter":["id",*milter.spec()],
            "MtaStageData":["id","maxMessageSize"],
        }
        need(obj in props and set(args)<= {"properties","ids"}
             and type(args.get("properties")) is list
             and len(args["properties"])==len(props[obj])
             and set(args["properties"])==set(props[obj]),
             "PUBLIC_RECOVERY_GET_PROJECTION")
        expected=["singleton"] if obj=="SystemSettings" else None
        if obj=="MtaStageData":
            need(args.get("ids") in (None,["singleton"]),"PUBLIC_RECOVERY_GET_IDS")
        else:need(args.get("ids")==expected,"PUBLIC_RECOVERY_GET_IDS")
        return
    need(op=="set" and write is True and type(args.get("ifInState")) is str
         and ID.fullmatch(args["ifInState"]),"PUBLIC_RECOVERY_WRITE_NOT_AUTHORIZED")
    if obj=="NetworkListener":
        need(set(args)=={"ifInState","create"} and proxy.same(args["create"],proxy.proxy_specs()),
             "PUBLIC_RECOVERY_LISTENER_WRITE_SCOPE")
    elif obj=="Certificate":
        need(set(args)=={"ifInState","update"} and type(args["update"]) is dict
             and set(args["update"])=={cert_id}
             and proxy.same(args["update"][cert_id],tls.public_fields()),
             "PUBLIC_RECOVERY_CERTIFICATE_WRITE_SCOPE")
    else:raise Refused("PUBLIC_RECOVERY_WRITE_SCOPE")
def no_secrets(obj,op,result):
    # This is an additional output boundary, not a request to enable secrets.
    # Any unexpected privateKey or secret field anywhere in a GET is refused.
    if op!="get":return
    def walk(x,depth=0):
        need(depth<=16,"PUBLIC_RECOVERY_RESPONSE_DEPTH")
        if type(x) is dict:
            need(not {"privateKey","secret","password","authSecret"}&set(x),
                 "PUBLIC_RECOVERY_SECRET_RETURNED")
            for v in x.values():walk(v,depth+1)
        elif type(x) is list:
            need(len(x)<=4096,"PUBLIC_RECOVERY_RESPONSE_ARRAY")
            for v in x:walk(v,depth+1)
    walk(result)
def rollback_plan(record,expected_record_sha256,old_pem,old_key,tls,proxy):
    """Bind rollback permission to exact acknowledged ownership and local key.

    Only complete reviewed transactions can use this automatic path.
    Partial/ambiguous operations require separately reconciled evidence;
    never infer ownership or reuse a stale create-state token.
    """
    need(type(record) is dict and set(record)=={"schema","source_sha","owned_listeners",
         "tls_registry_receipt","readback","actual_candidate_credentials_verified",
         "native_restart_verified","external_delivery_verified","public_cutover","production_ready"}
         and record["schema"]=="KMJ_PUBLIC_PREBIND_RECOVERY_COMPLETE_V1"
         and record["source_sha"]==SOURCE and sha(canonical(record))==expected_record_sha256
         and all(record[k] is False for k in ("actual_candidate_credentials_verified",
             "native_restart_verified","external_delivery_verified","public_cutover","production_ready")),
         "PUBLIC_RECOVERY_ROLLBACK_RECORD")
    owned=record["owned_listeners"];r=record["readback"];t=record["tls_registry_receipt"]
    need(type(owned) is dict and set(owned)=={"schema","state","private_listeners","owned","public_cutover"}
         and owned["schema"]=="KMJ_PROXY_REGISTRY_OWNED_V1" and owned["public_cutover"] is False
         and type(owned["owned"]) is dict and set(owned["owned"])==set(proxy.proxy_specs())
         and all(type(x) is str and ID.fullmatch(x) for x in owned["owned"].values())
         and len(set(owned["owned"].values()))==4 and type(owned["private_listeners"]) is dict
         and len(owned["private_listeners"])==3
         and not set(owned["owned"].values())&set(owned["private_listeners"]),
         "PUBLIC_RECOVERY_ROLLBACK_OWNERSHIP")
    need(type(r) is dict and set(r)=={"listener_state","listener_rows_sha256","certificate_state",
         "certificate_id","milter_id","milter_row_sha256","stage_sha256"}
         and all(type(v) is str and ID.fullmatch(v) for v in r.values())
         and all(HEX.fullmatch(r[k]) for k in ("listener_rows_sha256","milter_row_sha256","stage_sha256")),
         "PUBLIC_RECOVERY_ROLLBACK_READBACK")
    need(type(t) is dict and t.get("scope")=="RECOVERY_REGISTRY_STAGED_REFERENCES_ONLY"
         and t.get("certificate_id")==r["certificate_id"] and t.get("old_leaf_sha256")==tls.OLD_LEAF
         and t.get("certificate_file_readback") is True and t.get("actual_candidate_credentials_verified") is False
         and t.get("public_cutover") is False and tls.leaf(old_pem)==tls.OLD_LEAF
         and type(old_key) is str and 0<len(old_key)<=16384,"PUBLIC_RECOVERY_ROLLBACK_TLS_MATERIAL")
    return {"certificate_id":r["certificate_id"],"owned_ids":sorted(owned["owned"].values()),
            "fields":{"certificate":{"@type":"Text","value":old_pem},
                      "privateKey":{"@type":"Text","secret":old_key}}}
def allowed_rollback(obj,op,args,proxy,tls,milter,cert_id,plan):
    if op=="get":return allowed(obj,op,args,proxy,tls,milter,cert_id,write=False)
    need(type(args) is dict and op=="set" and type(args.get("ifInState")) is str
         and ID.fullmatch(args["ifInState"]),"PUBLIC_RECOVERY_ROLLBACK_METHOD")
    if obj=="Certificate":
        need(set(args)=={"ifInState","update"} and type(args["update"]) is dict
             and set(args["update"])=={cert_id} and cert_id==plan["certificate_id"]
             and proxy.same(args["update"][cert_id],plan["fields"]),
             "PUBLIC_RECOVERY_ROLLBACK_CERT_SCOPE")
    elif obj=="NetworkListener":
        need(set(args)=={"ifInState","destroy"} and type(args["destroy"]) is list
             and args["destroy"]==plan["owned_ids"],"PUBLIC_RECOVERY_ROLLBACK_LISTENER_SCOPE")
    else:raise Refused("PUBLIC_RECOVERY_ROLLBACK_WRITE_SCOPE")
def load_old_tls_material(prebind,tls,guard,*,cert_sha256,key_sha256,ca_sha256):
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "PUBLIC_RECOVERY_ROLLBACK_ELITE_ROOT")
    guard_ok(guard)
    root=Path("/etc/kmj-mail-engine/production-candidate/tls")
    cert=root/"server.pem";key=root/"server.key";ca=root/"ca.pem"
    paths=(cert,key,ca);pins=(cert_sha256,key_sha256,ca_sha256)
    need(all(type(pin) is str and HEX.fullmatch(pin) for pin in pins),"PUBLIC_RECOVERY_OLD_TLS_PINS")
    values=tuple(prebind.trusted(p,0o600,16384) for p in paths)
    need(tuple(map(sha,values))==pins,"PUBLIC_RECOVERY_OLD_TLS_PIN_DRIFT")
    pem=values[0].decode("ascii");secret=values[1].decode("ascii")
    need(tls.leaf(pem)==tls.OLD_LEAF,"PUBLIC_RECOVERY_OLD_TLS_LEAF")
    openssl="/usr/bin/openssl"
    cert_public=prebind.run([openssl,"x509","-in",str(cert),"-pubkey","-noout"],"PUBLIC_RECOVERY_OLD_CERT")
    key_public=prebind.run([openssl,"pkey","-in",str(key),"-pubout","-passin","pass:"],"PUBLIC_RECOVERY_OLD_KEY")
    need(cert_public==key_public,"PUBLIC_RECOVERY_OLD_KEYPAIR")
    for option,value in (("-verify_hostname",tls.HOST),("-verify_ip","127.0.0.1")):
        prebind.run([openssl,"verify","-CAfile",str(ca),"-purpose","sslserver",option,value,str(cert)],
                    "PUBLIC_RECOVERY_OLD_TLS_TRUST")
    need(guard() is True and tuple(prebind.trusted(p,0o600,16384) for p in paths)==values,
         "PUBLIC_RECOVERY_OLD_TLS_FINAL_DRIFT")
    # Return only to local signed transport, never to a journal or console.
    return pem,secret
class Transport:
    def __init__(self,p,boot,pid,password,guard,proxy,tls,milter,cert_id,*,write=False,
                 rollback=None):
        need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
             and p.SOURCE==SOURCE and p.RECOVERY_PORT==PORT and p.UNIT==RECOVERY
             and p.STEADY_UNIT==CANDIDATE and type(password) is str
             and re.fullmatch("[A-Za-z0-9_-]{32,128}",password) and type(write) is bool,
             "PUBLIC_RECOVERY_FIXED_ELITE_IDENTITY")
        guard_ok(guard)
        self.p=p;self.boot=boot;self.pid=pid;self.password=password;self.guard=guard
        self.proxy=proxy;self.tls=tls;self.milter=milter;self.cert_id=cert_id;self.write=write
        need(rollback is None or (write is False and type(rollback) is dict and
             set(rollback)=={"certificate_id","owned_ids","fields"} and rollback["certificate_id"]==cert_id),
             "PUBLIC_RECOVERY_EXCLUSIVE_ROLLBACK_SCOPE")
        self.rollback=rollback
        self.pin=instance(pid);self.alive()
    def alive(self):
        guard_ok(self.guard)
        need(self.p.unit_identity(self.boot,True)==self.pid and instance(self.pid)==self.pin,
             "PUBLIC_RECOVERY_PROCESS_DRIFT")
        steady=self.boot.show(CANDIDATE)
        need(steady.get("ActiveState")=="inactive" and steady.get("MainPID")=="0",
             "PUBLIC_RECOVERY_STEADY_NOT_STOPPED")
        return True
    def call(self,obj,op,args):
        if self.rollback is None:
            allowed(obj,op,args,self.proxy,self.tls,self.milter,self.cert_id,write=self.write)
        else:
            allowed_rollback(obj,op,args,self.proxy,self.tls,self.milter,self.cert_id,self.rollback)
        self.alive()
        parent=self
        class VerifiedConnection(http.client.HTTPConnection):
            def connect(self):
                super().connect()
                try:
                    local=self.sock.getsockname();remote=self.sock.getpeername()
                    need(local[0]=="127.0.0.1" and remote==("127.0.0.1",PORT),
                         "PUBLIC_RECOVERY_PEER")
                    for _ in range(20):
                        parent.alive()
                        owners=[ids for a,b,ids in parent.boot.socket_rows(parent.boot.sockets(True))
                               if a==f"127.0.0.1:{PORT}" and b==f"127.0.0.1:{local[1]}"]
                        if owners==[{parent.pid}]:return
                        time.sleep(.05)
                    raise Refused("PUBLIC_RECOVERY_SOCKET_OWNER")
                except BaseException:self.close();raise
        method="x:"+obj+"/"+op;tag="kmj-public-prebind"
        req=canonical({"using":[self.p.CORE,self.p.REG],"methodCalls":[[method,args,tag]]})
        need(len(req)<=65536,"PUBLIC_RECOVERY_REQUEST_BOUND")
        conn=VerifiedConnection("127.0.0.1",PORT,timeout=20)
        try:
            # HTTP request is sent only after actual peer/socket ownership
            # verification. No retries, redirect or proxy/environment lookup.
            conn.request("POST","/jmap/",req,{
                "Authorization":"Basic "+base64.b64encode(("admin:"+self.password).encode()).decode(),
                "Content-Type":"application/json","Accept":"application/json",
                "Accept-Encoding":"identity","Connection":"close"})
            response=conn.getresponse()
            need(response.status==200 and response.getheader("Content-Type","").split(";")[0].strip()=="application/json"
                 and response.getheader("Content-Encoding","identity")=="identity",
                 "PUBLIC_RECOVERY_HTTP")
            raw=response.read(262145);doc=strict(raw)
            rows=doc.get("methodResponses")
            need(type(rows) is list and len(rows)==1 and type(rows[0]) is list and len(rows[0])==3
                 and rows[0][0]==method and rows[0][2]==tag and type(rows[0][1]) is dict,
                 "PUBLIC_RECOVERY_RESPONSE")
            no_secrets(obj,op,rows[0][1]);self.alive()
            return rows[0][1]
        except Exception:
            # The peer might have committed before the transport failed.
            # No raw errors, payload, credentials or automatic retry.
            raise Refused("PUBLIC_RECOVERY_WRITE_UNCERTAIN" if op=="set" else
                          "PUBLIC_RECOVERY_READ_REFUSED") from None
        finally:conn.close()
def verify_predecessor(call,guard,proxy,tls,milter,cert_id,milter_id,expected_baseline):
    guard_ok(guard)
    state,rows=proxy.observe(call,guard)
    need(len(rows)==3 and {r["name"] for r in rows.values()}==set(proxy.private_specs()),
         "PUBLIC_RECOVERY_LISTENER_BASELINE")
    cert_state,cid=tls.old_observation(call,guard,tls.OLD_LEAF)
    filters=milter.all_filters(call);stage=milter.effective_stage(call)
    need(cid==cert_id and len(filters)==1 and milter.exact_filter(filters[0])==milter_id
         and milter.target_size_matches(stage["maxMessageSize"]),
         "PUBLIC_RECOVERY_HISTORICAL_REGISTRY")
    observed={"listener_state":state,"listener_rows_sha256":sha(canonical(rows)),
        "certificate_state":cert_state,"certificate_id":cid,
        "milter_id":milter_id,"milter_row_sha256":sha(canonical(filters[0])),
        "stage_sha256":sha(canonical(stage))}
    need(type(expected_baseline) is str and HEX.fullmatch(expected_baseline)
         and sha(canonical(observed))==expected_baseline and guard() is True,
         "PUBLIC_RECOVERY_SIGNED_BASELINE")
    return observed
def stage_tls_reference(call,guard,journal,tls,*,expected_cert_id,expected_public_leaf_sha256):
    """Stage the exact target's File references, not a visibility claim.

    The prebind transaction already proved source material access in a
    networkless real transient unit, and bound the reviewed native drop-in.
    The final native namespace cannot exist while that unit is stopped.
    Do not pass a fabricated credential_visible=True to the historical
    TLS helper. Actual access is enforced by the separate signed launcher.
    """
    guard_ok(guard)
    state,cid=tls.old_observation(call,guard,tls.OLD_LEAF)
    need(cid==expected_cert_id and HEX.fullmatch(expected_public_leaf_sha256)
         and expected_public_leaf_sha256!=tls.OLD_LEAF,"PUBLIC_RECOVERY_TLS_BASELINE")
    intent={"schema":"KMJ_PUBLIC_TLS_STAGED_REFERENCE_INTENT_V1","certificate_id":cid,
        "old_state":state,"old_leaf_sha256":tls.OLD_LEAF,
        "expected_public_leaf_sha256":expected_public_leaf_sha256,
        "actual_candidate_credentials_verified":False,"public_cutover":False}
    need(journal(intent) is True and guard() is True and
         tls.old_observation(call,guard,tls.OLD_LEAF)==(state,cid),
         "PUBLIC_RECOVERY_TLS_INTENT_OR_DRIFT")
    new=tls.update(call,guard,state,cid,tls.public_fields())
    need(tls.public_observation(call,guard)==(new,cid) and guard() is True,
         "PUBLIC_RECOVERY_TLS_READBACK")
    return {"scope":"RECOVERY_REGISTRY_STAGED_REFERENCES_ONLY","certificate_id":cid,
        "old_leaf_sha256":tls.OLD_LEAF,"expected_public_leaf_sha256":expected_public_leaf_sha256,
        "certificate_file_readback":True,"private_key_registry_readback_verified":False,
        "actual_candidate_credentials_verified":False,"native_restart_verified":False,
        "public_tls_handshake_verified":False,"public_cutover":False,"production_ready":False}
def transition(call,guard,journal,prebind,proxy,tls,milter,*,expected_baseline_sha256,
               expected_cert_id,expected_milter_id,expected_public_leaf_sha256,
               backup_restore_verified,private_trust_rehearsed,credential_rehearsal,
               uid_fence_verified,bind_profile_verified):
    """Apply the exact two-object prebind plan inside a signed recovery lease.

    The signed driver must verify every prerequisite from actual host evidence
    before calling. This function is not authority to stop the old listener,
    and is not a standalone executable. On ambiguous/partial failure, retain
    journal and require the separately reviewed rollback executor; never
    blindly retry or destroy objects guessed from a later observation.
    """
    guard_ok(guard)
    need(callable(journal) and backup_restore_verified is True and private_trust_rehearsed is True
         and uid_fence_verified is True and bind_profile_verified is True
         and type(credential_rehearsal) is dict and
         credential_rehearsal=={"scope":"ACTUAL_TRANSIENT_SYSTEMD_CREDENTIAL_ACCESS_ONLY",
            "service_uid_read_only_credentials_verified":True,"candidate_unit_credentials_verified":False,
            "native_restart_verified":False,"public_cutover":False,"production_ready":False}
         and type(expected_public_leaf_sha256) is str and HEX.fullmatch(expected_public_leaf_sha256)
         and expected_public_leaf_sha256!=tls.OLD_LEAF,
         "PUBLIC_RECOVERY_PHYSICAL_PREREQUISITES")
    before=verify_predecessor(call,guard,proxy,tls,milter,expected_cert_id,expected_milter_id,
                              expected_baseline_sha256)
    need(journal({"schema":"KMJ_PUBLIC_PREBIND_RECOVERY_INTENT_V1","source_sha":SOURCE,
        "baseline":before,"expected_public_leaf_sha256":expected_public_leaf_sha256,
        "public_cutover":False}) is True,"PUBLIC_RECOVERY_DURABLE_INTENT")
    verify_predecessor(call,guard,proxy,tls,milter,expected_cert_id,expected_milter_id,
                       expected_baseline_sha256)
    owned=proxy.create(call,guard,journal,uid_fence_verified=True,bind_profile_verified=True,
                       rollback_restore_verified=True)
    # Readback and owned IDs were journaled before the independent TLS write.
    tls_receipt=stage_tls_reference(call,guard,journal,tls,expected_cert_id=expected_cert_id,
        expected_public_leaf_sha256=expected_public_leaf_sha256)
    readback=prebind.registry_readback(call,guard,proxy,tls,milter,
        expected_milter_id=expected_milter_id,expected_cert_id=expected_cert_id)
    need(readback["milter_row_sha256"]==before["milter_row_sha256"] and
         readback["stage_sha256"]==before["stage_sha256"],"PUBLIC_RECOVERY_SCANNER_DRIFT")
    receipt={"schema":"KMJ_PUBLIC_PREBIND_RECOVERY_COMPLETE_V1","source_sha":SOURCE,
        "owned_listeners":owned,"tls_registry_receipt":tls_receipt,"readback":readback,
        "actual_candidate_credentials_verified":False,"native_restart_verified":False,
        "external_delivery_verified":False,"public_cutover":False,"production_ready":False}
    need(guard() is True and journal(receipt) is True,"PUBLIC_RECOVERY_COMPLETION_JOURNAL")
    return receipt

def rollback_completed(call,guard,journal,prebind,proxy,tls,milter,record,*,expected_record_sha256,
                       old_pem,old_key,rollback_material_verified):
    """Rollback only a complete, exact, independently signed transition.

    No retry on unknown commit, no secret export, no new native mail, no
    backup replacement. A signed root driver supplies verified key material
    through load_old_tls_material() and uses the exclusive rollback transport.
    """
    guard_ok(guard)
    need(callable(journal) and rollback_material_verified is True,"PUBLIC_RECOVERY_ROLLBACK_PREREQUISITES")
    plan=rollback_plan(record,expected_record_sha256,old_pem,old_key,tls,proxy)
    r=record["readback"];owned=record["owned_listeners"];cid=plan["certificate_id"]
    need(prebind.registry_readback(call,guard,proxy,tls,milter,
         expected_milter_id=r["milter_id"],expected_cert_id=cid)==r,
         "PUBLIC_RECOVERY_ROLLBACK_COMPLETE_READBACK_DRIFT")
    need(journal({"schema":"KMJ_PUBLIC_PREBIND_ROLLBACK_INTENT_V1",
        "complete_receipt_sha256":expected_record_sha256,"owned_listener_ids":plan["owned_ids"],
        "certificate_id":cid,"public_cutover":False}) is True,"PUBLIC_RECOVERY_ROLLBACK_INTENT")
    result=tls.rollback(call,guard,journal,expected_id=cid,old_digest=tls.OLD_LEAF,
                        old_certificate_pem=old_pem,old_private_key=old_key,
                        rollback_material_verified=True)
    need(result=={"scope":"RECOVERY_REGISTRY_ROLLBACK_ONLY","certificate_id":cid,
         "old_leaf_sha256":tls.OLD_LEAF,"private_tls_handshake_verified":False,
         "public_cutover":False,"production_ready":False},
         "PUBLIC_RECOVERY_ROLLBACK_TLS_RECEIPT")
    # Certificate CAS can advance a global registry revision. Re-observe
    # the exact same owned listener rows, not a made-up revision or a
    # modified historical create record.
    state,rows=proxy.observe(call,guard)
    need(sha(canonical(rows))==r["listener_rows_sha256"] and
         set(rows)==set(owned["private_listeners"])|set(plan["owned_ids"])
         and all(proxy.same(rows[k],v) for k,v in owned["private_listeners"].items())
         and all(rows[rid]["name"]==name for name,rid in owned["owned"].items())
         and proxy.observe(call,guard)==(state,rows),"PUBLIC_RECOVERY_ROLLBACK_LISTENER_DRIFT")
    need(journal({"schema":"KMJ_PUBLIC_PREBIND_OWNED_DESTROY_INTENT_V1","state":state,
        "owned_listener_ids":plan["owned_ids"],"public_cutover":False}) is True
         and proxy.observe(call,guard)==(state,rows) and guard() is True,
         "PUBLIC_RECOVERY_ROLLBACK_DESTROY_INTENT")
    reply=proxy.exchange(call,guard,"set",{"ifInState":state,"destroy":plan["owned_ids"]})
    new=proxy.ident(reply.get("newState"))
    need(reply.get("oldState")==state and new!=state and type(reply.get("destroyed")) is list
         and sorted(reply["destroyed"])==plan["owned_ids"] and not reply.get("updated") and not reply.get("created"),
         "PUBLIC_RECOVERY_ROLLBACK_DESTROY_ACK")
    actual,remaining=proxy.observe(call,guard)
    need(actual==new and proxy.same(remaining,owned["private_listeners"])
         and proxy.observe(call,guard)==(actual,remaining),"PUBLIC_RECOVERY_ROLLBACK_DESTROY_READBACK")
    _,old_id=tls.old_observation(call,guard,tls.OLD_LEAF)
    filters=milter.all_filters(call);stage=milter.effective_stage(call)
    need(old_id==cid and len(filters)==1 and milter.exact_filter(filters[0])==r["milter_id"]
         and sha(canonical(filters[0]))==r["milter_row_sha256"]
         and sha(canonical(stage))==r["stage_sha256"] and guard() is True,
         "PUBLIC_RECOVERY_ROLLBACK_SCANNER_DRIFT")
    out={"schema":"KMJ_PUBLIC_PREBIND_ROLLBACK_COMPLETE_V1",
         "complete_receipt_sha256":expected_record_sha256,"owned_only_listener_restore_verified":True,
         "old_certificate_registry_restored":True,
         "old_private_tls_handshake_verified":False,"native_restart_verified":False,
         "public_cutover":False,"production_ready":False}
    need(journal(out) is True,"PUBLIC_RECOVERY_ROLLBACK_COMPLETION_JOURNAL")
    return out
