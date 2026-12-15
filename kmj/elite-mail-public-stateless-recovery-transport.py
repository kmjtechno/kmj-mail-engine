#!/usr/bin/python3
"""Stateless recovery transport and TLS transaction; no standalone executor.

The independently signed Elite maintenance driver must supply a physical
exclusive writer lease, pinned modules, and rollback material. No CAS is
claimed, no services are stopped here, and no public cutover is authorized.
"""
import base64
import copy
import http.client
import re
import time

SOURCE = "052c22c7e25eb66057a0c99593dc7804e4aadf2a"
ID = re.compile(r"[A-Za-z0-9_-]{1,255}")
HEX = re.compile(r"[a-f0-9]{64}")

class Refused(ValueError):
    pass

def need(ok, reason):
    if not ok:
        raise Refused(reason)

def identifier(value):
    need(type(value) is str and ID.fullmatch(value), "STATELESS_ID")
    return value

def guard_ok(guard):
    need(callable(guard) and guard() is True, "STATELESS_EXCLUSIVE_LEASE")

def authorize(wire, listener, tls, milter, cert_id, mode, owned, old_fields,
              obj, op, args):
    """Exact projections and single-object operations; no generic write API."""
    identifier(cert_id)
    need(type(args) is dict and mode in ("apply", "rollback"), "STATELESS_SCOPE")
    if op == "get":
        wire.allowed(obj, op, args, listener, tls, milter, cert_id, write=False)
        return
    need(op == "set" and "ifInState" not in args, "STATELESS_NO_CAS")
    if obj == "NetworkListener" and mode == "apply":
        create = args.get("create")
        specs = listener.proxy_specs()
        need(set(args) == {"create"} and type(create) is dict and len(create) == 1,
             "STATELESS_CREATE_SCOPE")
        name, fields = next(iter(create.items()))
        need(name in specs and listener.same(fields, specs[name]),
             "STATELESS_CREATE_SPEC")
    elif obj == "NetworkListener" and mode == "rollback":
        ids = args.get("destroy")
        need(set(args) == {"destroy"} and type(ids) is list and len(ids) == 1
             and identifier(ids[0]) in owned, "STATELESS_DESTROY_SCOPE")
    elif obj == "Certificate":
        fields = tls.public_fields() if mode == "apply" else old_fields
        need(type(fields) is dict and set(fields) == {"certificate","privateKey"}
             and listener.same(args, {"update": {cert_id: fields}}),
             "STATELESS_CERTIFICATE_SCOPE")
    else:
        raise Refused("STATELESS_WRITE_SCOPE")

def transport_class(wire, listener, tls, milter):
    """Reuse pinned transport identity checks, not its incompatible CAS API."""
    need(wire.SOURCE == listener.SOURCE == SOURCE and wire.PORT == 38444,
         "STATELESS_MODULE_SOURCE")
    PORT = wire.PORT
    canonical, strict, no_secrets = wire.canonical, wire.strict, wire.no_secrets

    class StatelessTransport(wire.Transport):
        def __init__(self, p, boot, pid, password, guard, cert_id, *,
                     mode, owned=(), old_fields=None):
            need(mode in ("apply","rollback") and type(owned) is tuple
                 and len(set(owned)) == len(owned) and len(owned) <= 4,
                 "STATELESS_TRANSPORT_MODE")
            for rid in owned:
                identifier(rid)
            if mode == "apply":
                need(not owned and old_fields is None, "STATELESS_APPLY_SCOPE")
            else:
                need(type(old_fields) is dict and set(old_fields) == {"certificate","privateKey"},
                     "STATELESS_ROLLBACK_FIELDS")
                cert, key = old_fields["certificate"], old_fields["privateKey"]
                need(type(cert) is dict and set(cert) == {"@type","value"}
                     and cert["@type"] == "Text" and tls.leaf(cert["value"]) == tls.OLD_LEAF
                     and type(key) is dict and set(key) == {"@type","secret"}
                     and key["@type"] == "Text" and type(key["secret"]) is str
                     and 0 < len(key["secret"]) <= 16384, "STATELESS_ROLLBACK_MATERIAL")
            self.mode, self.owned, self.old_fields = mode, owned, copy.deepcopy(old_fields)
            super().__init__(p,boot,pid,password,guard,listener,tls,milter,
                             identifier(cert_id),write=False)

        def authorize(self,obj,op,args):
            authorize(wire,listener,tls,milter,self.cert_id,self.mode,self.owned,
                      self.old_fields,obj,op,args)

        def call(self,obj,op,args):
            self.authorize(obj,op,args)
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
                no_secrets(obj,"get",rows[0][1]);self.alive()
                need(not {"state","oldState","newState"} & set(rows[0][1]),"STATELESS_WIRE_STATE")
                return rows[0][1]
            except Exception:
                # The peer might have committed before the transport failed.
                # No raw errors, payload, credentials or automatic retry.
                raise Refused("PUBLIC_RECOVERY_WRITE_UNCERTAIN" if op=="set" else
                              "PUBLIC_RECOVERY_READ_REFUSED") from None
            finally:conn.close()
    return StatelessTransport

def exchange(call, guard, obj, op, args):
    guard_ok(guard)
    try:
        reply = call(obj,op,copy.deepcopy(args))
    except Exception:
        raise Refused("STATELESS_TLS_WRITE_UNCERTAIN" if op == "set"
                      else "STATELESS_TLS_READ_REFUSED") from None
    guard_ok(guard)
    need(type(reply) is dict and not {"state","oldState","newState"} & set(reply)
         and not any(reply.get(k) for k in ("notFound","notUpdated","notCreated","notDestroyed")),
         "STATELESS_TLS_RESPONSE")
    return reply

def single(call, guard, obj, args, fields):
    reply = exchange(call,guard,obj,"get",args)
    need(set(reply) <= {"accountId","list","notFound"} and reply.get("notFound") == []
         and type(reply.get("list")) is list and len(reply["list"]) == 1
         and type(reply["list"][0]) is dict and set(reply["list"][0]) == set(fields),
         "STATELESS_TLS_PROJECTION")
    return reply["list"][0]

def observe(call, guard, tls, cert_id):
    cert = single(call,guard,"Certificate",{"properties":["id","certificate"]},
                  ("id","certificate"))
    props = ["id","defaultHostname","defaultCertificateId","includeSecrets"]
    settings = single(call,guard,"SystemSettings",
                      {"ids":["singleton"],"properties":props},props)
    need(cert["id"] == identifier(cert_id) and settings["id"] == "singleton"
         and settings["defaultHostname"] == tls.HOST
         and settings["defaultCertificateId"] == cert_id
         and settings["includeSecrets"] is False, "STATELESS_TLS_DEFAULT_DRIFT")
    return cert["certificate"]

def stable(call, guard, tls, cert_id):
    first = observe(call,guard,tls,cert_id)
    need(first == observe(call,guard,tls,cert_id), "STATELESS_TLS_UNSTABLE")
    return first

def journal_row(journal, guard, row):
    guard_ok(guard)
    need(callable(journal) and journal(copy.deepcopy(row)) is True, "STATELESS_TLS_JOURNAL")
    guard_ok(guard)

def change(call, guard, journal, tls, *, cert_id, before, fields, phase, public_leaf):
    # All secret material remains local; neither intent nor receipt includes it.
    need(stable(call,guard,tls,cert_id) == before, "STATELESS_TLS_BASELINE")
    journal_row(journal,guard,{"schema":"KMJ_STATELESS_TLS_INTENT_V1",
        "source_sha":SOURCE,"phase":phase,"certificate_id":cert_id,
        "old_leaf_sha256":tls.OLD_LEAF,"expected_public_leaf_sha256":public_leaf,
        "public_cutover":False})
    need(stable(call,guard,tls,cert_id) == before, "STATELESS_TLS_PREWRITE_DRIFT")
    reply = exchange(call,guard,"Certificate","set",{"update":{cert_id:fields}})
    # Pinned native registry SetResponse serializes updated[id] as null when
    # no server-computed fields are returned. Refuse any other response.
    need(set(reply) <= {"accountId","updated","notUpdated"}
         and reply.get("updated") == {cert_id:None}, "STATELESS_TLS_UPDATE_UNCERTAIN")
    need(stable(call,guard,tls,cert_id) == fields["certificate"],
         "STATELESS_TLS_POSTWRITE_DRIFT")
    receipt = {"schema":"KMJ_STATELESS_TLS_COMPLETE_V1","source_sha":SOURCE,
        "phase":phase,"certificate_id":cert_id,"certificate_readback_verified":True,
        "old_leaf_sha256":tls.OLD_LEAF,"expected_public_leaf_sha256":public_leaf,
        "registry_cas_supported":False,"private_key_readback_verified":False,
        "native_restart_verified":False,"public_cutover":False,"production_ready":False}
    journal_row(journal,guard,receipt)
    return receipt

def apply_tls(call, guard, journal, tls, *, cert_id, expected_public_leaf,
              private_trust_rehearsed, credential_visible, rollback_verified):
    need(type(expected_public_leaf) is str and HEX.fullmatch(expected_public_leaf)
         and expected_public_leaf != tls.OLD_LEAF and private_trust_rehearsed is True
         and credential_visible is True and rollback_verified is True,
         "STATELESS_TLS_PREREQUISITES")
    old = stable(call,guard,tls,cert_id)
    need(type(old) is dict and set(old) == {"@type","value"} and old["@type"] == "Text"
         and tls.leaf(old["value"]) == tls.OLD_LEAF,"STATELESS_TLS_OLD_LEAF")
    return change(call,guard,journal,tls,cert_id=cert_id,before=old,
                  fields=tls.public_fields(),phase="apply",public_leaf=expected_public_leaf)

def rollback_tls(call, guard, journal, tls, *, cert_id, old_pem, old_key,
                 rollback_material_verified, expected_public_leaf):
    need(type(expected_public_leaf) is str and HEX.fullmatch(expected_public_leaf)
         and expected_public_leaf != tls.OLD_LEAF and rollback_material_verified is True and tls.leaf(old_pem) == tls.OLD_LEAF
         and type(old_key) is str and 0 < len(old_key) <= 16384,
         "STATELESS_TLS_ROLLBACK_MATERIAL")
    return change(call,guard,journal,tls,cert_id=cert_id,
                  before=tls.public_fields()["certificate"],phase="rollback",
                  fields={"certificate":{"@type":"Text","value":old_pem},
                          "privateKey":{"@type":"Text","secret":old_key}},
                  public_leaf=expected_public_leaf)
