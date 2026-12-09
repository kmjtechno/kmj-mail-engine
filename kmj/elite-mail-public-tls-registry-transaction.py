#!/usr/bin/python3
"""Private recovery registry TLS replacement building block.

No standalone executor, no credentials read, no sockets, no service action.
An independently reviewed Elite root supervisor must supply the identity-
checked recovery transport, signed release/lease guard, verified rollback
material and independently verified credential visibility. A successful registry write is NOT evidence of keypair correctness, a TLS
reload, public CA validation, or cutover. Stalwart hides SecretText by default
through SystemSettings.includeSecrets=false. Never enable secret export merely
to validate a registry write; use root-local keypair verification instead.

Replace the single existing default Certificate object in place. Creating
a second matching SAN is forbidden; defaultCertificateId alone does not
resolve SNI ambiguity. Private clients using a loopback IP and private CA
must be migrated and rehearsed before applying this change.
"""
import hashlib
import re
import ssl

HOST="mail.kmjtechno.com"
CREDENTIALS="/run/credentials/kmj-mail-engine-production-candidate.service/"
OLD_LEAF="286b125a88e17159c853ccebaad36ae2d4bbfe4b9e8ad3f08be9fd91d48c2a1a"
class Refused(ValueError):pass

def need(ok,code):
    if not ok:raise Refused(code)
def ident(v):
    need(type(v) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,255}",v) is not None,
         "TLS_REGISTRY_ID")
    return v
def digest(v):
    need(type(v) is str and re.fullmatch("[a-f0-9]{64}",v) is not None,
         "TLS_REGISTRY_DIGEST")
    return v
def leaf(pem):
    need(type(pem) is str and 0<len(pem)<=16384
         and pem.count("-----BEGIN CERTIFICATE-----")==1
         and pem.count("-----END CERTIFICATE-----")==1,"TLS_REGISTRY_OLD_CERT")
    try:return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.strip())).hexdigest()
    except (ValueError,UnicodeError):
        raise Refused("TLS_REGISTRY_OLD_CERT") from None
def public_fields():
    return {"certificate":{"@type":"File","filePath":CREDENTIALS+"kmj-public-fullchain.pem"},
            "privateKey":{"@type":"File","filePath":CREDENTIALS+"kmj-public-privkey.pem"}}
def exchange(call,guard,obj,op,args):
    # guard must independently enforce current signed authority, exclusive
    # recovery lease, incumbent unchanged, public listeners still fenced,
    # and actual runtime credential access. Never use this module as a guard.
    need(callable(call) and callable(guard),"TLS_REGISTRY_CONTEXT")
    try:
        need(guard() is True,"TLS_REGISTRY_AUTHORITY_LOST")
        reply=call(obj,op,args)
    except Refused:raise
    except Exception:raise Refused("TLS_REGISTRY_PEER_FAILED") from None
    need(type(reply) is dict and not any(reply.get(k) for k in
         ("notFound","notCreated","notUpdated","notDestroyed")),"TLS_REGISTRY_REJECTED")
    return reply
def single(reply):
    state=ident(reply.get("state"))
    rows=reply.get("list")
    need(type(rows) is list and len(rows)==1 and type(rows[0]) is dict,
         "TLS_REGISTRY_SINGLE_OBJECT_REQUIRED")
    ident(rows[0].get("id"))
    return state,rows[0]
def observe(call,guard):
    # Stalwart's includeSecrets setting defaults to false and SecretText
    # values can be redacted by the management API. Do not enable it,
    # and NEVER ask the registry to return either old or new privateKey.
    # The signed host adapter independently verifies keypair material and
    # actual TLS handshakes; API public-file readback proves only that field.
    state,cert=single(exchange(call,guard,"Certificate","get",
                               {"properties":["id","certificate"]}))
    need("privateKey" not in cert,"TLS_REGISTRY_SECRET_RETURNED")
    _,settings=single(exchange(call,guard,"SystemSettings","get",
                              {"ids":["singleton"],"properties":["id","defaultHostname",
                               "defaultCertificateId","includeSecrets"]}))
    need(settings.get("includeSecrets") is False,"TLS_REGISTRY_SECRET_EXPORT_ENABLED")
    need(settings.get("defaultHostname")==HOST and
         settings.get("defaultCertificateId")==cert["id"],"TLS_REGISTRY_DEFAULT_DRIFT")
    return state,cert
def old_observation(call,guard,old_digest):
    state,cert=observe(call,guard)
    value=cert.get("certificate")
    need(type(value) is dict and set(value)=={"@type","value"} and
         value["@type"]=="Text" and leaf(value["value"])==digest(old_digest),
         "TLS_REGISTRY_OLD_LEAF_DRIFT")
    return state,cert["id"]
def public_observation(call,guard):
    state,cert=observe(call,guard)
    need(cert.get("certificate")==public_fields()["certificate"],
         "TLS_REGISTRY_FILE_READBACK")
    # SecretText.privateKey may be deliberately redacted even when the
    # registry contains the right File source. Do not infer key validity,
    # a successful TLS reload, or successful public CA negotiation.
    return state,cert["id"]
def update(call,guard,state,cid,fields):
    response=exchange(call,guard,"Certificate","set",
                      {"ifInState":ident(state),"update":{ident(cid):fields}})
    need(response.get("oldState")==state and type(response.get("updated")) is dict
         and set(response["updated"])=={cid}
         and not response.get("created") and not response.get("destroyed"),
         "TLS_REGISTRY_UPDATE_UNCERTAIN")
    new=ident(response.get("newState"))
    need(new!=state,"TLS_REGISTRY_UPDATE_STATE")
    return new
def apply(call,guard,write_intent,*,old_digest,public_digest,
          expected_id,private_trust_rehearsed,credential_visible,rollback_verified):
    """Only invoked inside a separately signed, isolated recovery transaction.

    The host adapter verifies all physical proof inputs. Journal intent
    before sending the single update, and never retry uncertain writes.
    No create/destroy or change to the default settings is allowed.
    """
    need(digest(old_digest)==OLD_LEAF and digest(public_digest)!=old_digest,
         "TLS_REGISTRY_BASELINE")
    need(private_trust_rehearsed is True and credential_visible is True
         and rollback_verified is True and callable(write_intent),
         "TLS_REGISTRY_HOST_PREREQUISITES")
    state,cid=old_observation(call,guard,old_digest)
    need(cid==ident(expected_id),"TLS_REGISTRY_ID_DRIFT")
    intent={"schema":"KMJ_PUBLIC_TLS_INPLACE_INTENT_V1","certificate_id":cid,
            "old_state":state,"old_leaf_sha256":old_digest,"public_leaf_sha256":public_digest,
            "public_cutover":False}
    need(guard() is True and write_intent(intent) is True,"TLS_REGISTRY_INTENT_NOT_DURABLE")
    # Recheck both registry identity and certificate state after journalling.
    need(old_observation(call,guard,old_digest)==(state,cid),"TLS_REGISTRY_PREWRITE_DRIFT")
    new=update(call,guard,state,cid,public_fields())
    need(public_observation(call,guard)==(new,cid),"TLS_REGISTRY_POSTWRITE_DRIFT")
    return {"scope":"RECOVERY_REGISTRY_ONLY","certificate_id":cid,
            "old_leaf_sha256":old_digest,"expected_public_leaf_sha256":public_digest,
            "certificate_file_readback":True,
            "private_key_registry_readback_verified":False,
            "private_key_host_attestation_required":True,
            "systemd_credential_restart_and_tls_reload_verified":False,
            "public_tls_handshake_verified":False,
            "public_cutover":False,"production_ready":False}
def rollback(call,guard,write_intent,*,expected_id,old_digest,old_certificate_pem,
             old_private_key,rollback_material_verified):
    """Separately authorized recovery ONLY after fresh exact file readback.

    The old key is obtained and verified locally by the signed adapter,
    never read from the registry, logged, or returned. No blind replay.
    If the result is uncertain, preserve journal and stop for readback.
    """
    need(digest(old_digest)==OLD_LEAF and leaf(old_certificate_pem)==old_digest
         and type(old_private_key) is str and 0<len(old_private_key)<=16384
         and rollback_material_verified is True and callable(write_intent),
         "TLS_REGISTRY_ROLLBACK_MATERIAL")
    state,cid=public_observation(call,guard)
    need(cid==ident(expected_id),"TLS_REGISTRY_ROLLBACK_ID")
    need(guard() is True and write_intent({"schema":"KMJ_PUBLIC_TLS_ROLLBACK_INTENT_V1",
        "certificate_id":cid,"old_state":state,"old_leaf_sha256":old_digest,
        "public_cutover":False}) is True,"TLS_REGISTRY_ROLLBACK_INTENT")
    need(public_observation(call,guard)==(state,cid),"TLS_REGISTRY_ROLLBACK_DRIFT")
    fields={"certificate":{"@type":"Text","value":old_certificate_pem},
            "privateKey":{"@type":"Text","secret":old_private_key}}
    new=update(call,guard,state,cid,fields)
    need(old_observation(call,guard,old_digest)==(new,cid),"TLS_REGISTRY_ROLLBACK_READBACK")
    return {"scope":"RECOVERY_REGISTRY_ROLLBACK_ONLY","certificate_id":cid,
            "old_leaf_sha256":old_digest,"private_tls_handshake_verified":False,
            "public_cutover":False,"production_ready":False}
