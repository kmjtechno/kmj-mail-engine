#!/usr/bin/python3
"""Staging-only in-place Certificate transaction, no standalone executor.

An independently reviewed root driver must supply the actual staging recovery
transport (127.0.0.1:28444), fresh signed renewal, exclusive staging writer
guard, verified old/new keypairs and durable rollback journal. Never access
production recovery or ask for privateKey from the registry. The signed driver
must verify the live TLS handshakes and actual delivery after this transaction.
"""
import hashlib
import json
import re
import ssl

HOST="mail.kmj-elite-staging.test"
HEX=re.compile(r"[0-9a-f]{64}")
ID=re.compile(r"[A-Za-z0-9_-]{1,255}")
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(doc):return (json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def identifier(v):
    need(type(v) is str and ID.fullmatch(v),"STAGING_TLS_ID")
    return v
def leaf(pem):
    need(type(pem) is str and 0<len(pem)<=16384 and
         pem.count("-----BEGIN CERTIFICATE-----")==pem.count("-----END CERTIFICATE-----")==1,
         "STAGING_TLS_CERT_FORMAT")
    try:return sha(ssl.PEM_cert_to_DER_cert(pem.strip()))
    except (ValueError,UnicodeError):raise Refused("STAGING_TLS_CERT_FORMAT") from None
def fields(pem,key,*,leaf_sha,pem_sha,key_sha):
    need(all(type(x) is str and HEX.fullmatch(x) for x in (leaf_sha,pem_sha,key_sha))
         and leaf(pem)==leaf_sha and sha(pem.encode("ascii"))==pem_sha,
         "STAGING_TLS_LEAF_PIN")
    need(type(key) is str and 100<=len(key)<=16384 and
         key.startswith("-----BEGIN PRIVATE KEY-----\n") and
         key.rstrip().endswith("-----END PRIVATE KEY-----") and
         sha(key.encode("ascii"))==key_sha,"STAGING_TLS_KEY_PIN")
    return {"certificate":{"@type":"Text","value":pem},
            "privateKey":{"@type":"Text","secret":key}}
def guarded(call,guard,obj,op,args):
    need(callable(call) and callable(guard) and guard() is True,"STAGING_TLS_AUTHORITY")
    try:reply=call(obj,op,args)
    except Exception:
        raise Refused("STAGING_TLS_WRITE_UNCERTAIN" if op=="set" else "STAGING_TLS_READ_FAILED") from None
    need(guard() is True,"STAGING_TLS_AUTHORITY_LOST")
    need(type(reply) is dict and not {"state","oldState","newState"}&set(reply)
         and not any(reply.get(x) for x in ("notFound","notCreated","notUpdated","notDestroyed")),
         "STAGING_TLS_STATELESS_RESPONSE")
    return reply
def one(reply,expected):
    need(set(reply)<={"accountId","list","notFound"} and reply.get("notFound",[])==[]
         and type(reply.get("list")) is list and len(reply["list"])==1
         and type(reply["list"][0]) is dict and set(reply["list"][0])==expected,
         "STAGING_TLS_EXACT_PROJECTION")
    return reply["list"][0]
def observe(call,guard,*,system_id,certificate_id):
    system_id=identifier(system_id);certificate_id=identifier(certificate_id)
    s=one(guarded(call,guard,"SystemSettings","get",
                  {"ids":[system_id],"properties":["id","defaultHostname","defaultCertificateId","includeSecrets"]}),
          {"id","defaultHostname","defaultCertificateId","includeSecrets"})
    need(s=={"id":system_id,"defaultHostname":HOST,"defaultCertificateId":certificate_id,
             "includeSecrets":False},"STAGING_TLS_DEFAULT_IDENTITY")
    c=one(guarded(call,guard,"Certificate","get",{"properties":["id","certificate"]}),
          {"id","certificate"})
    v=c["certificate"]
    need(c["id"]==certificate_id and type(v) is dict and set(v)=={"@type","value"}
         and v["@type"]=="Text","STAGING_TLS_CERT_IDENTITY")
    digest=leaf(v["value"])
    return {"system_id":system_id,"certificate_id":certificate_id,
            "hostname":HOST,"leaf_der_sha256":digest,"secret_export_enabled":False}
def rotate(call,guard,journal,*,system_id,certificate_id,prior_projection_sha,
           prior_leaf_sha,new_leaf_sha,new_pem,new_key,new_pem_sha,new_key_sha,
           signed_request_sha,rollback_material_verified,mode="apply"):
    need(mode in ("apply","rollback") and rollback_material_verified is True
         and callable(journal) and all(type(x) is str and HEX.fullmatch(x) for x in
              (prior_projection_sha,prior_leaf_sha,new_leaf_sha,signed_request_sha))
         and new_leaf_sha!=prior_leaf_sha,"STAGING_TLS_PREREQUISITES")
    value=fields(new_pem,new_key,leaf_sha=new_leaf_sha,pem_sha=new_pem_sha,key_sha=new_key_sha)
    def read():return observe(call,guard,system_id=system_id,certificate_id=certificate_id)
    previous=read()
    need(previous["leaf_der_sha256"]==prior_leaf_sha and sha(canonical(previous))==prior_projection_sha,
         "STAGING_TLS_PREDECESSOR_DRIFT")
    intent={"schema":"KMJ_STAGING_TLS_INPLACE_INTENT_V1","mode":mode,
            "signed_request_sha256":signed_request_sha,"previous_projection_sha256":prior_projection_sha,
            "previous_leaf_der_sha256":prior_leaf_sha,"next_leaf_der_sha256":new_leaf_sha,
            "next_pem_sha256":new_pem_sha,"next_key_sha256":new_key_sha,"public_cutover":False}
    need(guard() is True and journal(intent) is True,"STAGING_TLS_INTENT_NOT_DURABLE")
    need(read()==previous,"STAGING_TLS_PREWRITE_DRIFT")
    # Single stateless update. No CAS, no create/destroy, no retry. On uncertain
    # acknowledgement retain the journal and require fresh independent readback.
    reply=guarded(call,guard,"Certificate","set",{"update":{certificate_id:value}})
    need(type(reply.get("updated")) is dict and set(reply["updated"])=={certificate_id}
         and not reply.get("created") and not reply.get("destroyed"),
         "STAGING_TLS_UPDATE_UNCERTAIN")
    expected=dict(previous,leaf_der_sha256=new_leaf_sha)
    need(read()==expected,"STAGING_TLS_POSTWRITE_DRIFT")
    need(journal({"schema":"KMJ_STAGING_TLS_PUBLIC_READBACK_V1","mode":mode,
                  "signed_request_sha256":signed_request_sha,
                  "projection_sha256":sha(canonical(expected)),"public_cutover":False}) is True,
         "STAGING_TLS_COMPLETION_JOURNAL_REQUIRED")
    return {"scope":"PRIVATE_STAGING_REGISTRY_ONLY","mode":mode,
            "public_certificate_readback_verified":True,
            "projection_sha256":sha(canonical(expected)),
            "private_key_registry_readback_verified":False,
            "live_tls_verified":False,"service_start_authorized":False,
            "production_ready":False,"public_cutover":False}
