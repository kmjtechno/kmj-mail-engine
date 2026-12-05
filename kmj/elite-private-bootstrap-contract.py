#!/usr/bin/python3
"""Private Elite registry provisioning and readback contract (no host I/O).

Only constructs/validates native JMAP request/response data. The reviewed,
separately admitted recovery transport and service launcher must supply actual
responses. Never reads secrets from files, opens sockets, writes the registry,
starts a process, or grants admission. Callers must not log returned payloads.
"""
import hashlib
import json
import re

DOMAIN = "kmj-elite-staging.test"
HOST = "mail." + DOMAIN
DB = "kmj_mail_engine_staging"
ROLE = "kmj_mail_engine_staging_svc"
LOG_DIR = "/var/lib/kmj-mail-engine/staging/logs"
BIND = "127.0.0.1"
CORE = "urn:ietf:params:jmap:core"
REGISTRY = "urn:stalwart:jmap"
PORTS = {"smtp":2527,"imap":1993,"http":28443}
NAMES = ("alpha","beta")
IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,255}\Z")
SECRET = re.compile(r"[A-Za-z0-9_-]{32,128}\Z")
CONFIG_FIELDS = frozenset(("@type","host","port","database","authUsername",
    "authSecret","poolMaxConnections","useTls","allowInvalidCerts"))
METHODS = {"Bootstrap":{"get","set"},"Domain":{"get"},"Account":{"get","set"},
           "Certificate":{"get","set"},"SystemSettings":{"get","set"},
           "NetworkListener":{"get","set"},"MtaStageAuth":{"get"}}
MAX_JSON = 262144

class ContractError(ValueError):
    pass

def need(ok, code):
    if not ok:
        raise ContractError(code)

def identifier(x):
    need(type(x) is str and IDENTIFIER.fullmatch(x) is not None,"INVALID_REGISTRY_ID")
    return x

def valid_secret(x):
    need(type(x) is str and SECRET.fullmatch(x) is not None,"INVALID_PRIVATE_SECRET")
    return x

def strict_json(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_JSON,"INVALID_JSON_SIZE")
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"DUPLICATE_JSON_FIELD")
            out[k]=v
        return out
    def reject_constant(_):
        raise ContractError("INVALID_JSON_CONSTANT")
    try:
        return json.loads(raw.decode("utf-8","strict"),object_pairs_hook=unique,
                          parse_constant=reject_constant)
    except (UnicodeError,json.JSONDecodeError):
        raise ContractError("INVALID_JSON") from None

def datastore(raw, expected_sha256):
    need(type(raw) is bytes and len(raw)<=8192 and
         type(expected_sha256) is str and
         hashlib.sha256(raw).hexdigest()==expected_sha256,"CONFIG_DIGEST_MISMATCH")
    cfg=strict_json(raw)
    need(type(cfg) is dict and set(cfg)==CONFIG_FIELDS,"CONFIG_FIELDS")
    need(cfg["@type"]=="PostgreSql" and cfg["host"]==BIND and
         type(cfg["port"]) is int and 1<=cfg["port"]<=65535 and
         cfg["port"] not in PORTS.values() and
         cfg["database"]==DB and cfg["authUsername"]==ROLE and
         type(cfg["poolMaxConnections"]) is int and cfg["poolMaxConnections"]==4 and
         cfg["useTls"] is False and cfg["allowInvalidCerts"] is False,
         "DEDICATED_DATASTORE_REQUIRED")
    secret=cfg["authSecret"]
    need(type(secret) is dict and set(secret)=={"@type","secret"} and
         secret["@type"]=="Value","CONFIG_SECRET_FIELDS")
    valid_secret(secret["secret"])
    return cfg

def persisted_datastore(original_raw, original_digest, persisted_raw):
    """Compare exact native Community serialization, including safe defaults."""
    original=datastore(original_raw,original_digest)
    persisted=strict_json(persisted_raw)
    expected=dict(original,connectTimeout=15000,responseTimeout=120000,
                  poolRecyclingMethod="fast",options=None)
    need(type(persisted) is dict and set(persisted)==set(expected),
         "PERSISTED_NATIVE_FIELDS_MISMATCH")
    need(json.dumps(persisted,sort_keys=True,separators=(",",":"))==
         json.dumps(expected,sort_keys=True,separators=(",",":")),
         "PERSISTED_NATIVE_VALUE_MISMATCH")
    return original

def require_native_admin(result,domain_id):
    row=rows(result,1)[0]
    need(row.get("name")=="admin" and row.get("@type")=="User"
         and row.get("domainId")==domain_id and row.get("roles")=={"@type":"Admin"}
         and row.get("description")=="System administrator",
         "UNEXPECTED_EXISTING_REGISTRY_ACCOUNT")
    return identifier(row.get("id"))

def bootstrap_properties(raw, expected_sha256):
    return {"defaultHostname":HOST,"defaultDomain":DOMAIN,
            "requestTlsCertificate":False,"generateDkimKeys":False,
            "dataStore":datastore(raw,expected_sha256),
            "blobStore":{"@type":"Default"},"searchStore":{"@type":"Default"},
            "inMemoryStore":{"@type":"Default"},"directory":{"@type":"Internal"},
            "dnsServer":{"@type":"Manual"},
            "tracer":{"@type":"Log","path":LOG_DIR,
                      "prefix":"kmj-private.log","ansi":False,"enable":True}}

def listeners():
    return {"kmj-"+proto:{"name":"kmj-"+proto,"protocol":proto,
        "bind":{f"{BIND}:{port}":True},"useTls":True,
        "implicitTls":proto!="smtp","socketReusePort":False,"maxConnections":16}
        for proto,port in PORTS.items()}

def accounts(domain_id, alpha, beta):
    identifier(domain_id)
    valid_secret(alpha);valid_secret(beta)
    need(alpha!=beta,"ACCOUNT_SECRETS_NOT_DISTINCT")
    return {name:{"@type":"User","name":name,"domainId":domain_id,
                  "roles":{"@type":"User"},
                  "credentials":{"0":{"@type":"Password","secret":password}}}
            for name,password in zip(NAMES,(alpha,beta))}

def identity(domain_id, cert_id):
    return {"defaultHostname":HOST,"defaultDomainId":identifier(domain_id),
            "defaultCertificateId":identifier(cert_id),"maxConnections":64}

def request(obj,operation,args):
    need(type(obj) is str and type(operation) is str and
         operation in METHODS.get(obj,set()) and type(args) is dict,
         "METHOD_NOT_ALLOWED")
    return {"using":[CORE,REGISTRY],
            "methodCalls":[[f"x:{obj}/{operation}",args,"kmj-private"]]}

def response(raw,obj,operation):
    # Also reject unknown methods on the response path.
    request(obj,operation,{})
    payload=strict_json(raw)
    need(type(payload) is dict,"RESPONSE_TYPE")
    rows=payload.get("methodResponses")
    need(type(rows) is list and len(rows)==1 and type(rows[0]) is list and
         len(rows[0])==3,"RESPONSE_ENVELOPE")
    method,result,tag=rows[0]
    need(method==f"x:{obj}/{operation}" and tag=="kmj-private" and
         type(result) is dict,"RESPONSE_METHOD_OR_TAG")
    for field in ("notCreated","notUpdated","notDestroyed","notFound"):
        if field in result:
            need(type(result[field]) in (dict,list) and len(result[field])==0,
                 "REGISTRY_OPERATION_REJECTED")
    return result

def require_updated(result,obj_id):
    identifier(obj_id)
    need(type(result) is dict and type(result.get("updated")) is dict and
         set(result["updated"])=={obj_id},"EXACT_UPDATE_NOT_PROVEN")

def created_ids(result,names):
    need(type(result) is dict and type(result.get("created")) is dict and
         set(result["created"])==set(names),"EXACT_CREATE_NOT_PROVEN")
    out={}
    for name in names:
        row=result["created"][name]
        need(type(row) is dict,"CREATED_ID_MISSING")
        out[name]=identifier(row.get("id"))
    need(len(set(out.values()))==len(out),"DUPLICATE_CREATED_ID")
    return out

def rows(result, count):
    need(type(result) is dict and type(result.get("list")) is list and
         len(result["list"])==count and
         all(type(row) is dict for row in result["list"]),"READBACK_COUNT_MISMATCH")
    return result["list"]

def require_empty_listeners(result):
    rows(result,0)

def require_domain(result):
    row=rows(result,1)[0]
    need(row.get("name")==DOMAIN,"PRIVATE_DOMAIN_MISMATCH")
    return identifier(row.get("id"))

def require_identity(result,domain_id,cert_id):
    row=rows(result,1)[0]
    expected=identity(domain_id,cert_id)
    need(all(row.get(key)==value for key,value in expected.items()),
         "SYSTEM_IDENTITY_READBACK_MISMATCH")

def require_listener_readback(result, ids):
    expected=listeners()
    need(type(ids) is dict and set(ids)==set(expected) and
         len(set(identifier(v) for v in ids.values()))==3,"LISTENER_ID_MAPPING")
    observed=rows(result,3)
    by_id={identifier(r.get("id")):r for r in observed}
    need(len(by_id)==3 and set(by_id)==set(ids.values()),"LISTENER_ID_MISMATCH")
    for name,settings in expected.items():
        row=by_id[ids[name]]
        # Exact types matter for JSON booleans and numeric limits.
        for key,value in settings.items():
            actual=row.get(key)
            need(type(actual) is type(value) and actual==value,"LISTENER_SETTINGS_MISMATCH")
        need(all(type(v) is bool and v is True for v in row["bind"].values()),
             "LISTENER_BIND_NOT_EXACT")

def require_account_readback(result, ids, domain_id):
    identifier(domain_id)
    need(type(ids) is dict and set(ids)==set(NAMES) and
         len(set(identifier(v) for v in ids.values()))==2,"ACCOUNT_ID_MAPPING")
    observed=rows(result,2)
    by_id={identifier(r.get("id")):r for r in observed}
    need(len(by_id)==2 and set(by_id)==set(ids.values()),"ACCOUNT_ID_MISMATCH")
    for name in NAMES:
        row=by_id[ids[name]]
        need(row.get("name")==name and row.get("domainId")==domain_id and
             row.get("@type")=="User" and row.get("roles")=={"@type":"User"},
             "PRIVATE_ACCOUNT_READBACK_MISMATCH")

# No main entrypoint. These functions cannot authorize or execute recovery.
