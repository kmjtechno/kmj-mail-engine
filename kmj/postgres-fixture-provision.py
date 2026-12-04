#!/usr/bin/env python3
"""Private fixture-only JMAP provisioning payloads; no production endpoint or I/O."""
import re
from pathlib import Path

DOMAIN = "kmj-qualification.test"
HOST = "mail." + DOMAIN
CORE = "urn:ietf:params:jmap:core"
REGISTRY = "urn:stalwart:jmap"
ID = re.compile(r"[A-Za-z0-9_-]{1,255}\Z")
SECRET = re.compile(r"[A-Za-z0-9_-]{32,128}\Z")


def need(ok):
    if not ok:
        raise ValueError("INVALID_SYNTHETIC_PROVISION_INPUT")


def port(value):
    need(type(value) is int and 1024 <= value <= 65535)
    return value


def opaque(value):
    need(isinstance(value, str) and ID.fullmatch(value) is not None)
    return value


def secret(value):
    need(isinstance(value, str) and SECRET.fullmatch(value) is not None)
    return value


def bootstrap(pg_port, pg_password, log_dir):
    """Properties for x:Bootstrap/set in a never-initialized private PG cluster."""
    log_dir = Path(log_dir)
    need(log_dir.is_absolute() and log_dir.parts[:2] == ("/", "tmp")
         and ".." not in log_dir.parts and len(log_dir.parts) >= 3)
    return {"defaultHostname": HOST, "defaultDomain": DOMAIN,
            "requestTlsCertificate": False, "generateDkimKeys": False,
            "dataStore": {"@type": "PostgreSql", "host": "127.0.0.1",
                          "port": port(pg_port), "database": "kmj_source",
                          "authUsername": "kmj_source",
                          "authSecret": {"@type": "Value", "secret": secret(pg_password)},
                          "poolMaxConnections": 4, "useTls": False, "allowInvalidCerts": False},
            "blobStore": {"@type": "Default"}, "searchStore": {"@type": "Default"},
            "inMemoryStore": {"@type": "Default"}, "directory": {"@type": "Internal"},
            "dnsServer": {"@type": "Manual"},
            "tracer": {"@type": "Log", "path": str(log_dir), "prefix": "kmj-fixture.log",
                       "ansi": False, "enable": True}}


def listeners(smtp_port, imap_port, jmap_port):
    ports = tuple(port(p) for p in (smtp_port, imap_port, jmap_port))
    need(len(set(ports)) == 3)
    return {"kmj-" + protocol: {"name": "kmj-" + protocol,
            "protocol": protocol, "bind": {f"127.0.0.1:{p}": True},
            "useTls": True, "implicitTls": implicit, "socketReusePort": False,
            "maxConnections": 16}
            for protocol, p, implicit in zip(("smtp", "imap", "http"), ports, (False, True, True))}


def accounts(domain_id, alpha, beta):
    opaque(domain_id)
    secret(alpha)
    secret(beta)
    need(alpha != beta)
    return {name: {"@type": "User", "name": name, "domainId": domain_id,
                   "roles": {"@type": "User"},
                   "credentials": {"0": {"@type": "Password", "secret": password}}}
            for name, password in (("alpha", alpha), ("beta", beta))}


def certificate(cert_pem, key_pem):
    need(isinstance(cert_pem, str) and 100 <= len(cert_pem) <= 16384
         and cert_pem.startswith("-----BEGIN CERTIFICATE-----")
         and cert_pem.rstrip().endswith("-----END CERTIFICATE-----"))
    need(isinstance(key_pem, str) and 100 <= len(key_pem) <= 16384
         and key_pem.startswith("-----BEGIN PRIVATE KEY-----")
         and key_pem.rstrip().endswith("-----END PRIVATE KEY-----"))
    # Server-side certificate validation derives SAN/issuer/validity.
    return {"certificate": {"@type": "Text", "value": cert_pem},
            "privateKey": {"@type": "Text", "secret": key_pem}}


def identity(domain_id, certificate_id):
    return {"defaultHostname": HOST, "defaultDomainId": opaque(domain_id),
            "defaultCertificateId": opaque(certificate_id), "maxConnections": 64}


def inbound_auth(smtp_port):
    """Model port-25 inbound semantics on one disposable high-port listener."""
    return {"require": {"else": f"local_port != 25 && local_port != {port(smtp_port)}"}}


def search_settings():
    """Preserve default email fields and enable parsed header index for the fixture."""
    return {"indexEmail": True, "indexEmailFields": {
        field: True for field in ("from", "to", "cc", "bcc", "subject",
                                  "body", "attachment", "headers")}}


def restore_reindex(account_ids):
    """Schedule exactly the two synthetic accounts, not randomized global fanout."""
    need(isinstance(account_ids, dict) and set(account_ids) == {"alpha", "beta"})
    ids = {name: opaque(value) for name, value in account_ids.items()}
    need(len(set(ids.values())) == 2)
    return {name: {"@type": "AccountMaintenance", "accountId": aid,
                   "maintenanceType": "reindex",
                   "status": {"@type": "Pending", "due": "2026-01-01T00:00:00Z"}}
            for name, aid in ids.items()}


def request(object_name, operation, args):
    allowed = {"Bootstrap": {"get", "set"}, "Domain": {"get", "query"},
               "Account": {"set"}, "NetworkListener": {"get", "set"},
               "Certificate": {"set"}, "SystemSettings": {"get", "set"},
               "MtaStageAuth": {"get", "set"}, "Search": {"get", "set"}, "Task": {"set", "get"}}
    need(operation in allowed.get(object_name, set()) and isinstance(args, dict))
    method = f"x:{object_name}/{operation}"
    return {"using": [CORE, REGISTRY], "methodCalls": [[method, args, "fixture"]]}


def response(payload, method):
    """Validate exact method envelope; never pass an error object as success."""
    need(isinstance(payload, dict))
    rows = payload.get("methodResponses")
    need(isinstance(rows, list) and len(rows) == 1)
    row = rows[0]
    need(isinstance(row, list) and len(row) == 3 and row[0] == method
         and row[2] == "fixture" and isinstance(row[1], dict))
    result = row[1]
    need(not any(result.get(field) for field in ("notCreated", "notUpdated", "notDestroyed", "notFound")))
    return result


def created_ids(result, expected):
    created = result.get("created")
    need(isinstance(created, dict) and set(created) == set(expected))
    ids = {}
    for name in expected:
        need(isinstance(created[name], dict))
        ids[name] = opaque(created[name].get("id"))
    need(len(set(ids.values())) == len(ids))
    return ids
