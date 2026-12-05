#!/usr/bin/python3
"""Private recovery orchestration for a separately admitted, guarded service.

No direct CLI, process start, privilege change or host configuration. The
supervisor must supply an already authenticated, fixed private transport and
a verified stop/start boundary. Never use arbitrary endpoints or log payloads.
"""
import importlib.util
import json
from pathlib import Path

_SPEC=importlib.util.spec_from_file_location("private_bootstrap_contract",
    Path(__file__).with_name("elite-private-bootstrap-contract.py"))
contract=importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(contract)

def need(ok,code):
    contract.need(ok,code)

def singleton(result):
    row=contract.rows(result,1)[0]
    return contract.identifier(row.get("id"))

def call(transport,obj,op,args):
    # The caller is responsible for actual authenticated transport and proving
    # service identity. This interface never selects a host, port or URL.
    body=contract.request(obj,op,args)
    raw=transport(json.dumps(body,separators=(",",":")).encode())
    return contract.response(raw,obj,op)

def initial_bootstrap(transport,raw_config,config_digest):
    """Phase 1: only in verified bootstrap mode with no prior registry."""
    props=contract.bootstrap_properties(raw_config,config_digest)
    initial=call(transport,"Bootstrap","get",{})
    boot=singleton(initial)
    result=call(transport,"Bootstrap","set",{"update":{boot:props}})
    contract.require_updated(result,boot)
    # The caller must stop recovery and verify persisted native datastore
    # config and DB identity before starting a new recovery instance.
    return {"bootstrap_id":boot,"config_digest":config_digest,
            "bootstrap_update_acknowledged":True,"registry_verified":False,
            "restart_and_readback_required":True}

def certificate_payload(cert_pem,key_pem):
    need(type(cert_pem) is str and 100<=len(cert_pem)<=16384 and
         cert_pem.startswith("-----BEGIN CERTIFICATE-----\n") and
         cert_pem.rstrip().endswith("-----END CERTIFICATE-----"),
         "INVALID_PRIVATE_CERTIFICATE")
    need(type(key_pem) is str and 100<=len(key_pem)<=16384 and
         key_pem.startswith("-----BEGIN PRIVATE KEY-----\n") and
         key_pem.rstrip().endswith("-----END PRIVATE KEY-----"),
         "INVALID_PRIVATE_KEY_FORMAT")
    # Local PKI builder and live TLS tests must independently verify the pair.
    return {"certificate":{"@type":"Text","value":cert_pem},
            "privateKey":{"@type":"Text","secret":key_pem}}

def provision_registry(transport,bootstrap_id,cert_pem,key_pem,alpha,beta):
    """Phase 2: exact fresh private registry; abort on any unexpected state.

    Does not modify SMTP authentication or permit external relay. If a step
    fails after writes, the root supervisor must stop the private service and
    preserve evidence; no arbitrary delete or retry on a partial registry.
    """
    contract.identifier(bootstrap_id)
    contract.valid_secret(alpha);contract.valid_secret(beta)
    need(alpha!=beta,"ACCOUNT_SECRETS_NOT_DISTINCT")
    certificate=certificate_payload(cert_pem,key_pem)
    domain=contract.require_domain(call(transport,"Domain","get",
        {"properties":["id","name"]}))
    contract.require_empty_listeners(call(transport,"NetworkListener","get",
        {"properties":["id","name"]}))
    contract.rows(call(transport,"Certificate","get",{"properties":["id"]}),0)
    native_admin=contract.require_native_admin(call(transport,"Account","get",
        {"properties":["id","@type","name","domainId","roles","description"]}),domain)
    # The existing fixture uses the native singleton bootstrap ID.
    before=contract.rows(call(transport,"SystemSettings","get",
        {"ids":[bootstrap_id],"properties":["id","defaultHostname","defaultDomainId"]}),1)[0]
    need(before.get("id")==bootstrap_id and before.get("defaultHostname")==contract.HOST and
         before.get("defaultDomainId")==domain,"INITIAL_SYSTEM_IDENTITY_MISMATCH")
    cert=contract.created_ids(call(transport,"Certificate","set",
        {"create":{"private":certificate}}),("private",))["private"]
    account_ids=contract.created_ids(call(transport,"Account","set",
        {"create":contract.accounts(domain,alpha,beta)}),contract.NAMES)
    need(native_admin not in account_ids.values(),"NATIVE_ADMIN_COLLISION")
    contract.require_account_readback(call(transport,"Account","get",
        {"ids":list(account_ids.values()),"properties":["id","@type","name","domainId","roles"]}),
        account_ids,domain)
    contract.require_updated(call(transport,"SystemSettings","set",
        {"update":{bootstrap_id:contract.identity(domain,cert)}}),bootstrap_id)
    contract.require_identity(call(transport,"SystemSettings","get",{"ids":[bootstrap_id],
        "properties":["id","defaultHostname","defaultDomainId","defaultCertificateId","maxConnections"]}),
        domain,cert)
    listeners=contract.listeners()
    ids=contract.created_ids(call(transport,"NetworkListener","set",{"create":listeners}),
        tuple(listeners))
    contract.require_listener_readback(call(transport,"NetworkListener","get",
        {"properties":["id","name","protocol","bind","useTls","implicitTls",
                        "socketReusePort","maxConnections"]}),ids)
    observed=contract.rows(call(transport,"Account","get",{"properties":
        ["id","@type","name","domainId","roles","description"]}),3)
    native=[r for r in observed if r.get("id")==native_admin]
    need(contract.require_native_admin({"list":native},domain)==native_admin and
         {r.get("id") for r in observed}=={native_admin,*account_ids.values()},
         "FINAL_ACCOUNT_SET_MISMATCH")
    # No receipt, no success assertion for TLS or running protocol health.
    return {"domain_id":domain,"account_ids":account_ids,"listener_ids":ids,
            "registry_readback_verified":True,"actual_tls_verified":False,
            "actual_protocol_sessions_verified":False,"recovery_shutdown_required":True,
            "production_ready":False}

# This module deliberately has no main or transport credentials.
