#!/usr/bin/python3
"""Exact DNS/MX successor transaction for a separately signed recovery driver.

Existing private candidate forbids external DNS and SMTP. This module changes
ONLY a known System resolver to one qualified local TCP resolver, and the
existing direct MX route to IPv4-only. It never changes the route selection
expression, creates a relay, enables secret export, or disables DNSSEC/DANE,
MTA-STS, spam checks or TLS policy. No shell, socket, CLI or host activation.

Pinned Stalwart source 052c22c7e25eb66057a0c99593dc7804e4aadf2a:
- schema/structs.rs DnsResolver, DnsResolverCustom, MtaRouteMx
- schema/structs_impl.rs defaults/typed JSON patch, MtaOutboundStrategy
- types/list.rs List is an object with numeric-string keys (NOT an array)
- types/duration.rs Duration is milliseconds (NOT a string).
A physical DNSSEC-capable, DNSBL-compatible TCP resolver and signed UID
egress fence are prerequisites, not proven by this registry transaction.
"""
import copy
import hashlib
import json
import re

SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
RESOLVER="127.0.0.53"
BIND_PORTS=(3527,3528,3529,3530,3993,3994,38443)
CONNECT_TCP_PORTS=(25,53,55433,7357)
COMMON={"attempts","maxConcurrentRequests","enableEdns",
        "preserveIntermediates","timeout","tcpOnError"}
ROUTE_PROPS=("id","@type","name","description","ipLookupStrategy",
             "maxMultihomed","maxMxHosts")
STRATEGY={"else":"'mx'","match":{"0":{"if":"is_local_domain(rcpt_domain)",
                                       "then":"'local'"}}}
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def ident(v):
    need(type(v) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",v),
         "EGRESS_REGISTRY_ID")
    return v
def same(a,b):
    return type(a) is type(b) and (set(a)==set(b) and all(same(a[k],v) for k,v in b.items())
         if type(b) is dict else a==b)
def digest(d):
    return hashlib.sha256((json.dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode()).hexdigest()
def guard_ok(guard):
    need(callable(guard) and guard() is True,"EGRESS_REGISTRY_SIGNED_LEASE")
def exchange(call,guard,obj,op,args):
    need(callable(call) and (obj,op) in {("DnsResolver","get"),("DnsResolver","set"),
         ("MtaRoute","get"),("MtaRoute","set"),("MtaOutboundStrategy","get")},
         "EGRESS_REGISTRY_METHOD")
    guard_ok(guard)
    try:reply=call(obj,op,args)
    except Exception:raise Refused("EGRESS_REGISTRY_TRANSPORT_UNCERTAIN") from None
    guard_ok(guard)
    need(type(reply) is dict and not any(reply.get(k) for k in
         ("notFound","notCreated","notUpdated","notDestroyed")),
         "EGRESS_REGISTRY_REJECTED")
    return reply
def get(call,guard,obj,props,ids=None):
    reply=exchange(call,guard,obj,"get",{"ids":ids,"properties":list(props)})
    rows=reply.get("list");state=ident(reply.get("state"))
    need(type(rows) is list and 1<=len(rows)<=16 and all(type(r) is dict for r in rows),
         "EGRESS_REGISTRY_GET_SCOPE")
    ids=[ident(r.get("id")) for r in rows]
    need(len(set(ids))==len(ids),"EGRESS_REGISTRY_DUPLICATE_ID")
    return {"state":state,"rows":{r["id"]:copy.deepcopy(r) for r in rows}}
def bounded_int(v,lo,hi):
    return type(v) is int and lo<=v<=hi
def resolver(doc):
    need(type(doc) is dict and doc.get("id")=="singleton" and doc.get("@type") in ("System","Custom"),
         "EGRESS_REGISTRY_RESOLVER_TYPE")
    fields={"id","@type"}|COMMON
    if doc["@type"]=="Custom":
        need(set(doc)==fields|{"servers"} and same(doc["servers"],{"0":{
            "protocol":"tcp","address":RESOLVER,"port":53}}),"EGRESS_REGISTRY_RESOLVER_SERVER")
    else:
        # Depending on projection, a field absent from the current variant
        # can be omitted or explicitly null; never accept a stale server list.
        need(set(doc) in (fields,fields|{"servers"}) and doc.get("servers") is None,
             "EGRESS_REGISTRY_RESOLVER_FIELDS")
    need(bounded_int(doc["attempts"],1,8) and bounded_int(doc["maxConcurrentRequests"],1,8)
         and bounded_int(doc["timeout"],1000,30000) and
         all(doc[k] is True for k in ("enableEdns","preserveIntermediates","tcpOnError")),
         "EGRESS_REGISTRY_DNSSEC_COMPATIBILITY")
    return {"id":"singleton","@type":doc["@type"],
            **{k:doc[k] for k in COMMON},
            **({"servers":copy.deepcopy(doc["servers"])} if doc["@type"]=="Custom" else {})}
def routes(rows):
    need(type(rows) is dict and len(rows)==2,"EGRESS_REGISTRY_ROUTE_COUNT")
    by_name={}
    for rid,r in rows.items():
        need(type(r) is dict and r.get("id")==ident(rid)
             and r.get("name") in ("local","mx") and r["name"] not in by_name
             and set(r)<=set(ROUTE_PROPS) and
             {"id","@type","name","description"}<=set(r) and
             (r["description"] is None or (type(r["description"]) is str and len(r["description"])<=512)),
             "EGRESS_REGISTRY_ROUTE_SCOPE")
        if r["name"]=="local":
            need(r["@type"]=="Local" and all(r.get(k) is None for k in
                 ("ipLookupStrategy","maxMultihomed","maxMxHosts")),"EGRESS_REGISTRY_LOCAL_ROUTE")
        else:
            need(r["@type"]=="Mx" and r.get("ipLookupStrategy") in ("v4ThenV6","v4Only")
                 and bounded_int(r.get("maxMultihomed"),1,8)
                 and bounded_int(r.get("maxMxHosts"),1,16),"EGRESS_REGISTRY_DIRECT_MX")
        by_name[r["name"]]=rid
    need(set(by_name)=={"local","mx"},"EGRESS_REGISTRY_ROUTE_NAMES")
    return by_name
def observe(call,guard):
    dns=get(call,guard,"DnsResolver",("id","@type","servers",*sorted(COMMON)),["singleton"])
    need(set(dns["rows"])=={"singleton"},"EGRESS_REGISTRY_DNS_SINGLETON")
    dns["rows"]["singleton"]=resolver(dns["rows"]["singleton"])
    route=get(call,guard,"MtaRoute",ROUTE_PROPS)
    routes(route["rows"])
    strategy=get(call,guard,"MtaOutboundStrategy",("id","route"),["singleton"])
    need(set(strategy["rows"])=={"singleton"} and
         same(strategy["rows"]["singleton"],{"id":"singleton","route":STRATEGY}),
         "EGRESS_REGISTRY_STRATEGY_NOT_DIRECT")
    return {"DnsResolver":dns,"MtaRoute":route,"MtaOutboundStrategy":strategy}
def contents(snapshot):
    return {k:v["rows"] for k,v in snapshot.items()}
def update(call,guard,journal,snapshot,obj,rid,patch,expected_rows,phase):
    need(obj in ("DnsResolver","MtaRoute") and rid in snapshot[obj]["rows"],
         "EGRESS_REGISTRY_UPDATE_SCOPE")
    state=snapshot[obj]["state"]
    intent={"schema":"KMJ_EGRESS_REGISTRY_INTENT_V1","phase":phase,"object":obj,
            "id":rid,"old_state":state,"old_row":copy.deepcopy(snapshot[obj]["rows"][rid]),
            "patch":copy.deepcopy(patch),"public_cutover":False}
    need(journal(copy.deepcopy(intent)) is True and same(observe(call,guard),snapshot),
         "EGRESS_REGISTRY_INTENT_OR_DRIFT")
    reply=exchange(call,guard,obj,"set",{"ifInState":state,"update":{rid:patch}})
    new=ident(reply.get("newState"))
    need(reply.get("oldState")==state and new!=state and
         type(reply.get("updated")) is dict and set(reply["updated"])=={rid}
         and not reply.get("created") and not reply.get("destroyed"),
         "EGRESS_REGISTRY_UPDATE_UNCERTAIN")
    actual=observe(call,guard)
    wanted=copy.deepcopy(contents(snapshot));wanted[obj]=expected_rows
    need(actual[obj]["state"]==new and same(contents(actual),wanted)
         and same(observe(call,guard),actual),"EGRESS_REGISTRY_UPDATE_READBACK")
    need(journal({"schema":"KMJ_EGRESS_REGISTRY_READBACK_V1","phase":phase,"object":obj,
         "snapshot":copy.deepcopy(actual),"public_cutover":False}) is True,
         "EGRESS_REGISTRY_READBACK_JOURNAL")
    return actual
def plan():
    return {"source_sha":SOURCE,"dns_resolver_type":"Custom","resolver_endpoint":{
        "protocol":"tcp","address":RESOLVER,"port":53},
        "mx_route":"v4Only","direct_route_expression":copy.deepcopy(STRATEGY),
        "required_tcp_bind_ports":list(BIND_PORTS),"required_tcp_connect_ports":list(CONNECT_TCP_PORTS),
        "ipv6_and_udp_socket_creation_remain_denied":True,
        "destination_uid_fence_and_local_route_exclusion_required":True,
        "resolver_dnssec_dnsbl_capability_and_actual_dane_required":True,
        "mta_sts_https_policy_requires_separate_safe_qualification":True,
        "actual_native_restart_required":True,"external_delivery_verified":False,
        "host_mutation":False,"public_cutover":False,"production_ready":False}
def apply(call,guard,journal,*,expected_snapshot_sha256,resolver_dnssec_dnsbl_verified,
          uid_egress_fence_verified,backup_restore_verified):
    need(callable(journal) and resolver_dnssec_dnsbl_verified is True
         and uid_egress_fence_verified is True and backup_restore_verified is True,
         "EGRESS_REGISTRY_HOST_PREREQUISITES")
    before=observe(call,guard)
    need(digest(before)==expected_snapshot_sha256,"EGRESS_REGISTRY_SIGNED_BASELINE")
    old=before["DnsResolver"]["rows"]["singleton"];names=routes(before["MtaRoute"]["rows"])
    mid=names["mx"];old_route=before["MtaRoute"]["rows"][mid]
    need(old["@type"]=="System" and old_route["ipLookupStrategy"]=="v4ThenV6",
         "EGRESS_REGISTRY_PREDECESSOR")
    newdns=dict(old,**{"@type":"Custom","servers":{"0":{"protocol":"tcp","address":RESOLVER,"port":53}}})
    patch={k:v for k,v in newdns.items() if k!="id"}
    # This is a recoverable isolated two-write sequence, not an atomic
    # multi-object DB transaction. Any uncertain result retains the journal.
    first=update(call,guard,journal,before,"DnsResolver","singleton",patch,
                 {"singleton":newdns},"APPLY_TCP_DNS")
    wanted=copy.deepcopy(first["MtaRoute"]["rows"]);wanted[mid]["ipLookupStrategy"]="v4Only"
    after=update(call,guard,journal,first,"MtaRoute",mid,{"ipLookupStrategy":"v4Only"},
                 wanted,"APPLY_DIRECT_IPV4_MX")
    receipt={"schema":"KMJ_EGRESS_REGISTRY_COMPLETE_V1","before":before,"after":after,
             "public_cutover":False}
    need(journal(copy.deepcopy(receipt)) is True,"EGRESS_REGISTRY_COMPLETION_JOURNAL")
    return receipt
def rollback(call,guard,journal,record,*,expected_record_sha256,backup_restore_verified):
    need(type(record) is dict and set(record)=={"schema","before","after","public_cutover"}
         and record["schema"]=="KMJ_EGRESS_REGISTRY_COMPLETE_V1"
         and record["public_cutover"] is False and callable(journal)
         and backup_restore_verified is True and digest(record)==expected_record_sha256,
         "EGRESS_REGISTRY_ROLLBACK_RECORD")
    before,after=record["before"],record["after"]
    actual=observe(call,guard)
    need(same(actual,after),"EGRESS_REGISTRY_ROLLBACK_DRIFT")
    old=resolver(before["DnsResolver"]["rows"]["singleton"])
    names=routes(before["MtaRoute"]["rows"]);mid=names["mx"]
    need(old["@type"]=="System" and before["MtaRoute"]["rows"][mid]["ipLookupStrategy"]=="v4ThenV6",
         "EGRESS_REGISTRY_ROLLBACK_PREDECESSOR")
    wanted_dns=dict(old,**{"@type":"Custom","servers":{"0":{
         "protocol":"tcp","address":RESOLVER,"port":53}}})
    wanted=copy.deepcopy(contents(before));wanted["DnsResolver"]["singleton"]=wanted_dns
    wanted["MtaRoute"][mid]["ipLookupStrategy"]="v4Only"
    need(same(contents(after),wanted),"EGRESS_REGISTRY_ROLLBACK_SCOPE")
    first=update(call,guard,journal,actual,"MtaRoute",mid,{"ipLookupStrategy":"v4ThenV6"},
                 before["MtaRoute"]["rows"],"ROLLBACK_MX")
    second=update(call,guard,journal,first,"DnsResolver","singleton",
                 {k:v for k,v in old.items() if k!="id"},before["DnsResolver"]["rows"],"ROLLBACK_DNS")
    need(same(contents(second),contents(before)),"EGRESS_REGISTRY_ROLLBACK_READBACK")
    return {"scope":"RECOVERY_REGISTRY_ROLLBACK_ONLY","registry_rollback_verified":True,
            "public_cutover":False,"production_ready":False}
