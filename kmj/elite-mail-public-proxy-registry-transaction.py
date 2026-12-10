#!/usr/bin/python3
"""Exact dedicated proxy-listener registry transaction in isolated recovery.

A separately reviewed signed host executor must supply the recovery transport,
exclusive lease, verified confined listener/UID fence and rollback journal.
This module does not start a service, bind a socket, change DNS or publish
mail. Existing three private listeners must remain byte-for-byte unchanged.
An uncertain write is never replayed or treated as ownership.
"""
import copy
import re

class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def ident(x):
    need(type(x) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",x),
         "PROXY_REGISTRY_ID")
    return x

def private_specs():
    return {"kmj-prod-"+p:{"name":"kmj-prod-"+p,"protocol":p,
        "bind":{"127.0.0.1:"+str(port):True},"useTls":True,
        "implicitTls":p!="smtp","socketReusePort":False,"maxConnections":32}
        for p,port in (("smtp",3527),("imap",3993),("http",38443))}

def proxy_specs():
    result={}
    for label,protocol,port,implicit in (
        ("smtp25","smtp",3528,False),("submission465","smtp",3529,True),
        ("submission587","smtp",3530,False),("imaps993","imap",3994,True)):
        name="kmj-public-proxy-"+label
        result[name]={"name":name,"protocol":protocol,
            "bind":{"127.0.0.1:"+str(port):True},"useTls":True,
            "implicitTls":implicit,"socketReusePort":False,"maxConnections":32,
            "overrideProxyTrustedNetworks":{"127.0.0.1":True}}
    return result
PROPS=["id","name","protocol","bind","useTls","implicitTls",
       "socketReusePort","maxConnections","overrideProxyTrustedNetworks"]

def same(actual,expected):
    return type(actual) is type(expected) and (
        set(actual)==set(expected) and all(same(actual[k],v) for k,v in expected.items())
        if type(expected) is dict else actual==expected)

def exchange(call,guard,op,args):
    need(callable(call) and callable(guard) and guard() is True,
         "PROXY_REGISTRY_LEASE_LOST")
    reply=call("NetworkListener",op,args)
    need(guard() is True,"PROXY_REGISTRY_LEASE_LOST")
    need(type(reply) is dict and not any(reply.get(k) for k in
        ("notFound","notCreated","notUpdated","notDestroyed")),
        "PROXY_REGISTRY_REJECTED")
    return reply

def observe(call,guard):
    reply=exchange(call,guard,"get",{"properties":PROPS})
    state=ident(reply.get("state"));rows=reply.get("list")
    need(type(rows) is list and 3<=len(rows)<=7 and
         all(type(row) is dict and set(row)==set(PROPS) for row in rows),
         "PROXY_REGISTRY_LISTENER_SCOPE")
    by_id={ident(row["id"]):copy.deepcopy(row) for row in rows}
    need(len(by_id)==len(rows),"PROXY_REGISTRY_DUPLICATE_ID")
    names={row["name"]:rid for rid,row in by_id.items()}
    need(len(names)==len(rows),"PROXY_REGISTRY_DUPLICATE_NAME")
    baseline=private_specs();proxy=proxy_specs()
    need(set(baseline)<=set(names)<=set(baseline)|set(proxy),
         "PROXY_REGISTRY_UNKNOWN_LISTENER")
    for name,rid in names.items():
        row=by_id[rid];wanted=(baseline|proxy)[name]
        need(all(same(row[k],v) for k,v in wanted.items()),
             "PROXY_REGISTRY_LISTENER_DRIFT")
        if name in baseline:
            need(row["overrideProxyTrustedNetworks"] in (None,{}) and
                 type(row["overrideProxyTrustedNetworks"]) in (dict,type(None)),
                 "PROXY_REGISTRY_PRIVATE_PROXY_ENABLED")
    return state,by_id

def create(call,guard,journal,*,uid_fence_verified,bind_profile_verified,
           rollback_restore_verified):
    need(uid_fence_verified is True and bind_profile_verified is True
         and rollback_restore_verified is True and callable(journal),
         "PROXY_REGISTRY_HOST_PREREQUISITES")
    state,before=observe(call,guard)
    need(len(before)==3,"PROXY_REGISTRY_PREEXISTING_PROXY")
    intent={"schema":"KMJ_PROXY_REGISTRY_CREATE_INTENT_V1","old_state":state,
        "private_listeners":before,"requested":proxy_specs(),"public_cutover":False}
    need(journal(copy.deepcopy(intent)) is True and observe(call,guard)==(state,before),
         "PROXY_REGISTRY_INTENT_OR_DRIFT")
    reply=exchange(call,guard,"set",{"ifInState":state,"create":proxy_specs()})
    created=reply.get("created");new=ident(reply.get("newState"))
    need(reply.get("oldState")==state and new!=state and type(created) is dict
         and set(created)==set(proxy_specs()) and not any(reply.get(k) for k in
         ("updated","destroyed")),"PROXY_REGISTRY_CREATE_ACK")
    owned={}
    for name,row in created.items():
        need(type(row) is dict,"PROXY_REGISTRY_CREATE_ACK")
        owned[name]=ident(row.get("id"))
    need(len(set(owned.values()))==4 and not set(owned.values())&set(before),
         "PROXY_REGISTRY_CREATE_OWNERSHIP")
    record={"schema":"KMJ_PROXY_REGISTRY_OWNED_V1","state":new,
        "private_listeners":before,"owned":owned,"public_cutover":False}
    # Persist exact response IDs before any later step. No inferred ownership.
    need(journal(copy.deepcopy(record)) is True,"PROXY_REGISTRY_OWNERSHIP_JOURNAL")
    actual,after=observe(call,guard)
    need(actual==new and set(after)==set(before)|set(owned.values())
         and all(same(after[k],v) for k,v in before.items())
         and all(after[rid]["name"]==name for name,rid in owned.items())
         and observe(call,guard)==(actual,after),"PROXY_REGISTRY_CREATE_READBACK")
    return record

def rollback(call,guard,journal,record):
    need(type(record) is dict and set(record)=={"schema","state",
        "private_listeners","owned","public_cutover"}
        and record["schema"]=="KMJ_PROXY_REGISTRY_OWNED_V1"
        and record["public_cutover"] is False and callable(journal),
        "PROXY_REGISTRY_ROLLBACK_RECORD")
    before=record["private_listeners"];owned=record["owned"]
    need(type(before) is dict and len(before)==3 and type(owned) is dict
        and set(owned)==set(proxy_specs()) and len(set(owned.values()))==4
        and not set(owned.values())&set(before),"PROXY_REGISTRY_ROLLBACK_OWNERSHIP")
    state,after=observe(call,guard)
    need(state==ident(record["state"]) and set(after)==set(before)|set(owned.values())
         and all(same(after[k],v) for k,v in before.items())
         and all(after[ident(rid)]["name"]==name for name,rid in owned.items()),
         "PROXY_REGISTRY_ROLLBACK_DRIFT")
    ids=sorted(owned.values())
    need(journal({"schema":"KMJ_PROXY_REGISTRY_ROLLBACK_INTENT_V1",
         "state":state,"destroy":ids,"public_cutover":False}) is True
         and observe(call,guard)==(state,after),"PROXY_REGISTRY_ROLLBACK_INTENT")
    reply=exchange(call,guard,"set",{"ifInState":state,"destroy":ids})
    new=ident(reply.get("newState"))
    need(reply.get("oldState")==state and new!=state and
         type(reply.get("destroyed")) is list and sorted(reply["destroyed"])==ids
         and not any(reply.get(k) for k in ("created","updated")),
         "PROXY_REGISTRY_ROLLBACK_ACK")
    observed,remaining=observe(call,guard)
    need(observed==new and same(remaining,before)
         and observe(call,guard)==(observed,remaining),"PROXY_REGISTRY_ROLLBACK_READBACK")
    return {"registry_rollback_verified":True,"public_cutover":False,
            "production_ready":False}
