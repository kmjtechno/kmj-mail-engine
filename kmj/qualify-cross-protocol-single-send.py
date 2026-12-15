#!/usr/bin/env python3
"""Single-send cross-protocol qualification for disposable synthetic mailboxes.

A separate SMTP->IMAP and SMTP->JMAP test can pass on different messages.
This harness submits exactly one witness per test account and reads the
same identity and body through both protocols, preserving account isolation.
Never connects outside a qualified disposable loopback network namespace.
"""
import argparse
import importlib.util
import imaplib
import json
import os
from pathlib import Path
import smtplib
import ssl
import sys

from isolated_network import require_isolated_network

HERE=Path(__file__).resolve().parent

def load(name):
    spec=importlib.util.spec_from_file_location(name.replace("-","_"),HERE/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

imap=load("qualify-unified")
jmap=load("qualify-jmap")
CONFIRM="DISPOSABLE_KMJ_TEST_ACCOUNTS_ONLY"

class Refused(ValueError):
    pass

def need(ok,code):
    if not ok:raise Refused(code)

def body_matches(client,aid,message_id,marker):
    method,data=jmap.call(client,"Email/get",{
        "accountId":aid,"ids":[message_id],
        "properties":["id","textBody","bodyValues"],
        "fetchTextBodyValues":True,"maxBodyValueBytes":4096})
    need(method=="Email/get" and data.get("accountId")==aid
         and data.get("notFound")==[] and type(data.get("list")) is list
         and len(data["list"])==1,"CROSS_JMAP_BODY_RESPONSE")
    item=data["list"][0]
    need(type(item) is dict and item.get("id")==message_id
         and type(item.get("textBody")) is list and len(item["textBody"])==1
         and type(item["textBody"][0]) is dict
         and type(item.get("bodyValues")) is dict,"CROSS_JMAP_BODY_PROJECTION")
    part=item["textBody"][0]
    key=part.get("partId")
    need(type(key) is str and 0<len(key)<=255 and part.get("type")=="text/plain"
         and set(item["bodyValues"])=={key},"CROSS_JMAP_BODY_PART")
    value=item["bodyValues"][key]
    need(type(value) is dict and value.get("isTruncated") is False
         and value.get("isEncodingProblem") is False
         and type(value.get("value")) is str and len(value["value"])<=4096
         and value["value"].strip()==marker,"CROSS_JMAP_BODY_MISMATCH")

def run(imap_fixture,jmap_fixture,*,host_netns_fd=None):
    need(os.geteuid()!=0,"CROSS_ROOT_FORBIDDEN")
    if host_netns_fd is None:require_isolated_network()
    else:require_isolated_network(host_netns_fd=host_netns_fd)
    # Existing validators require owner-private fixture files and high ports.
    a=imap.config(imap_fixture);b=jmap.config(jmap_fixture)
    need(all(a[k]==b[k] for k in ("smtp_port","alpha_password","beta_password","ca_file"))
         and len({a["smtp_port"],a["imap_port"],b["jmap_port"]})==3,
         "CROSS_FIXTURE_MISMATCH")
    need((imap.PRIMARY,imap.SECONDARY)==(jmap.ALPHA,jmap.BETA),"CROSS_FIXTURE_ACCOUNTS")
    users=(imap.PRIMARY,imap.SECONDARY)
    passwords=dict(zip(users,(a["alpha_password"],a["beta_password"])))
    ctx=ssl.create_default_context(cafile=a["ca_file"])
    witnesses={user:imap.witness(user) for user in users}
    need(witnesses[users[0]][1]!=witnesses[users[1]][1],"CROSS_WITNESS_DUPLICATE")
    # Exactly one SMTP send per account. Any ambiguous failure stops without retry.
    with smtplib.SMTP("127.0.0.1",a["smtp_port"],timeout=10) as smtp:
        need(smtp.ehlo()[0]==250 and smtp.starttls(context=ctx)[0]==220
             and smtp.ehlo()[0]==250,"CROSS_SMTP_TLS")
        imap.rejected(smtp,imap.UNKNOWN);imap.rejected(smtp,imap.RELAY)
        for user in users:
            need(not smtp.sendmail(imap.SENDER,[user],witnesses[user][2]),"CROSS_SMTP_SEND")
    for user,other in (users,users[::-1]):
        with imaplib.IMAP4_SSL("127.0.0.1",a["imap_port"],ssl_context=ctx,timeout=10) as client:
            imap.deny_cross_credentials(client,user,passwords[other])
        with imaplib.IMAP4_SSL("127.0.0.1",a["imap_port"],ssl_context=ctx,timeout=10) as client:
            imap.check_mailbox(client,user,passwords[user],witnesses[user],witnesses[other])
    clients={};accounts={};ids={}
    for user in users:
        def client(method,path,payload=None,user=user):
            return jmap.request(ctx,b["jmap_port"],user,passwords[user],method,path,payload)
        clients[user]=client
        accounts[user]=jmap.account(client("GET","/jmap/session"))
    need(accounts[users[0]]!=accounts[users[1]],"CROSS_JMAP_ACCOUNT_ALIAS")
    for user,other in (users,users[::-1]):
        marker,msgid,_=witnesses[user]
        ids[user]=jmap.own_message(clients[user],accounts[user],marker,user,msgid[1:-1])
        body_matches(clients[user],accounts[user],ids[user],marker)
        need(jmap.get_ids(clients[user],accounts[user],witnesses[other][0])==[],
             "CROSS_JMAP_FOREIGN_MESSAGE")
    for user,other in (users,users[::-1]):
        jmap.deny_cross_account(clients[user],accounts[other],ids[other])
    return {"schema":"KMJ_CROSS_PROTOCOL_SINGLE_SEND_V1","scope":"ISOLATED_SYNTHETIC_ONLY",
            "single_smtp_send_per_account":"PASS","same_message_imap_jmap":"PASS",
            "same_body_imap_jmap":"PASS","cross_account_isolation":"PASS",
            "actual_public_delivery_verified":False,"candidate_provenance_verified":False,
            "production_ready":False}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--imap-fixture",required=True,type=Path)
    parser.add_argument("--jmap-fixture",required=True,type=Path)
    parser.add_argument("--confirm",required=True,choices=[CONFIRM])
    args=parser.parse_args()
    try:
        print(json.dumps(run(args.imap_fixture,args.jmap_fixture),sort_keys=True))
        return 0
    except Exception:
        print("KMJ_CROSS_PROTOCOL_SINGLE_SEND=FAIL",file=sys.stderr)
        return 1

if __name__=="__main__":
    sys.exit(main())
