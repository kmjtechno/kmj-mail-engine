#!/usr/bin/python3
"""Read-only, aggregate Elite legacy mail/dispatch inventory.

Observe the incumbent Postfix queue/retry configuration and the production
Platform database in a repeatable-read, read-only transaction. No raw mail,
addresses, queue IDs, job payloads, SMTP credentials, errors or argv leave
this process. Empty queues, MTA acceptance and historical failures are NOT
delivery receipts. The legacy workers stay running: this is not the writer
freeze, retry-window reconciliation, final drain or cutover authority.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import socket
import subprocess
import sys
import time

DB="kmj_platform_final_cutover_20261011"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C",
     "SYSTEMD_PAGER":"cat","PGOPTIONS":"-c statement_timeout=30000 -c default_transaction_read_only=on"}
POSTCONF="/usr/sbin/postconf"
POSTQUEUE="/usr/sbin/postqueue"
UNITS=("postfix.service","postfix@-.service","opendkim.service",
       "kmj-main-platform-queue.service","kmj-main-platform-scheduler.service",
       "kmj-main-platform-scheduler.timer")
RETRY_FIELDS=("maximal_queue_lifetime","bounce_queue_lifetime","queue_run_delay",
              "minimal_backoff_time","maximal_backoff_time")
MAX_COUNT=1000000
MAX_AGE=30*86400
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def strict(raw):
    def pairs(items):
        d={}
        for key,value in items:
            need(key not in d,"DISPATCH_DUPLICATE_JSON");d[key]=value
        return d
    def invalid(_):raise Refused("DISPATCH_NONFINITE_JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
def count(x):
    need(type(x) is int and 0<=x<=MAX_COUNT,"DISPATCH_COUNT")
    return x
def run(argv,code,*,maximum=65536,timeout=40):
    with subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,env=ENV) as p:
        deadline=time.monotonic()+timeout
        buf=bytearray()
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout,selectors.EVENT_READ)
                while True:
                    remaining=deadline-time.monotonic()
                    need(remaining>0 and bool(sel.select(remaining)),code)
                    block=os.read(p.stdout.fileno(),min(65536,maximum+1-len(buf)))
                    if not block:break
                    buf.extend(block);need(len(buf)<=maximum,code)
            need(p.wait(timeout=max(.1,deadline-time.monotonic()))==0,code)
            return bytes(buf)
        finally:
            if p.poll() is None:p.kill();p.wait(timeout=10)
def duration(raw):
    need(type(raw) is str and re.fullmatch("[0-9]{1,9}[smhdw]?",raw),
         "DISPATCH_RETRY_DURATION")
    unit=raw[-1] if raw[-1].isalpha() else ""
    value=int(raw[:-1] if unit else raw)
    seconds=value*{"":1,"s":1,"m":60,"h":3600,"d":86400,"w":604800}[unit]
    need(0<=seconds<=MAX_AGE,"DISPATCH_RETRY_BOUND")
    return seconds
def retry_policy(values):
    need(type(values) is dict and set(values)==set(RETRY_FIELDS),"DISPATCH_RETRY_FIELDS")
    d={k:duration(v) for k,v in values.items()}
    need(0<d["maximal_queue_lifetime"] and 0<d["bounce_queue_lifetime"]
         and 0<d["minimal_backoff_time"]<=d["maximal_backoff_time"]
         and 0<d["queue_run_delay"]<=d["maximal_queue_lifetime"],
         "DISPATCH_RETRY_POLICY")
    return d
def read_retry():
    return retry_policy({k:run([POSTCONF,"-h",k],"DISPATCH_POSTCONF",maximum=256,
                               timeout=5).decode("ascii").strip() for k in RETRY_FIELDS})
def queue_inventory(raw,now,window):
    need(type(raw) is bytes and len(raw)<=32*1024*1024 and type(now) is int and
         type(window) is int and 0<window<=MAX_AGE,"DISPATCH_QUEUE_SCOPE")
    counters={"messages":0,"recipients":0,"within_retry_window":0,
              "older_than_retry_window":0,"unknown_age":0,"active":0,
              "deferred":0,"hold":0,"other_queue":0}
    seen=set();membership=[]
    for line in raw.splitlines():
        need(0<len(line)<=1048576,"DISPATCH_QUEUE_ROW_BOUND")
        d=strict(line)
        need(type(d) is dict and type(d.get("queue_id")) is str
             and re.fullmatch("[A-Za-z0-9]{1,64}",d["queue_id"])
             and d["queue_id"] not in seen and type(d.get("recipients")) is list,
             "DISPATCH_QUEUE_ROW")
        seen.add(d["queue_id"])
        counters["messages"]+=1;counters["recipients"]+=len(d["recipients"])
        need(counters["messages"]<=10000 and counters["recipients"]<=100000,
             "DISPATCH_QUEUE_BOUND")
        name=d.get("queue_name")
        key=name if type(name) is str and name in ("active","deferred","hold") else "other_queue"
        counters[key]+=1
        arrival=d.get("arrival_time")
        # Keep queue IDs local. Compare membership/position internally so
        # equal aggregate counts cannot hide a different delivery set.
        membership.append((d["queue_id"],key,arrival if type(arrival) is int else None,
                           len(d["recipients"])))
        if type(arrival) is not int or not 0<arrival<=now:
            counters["unknown_age"]+=1
        elif now-arrival>window:counters["older_than_retry_window"]+=1
        else:counters["within_retry_window"]+=1
    counters["empty"]=counters["messages"]==counters["recipients"]==0
    pin=hashlib.sha256(json.dumps(sorted(membership),separators=(",",":")).encode()).digest()
    return counters,pin
def queue_counts(raw,now,window):
    return queue_inventory(raw,now,window)[0]
DB_KEYS=frozenset(("native_queued","native_submitting","native_failed",
    "native_blocked","native_mta_accepted","native_mta_accepted_recent",
    "native_mta_accepted_missing_timestamp","native_unknown_state",
    "external_sent_missing_state","jobs_total","jobs_reserved","jobs_native_mail",
    "jobs_possible_notification_mail","failed_jobs_total","failed_jobs_native_mail",
    "failed_jobs_possible_notification_mail","outbox_unpublished_total",
    "outbox_unpublished_commerce","outbox_unpublished_retried"))
def database_query(window):
    need(type(window) is int and 0<window<=MAX_AGE,"DISPATCH_DB_WINDOW")
    # Fixed schema and queries; no payload is selected or deserialized.
    # Payload substring matches are conservative inventory hints only.
    return """BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT jsonb_build_object(
 'database',current_database(),'port',current_setting('port'),
 'local_socket',inet_server_addr() IS NULL,
 'isolation',current_setting('transaction_isolation'),
 'read_only',current_setting('transaction_read_only'),
 'counts',(SELECT jsonb_build_object(
 'native_queued',count(*) FILTER (WHERE delivery_state='queued'),
 'native_submitting',count(*) FILTER (WHERE delivery_state='submitting'),
 'native_failed',count(*) FILTER (WHERE delivery_state='failed'),
 'native_blocked',count(*) FILTER (WHERE delivery_state='blocked'),
 'native_mta_accepted',count(*) FILTER (WHERE delivery_state='mta_accepted'),
 'native_mta_accepted_recent',count(*) FILTER (WHERE delivery_state='mta_accepted'
 AND transport_accepted_at >= (CURRENT_TIMESTAMP AT TIME ZONE 'UTC') - make_interval(secs => """+str(window)+""")),
 'native_mta_accepted_missing_timestamp',count(*) FILTER (WHERE delivery_state='mta_accepted'
 AND transport_accepted_at IS NULL),
 'native_unknown_state',count(*) FILTER (WHERE delivery_state IS NOT NULL
 AND delivery_state NOT IN ('queued','submitting','failed','blocked','mta_accepted')),
 'external_sent_missing_state',count(*) FILTER (WHERE folder='sent'
 AND recipient_email IS NOT NULL AND delivery_state IS NULL)
 ) FROM public.kmj_mail_messages)
 || (SELECT jsonb_build_object(
 'jobs_total',count(*),'jobs_reserved',count(*) FILTER (WHERE reserved_at IS NOT NULL),
 'jobs_native_mail',count(*) FILTER (WHERE strpos(payload,'SubmitNativeExternalMail')>0),
 'jobs_possible_notification_mail',count(*) FILTER (WHERE strpos(payload,'SendQueuedNotifications')>0
 OR strpos(payload,'SendQueuedMailable')>0 OR strpos(payload,'BrandedCustomerNotification')>0)
 ) FROM public.jobs)
 || (SELECT jsonb_build_object(
 'failed_jobs_total',count(*),
 'failed_jobs_native_mail',count(*) FILTER (WHERE strpos(payload,'SubmitNativeExternalMail')>0),
 'failed_jobs_possible_notification_mail',count(*) FILTER (WHERE strpos(payload,'SendQueuedNotifications')>0
 OR strpos(payload,'SendQueuedMailable')>0 OR strpos(payload,'BrandedCustomerNotification')>0)
 ) FROM public.failed_jobs)
 || (SELECT jsonb_build_object(
 'outbox_unpublished_total',count(*) FILTER (WHERE published_at IS NULL),
 'outbox_unpublished_commerce',count(*) FILTER (WHERE published_at IS NULL AND event_type LIKE 'commerce.order.%'),
 'outbox_unpublished_retried',count(*) FILTER (WHERE published_at IS NULL AND attempts>0)
 ) FROM public.outbox_messages)
);
ROLLBACK;
"""
def database_counts(raw):
    d=strict(raw)
    need(type(d) is dict and set(d)=={"database","port","local_socket","isolation","read_only","counts"}
         and d["database"]==DB and d["port"]=="5432" and d["local_socket"] is True
         and d["isolation"]=="repeatable read" and d["read_only"]=="on",
         "DISPATCH_DB_IDENTITY")
    c=d["counts"]
    need(type(c) is dict and set(c)==DB_KEYS,"DISPATCH_DB_FIELDS")
    c={k:count(v) for k,v in c.items()}
    need(all(c[k]<=c["jobs_total"] for k in ("jobs_reserved","jobs_native_mail","jobs_possible_notification_mail"))
         and all(c[k]<=c["failed_jobs_total"] for k in ("failed_jobs_native_mail","failed_jobs_possible_notification_mail"))
         and all(c[k]<=c["native_mta_accepted"] for k in
         ("native_mta_accepted_recent","native_mta_accepted_missing_timestamp"))
         and c["native_mta_accepted_recent"]+c["native_mta_accepted_missing_timestamp"]<=c["native_mta_accepted"]
         and all(c[k]<=c["outbox_unpublished_total"] for k in
         ("outbox_unpublished_commerce","outbox_unpublished_retried")),
         "DISPATCH_DB_INCONSISTENT")
    return c
def read_database(window):
    # Literal, source-owned query; no user paths, identifiers or SQL accepted.
    raw=run(["/usr/sbin/runuser","-u","postgres","--","/usr/lib/postgresql/16/bin/psql",
        "-X","-w","-qAt","-h","/var/run/postgresql","-p","5432","-d",DB,
        "-v","ON_ERROR_STOP=1","-c",database_query(window)],"DISPATCH_DB_QUERY",timeout=45)
    return database_counts(raw)
def unit(name):
    need(name in UNITS,"DISPATCH_UNIT_SCOPE")
    fields=("Id","LoadState","ActiveState","SubState","NeedDaemonReload")
    raw=run(["/usr/bin/systemctl","show","--no-pager","--all",
        "--property="+",".join(fields),"--",name],"DISPATCH_UNIT",maximum=8192,timeout=8)
    d={}
    for line in raw.decode("ascii","strict").splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in fields and k not in d,"DISPATCH_UNIT_FIELDS")
        d[k]=v
    need(set(d)==set(fields) and d["Id"]==name and d["LoadState"]=="loaded"
         and d["NeedDaemonReload"]=="no" and d["ActiveState"] in
         ("active","inactive","failed","activating","deactivating")
         and re.fullmatch("[a-z-]{1,32}",d["SubState"]),"DISPATCH_UNIT_IDENTITY")
    return {"active":d["ActiveState"],"substate":d["SubState"]}
def report(retry,first,second,db,units,membership_stable):
    need(set(units)==set(UNITS) and type(membership_stable) is bool,"DISPATCH_UNIT_SCOPE")
    # Observations are not an exclusive drain or a freeze. Even if the
    # two queue observations match, in-flight and historic delivery still
    # require a signed reconciliation. Never auto-retry a failed submission.
    possible=db["jobs_native_mail"]+db["jobs_possible_notification_mail"]
    review=[]
    for label,condition in (
        ("POSTFIX_QUEUE_PRESENT",not first["empty"] or not second["empty"]),
        ("POSTFIX_QUEUE_CHANGED",first!=second or not membership_stable),
        ("NATIVE_QUEUED_OR_SUBMITTING",db["native_queued"]+db["native_submitting"]>0),
        ("NATIVE_FAILURE_OR_UNKNOWN",db["native_failed"]+db["native_blocked"]+
          db["native_unknown_state"]+db["external_sent_missing_state"]>0),
        ("MTA_ACCEPTANCE_IS_NOT_DELIVERY",db["native_mta_accepted"]>0),
        ("POSSIBLE_MAIL_JOBS",possible>0),
        ("POSSIBLE_FAILED_MAIL_JOBS",db["failed_jobs_native_mail"]+
          db["failed_jobs_possible_notification_mail"]>0),
        ("OTHER_JOB_PAYLOADS_REQUIRE_CLASSIFICATION",db["jobs_total"]>0 or db["failed_jobs_total"]>0),
        ("UNPUBLISHED_OUTBOX_REQUIRES_CLASSIFICATION",db["outbox_unpublished_total"]>0)):
        if condition:review.append(label)
    return {"scope":"READ_ONLY_LEGACY_DISPATCH_INVENTORY",
        "retry_policy_seconds":retry,"postfix_before":first,"postfix_after":second,
        "platform_database_counts":db,"known_units":units,
        "manual_reconciliation_reasons":review,
        "aggregate_queue_counts_stable":first==second,
        "queue_membership_stable":membership_stable,
        "all_queue_backends_and_schedulers_verified":False,
        "dispatch_workers_frozen":False,"retry_window_reconciled":False,
        "recipient_delivery_verified":False,"host_mutation":False,
        "production_ready":False,"public_cutover":False}
def collect():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "DISPATCH_ROOT_HOST")
    initial_units={name:unit(name) for name in UNITS}
    retry=read_retry()
    window=max(retry["maximal_queue_lifetime"],retry["bounce_queue_lifetime"])
    def postfix():
        raw=run([POSTQUEUE,"-j"],"DISPATCH_POSTQUEUE",maximum=32*1024*1024,timeout=30)
        return queue_inventory(raw,int(time.time()),window)
    first,pin1=postfix();db=read_database(window);second,pin2=postfix()
    need(read_retry()==retry and {name:unit(name) for name in UNITS}==initial_units,
         "DISPATCH_HOST_STATE_DRIFT")
    return report(retry,first,second,db,initial_units,pin1==pin2)
if __name__=="__main__":
    try:
        need(sys.argv[1:]==["--read-only"],"DISPATCH_FIXED_ARGUMENT")
        print(json.dumps(collect(),sort_keys=True))
    except Exception as e:
        reason=str(e) if type(e) is Refused else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,100}",reason):reason="DISPATCH_REFUSED"
        print("LEGACY_DISPATCH_INVENTORY_BLOCKED="+reason,flush=True)
        sys.exit(2)
