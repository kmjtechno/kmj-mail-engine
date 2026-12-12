"""Pure exact-MIME migration contract for a separately authorized private candidate.

No file, database, shell, credentials, network or production-routing access.
Caller supplies verified source records and an independently authenticated
owner-scoped JMAP transport. No import of an unpublished quarantine record,
staff/other-recipient data, or native internal mail into the owner's Inbox.
The root supervisor must prove source/target identity, scan approval, locked
single-writer migration, complete target inventory and immutable backups.
"""
from dataclasses import dataclass,field
import hashlib
import json
import re
from datetime import datetime,timezone

CORE="urn:ietf:params:jmap:core"
MAIL="urn:ietf:params:jmap:mail"
ORIGIN="https://127.0.0.1:38443"
MAX_ROWS=1000
MAX_BYTES=262144
MAX_TOTAL=32*1024*1024
MAX_TARGET=128
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def ident(x):
    need(type(x) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",x),"INVALID_ID")
    return x
def event(x):
    need(type(x) is str and re.fullmatch("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",x),
         "INVALID_EVENT_ID")
    return x
def digest(x):
    need(type(x) is str and re.fullmatch("[a-f0-9]{64}",x),"INVALID_DIGEST");return x
def owner(x):
    need(type(x) is int and x>0,"INVALID_OWNER");return x
def address(x):
    need(type(x) is str and len(x)<=254 and re.fullmatch("[A-Za-z0-9][A-Za-z0-9._+-]{0,63}@[a-z0-9.-]+[.][a-z]{2,63}",x),
         "INVALID_RECIPIENT")
    return x
def stamp(x):
    # Exporters must explicitly convert PostgreSQL timestamps to UTC; never
    # guess timezone from the host or reinterpret a local naive date.
    need(type(x) is str and re.fullmatch("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",x),
         "UTC_TIMESTAMP_REQUIRED")
    try:d=datetime.strptime(x,"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:raise Refused("INVALID_TIMESTAMP") from None
    need(1970<=d.year<=2100,"TIMESTAMP_RANGE");return x
@dataclass(frozen=True)
class Message:
    event_id:str
    raw_sha256:str
    received_at:str
    seen:bool
    mime:bytes=field(repr=False)
    def metadata(self):
        return {"event_id":self.event_id,"raw_sha256":self.raw_sha256,
                "raw_bytes":len(self.mime),"received_at":self.received_at,"seen":self.seen}
@dataclass(frozen=True)
class Plan:
    owner_id:int
    recipient:str
    source_sha256:str
    source_originals:int
    source_projections:int
    native_rows_preserved:int
    unpublished_preserved:int
    other_scope_preserved:int
    messages:tuple[Message,...]=field(repr=False)
    def summary(self):
        # Only aggregate counters; neither message data, hashes nor identities.
        return {"source_originals":self.source_originals,
                "source_projections":self.source_projections,
                "native_rows_preserved":self.native_rows_preserved,
                "eligible_published_originals":len(self.messages),
                "unpublished_preserved":self.unpublished_preserved,
                "other_scope_preserved":self.other_scope_preserved,
                "writes_performed":False,"production_cutover":False}
def plan(originals,projections,expected_owner,expected_recipient,native_rows):
    owner(expected_owner);address(expected_recipient)
    need(type(native_rows) is int and 0<=native_rows<=MAX_ROWS,"NATIVE_ROW_BOUND")
    need(type(originals) is list and type(projections) is list and
         len(originals)<=MAX_ROWS and len(projections)<=len(originals),"SOURCE_ROW_BOUND")
    by_event={};by_hash=set();total=0
    for r in originals:
        need(type(r) is dict and set(r)=={"event_id","owner_id","recipient",
            "received_at","raw_sha256","raw_bytes","mime"},"ORIGINAL_SCHEMA")
        ev=event(r["event_id"]);o=owner(r["owner_id"]);to=address(r["recipient"])
        h=digest(r["raw_sha256"]);stamp(r["received_at"])
        raw=r["mime"]
        need(type(raw) is bytes and type(r["raw_bytes"]) is int and
             0<len(raw)==r["raw_bytes"]<=MAX_BYTES and sha(raw)==h,"ORIGINAL_MIME_INTEGRITY")
        total+=len(raw);need(total<=MAX_TOTAL,"SOURCE_BYTE_BOUND")
        k=(o,to,h)
        need(ev not in by_event and k not in by_hash,"SOURCE_DUPLICATE_ORIGINAL")
        by_event[ev]=r;by_hash.add(k)
    published={}
    for r in projections:
        need(type(r) is dict and set(r)=={"event_id","owner_id","recipient","read_at"},"PROJECTION_SCHEMA")
        ev=event(r["event_id"]);o=owner(r["owner_id"]);to=address(r["recipient"])
        if r["read_at"] is not None:stamp(r["read_at"])
        need(ev in by_event and ev not in published,"ORPHAN_OR_DUPLICATE_PROJECTION")
        src=by_event[ev]
        need(src["owner_id"]==o and src["recipient"]==to,"PROJECTION_OWNER_OR_RECIPIENT_MISMATCH")
        published[ev]=r
    eligible=[];unpublished=0;other=0;manifest=[]
    for ev in sorted(by_event):
        r=by_event[ev];p=published.get(ev)
        manifest.append({k:v for k,v in r.items() if k!="mime"}|
                        {"published":p is not None,"read_at":p["read_at"] if p else None})
        if r["owner_id"]!=expected_owner or r["recipient"]!=expected_recipient:
            other+=1;continue
        if p is None:
            unpublished+=1;continue
        eligible.append(Message(ev,r["raw_sha256"],r["received_at"],p["read_at"] is not None,r["mime"]))
    need(len(eligible)<=MAX_TARGET and len({m.raw_sha256 for m in eligible})==len(eligible),
         "ELIGIBLE_TARGET_BOUND")
    # Hash binds all original metadata, projection presence/read flags and native
    # aggregate to the exact snapshot; no raw material is written by this module.
    pin=sha(canonical({"owner":expected_owner,"recipient":expected_recipient,
                       "native_rows":native_rows,"originals":manifest}))
    return Plan(expected_owner,expected_recipient,pin,len(originals),len(projections),
                native_rows,unpublished,other,tuple(eligible))
def scoped_session(session,recipient):
    need(type(session) is dict and session.get("username")==address(recipient),"SESSION_IDENTITY")
    need(session.get("apiUrl")==ORIGIN+"/jmap/" and
         session.get("uploadUrl")==ORIGIN+"/jmap/upload/{accountId}/" and
         session.get("downloadUrl")==ORIGIN+"/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
         "UNEXPECTED_JMAP_ENDPOINT")
    caps=session.get("capabilities");primary=session.get("primaryAccounts");accounts=session.get("accounts")
    need(type(caps) is dict and CORE in caps and MAIL in caps and type(primary) is dict and
         type(accounts) is dict,"SESSION_CAPABILITIES")
    aid=ident(primary.get(MAIL))
    need(set(accounts)=={aid} and type(accounts[aid]) is dict,"FOREIGN_ACCOUNT")
    account=accounts[aid]
    need(account.get("isPersonal") is True and account.get("isReadOnly") is False and
         type(account.get("accountCapabilities")) is dict and MAIL in account["accountCapabilities"],
         "TARGET_NOT_WRITABLE_PERSONAL")
    return aid
def inbox(result,aid):
    need(type(result) is dict and result.get("accountId")==ident(aid) and result.get("notFound")==[],
         "MAILBOX_GET_IDENTITY")
    rows=result.get("list")
    need(type(rows) is list and 0<len(rows)<=MAX_TARGET and all(type(x) is dict for x in rows),"MAILBOX_BOUND")
    ids=[ident(r.get("id")) for r in rows]
    need(len(set(ids))==len(ids),"DUPLICATE_MAILBOX_ID")
    found=[r for r in rows if r.get("role")=="inbox"]
    need(len(found)==1 and type(found[0].get("myRights")) is dict and
         found[0]["myRights"].get("mayAddItems") is True,"WRITABLE_INBOX_REQUIRED")
    return ident(found[0]["id"])
def query_ids(result,aid):
    need(type(result) is dict and result.get("accountId")==ident(aid) and result.get("position")==0,
         "EMAIL_QUERY_IDENTITY")
    ids=result.get("ids");n=result.get("total")
    need(type(ids) is list and type(n) is int and n==len(ids)<=MAX_TARGET,"COMPLETE_TARGET_INVENTORY_REQUIRED")
    ids=[ident(i) for i in ids]
    need(len(set(ids))==len(ids),"DUPLICATE_EMAIL_ID")
    return tuple(ids)
def inventory(result,aid,expected_ids,download):
    need(type(result) is dict and result.get("accountId")==ident(aid) and
         result.get("notFound")==[] and callable(download),"EMAIL_GET_IDENTITY")
    state=result.get("state")
    need(type(state) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",state),"EMAIL_STATE")
    rows=result.get("list")
    expected=tuple(expected_ids)
    need(type(rows) is list and len(rows)==len(expected)<=MAX_TARGET and
         all(type(r) is dict for r in rows),"EMAIL_GET_BOUND")
    ids=[ident(r.get("id")) for r in rows]
    need(len(set(ids))==len(ids) and set(ids)==set(expected),"EMAIL_GET_INVENTORY_DRIFT")
    out={};total=0
    for row in rows:
        blob=ident(row.get("blobId"));size=row.get("size")
        need(type(size) is int and 0<size<=MAX_BYTES,"TARGET_BLOB_BOUND")
        raw=download(blob,size)
        need(type(raw) is bytes and len(raw)==size,"TARGET_BLOB_SIZE")
        total+=size;need(total<=MAX_TOTAL,"TARGET_BYTE_BOUND")
        h=sha(raw);need(h not in out,"DUPLICATE_TARGET_MIME")
        m=row.get("mailboxIds");k=row.get("keywords")
        need(type(m) is dict and m and all(ident(i) and v is True for i,v in m.items())
             and type(k) is dict and all(type(i) is str and v is True for i,v in k.items()),
             "TARGET_EMAIL_METADATA")
        out[h]={"id":row["id"],"size":size,"received_at":stamp(row.get("receivedAt")),
                "mailbox_ids":dict(m),"keywords":dict(k)}
    return state,out
def readback_keywords_match(keywords,seen,*,inert_archive=False):
    """Compare user flags exactly; tolerate only native attachment index bits.

    Native MessageMetadata::build sets one of HASATTACHMENT/HASNOATTACHMENT
    in index_message, and JMAP Email/get exposes both via expand_keywords.
    Never write or strip those bits; they are server-owned. An inert archive
    is generated as single-part text/plain, so an attachment bit is invalid.
    Missing derived bits remain compatible with older JMAP implementations.
    """
    if type(seen) is not bool or type(keywords) is not dict or not all(
            type(k) is str and v is True for k,v in keywords.items()):
        return False
    expected={"$seen"} if seen else set()
    derived=set(keywords)-expected
    allowed=({"$hasnoattachment"},) if inert_archive else (
        {"$hasnoattachment"},{"$hasattachment"})
    return expected<=set(keywords) and (not derived or derived in allowed)
def reconcile(p,mailbox_id,observed):
    need(type(p) is Plan and type(observed) is dict,"IMPORT_PLAN_REQUIRED")
    mid=ident(mailbox_id);expected={m.raw_sha256:m for m in p.messages}
    need(set(observed)<=set(expected),"UNEXPECTED_EXISTING_TARGET_MAIL")
    pending=[]
    for h,m in expected.items():
        if h not in observed:
            pending.append(m);continue
        row=observed[h]
        need(row.get("size")==len(m.mime) and row.get("received_at")==m.received_at and
             row.get("mailbox_ids")=={mid:True} and
             readback_keywords_match(row.get("keywords"),m.seen),
             "EXISTING_TARGET_METADATA_CONFLICT")
    return tuple(pending)
def verify_uploaded(result,aid,message):
    need(type(result) is dict and result.get("accountId")==ident(aid) and
         result.get("type")=="message/rfc822" and result.get("size")==len(message.mime),
         "BLOB_UPLOAD_RECEIPT")
    return ident(result.get("blobId"))
def import_request(p,message,aid,mailbox_id,blob_id,state,verified_scan_digest):
    need(type(p) is Plan and type(message) is Message and message in p.messages,"MESSAGE_OUTSIDE_APPROVED_PLAN")
    need(type(verified_scan_digest) is str and digest(verified_scan_digest)==message.raw_sha256,
         "EXACT_MIME_SCAN_REQUIRED")
    need(type(state) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",state),"EMAIL_STATE")
    return {"using":[CORE,MAIL],"methodCalls":[["Email/import",{"accountId":ident(aid),
        "ifInState":state,"emails":{"legacy":{"blobId":ident(blob_id),"mailboxIds":{ident(mailbox_id):True},
        "keywords":{"$seen":True} if message.seen else {},"receivedAt":message.received_at}}},"kmj-legacy"]]}
def import_response(result,aid,old_state):
    need(type(result) is dict and result.get("accountId")==ident(aid) and
         result.get("oldState")==old_state and not result.get("notCreated"),"IMPORT_NOT_ACKNOWLEDGED")
    created=result.get("created")
    need(type(created) is dict and set(created)=={"legacy"} and type(created["legacy"]) is dict,
         "IMPORT_CREATED_SET")
    eid=ident(created["legacy"].get("id"));new=result.get("newState")
    need(type(new) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",new) and new!=old_state,"IMPORT_STATE_NOT_ADVANCED")
    return eid,new
# No live executor. An uncertain HTTP result must trigger complete fresh readback
# and reconcile(), never blind replay. A caller may report import success only
# after every eligible hash and metadata is re-read from the actual target.
