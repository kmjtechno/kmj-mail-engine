"""Pure owner-scoped archive contract for old KMJ internal mail rows.

Legacy internal messages are not RFC 5322 email: each staff/owner mailbox
contains its own row, sometimes Drafts, Sent or Trash. Do not impersonate
original staff addresses, combine mailbox owners, deliver drafts to the public
Internet or mistake internal duplicates for independent Internet messages.

This converts only the selected owner's copies into explicitly marked
**inert archive MIME** with a stable Message-ID and exact source metadata SHA.
The original unmodified PostgreSQL dump remains authoritative for all fields
and retention. A separately reviewed, non-delivering JMAP Email/import
executor MUST import only into an isolated Legacy Internal Archive folder,
re-read each raw byte digest and never call SMTP, Send or EmailSubmission.

No filesystem access, database, networking, service operation or import in
this module. No private data is printed by any operation.
"""
from dataclasses import dataclass,field
from datetime import datetime,timezone
from email.message import EmailMessage
from email.parser import BytesParser
from email import policy
from email.utils import format_datetime
import hashlib
import json
import re

OWNER_ADDRESS="info@kmjtechno.com"
ARCHIVE_FROM="KMJ Internal Archive <archive@kmjtechno.com>"
ORIGIN="KMJ-NATIVE-INTERNAL-ARCHIVE"
MAILBOX_NAME="Legacy Internal Archive"
FIELDS={
    "id","mailbox_user_id","sender_user_id","recipient_user_id",
    "thread_id","folder","subject","body","is_starred",
    "read_at","sent_at","created_at","delivery_state",
    "recipient_email","sender_email",
}
FOLDERS={"inbox","sent","drafts","archive","trash"}
MAX_ROWS=1000
MAX_ROW_BYTES=262144
MAX_TOTAL=32*1024*1024
class Refused(ValueError): pass
def need(cond,code):
    if not cond:raise Refused(code)
def digest(raw):
    return hashlib.sha256(raw).hexdigest()
def canonical(obj):
    return json.dumps(obj,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode("ascii")
def uid(x):
    need(type(x) is int and 0<x<2**63,"SOURCE_USER_ID")
    return x
def date(x,optional=False):
    if optional and x is None:return None
    need(type(x) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",x),
         "SOURCE_UTC_TIMESTAMP")
    try:v=datetime.strptime(x,"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:raise Refused("SOURCE_INVALID_TIMESTAMP") from None
    need(1970<=v.year<=2100,"SOURCE_DATE_RANGE")
    return v
def text(x,limit,header=False):
    need(type(x) is str and "\0" not in x and
         not any(0xD800<=ord(c)<=0xDFFF for c in x),"SOURCE_TEXT_ENCODING")
    need(len(x.encode("utf-8"))<=limit,"SOURCE_TEXT_BOUND")
    if header:
        need("\r" not in x and "\n" not in x and not any(ord(c)<32 for c in x),
             "SOURCE_HEADER_INJECTION")
    return x
def optional_address(x):
    if x is None:return None
    text(x,254,header=True)
    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+%-]{0,63}@[a-z0-9.-]+[.][a-z]{2,63}",x) is not None,
         "SOURCE_EXTERNAL_ADDRESS")
    return x
def validate(row):
    need(type(row) is dict and set(row)==FIELDS,"SOURCE_ROW_FIELDS")
    uid(row["id"]);uid(row["mailbox_user_id"]);uid(row["sender_user_id"])
    if row["recipient_user_id"] is not None:uid(row["recipient_user_id"])
    need(type(row["thread_id"]) is str and
         re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",row["thread_id"]),
         "SOURCE_THREAD_ID")
    need(row["folder"] in FOLDERS,"SOURCE_FOLDER")
    need(type(row["is_starred"]) is bool,"SOURCE_STAR_FLAG")
    text(row["subject"],1024,header=True)
    need(len(row["subject"])<=180,"SOURCE_SUBJECT_BOUND")
    text(row["body"],MAX_ROW_BYTES)
    date(row["created_at"]);date(row["read_at"],True);date(row["sent_at"],True)
    optional_address(row["recipient_email"]);optional_address(row["sender_email"])
    if row["delivery_state"] is not None:
        need(type(row["delivery_state"]) is str and
             re.fullmatch(r"[a-z_]{1,24}",row["delivery_state"]),
             "SOURCE_DELIVERY_STATE")
    need(row["created_at"] is not None and len(row["body"])>0,"SOURCE_EMPTY_MESSAGE")
    return row
def inert_mime(row,owner_address=OWNER_ADDRESS):
    validate(row)
    need(owner_address==OWNER_ADDRESS,"ARCHIVE_FIXED_OWNER_ADDRESS")
    h=digest(canonical(row))
    sent=date(row["sent_at"],True) or date(row["created_at"])
    message=EmailMessage(policy=policy.SMTP)
    message["From"]=ARCHIVE_FROM
    message["To"]=owner_address
    message["Date"]=format_datetime(sent)
    message["Subject"]="[KMJ internal archive] "+row["subject"]
    message["Message-ID"]=f'<kmj-native-{row["id"]}-{h[:24]}@archive.kmjtechno.com>'
    message["X-KMJ-Legacy-Origin"]=ORIGIN
    message["X-KMJ-Legacy-Row-ID"]=str(row["id"])
    message["X-KMJ-Legacy-Folder"]=row["folder"]
    message["X-KMJ-Legacy-Source-SHA256"]=h
    # Distinct archive notice makes it impossible to mistake this for an
    # outbound delivery or a newly received message.
    message.set_content(
        "Archived copy of KMJ internal workspace mail. "
        "This copy was never sent via SMTP.\n\n"+row["body"],
        subtype="plain",charset="utf-8")
    raw=message.as_bytes(policy=policy.SMTP)
    need(0<len(raw)<=MAX_ROW_BYTES+4096 and digest(canonical(row))==h,
         "ARCHIVE_MIME_BOUND")
    return raw,h
@dataclass(frozen=True)
class ArchiveItem:
    original_id:int
    original_sha256:str
    archived_mime_sha256:str
    original_folder:str
    created_at:str
    seen:bool
    mime:bytes=field(repr=False)
@dataclass(frozen=True)
class ArchivePlan:
    owner_id:int
    owner_address:str
    original_total:int
    owner_copies:int
    other_user_copies_preserved:int
    digest_sha256:str
    messages:tuple[ArchiveItem,...]=field(repr=False)
    def summary(self):
        return {"owner_scoped_copies":self.owner_copies,
                "foreign_copies_preserved_not_imported":self.other_user_copies_preserved,
                "source_rows_preserved":self.original_total,
                "archive_folder":MAILBOX_NAME,
                "smtp_delivery":False,"live_import_performed":False}
def plan(rows,owner_id,owner_address=OWNER_ADDRESS):
    uid(owner_id)
    need(owner_address==OWNER_ADDRESS and type(rows) is list and
         len(rows)<=MAX_ROWS,"SOURCE_SCOPE_BOUND")
    sorted_rows=[];seen_ids=set();total=0;foreign=0
    for row in rows:
        validate(row)
        need(row["id"] not in seen_ids,"SOURCE_DUPLICATE_ROW")
        seen_ids.add(row["id"])
        total+=len(canonical(row))
        need(total<=MAX_TOTAL,"SOURCE_AGGREGATE_BOUND")
        if row["mailbox_user_id"]!=owner_id:
            foreign+=1
        else:sorted_rows.append(row)
    copies=[]
    for row in sorted(sorted_rows,key=lambda r:r["id"]):
        raw,h=inert_mime(row,owner_address)
        parsed=BytesParser(policy=policy.default).parsebytes(raw)
        need(parsed["From"]==ARCHIVE_FROM,"ARCHIVE_MIME_ROUNDTRIP_FROM")
        need(parsed["To"]==owner_address,"ARCHIVE_MIME_ROUNDTRIP_TO")
        need(str(parsed.get("X-KMJ-Legacy-Source-SHA256", "")).strip()==h,"ARCHIVE_MIME_ROUNDTRIP_SHA")
        need(parsed.get("X-KMJ-Legacy-Folder")==row["folder"],"ARCHIVE_MIME_ROUNDTRIP_FOLDER")
        need(parsed.get_content_type()=="text/plain","ARCHIVE_MIME_ROUNDTRIP_TYPE")
        need(not parsed.defects,"ARCHIVE_MIME_ROUNDTRIP_DEFECTS")
        need(parsed.get_content().startswith("Archived copy of KMJ internal workspace mail."),"ARCHIVE_MIME_ROUNDTRIP_BODY")
        copies.append(ArchiveItem(row["id"],h,digest(raw),row["folder"],row["created_at"],
                                  row["read_at"] is not None,raw))
    pin=digest(canonical({"owner_id":owner_id,"owner_address":owner_address,
                          "original_rows":[{"id":r["id"],"sha256":digest(canonical(r))}
                                           for r in sorted(rows,key=lambda r:r["id"])]}))
    return ArchivePlan(owner_id,owner_address,len(rows),len(copies),foreign,pin,tuple(copies))
def verify_archive_record(item,raw,folder,source_digest):
    need(type(item) is ArchiveItem and folder==MAILBOX_NAME and
         type(raw) is bytes and digest(raw)==item.archived_mime_sha256 and
         source_digest==item.original_sha256,"ARCHIVE_EXACT_BLOB_READBACK")
    parsed=BytesParser(policy=policy.default).parsebytes(raw)
    need(parsed.get("X-KMJ-Legacy-Origin")==ORIGIN and
         str(parsed.get("X-KMJ-Legacy-Source-SHA256", "")).strip()==item.original_sha256 and
         parsed.get("X-KMJ-Legacy-Row-ID")==str(item.original_id) and
         parsed.get("X-KMJ-Legacy-Folder")==item.original_folder and
         parsed["To"]==OWNER_ADDRESS and parsed["From"]==ARCHIVE_FROM,
         "ARCHIVE_IDENTITY_READBACK")
    return True
