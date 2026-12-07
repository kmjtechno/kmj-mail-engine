"""Admit exact local owner-only Platform legacy snapshot bytes into two plans.

No file access, credentials, network, service changes, live import or authority
to approve a snapshot. The host must independently pin the source digest,
confirm source identity and an immutable complete backup (including foreign
mailboxes and all fields not represented here), and hold an exclusive lease.
Aggregate counts are observations, not proof of backup or preservation.
"""
import base64
import binascii
from dataclasses import dataclass,field
import hashlib
import json
import re

RECIPIENT="info@kmjtechno.com"
MAX_SNAPSHOT=96*1024*1024
MAX_ROWS=1000
MAX_MIME=262144
FIELDS=frozenset(("schema","consistency","owner_id","recipient","originals",
    "projections","native_rows","foreign_original_count","foreign_projection_count",
    "foreign_native_count","production_cutover"))
ORIGINAL=frozenset(("event_id","owner_id","recipient","received_at",
                    "raw_sha256","raw_bytes","mime_base64"))
PROJECTION=frozenset(("event_id","owner_id","recipient","read_at"))

class Refused(ValueError):pass

def need(ok,code):
    if not ok:raise Refused(code)

def strict(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_SNAPSHOT,"SNAPSHOT_BYTE_BOUND")
    def unique(pairs):
        doc={}
        for key,val in pairs:
            need(key not in doc,"SNAPSHOT_DUPLICATE_FIELD")
            doc[key]=val
        return doc
    try:
        result=json.loads(raw.decode("utf-8"),object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(Refused("SNAPSHOT_NONFINITE")))
    except (UnicodeError,json.JSONDecodeError,RecursionError):
        raise Refused("SNAPSHOT_JSON") from None
    need(type(result) is dict and set(result)==FIELDS,"SNAPSHOT_FIELDS")
    return result

@dataclass(frozen=True)
class Bundle:
    snapshot_sha256:str
    inbox:object=field(repr=False)
    archive:object=field(repr=False)
    foreign_original_count:int
    foreign_projection_count:int
    foreign_native_count:int
    def summary(self):
        return {"eligible_exact_originals":len(self.inbox.messages),
                "eligible_inert_archive_copies":len(self.archive.messages),
                "unpublished_owner_originals_preserved_not_imported":self.inbox.unpublished_preserved,
                "other_recipient_originals_preserved_not_imported":self.inbox.other_scope_preserved,
                "foreign_originals_preserved_not_exported":self.foreign_original_count,
                "foreign_projections_preserved_not_exported":self.foreign_projection_count,
                "foreign_native_preserved_not_exported":self.foreign_native_count,
                "complete_backup_verified":False,
                "live_import_performed":False,"production_cutover":False}

def admit(raw,expected_sha256,expected_owner,mail,archive):
    need(type(raw) is bytes and 0<len(raw)<=MAX_SNAPSHOT
         and type(expected_sha256) is str and re.fullmatch("[a-f0-9]{64}",expected_sha256)
         and hashlib.sha256(raw).hexdigest()==expected_sha256,"SNAPSHOT_EXACT_DIGEST")
    doc=strict(raw)
    need(type(expected_owner) is int and expected_owner>0 and
         type(doc["owner_id"]) is int and doc["owner_id"]==expected_owner and
         doc["schema"]=="KMJ_LEGACY_OWNER_SNAPSHOT_V1" and
         doc["consistency"]=="postgres_repeatable_read_only" and
         doc["recipient"]==RECIPIENT and doc["production_cutover"] is False,
         "SNAPSHOT_OWNER_SCOPE")
    originals=doc["originals"];projections=doc["projections"];native=doc["native_rows"]
    need(all(type(rows) is list and len(rows)<=MAX_ROWS for rows in
             (originals,projections,native)) and len(projections)<=len(originals),
         "SNAPSHOT_ROW_BOUND")
    foreign_o=doc["foreign_original_count"];foreign_p=doc["foreign_projection_count"]
    foreign_n=doc["foreign_native_count"]
    need(all(type(n) is int and 0<=n<=MAX_ROWS for n in (foreign_o,foreign_p,foreign_n))
         and foreign_p<=foreign_o and len(originals)+foreign_o<=MAX_ROWS
         and len(projections)+foreign_p<=MAX_ROWS and len(native)+foreign_n<=MAX_ROWS,
         "SNAPSHOT_AGGREGATE_BOUND")
    decoded=[];total=0
    for row in originals:
        need(type(row) is dict and set(row)==ORIGINAL and
             type(row["owner_id"]) is int and row["owner_id"]==expected_owner and
             row["recipient"] in (RECIPIENT,"mail-pilot@kmjtechno.com") and
             type(row["raw_bytes"]) is int and 0<row["raw_bytes"]<=MAX_MIME and
             type(row["mime_base64"]) is str and
             len(row["mime_base64"])==4*((row["raw_bytes"]+2)//3),
             "SNAPSHOT_ORIGINAL_SCOPE")
        try:mime=base64.b64decode(row["mime_base64"],validate=True)
        except (ValueError,binascii.Error):raise Refused("SNAPSHOT_MIME_ENCODING") from None
        need(base64.b64encode(mime).decode("ascii")==row["mime_base64"]
             and len(mime)==row["raw_bytes"] and
             hashlib.sha256(mime).hexdigest()==row["raw_sha256"],"SNAPSHOT_MIME_INTEGRITY")
        total+=len(mime)
        need(total<=32*1024*1024,"SNAPSHOT_MIME_AGGREGATE")
        decoded.append({k:v for k,v in row.items() if k!="mime_base64"}|{"mime":mime})
    for row in projections:
        need(type(row) is dict and set(row)==PROJECTION and
             type(row["owner_id"]) is int and row["owner_id"]==expected_owner and
             row["recipient"] in (RECIPIENT,"mail-pilot@kmjtechno.com"),"SNAPSHOT_PROJECTION_SCOPE")
    for row in native:
        need(type(row) is dict and type(row.get("mailbox_user_id")) is int
             and row["mailbox_user_id"]==expected_owner,"SNAPSHOT_NATIVE_SCOPE")
    # Keep the full original snapshot digest in Bundle. The individual
    # contracts deliberately operate only on the permitted owner payload.
    inbox=mail.plan(decoded,projections,expected_owner,RECIPIENT,len(native)+foreign_n)
    inert=archive.plan(native,expected_owner,RECIPIENT)
    return Bundle(expected_sha256,inbox,inert,foreign_o,foreign_p,foreign_n)
