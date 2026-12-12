"""Owner-scoped legacy internal archive import contract.

No host access or standalone entrypoint. The caller must supply an immutable
reviewed source plan, an independently authenticated owner-only JMAP
transport, an already provisioned isolated archive folder, a real scanner
and an exclusive migration lease. Never deliver SMTP, import into Inbox,
create folders, mutate flags, or delete source/target messages. An uncertain
mutation must stop; only a new reviewed run may reconcile and resume.
"""
import re

MAX_FOLDER=1000
MAX_BYTES=266240
MAX_TOTAL=40*1024*1024

def import_archive(archive,mail,plan,transport,scan,assert_lease,*,before_write=None):
    need=archive.need
    need(type(plan) is archive.ArchivePlan and plan.owner_address==archive.OWNER_ADDRESS
         and type(plan.owner_id) is int and plan.owner_id>0
         and type(plan.messages) is tuple and len(plan.messages)==plan.owner_copies<=MAX_FOLDER
         and callable(scan) and callable(assert_lease) and
         (before_write is None or callable(before_write)),
         "ARCHIVE_VERIFIED_CONTEXT_REQUIRED")
    expected={}
    original_ids=set()
    total=0
    for item in plan.messages:
        need(type(item) is archive.ArchiveItem and type(item.seen) is bool and
             item.original_id not in original_ids and
             item.archived_mime_sha256 not in expected and
             0<len(item.mime)<=MAX_BYTES,"ARCHIVE_PLAN_ITEM")
        total+=len(item.mime)
        need(total<=MAX_TOTAL,"ARCHIVE_PLAN_BYTES")
        archive.verify_archive_record(item,item.mime,archive.MAILBOX_NAME,item.original_sha256)
        mail.stamp(item.created_at)
        expected[item.archived_mime_sha256]=item
        original_ids.add(item.original_id)

    def guard():
        need(assert_lease() is True,"ARCHIVE_EXCLUSIVE_LEASE_LOST")

    def call(method,args):
        # All methods are fixed locally; the caller never provides a method
        # or endpoint. No EmailSubmission, Email/set, Mailbox/set, or SMTP.
        need(method in ("Mailbox/get","Email/query","Email/get","Email/import"),
             "ARCHIVE_METHOD_SCOPE")
        guard()
        response=transport.call(method,args)
        need(type(response) is tuple and len(response)==2 and response[0]==method
             and type(response[1]) is dict,"ARCHIVE_METHOD_RESPONSE")
        return response[1]

    guard()
    aid=mail.scoped_session(transport.session(),archive.OWNER_ADDRESS)

    def folder():
        doc=call("Mailbox/get",{"accountId":aid,
              "properties":["id","name","role","parentId","myRights"]})
        need(doc.get("accountId")==aid and doc.get("notFound")==[],
             "ARCHIVE_FOLDER_SCOPE")
        rows=doc.get("list")
        need(type(rows) is list and 0<len(rows)<=MAX_FOLDER and
             all(type(r) is dict for r in rows),"ARCHIVE_FOLDER_BOUND")
        ids=[mail.ident(r.get("id")) for r in rows]
        need(len(set(ids))==len(ids),"ARCHIVE_DUPLICATE_FOLDER_ID")
        matches=[r for r in rows if r.get("name")==archive.MAILBOX_NAME]
        need(len(matches)==1,"ARCHIVE_UNIQUE_FOLDER_REQUIRED")
        row=matches[0];rights=row.get("myRights")
        need("role" in row and row["role"] is None and
             "parentId" in row and row["parentId"] is None and
             type(rights) is dict and rights.get("mayReadItems") is True
             and rights.get("mayAddItems") is True,"ARCHIVE_ISOLATED_FOLDER_REQUIRED")
        state=doc.get("state")
        need(type(state) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",state),
             "ARCHIVE_FOLDER_STATE")
        return mail.ident(row["id"]),state

    mailbox,_=folder()
    def query():
        result=call("Email/query",{"accountId":aid,"filter":{"inMailbox":mailbox},
             "limit":MAX_FOLDER+1,"calculateTotal":True})
        ids=result.get("ids")
        need(result.get("accountId")==aid and result.get("position")==0 and
             type(ids) is list and type(result.get("total")) is int and
             result["total"]==len(ids)<=MAX_FOLDER,"ARCHIVE_COMPLETE_QUERY")
        out=tuple(mail.ident(x) for x in ids)
        need(len(set(out))==len(out),"ARCHIVE_DUPLICATE_EMAIL_ID")
        return out

    def observe():
        observed_folder,folder_state=folder()
        need(observed_folder==mailbox,"ARCHIVE_FOLDER_CHANGED")
        ids=query()
        result=call("Email/get",{"accountId":aid,"ids":list(ids),
             "properties":["id","blobId","size","receivedAt","mailboxIds","keywords"]})
        state=result.get("state");rows=result.get("list")
        need(result.get("accountId")==aid and result.get("notFound")==[] and
             type(state) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",state) and
             type(rows) is list and len(rows)==len(ids) and
             all(type(row) is dict for row in rows),"ARCHIVE_INVENTORY_SCOPE")
        actual_ids=[mail.ident(row.get("id")) for row in rows]
        need(len(set(actual_ids))==len(ids) and set(actual_ids)==set(ids),
             "ARCHIVE_INVENTORY_IDENTITY")
        found={};used_bytes=0
        for row in rows:
            size=row.get("size")
            need(type(size) is int and 0<size<=MAX_BYTES and
                 type(row.get("mailboxIds")) is dict and
                 set(row["mailboxIds"])=={mailbox} and row["mailboxIds"][mailbox] is True,
                 "ARCHIVE_TARGET_METADATA")
            blob=mail.ident(row.get("blobId"))
            used_bytes+=size;need(used_bytes<=MAX_TOTAL,"ARCHIVE_TARGET_BYTES")
            guard();raw=transport.download(blob,size)
            need(type(raw) is bytes and len(raw)==size,"ARCHIVE_TARGET_BLOB_SIZE")
            digest=archive.digest(raw)
            need(digest in expected and digest not in found,"ARCHIVE_UNKNOWN_OR_DUPLICATE_MIME")
            item=expected[digest]
            keywords=row.get("keywords")
            need(raw==item.mime and row.get("receivedAt")==item.created_at and
                 mail.readback_keywords_match(keywords,item.seen,inert_archive=True),
                 "ARCHIVE_EXACT_METADATA_READBACK")
            archive.verify_archive_record(item,raw,archive.MAILBOX_NAME,item.original_sha256)
            found[digest]=row["id"]
        need(query()==ids and folder()==(mailbox,folder_state),"ARCHIVE_INVENTORY_CHANGED")
        latest=call("Email/get",{"accountId":aid,"ids":[],"properties":["id"]})
        need(latest.get("accountId")==aid and latest.get("state")==state and
             latest.get("list")==[] and latest.get("notFound")==[],
             "ARCHIVE_EMAIL_STATE_CHANGED")
        return state,folder_state,found

    state,folder_state,found=observe()
    before=len(found)
    pending=[item for h,item in expected.items() if h not in found]
    # All pending items must pass the exact-byte scanner before any upload.
    for item in pending:
        guard();receipt=scan(item.mime)
        need(type(receipt) is dict and set(receipt)=={"status","sha256"} and
             receipt["status"]=="CLEAN" and receipt["sha256"]==item.archived_mime_sha256,
             "ARCHIVE_SCAN_REQUIRED")
    paused=False
    for item in pending:
        guard()
        if before_write is not None:
            permitted=before_write()
            need(type(permitted) is bool,"ARCHIVE_BATCH_BUDGET")
            if not permitted:
                paused=True;break
        need(observe()==(state,folder_state,found),"ARCHIVE_CHANGED_BEFORE_UPLOAD")
        guard();uploaded=transport.upload(item.mime)
        need(type(uploaded) is dict and uploaded.get("accountId")==aid and
             uploaded.get("type")=="message/rfc822" and
             type(uploaded.get("size")) is int and uploaded["size"]==len(item.mime),
             "ARCHIVE_UPLOAD_RECEIPT")
        blob=mail.ident(uploaded.get("blobId"))
        guard();need(transport.download(blob,len(item.mime))==item.mime,
                     "ARCHIVE_UPLOAD_BYTES_CHANGED")
        need(observe()==(state,folder_state,found),"ARCHIVE_CHANGED_BEFORE_IMPORT")
        # An inert archive copy preserves original metadata in MIME headers.
        # Never set $draft, $sent, $forwarded or a role mailbox.
        args={"accountId":aid,"ifInState":state,"emails":{"legacy":{
            "blobId":blob,"mailboxIds":{mailbox:True},
            "keywords":{"$seen":True} if item.seen else {},
            "receivedAt":item.created_at}}}
        result=call("Email/import",args)
        eid,new_state=mail.import_response(result,aid,state)
        # No blind retry or rollback deletion on an ambiguous mutation.
        observed_state,observed_folder_state,observed=observe()
        need(observed_state==new_state and observed==dict(found,**{item.archived_mime_sha256:eid}),
             "ARCHIVE_POST_IMPORT_DRIFT")
        # Mailbox state may legitimately change as counts change on import.
        # Identity and rights must remain fixed, and subsequent reads stable.
        state,folder_state,found=observed_state,observed_folder_state,observed
    need(observe()==(state,folder_state,found) and
         (set(found)==set(expected) or paused),"ARCHIVE_FINAL_READBACK")
    return {"source_plan_sha256":plan.digest_sha256,"archive_folder":archive.MAILBOX_NAME,
            "already_imported":before,"newly_imported":len(found)-before,
            "exact_archive_copies_verified":len(found),
            "remaining_archive_copies":len(expected)-len(found),"paused_at_verified_boundary":paused,
            "foreign_copies_preserved_not_imported":plan.other_user_copies_preserved,
            "smtp_delivery":False,"production_cutover":False}
