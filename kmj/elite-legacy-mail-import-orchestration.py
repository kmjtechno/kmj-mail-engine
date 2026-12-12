"""Bounded exact-MIME import orchestration, no standalone execution.

Caller supplies the reviewed pure contract, already authorized immutable source
plan, independently proven exclusive migration lease, a user-scoped transport,
and an actual fail-closed local scanner. No network, secrets, filesystem,
service activation or routing operations are implemented here. The only
permitted mutation is importing one verified original into its own Inbox.
"""
from typing import Callable

def import_verified(contract, plan, transport, scan: Callable, assert_lease: Callable,
                    *, archive_scope=None, verify_only=False, scan_archive_pending=False,
                    before_write=None, allow_incomplete_readback=False):
    """Fail closed on ambiguity; never retry an uncertain mutating request.

    transport implements session(), call(method,args), upload(raw), and
    download(blob,size), with the separately reviewed root supervisor enforcing
    fixed endpoint, connected peer, authenticated mailbox scope, bounded I/O
    and actual target service identity. scan(raw) must run the approved scanner
    on the exact bytes and return a clean result with their SHA-256. The lease
    guard must verify real exclusive writer admission on every operation.
    """
    need=contract.need
    need(type(plan) is contract.Plan and callable(scan) and callable(assert_lease),
         "VERIFIED_MIGRATION_CONTEXT_REQUIRED")
    def guard():
        need(assert_lease() is True,"MIGRATION_EXCLUSIVE_LEASE_LOST")
    def call(method,args):
        guard()
        response=transport.call(method,args)
        need(type(response) is tuple and len(response)==2 and response[0]==method
             and type(response[1]) is dict,"MIGRATION_METHOD_RESPONSE")
        return response[1]
    guard()
    aid=contract.scoped_session(transport.session(),plan.recipient)
    mailbox=contract.inbox(call("Mailbox/get",{"accountId":aid,
        "properties":["id","role","myRights"]}),aid)
    # The original full-account inventory remains mandatory. A combined run
    # can recognize ONLY the exact admitted inert archive bytes in its
    # independently discovered folder, not ignore arbitrary other mail.
    known={}
    archive_mid=None
    need(type(verify_only) is bool and type(scan_archive_pending) is bool and
         type(allow_incomplete_readback) is bool and
         (before_write is None or (callable(before_write) and not verify_only)) and
         (not allow_incomplete_readback or (verify_only and archive_scope is not None)) and
         (not scan_archive_pending or (archive_scope is not None and not verify_only)),
         "MIGRATION_VERIFY_MODE")
    if archive_scope is not None:
        archive,archive_plan,archive_mid=archive_scope
        need(type(archive_plan) is archive.ArchivePlan and
             archive_plan.owner_id==plan.owner_id and
             archive_plan.owner_address==plan.recipient and
             contract.ident(archive_mid)!=mailbox and
             type(archive_plan.messages) is tuple and
             len(archive_plan.messages)==archive_plan.owner_copies and
             len(plan.messages)+len(archive_plan.messages)<=contract.MAX_TARGET,
             "MIGRATION_COMBINED_SCOPE")
        for item in archive_plan.messages:
            need(type(item) is archive.ArchiveItem and type(item.seen) is bool and
                 0<len(item.mime)<=contract.MAX_BYTES and
                 item.archived_mime_sha256 not in known,"MIGRATION_COMBINED_ARCHIVE_ITEM")
            archive.verify_archive_record(item,item.mime,archive.MAILBOX_NAME,item.original_sha256)
            contract.stamp(item.created_at)
            known[item.archived_mime_sha256]=item
        need(not (set(known)&{item.raw_sha256 for item in plan.messages}),
             "MIGRATION_COMBINED_HASH_COLLISION")

    def reconcile_scope(rows):
        inbox_rows={}
        archive_count=0
        for digest,row in rows.items():
            item=known.get(digest)
            if item is None:
                inbox_rows[digest]=row
                continue
            need(row.get("size")==len(item.mime) and
                 row.get("received_at")==item.created_at and
                 row.get("mailbox_ids")=={archive_mid:True} and
                 contract.readback_keywords_match(row.get("keywords"),item.seen,inert_archive=True),
                 "MIGRATION_EXISTING_ARCHIVE_DRIFT")
            archive_count+=1
        return contract.reconcile(plan,mailbox,inbox_rows),len(inbox_rows),archive_count
    def observe():
        query=call("Email/query",{"accountId":aid,"limit":contract.MAX_TARGET+1,"calculateTotal":True})
        ids=contract.query_ids(query,aid)
        response=call("Email/get",{"accountId":aid,"ids":list(ids),
            "properties":["id","blobId","size","receivedAt","mailboxIds","keywords"]})
        def download(blob,size):
            guard()
            return transport.download(blob,size)
        state,rows=contract.inventory(response,aid,ids,download)
        # A second state and complete inventory witness detects changes between
        # the query, metadata and raw-byte download, without trusting indexing.
        after=call("Email/query",{"accountId":aid,"limit":contract.MAX_TARGET+1,"calculateTotal":True})
        need(contract.query_ids(after,aid)==ids,"MIGRATION_TARGET_QUERY_CHANGED")
        latest=call("Email/get",{"accountId":aid,"ids":[],"properties":["id"]})
        need(latest.get("accountId")==aid and latest.get("list")==[]
             and latest.get("notFound")==[] and latest.get("state")==state,
             "MIGRATION_TARGET_STATE_CHANGED")
        return state,rows
    state,rows=observe()
    pending,before,initial_archive_count=reconcile_scope(rows)
    if verify_only and not allow_incomplete_readback:
        need(not pending and initial_archive_count==len(known),
             "MIGRATION_COMBINED_INCOMPLETE")
    scanned={}
    # Scan ALL pending originals before the first mutation. No unscanned mail
    # enters Inbox even if another record later fails the scanner.
    for message in (() if verify_only else pending):
        guard()
        receipt=scan(message.mime)
        need(type(receipt) is dict and set(receipt)=={"status","sha256"}
             and receipt["status"]=="CLEAN" and receipt["sha256"]==message.raw_sha256,
             "MIGRATION_SCAN_NOT_PROVEN")
        scanned[message.raw_sha256]=receipt["sha256"]
    # Combined migration must fail before its first upload when a pending
    # inert archive message fails scanning, not after Inbox has been changed.
    # Archive importer still independently scans exact bytes before its writes.
    if scan_archive_pending:
        for digest,item in known.items():
            if digest not in rows:
                guard()
                receipt=scan(item.mime)
                need(type(receipt) is dict and set(receipt)=={"status","sha256"}
                     and receipt["status"]=="CLEAN" and receipt["sha256"]==digest,
                     "MIGRATION_COMBINED_ARCHIVE_SCAN_NOT_PROVEN")
    paused=False
    for message in pending:
        if verify_only:break
        guard()
        if before_write is not None:
            permitted=before_write()
            need(type(permitted) is bool,"MIGRATION_BATCH_BUDGET")
            if not permitted:
                paused=True;break
        # Read back immediately before each mutation. Unexpected target contents,
        # changes of flags or concurrent imports fail rather than overwrite.
        current_state,current_rows=observe()
        need(current_state==state and current_rows==rows,"MIGRATION_TARGET_CHANGED_BEFORE_IMPORT")
        need(message in reconcile_scope(current_rows)[0],"MIGRATION_ALREADY_IMPORTED")
        guard()
        uploaded=transport.upload(message.mime)
        blob=contract.verify_uploaded(uploaded,aid,message)
        guard()
        raw=transport.download(blob,len(message.mime))
        need(type(raw) is bytes and raw==message.mime,"MIGRATION_UPLOADED_BLOB_NOT_EXACT")
        request=contract.import_request(plan,message,aid,mailbox,blob,state,scanned[message.raw_sha256])
        # No catch/replay. If upload, import response or post-import readback
        # fails, the supervisor must preserve partial state and establish a new
        # reviewed lease; on resume reconcile actual inventory before any write.
        method,args,_=request["methodCalls"][0]
        result=call(method,args)
        eid,new_state=contract.import_response(result,aid,state)
        observed_state,observed=observe()
        need(observed_state==new_state and set(observed)=={*rows,message.raw_sha256}
             and all(observed[k]==v for k,v in rows.items())
             and observed[message.raw_sha256]["id"]==eid,
             "MIGRATION_POST_IMPORT_INVENTORY_DRIFT")
        reconcile_scope(observed)
        state,rows=observed_state,observed
    guard()
    final_state,final_rows=observe()
    final_pending,final_inbox,final_archive=reconcile_scope(final_rows)
    need(final_state==state and final_rows==rows and
         (not final_pending or paused or allow_incomplete_readback) and
         (not verify_only or allow_incomplete_readback or final_archive==len(known)),
         "MIGRATION_FINAL_EXACT_READBACK_FAILED")
    return {"already_imported":before,"newly_imported":final_inbox-before,
        "exact_originals_verified":final_inbox,"exact_archive_copies_observed":final_archive,
        "remaining_originals":len(final_pending),"paused_at_verified_boundary":paused,
        "source_plan_sha256":plan.source_sha256,
        "native_history_preserved":plan.native_rows_preserved,
        "unpublished_quarantine_preserved":plan.unpublished_preserved,
        "other_scope_preserved":plan.other_scope_preserved,
        "production_cutover":False}

def import_combined(mail,archive,archive_importer,snapshot,bundle,inbox_transport,
                    archive_transport,scan: Callable,assert_lease: Callable,*,before_write=None):
    """Resume a bounded exact source snapshot across Inbox and inert archive.

    Both transports must address the same independently admitted personal
    account. The archive folder must already exist; no Mailbox/set or
    unrelated writes. Keep the existing 128-message whole-account and MIME
    bounds: larger batches fail closed, they are not silently truncated.
    Any uncertain mutation propagates; a new reviewed lease is mandatory.
    Host identity, backup, source freeze, lease and cutover remain external.
    """
    need=mail.need
    need(type(bundle) is snapshot.Bundle and type(bundle.inbox) is mail.Plan and
         type(bundle.archive) is archive.ArchivePlan and
         bundle.inbox.owner_id==bundle.archive.owner_id and
         bundle.inbox.recipient==bundle.archive.owner_address==archive.OWNER_ADDRESS and
         bundle.inbox.native_rows_preserved==bundle.archive.owner_copies+bundle.foreign_native_count and
         inbox_transport is not archive_transport and callable(scan) and callable(assert_lease) and
         (before_write is None or callable(before_write)),
         "MIGRATION_COMBINED_CONTEXT")
    def guard():
        need(assert_lease() is True,"MIGRATION_EXCLUSIVE_LEASE_LOST")
    guard()
    aid=mail.scoped_session(inbox_transport.session(),bundle.inbox.recipient)
    guard()
    need(mail.scoped_session(archive_transport.session(),bundle.inbox.recipient)==aid,
         "MIGRATION_COMBINED_ACCOUNT_DRIFT")
    props=["id","name","role","parentId","myRights"]
    def folder(reply):
        need(type(reply) is tuple and len(reply)==2 and reply[0]=="Mailbox/get" and
             type(reply[1]) is dict,"MIGRATION_COMBINED_ARCHIVE_FOLDER")
        doc=reply[1];rows=doc.get("list")
        need(doc.get("accountId")==aid and doc.get("notFound")==[] and
             type(rows) is list and 0<len(rows)<=mail.MAX_TARGET and
             all(type(row) is dict for row in rows),"MIGRATION_COMBINED_ARCHIVE_FOLDER")
        mail.ident(doc.get("state"))
        ids=[mail.ident(row.get("id")) for row in rows]
        matches=[row for row in rows if row.get("name")==archive.MAILBOX_NAME]
        need(len(set(ids))==len(ids) and len(matches)==1,"MIGRATION_COMBINED_ARCHIVE_FOLDER")
        row=matches[0];rights=row.get("myRights")
        need("role" in row and row["role"] is None and
             "parentId" in row and row["parentId"] is None and
             type(rights) is dict and rights.get("mayReadItems") is True and
             rights.get("mayAddItems") is True,"MIGRATION_COMBINED_ARCHIVE_FOLDER")
        return mail.ident(row["id"])
    guard()
    mid=folder(archive_transport.call("Mailbox/get",{"accountId":aid,"properties":props}))
    scope=(archive,bundle.archive,mid)

    class BoundPeer:
        def __init__(self,peer,archive_lane=False):
            self.peer=peer;self.archive_lane=archive_lane
        def session(self):
            guard();doc=self.peer.session()
            need(mail.scoped_session(doc,bundle.inbox.recipient)==aid,"MIGRATION_COMBINED_ACCOUNT_DRIFT")
            return doc
        def call(self,method,args):
            guard();need(args.get("accountId")==aid,"MIGRATION_COMBINED_ACCOUNT_DRIFT")
            reply=self.peer.call(method,args)
            if self.archive_lane and method=="Mailbox/get":
                need(folder(reply)==mid,"MIGRATION_COMBINED_ARCHIVE_FOLDER_CHANGED")
            return reply
        def upload(self,raw):
            guard();return self.peer.upload(raw)
        def download(self,blob,size):
            guard();return self.peer.download(blob,size)

    inbox=BoundPeer(inbox_transport);arch=BoundPeer(archive_transport,True)
    inbox_result=import_verified(mail,bundle.inbox,inbox,scan,assert_lease,
                                 archive_scope=scope,scan_archive_pending=True,before_write=before_write)
    archive_result=None
    if not inbox_result["remaining_originals"]:
        archive_result=archive_importer.import_archive(archive,mail,bundle.archive,arch,scan,assert_lease,
                                                       before_write=before_write)
    # Repeat full-account observation, including every exact raw MIME, with
    # no ability to import. Partial admission is only explicit budget mode.
    guard()
    final=import_verified(mail,bundle.inbox,inbox,scan,assert_lease,
                          archive_scope=scope,verify_only=True,
                          allow_incomplete_readback=before_write is not None)
    guard()
    originals=final["exact_originals_verified"];archives=final["exact_archive_copies_observed"]
    expected_archives=(archive_result["exact_archive_copies_verified"] if archive_result is not None
                       else inbox_result["exact_archive_copies_observed"])
    need(folder(arch.call("Mailbox/get",{"accountId":aid,"properties":props}))==mid and
         originals==inbox_result["exact_originals_verified"] and archives==expected_archives,
         "MIGRATION_COMBINED_FINAL_READBACK")
    complete=originals==len(bundle.inbox.messages) and archives==len(bundle.archive.messages)
    need(complete or (before_write is not None and
         (inbox_result["paused_at_verified_boundary"] or
          (archive_result is not None and archive_result["paused_at_verified_boundary"]))),
         "MIGRATION_COMBINED_INCOMPLETE")
    if archive_result is None:
        archive_result={"already_imported":archives,"newly_imported":0,
                        "exact_archive_copies_verified":archives,
                        "paused_at_verified_boundary":True}
    return {"snapshot_sha256":bundle.snapshot_sha256,"inbox":inbox_result,
            "archive":archive_result,"exact_originals_verified":originals,
            "exact_archive_copies_verified":archives,"complete":complete,
            "remaining_originals":len(bundle.inbox.messages)-originals,
            "remaining_archive_copies":len(bundle.archive.messages)-archives,
            "foreign_originals_not_exported":bundle.foreign_original_count,
            "foreign_native_not_exported":bundle.foreign_native_count,
            "smtp_delivery":False,"production_cutover":False}
