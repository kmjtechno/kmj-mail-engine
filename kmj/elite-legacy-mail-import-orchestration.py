"""Bounded exact-MIME import orchestration, no standalone execution.

Caller supplies the reviewed pure contract, already authorized immutable source
plan, independently proven exclusive migration lease, a user-scoped transport,
and an actual fail-closed local scanner. No network, secrets, filesystem,
service activation or routing operations are implemented here. The only
permitted mutation is importing one verified original into its own Inbox.
"""
from typing import Callable

def import_verified(contract, plan, transport, scan: Callable, assert_lease: Callable):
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
    pending=contract.reconcile(plan,mailbox,rows)
    before=len(rows)
    scanned={}
    # Scan ALL pending originals before the first mutation. No unscanned mail
    # enters Inbox even if another record later fails the scanner.
    for message in pending:
        guard()
        receipt=scan(message.mime)
        need(type(receipt) is dict and set(receipt)=={"status","sha256"}
             and receipt["status"]=="CLEAN" and receipt["sha256"]==message.raw_sha256,
             "MIGRATION_SCAN_NOT_PROVEN")
        scanned[message.raw_sha256]=receipt["sha256"]
    for message in pending:
        guard()
        # Read back immediately before each mutation. Unexpected target contents,
        # changes of flags or concurrent imports fail rather than overwrite.
        current_state,current_rows=observe()
        need(current_state==state and current_rows==rows,"MIGRATION_TARGET_CHANGED_BEFORE_IMPORT")
        need(message in contract.reconcile(plan,mailbox,current_rows),"MIGRATION_ALREADY_IMPORTED")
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
        contract.reconcile(plan,mailbox,observed)
        state,rows=observed_state,observed
    guard()
    final_state,final_rows=observe()
    need(final_state==state and final_rows==rows and not contract.reconcile(plan,mailbox,final_rows),
         "MIGRATION_FINAL_EXACT_READBACK_FAILED")
    return {"already_imported":before,"newly_imported":len(rows)-before,
        "exact_originals_verified":len(final_rows),"source_plan_sha256":plan.source_sha256,
        "native_history_preserved":plan.native_rows_preserved,
        "unpublished_quarantine_preserved":plan.unpublished_preserved,
        "other_scope_preserved":plan.other_scope_preserved,
        "production_cutover":False}
