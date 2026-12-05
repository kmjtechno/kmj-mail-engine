"""Synthetic offline regression cases only; no mail or credentials from Elite."""
import importlib.util
from pathlib import Path
import sys
import unittest
spec=importlib.util.spec_from_file_location("legacy_contract",Path(__file__).with_name("elite-legacy-mail-migration-contract.py"))
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)

OWNER=123
ADDRESS="user@example.test"
OTHER="other@example.test"
DATE="2026-11-27T12:00:00Z"
def original(i,owner=OWNER,recipient=ADDRESS):
    raw=b"From: synthetic@example.test\r\nTo: user@example.test\r\nSubject: fixture\r\n\r\n"+str(i).encode()
    return {"event_id":f"00000000-0000-4000-8000-{i:012d}","owner_id":owner,"recipient":recipient,
        "received_at":DATE,"raw_sha256":m.sha(raw),"raw_bytes":len(raw),"mime":raw}
def projection(r,read=True):
    return {"event_id":r["event_id"],"owner_id":r["owner_id"],"recipient":r["recipient"],
            "read_at":DATE if read else None}
class MigrationTests(unittest.TestCase):
    def fixture(self):
        a=original(1);b=original(2);c=original(3,owner=456);d=original(4,recipient=OTHER);e=original(5)
        return [a,b,c,d,e],[projection(a),projection(c),projection(d),projection(e,False)]
    def test_exact_projection_scope_archive_and_determinism(self):
        a,b=self.fixture();p=m.plan(a,b,OWNER,ADDRESS,11)
        self.assertEqual(len(p.messages),2);self.assertEqual(p.unpublished_preserved,1)
        self.assertEqual(p.other_scope_preserved,2);self.assertEqual(p.native_rows_preserved,11)
        self.assertEqual([x.seen for x in p.messages],[True,False])
        self.assertEqual(p.source_sha256,m.plan(a[::-1],b[::-1],OWNER,ADDRESS,11).source_sha256)
        self.assertNotIn("mime",repr(p));self.assertNotIn(ADDRESS,str(p.summary()))
        self.assertFalse(p.summary()["writes_performed"])
    def test_refuses_hash_mismatch_duplicates_wrong_owner_or_orphan_projection(self):
        a,b=self.fixture()
        for records,projections in (
            ([dict(a[0],mime=b"bad"),*a[1:]],b),
            ([*a,a[0]],b),
            (a,[*b,b[0]]),
            (a,[dict(b[0],owner_id=999),*b[1:]]),
            (a,[dict(b[0],recipient=OTHER),*b[1:]]),
            (a,[projection(original(99)),*b[1:]]),
            ([dict(a[0],received_at="2026-11-27 12:00:00"),*a[1:]],b)):
            with self.assertRaises(m.Refused):m.plan(records,projections,OWNER,ADDRESS,11)
    def test_exact_read_write_session_and_inbox(self):
        origin=m.ORIGIN
        s={"username":ADDRESS,"apiUrl":origin+"/jmap/","uploadUrl":origin+"/jmap/upload/{accountId}/",
            "downloadUrl":origin+"/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
            "capabilities":{m.CORE:{},m.MAIL:{}},"primaryAccounts":{m.MAIL:"aid"},
            "accounts":{"aid":{"isPersonal":True,"isReadOnly":False,"accountCapabilities":{m.MAIL:{}}}}}
        self.assertEqual(m.scoped_session(s,ADDRESS),"aid")
        for bad in (dict(s,username=OTHER),dict(s,apiUrl="https://foreign.example/jmap/"),
                    dict(s,accounts=dict(s["accounts"],foreign={})),
                    dict(s,accounts={"aid":{"isPersonal":True,"isReadOnly":True,"accountCapabilities":{m.MAIL:{}}}})):
            with self.assertRaises(m.Refused):m.scoped_session(bad,ADDRESS)
        mb={"accountId":"aid","notFound":[],"list":[{"id":"inbox","role":"inbox","myRights":{"mayAddItems":True}}]}
        self.assertEqual(m.inbox(mb,"aid"),"inbox")
        with self.assertRaises(m.Refused):m.inbox(dict(mb,list=mb["list"]*2),"aid")
    def test_reconcile_full_inventory_and_refuse_conflicts(self):
        a,b=self.fixture();p=m.plan(a,b,OWNER,ADDRESS,11);msg=p.messages[0]
        query={"accountId":"aid","position":0,"total":1,"ids":["e1"]}
        ids=m.query_ids(query,"aid")
        self.assertEqual(ids,("e1",))
        with self.assertRaises(m.Refused):m.query_ids(dict(query,total=2),"aid")
        row={"id":"e1","blobId":"b1","size":len(msg.mime),"receivedAt":DATE,"mailboxIds":{"inbox":True},"keywords":{"$seen":True}}
        reply={"accountId":"aid","notFound":[],"state":"state1","list":[row]}
        state,observed=m.inventory(reply,"aid",ids,lambda blob,size:msg.mime)
        self.assertEqual(state,"state1")
        self.assertEqual(m.reconcile(p,"inbox",observed),(p.messages[1],))
        with self.assertRaises(m.Refused):m.reconcile(p,"inbox",dict(observed,unexpected={}))
        with self.assertRaises(m.Refused):m.reconcile(p,"inbox",{msg.raw_sha256:dict(observed[msg.raw_sha256],keywords={})})
        with self.assertRaises(m.Refused):m.inventory(reply,"aid",ids,lambda blob,size:b"x")
    def test_import_requires_scan_exact_state_and_created_receipt(self):
        a,b=self.fixture();p=m.plan(a,b,OWNER,ADDRESS,11);msg=p.messages[0]
        upload={"accountId":"aid","type":"message/rfc822","size":len(msg.mime),"blobId":"b1"}
        blob=m.verify_uploaded(upload,"aid",msg)
        request=m.import_request(p,msg,"aid","inbox",blob,"state1",msg.raw_sha256)
        args=request["methodCalls"][0][1]
        self.assertEqual(args["ifInState"],"state1")
        self.assertEqual(args["emails"]["legacy"]["receivedAt"],DATE)
        self.assertEqual(args["emails"]["legacy"]["keywords"],{"$seen":True})
        with self.assertRaises(m.Refused):m.import_request(p,msg,"aid","inbox",blob,"state1","0"*64)
        with self.assertRaises(m.Refused):m.verify_uploaded(dict(upload,accountId="other"),"aid",msg)
        result={"accountId":"aid","oldState":"state1","newState":"state2","created":{"legacy":{"id":"e1"}}}
        self.assertEqual(m.import_response(result,"aid","state1"),("e1","state2"))
        for bad in (dict(result,accountId="other"),dict(result,oldState="state0"),dict(result,newState="state1"),
                    dict(result,notCreated={"legacy":{"type":"invalidEmail"}})):
            with self.assertRaises(m.Refused):m.import_response(bad,"aid","state1")
if __name__=="__main__":unittest.main()
