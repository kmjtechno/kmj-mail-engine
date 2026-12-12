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
    def test_server_attachment_bits_do_not_mask_user_metadata_conflicts(self):
        for seen in (False,True):
            user={"$seen":True} if seen else {}
            for bit in ("$hasattachment","$hasnoattachment"):
                with self.subTest(seen=seen,bit=bit):
                    self.assertTrue(m.readback_keywords_match(user|{bit:True},seen))
            self.assertTrue(m.readback_keywords_match(user|{"$hasnoattachment":True},seen,inert_archive=True))
            self.assertFalse(m.readback_keywords_match(user|{"$hasattachment":True},seen,inert_archive=True))
            for extra in ({"$hasattachment":True,"$hasnoattachment":True},
                          {"$hasnoattachment":1},{"$hasnoattachment":False},
                          {"$flagged":True},{"$draft":True},{"custom":True}):
                with self.subTest(seen=seen,extra=extra):
                    self.assertFalse(m.readback_keywords_match(user|extra,seen))
            self.assertFalse(m.readback_keywords_match(({} if seen else {"$seen":True})|
                                                       {"$hasnoattachment":True},seen))
        self.assertFalse(m.readback_keywords_match({"$seen":1},True))
        self.assertFalse(m.readback_keywords_match(None,False))
        self.assertFalse(m.readback_keywords_match({},0))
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
class SourceSnapshotAdmissionTests(unittest.TestCase):
    """Synthetic exact source export contract; no live file or import authority."""
    def impl(self):
        path=Path(__file__).with_name("elite-legacy-source-snapshot.py")
        self.assertTrue(path.is_file(),"legacy source snapshot decoder is missing")
        spec=importlib.util.spec_from_file_location("legacy_source_snapshot",path)
        mod=importlib.util.module_from_spec(spec);sys.modules[spec.name]=mod
        spec.loader.exec_module(mod)
        return mod

    def fixture(self):
        import base64
        a=original(1,recipient="info@kmjtechno.com")
        b=original(2,recipient="info@kmjtechno.com")
        c=original(3,recipient="mail-pilot@kmjtechno.com")
        originals=[]
        for row in (a,b,c):
            exported={key:value for key,value in row.items() if key!="mime"}
            exported["mime_base64"]=base64.b64encode(row["mime"]).decode("ascii")
            originals.append(exported)
        native={"id":71,"mailbox_user_id":OWNER,"sender_user_id":OWNER,
            "recipient_user_id":None,"thread_id":"00000000-0000-4000-8000-000000000071",
            "folder":"drafts","subject":"Fixture","body":"Internal draft",
            "is_starred":True,"read_at":None,"sent_at":None,"created_at":DATE,
            "delivery_state":None,"recipient_email":None,"sender_email":None}
        return {"schema":"KMJ_LEGACY_OWNER_SNAPSHOT_V1","consistency":"postgres_repeatable_read_only",
            "owner_id":OWNER,"recipient":"info@kmjtechno.com","originals":originals,
            "projections":[projection(a),projection(c,False)],"native_rows":[native],
            "foreign_original_count":2,"foreign_projection_count":1,"foreign_native_count":4,
            "production_cutover":False}

    def archive(self):
        spec=importlib.util.spec_from_file_location("legacy_snapshot_archive",
            Path(__file__).with_name("elite-legacy-native-archive-contract.py"))
        mod=importlib.util.module_from_spec(spec);sys.modules[spec.name]=mod
        spec.loader.exec_module(mod)
        return mod

    def parse(self,mod,doc,expected=None):
        import json
        raw=(json.dumps(doc,separators=(",",":"),ensure_ascii=False)+"\n").encode()
        return mod.admit(raw,expected or m.sha(raw),OWNER,m,self.archive())

    def test_exact_source_snapshot_produces_separate_inbox_and_inert_archive_plans(self):
        mod=self.impl();doc=self.fixture();bundle=self.parse(mod,doc)
        self.assertEqual(len(bundle.inbox.messages),1)
        self.assertEqual(bundle.inbox.messages[0].mime,original(1,recipient="info@kmjtechno.com")["mime"])
        self.assertTrue(bundle.inbox.messages[0].seen)
        self.assertEqual(bundle.inbox.native_rows_preserved,5)
        self.assertEqual(bundle.inbox.unpublished_preserved,1)
        self.assertEqual(bundle.inbox.other_scope_preserved,1)
        self.assertEqual(len(bundle.archive.messages),1)
        self.assertEqual(bundle.archive.messages[0].original_id,71)
        self.assertIn(b"X-KMJ-Legacy-Origin: KMJ-NATIVE-INTERNAL-ARCHIVE",bundle.archive.messages[0].mime)
        self.assertEqual(bundle.summary()["foreign_native_preserved_not_exported"],4)
        self.assertEqual(bundle.summary()["foreign_originals_preserved_not_exported"],2)
        self.assertFalse(bundle.summary()["production_cutover"])
        self.assertNotIn("Internal draft",repr(bundle))

    def test_refuse_wrong_hash_owner_or_test_only_snapshot(self):
        mod=self.impl();doc=self.fixture()
        for bad in (dict(doc,owner_id=99),dict(doc,consistency="test_fixture_only"),
                    dict(doc,production_cutover=True),dict(doc,foreign_projection_count=3),
                    dict(doc,foreign_native_count=True),dict(doc,extra=True)):
            with self.subTest(bad=bad.keys()):
                with self.assertRaises(ValueError):self.parse(mod,bad)
        with self.assertRaises(ValueError):self.parse(mod,doc,"0"*64)

    def test_refuse_foreign_payload_corrupted_mime_and_orphan_projection(self):
        mod=self.impl();doc=self.fixture()
        for changed in (dict(doc,originals=[dict(doc["originals"][0],owner_id=99),*doc["originals"][1:]]),
                        dict(doc,originals=[dict(doc["originals"][0],mime_base64="AAAA"),*doc["originals"][1:]]),
                        dict(doc,originals=[dict(doc["originals"][0],mime_base64="invalid="),*doc["originals"][1:]]),
                        dict(doc,projections=[dict(doc["projections"][0],event_id="00000000-0000-4000-8000-000000000099")]),
                        dict(doc,native_rows=[dict(doc["native_rows"][0],mailbox_user_id=99)])):
            with self.assertRaises(ValueError):self.parse(mod,changed)

    def test_duplicate_json_keys_are_rejected_even_when_digest_matches(self):
        mod=self.impl()
        raw=b'{"schema":"KMJ_LEGACY_OWNER_SNAPSHOT_V1","schema":"KMJ_LEGACY_OWNER_SNAPSHOT_V1"}'
        with self.assertRaises(ValueError):mod.admit(raw,m.sha(raw),OWNER,m,self.archive())

if __name__=="__main__":unittest.main()
