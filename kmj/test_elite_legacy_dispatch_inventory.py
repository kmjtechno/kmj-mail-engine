"""Synthetic legacy dispatch tests. No host mail, SQL, systemd or secrets."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("dispatch",Path(__file__).with_name(
    "elite-legacy-dispatch-inventory.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def db_fixture(**kw):
    c=dict.fromkeys(m.DB_KEYS,0);c.update(kw)
    return {"database":m.DB,"port":"5432","local_socket":True,
            "isolation":"repeatable read","read_only":"on","counts":c}
def queue_fixture(*rows):
    return b"\n".join(json.dumps(row).encode() for row in rows)
def row(qid="ABC123",age=100,queue="deferred"):
    return {"queue_id":qid,"queue_name":queue,"arrival_time":1000-age,
            "sender":"private-sender@example.invalid","recipients":[{"address":"private@example.invalid"}]}
class DispatchInventoryTests(unittest.TestCase):
    def test_retry_units_and_bounds(self):
        self.assertEqual(m.duration("5d"),432000)
        self.assertEqual(m.duration("120h"),432000)
        self.assertEqual(m.duration("300"),300)
        for value in ("-5d","5 days","999999999w","1D","0.5h",True,""," 5d"):
            with self.subTest(value=value):
                with self.assertRaises(m.Refused):m.duration(value)
        raw=dict(zip(m.RETRY_FIELDS,("5d","5d","300s","300s","4000s")))
        self.assertEqual(m.retry_policy(raw)["maximal_queue_lifetime"],432000)
        with self.assertRaises(m.Refused):m.retry_policy(dict(raw,minimal_backoff_time="5000s"))
    def test_queue_membership_not_counts_and_privacy(self):
        a,ap=m.queue_inventory(queue_fixture(row()),1000,200)
        b,bp=m.queue_inventory(queue_fixture(row("DEF456")),1000,200)
        self.assertEqual(a,b);self.assertNotEqual(ap,bp)
        self.assertEqual(a["within_retry_window"],1)
        self.assertEqual(a["deferred"],1)
        self.assertFalse(a["empty"])
        self.assertNotIn("private",json.dumps(a));self.assertNotIn("ABC123",json.dumps(a))
        c,_=m.queue_inventory(queue_fixture(row(age=300),row("X2",age=-1,queue="hold")),1000,200)
        self.assertEqual(c["older_than_retry_window"],1)
        self.assertEqual(c["unknown_age"],1)
        self.assertEqual(c["hold"],1)
        self.assertTrue(m.queue_counts(b"",1000,200)["empty"])
        with self.assertRaises(m.Refused):m.queue_counts(queue_fixture(row(),row()),1000,200)
    def test_database_requires_read_only_exact_identity_and_bounded_counts(self):
        doc=db_fixture(native_queued=2,jobs_total=2,jobs_reserved=1)
        self.assertEqual(m.database_counts(json.dumps(doc).encode())["native_queued"],2)
        for fields in ({"database":"staging"},{"port":"55433"},{"local_socket":False},
                       {"read_only":"off"},{"isolation":"read committed"}):
            with self.assertRaises(m.Refused):m.database_counts(json.dumps(doc|fields).encode())
        for bad in (db_fixture(native_queued=True),db_fixture(jobs_reserved=1),
                    db_fixture(native_mta_accepted=1,native_mta_accepted_recent=1,
                               native_mta_accepted_missing_timestamp=1),
                    db_fixture(outbox_unpublished_retried=-1)):
            with self.assertRaises(m.Refused):m.database_counts(json.dumps(bad).encode())
        with self.assertRaises(m.Refused):m.strict(b'{"x":1,"x":2}')
    def test_empty_postfix_does_not_resolve_database_jobs_or_delivery(self):
        empty=m.queue_counts(b"",1000,200)
        db=m.database_counts(json.dumps(db_fixture(native_queued=1,native_submitting=1,
            native_mta_accepted=3,native_mta_accepted_recent=2,native_failed=1,
            jobs_total=4,jobs_native_mail=1,failed_jobs_total=2,
            failed_jobs_possible_notification_mail=1,outbox_unpublished_total=1)).encode())
        units={name:{"active":"active","substate":"running"} for name in m.UNITS}
        r=m.report({},empty,empty,db,units,True)
        for key in ("retry_window_reconciled","recipient_delivery_verified",
                    "dispatch_workers_frozen","public_cutover","production_ready","host_mutation",
                    "all_queue_backends_and_schedulers_verified"):
            self.assertIs(r[key],False)
        for key in ("NATIVE_QUEUED_OR_SUBMITTING","NATIVE_FAILURE_OR_UNKNOWN",
                    "MTA_ACCEPTANCE_IS_NOT_DELIVERY","POSSIBLE_MAIL_JOBS",
                    "UNPUBLISHED_OUTBOX_REQUIRES_CLASSIFICATION"):
            self.assertIn(key,r["manual_reconciliation_reasons"])
        allzero=m.report({},empty,empty,db_fixture()["counts"],units,False)
        self.assertIn("POSTFIX_QUEUE_CHANGED",allzero["manual_reconciliation_reasons"])
        self.assertFalse(allzero["retry_window_reconciled"])
    def test_fixed_readonly_sql_and_no_mutation(self):
        sql=m.database_query(432000)
        self.assertTrue(sql.startswith("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;"))
        self.assertTrue(sql.endswith("ROLLBACK;\n"))
        self.assertIn("public.kmj_mail_messages",sql)
        self.assertIn("public.failed_jobs",sql)
        self.assertNotIn("SELECT payload",sql)
        for command in ("INSERT ","UPDATE ","DELETE ","TRUNCATE ","ALTER "):
            self.assertNotIn(command,sql)
        with self.assertRaises(m.Refused):m.database_query("1); DROP TABLE jobs;")
if __name__=="__main__":unittest.main()
