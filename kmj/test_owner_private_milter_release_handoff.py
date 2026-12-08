"""Local owner handoff contract tests; no key, network or root mutation."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
m=load("owner-private-milter-release-handoff")
class HandoffTests(unittest.TestCase):
    def reviews(self):
        pr={"merged":True,"head":{"sha":m.HEAD},"base":{"ref":"main"},
            "merge_commit_sha":"a"*40,"user":{"login":"author"}}
        reviews=[{"state":"APPROVED","commit_id":m.HEAD,
                  "user":{"login":m.REVIEWER},"id":1}]
        return pr,reviews
    def test_exact_independent_approval(self):
        pr,rev=self.reviews()
        self.assertEqual(m.verify_review(pr,rev),1)
        for bad in (dict(pr,merged=False),dict(pr,head={"sha":"b"*40}),
                    dict(pr,user={"login":m.REVIEWER}),dict(pr,base={"ref":"other"})):
            with self.assertRaises(m.Refused):m.verify_review(bad,rev)
        for bad in ([],[dict(rev[0],commit_id="b"*40)],
                    rev+[{"state":"CHANGES_REQUESTED","id":2}]):
            with self.assertRaises(m.Refused):m.verify_review(pr,bad)
    def checks(self):
        rows=[{"name":n,"head_sha":m.HEAD,"status":"completed","conclusion":"success",
               "app":{"slug":"github-actions"}} for n in sorted(m.REQUIRED)]
        rows.append({"name":"Trivy","head_sha":m.HEAD,"status":"completed",
                     "conclusion":"success","app":{"slug":"github-advanced-security"}})
        return {"check_runs":rows,"total_count":len(rows)}
    def test_every_exact_check_must_pass(self):
        doc=self.checks()
        self.assertEqual(set(m.verify_checks(doc)),m.REQUIRED|{"Trivy"})
        for changes in ({"status":"in_progress"},{"head_sha":"b"*40},
                        {"conclusion":"failure"},{"app":{"slug":"unknown"}}):
            x=self.checks();x["check_runs"][0].update(changes)
            with self.assertRaises(m.Refused):m.verify_checks(x)
        x=self.checks();x["check_runs"].pop()
        with self.assertRaises(m.Refused):m.verify_checks(x)
    def test_source_package_cannot_accept_public_or_foreign_file(self):
        self.assertEqual(len(m.PINS),13)
        self.assertIn(m.INSTALL,m.PINS)
        self.assertTrue(all("/" not in k and k.endswith(".py") for k in m.PINS))
        self.assertTrue(all(len(v)==40 and all(c in "0123456789abcdef" for c in v) for v in m.PINS.values()))
    def test_prior_transaction_must_be_exact_and_complete(self):
        top=set(m.PRIOR_DIR_FILES);source=set(m.PRIOR_SOURCE_NAMES)
        self.assertNotIn(m.INSTALL,source)
        self.assertIn("pre-milter.pgdump",top)
        self.assertIn("grant.sig",top)
        self.assertIsNone(m.check_previous_names(top,source))
        for altered_top in (top-{"pre-milter.pgdump"},top|{"activation.json"},
                            top|{"registry-snapshot.json"}):
            with self.assertRaisesRegex(m.Refused,"PRIOR_TRANSACTION_AMBIGUOUS"):
                m.check_previous_names(altered_top,source)
        for altered_source in (source-{"elite-private-milter-registry-transaction.py"},
                               source|{"foreign.py"}):
            with self.assertRaisesRegex(m.Refused,"PRIOR_SOURCE_INVENTORY"):
                m.check_previous_names(top,altered_source)
    def test_snapshot_recovery_is_narrow(self):
        top=set(m.PRIOR_DIR_FILES)|{m.SNAPSHOT_NAME}
        source=set(m.PRIOR_SOURCE_NAMES)
        m.check_previous_names(top,source,True)
        for extra in ("registry-owned-id.json","registry-receipt.json","activation.json"):
            with self.assertRaises(m.Refused):
                m.check_previous_names(top|{extra},source,True)
        with self.assertRaises(m.Refused):
            m.check_previous_names(top,source,False)
    def test_registry_recovery_is_get_only_and_exact(self):
        r=load("elite-private-milter-registry-transaction")
        stage={"id":"singleton","maxMessageSize":{"else":"123"}}
        record={"schema":"KMJ_PRIVATE_MILTER_REGISTRY_ROLLBACK_V1",
                "stage_id":"singleton","old_size":stage["maxMessageSize"],
                "milters":[],"public_cutover":False}
        calls=[]
        def call(obj,op,args):
            calls.append((obj,op))
            self.assertEqual(op,"get")
            return {"list":[] if obj=="MtaMilter" else [stage]}
        m.assert_registry_restored(r,call,record)
        self.assertTrue(calls)
        with self.assertRaises(m.Refused):
            m.assert_registry_restored(r,call,dict(record,old_size={"else":"456"}))
        with self.assertRaises(r.Refused):
            m.assert_registry_restored(r,lambda *args:{"list":[{"id":"unknown"}]},record)
        with patch.object(r,"snapshot",side_effect=lambda read:read("MtaMilter","set",{})):
            with self.assertRaisesRegex(m.Refused,"READ_ONLY"):
                m.assert_registry_restored(r,call,record)
    def test_service_health_requires_exact_active_response(self):
        import subprocess
        nl=bytes([10])
        for output,returncode,expected in ((b"active"+nl,0,True),(b"inactive"+nl,0,False),
                                            (b"active"+nl+b"inactive"+nl,0,False),
                                            (b"active "+nl,0,False),
                                            (b"active"+nl,1,False)):
            with self.subTest(output=output,returncode=returncode):
                p=subprocess.CompletedProcess([],returncode,stdout=output,stderr=b"")
                with patch.object(m.subprocess,"run",return_value=p):
                    self.assertEqual(m.unit_active("postfix.service"),expected)
    def test_refuse_prearchive_if_readonly_host_preflight_fails(self):
        import subprocess
        from pathlib import Path
        with patch.object(m.subprocess,"run",return_value=subprocess.CompletedProcess([],2)), \
             patch.object(m,"archive_previous_for_fresh_signed_request") as preserve:
            with self.assertRaisesRegex(m.Refused,"HANDOFF_PREARCHIVE_PREFLIGHT_REFUSED"):
                m.prearchive_preflight(Path("/root/test-approved-stage"))
            preserve.assert_not_called()
    def test_prearchive_runs_exact_readonly_admission_contract(self):
        import subprocess
        from pathlib import Path
        with patch.object(m.subprocess,"run",return_value=subprocess.CompletedProcess([],0)) as invoke:
            self.assertIsNone(m.prearchive_preflight(Path("/root/test-approved-stage")))
            invoke.assert_called_once()
            args,kwargs=invoke.call_args
            self.assertEqual(args[0],["/usr/bin/python3","-I","-B",
                "/root/test-approved-stage/elite-private-milter-admission-contract.py","--preflight"])
            self.assertEqual(kwargs["stdin"],subprocess.DEVNULL)
    def test_prearchive_timeout_refuses_without_archive(self):
        import subprocess
        from pathlib import Path
        with patch.object(m.subprocess,"run",side_effect=subprocess.TimeoutExpired(["python3"],120)):
            with self.assertRaisesRegex(m.Refused,"HANDOFF_PREARCHIVE_PREFLIGHT_TIMEOUT"):
                m.prearchive_preflight(Path("/root/test-approved-stage"))
    def test_archive_occurs_only_after_prearchive_preflight(self):
        # Run the handoff with mocked owner receipt/key, no real root/key/network,
        # and a failed local read-only contract. Prior evidence MUST remain.
        from pathlib import Path
        with patch.object(m,"admission",return_value={}), \
             patch.object(m,"open_root",return_value=4), \
             patch.object(m,"public_pin",return_value=b"public"), \
             patch.object(m,"matching_key"), \
             patch.object(m,"stage",return_value=Path("/root/test-approved-stage")), \
             patch.object(m,"prearchive_preflight",side_effect=m.Refused("PG_BUSY")), \
             patch.object(m,"archive_previous_for_fresh_signed_request") as preserve, \
             patch.object(m.os,"close"):
            with self.assertRaisesRegex(m.Refused,"PG_BUSY"):
                m.install(Path("/root/not-a-real-key"),True)
            preserve.assert_not_called()
    def test_both_merged_reviews_required_before_install(self):
        with patch.object(m,"reviewed_admission",side_effect=[{"pr":68},{"pr":67}]) as reviewed:
            self.assertEqual(m.admission(),{"pr":68,"prearchive_preflight_review":{"pr":67}})
            self.assertEqual([c.args for c in reviewed.call_args_list],
                [(m.PR,m.HEAD),(m.PREFLIGHT_PR,m.PREFLIGHT_HEAD)])
        with patch.object(m,"reviewed_admission",side_effect=[{"pr":68},m.Refused("HANDOFF_EXACT_CI_REQUIRED")]):
            with self.assertRaises(m.Refused):m.admission()
    def test_review_and_checks_are_bound_to_each_independent_head(self):
        pr,reviews=self.reviews()
        with self.assertRaises(m.Refused):m.verify_review(pr,reviews,m.PREFLIGHT_HEAD)
        with self.assertRaises(m.Refused):m.verify_checks(self.checks(),m.PREFLIGHT_HEAD)
        pr["head"]["sha"]=m.PREFLIGHT_HEAD
        reviews[0]["commit_id"]=m.PREFLIGHT_HEAD
        self.assertEqual(m.verify_review(pr,reviews,m.PREFLIGHT_HEAD),1)
        doc=self.checks()
        for row in doc["check_runs"]:row["head_sha"]=m.PREFLIGHT_HEAD
        self.assertEqual(set(m.verify_checks(doc,m.PREFLIGHT_HEAD)),m.REQUIRED|{"Trivy"})
    def test_historical_pins_not_replaced_by_new_source(self):
        for name,old in m.PRIOR_PIN_OVERRIDES.items():
            self.assertIn(name,m.PRIOR_SOURCE_NAMES)
            self.assertNotEqual(old,m.PINS[name])
        self.assertEqual(m.PRIOR_PIN_OVERRIDES["elite-private-milter-admission-contract.py"],
            "00ea946c14b3c11c31d96d344ca9460239affc1c")
        self.assertEqual(m.PINS[m.INSTALL],"9e10d77b8653e232eaf36ba6797b6b350fa77015")
    def test_key_must_match_historical_public_material(self):
        with patch.object(m.os,"lseek"),patch.object(m,"openssl",return_value=b"wrong"):
            with self.assertRaisesRegex(m.Refused,"OWNER_KEY_MISMATCH"):
                m.matching_key(3,b"expected")
if __name__=="__main__":unittest.main()
