import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("provision", Path(__file__).with_name("postgres-fixture-provision.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class ProvisionTests(unittest.TestCase):
    def test_postgres_only(self):
        b = p.bootstrap(25432, "A"*43, "/tmp/kmj-test/log")
        self.assertEqual(b["dataStore"]["@type"], "PostgreSql")
        self.assertEqual(b["dataStore"]["host"], "127.0.0.1")
        self.assertEqual(b["dataStore"]["database"], "kmj_source")
        self.assertFalse(b["requestTlsCertificate"])
        self.assertFalse(b["generateDkimKeys"])
        self.assertFalse(b["dataStore"]["allowInvalidCerts"])
        self.assertEqual(b["dnsServer"], {"@type": "Manual"})

    def test_distinct_loopback_tls_listeners(self):
        l = p.listeners(2525, 2993, 28443)
        self.assertEqual(set(l), {"kmj-smtp", "kmj-imap", "kmj-http"})
        self.assertEqual(l["kmj-smtp"]["bind"], {"127.0.0.1:2525": True})
        self.assertFalse(l["kmj-smtp"]["implicitTls"])
        self.assertTrue(l["kmj-imap"]["implicitTls"])
        self.assertTrue(l["kmj-http"]["implicitTls"])
        self.assertTrue(all(x["useTls"] and not x["socketReusePort"] for x in l.values()))

    def test_two_accounts_no_admin(self):
        a = p.accounts("domain123", "A"*43, "B"*43)
        self.assertEqual(set(a), {"alpha", "beta"})
        self.assertTrue(all(x["roles"] == {"@type": "User"} for x in a.values()))
        self.assertNotEqual(a["alpha"]["credentials"], a["beta"]["credentials"])

    def test_restore_reindex_is_supported_non_destructive_task(self):
        tasks = p.restore_reindex({"alpha": "a1", "beta": "b2"})
        self.assertEqual(set(tasks), {"alpha", "beta"})
        for name, aid in (("alpha", "a1"), ("beta", "b2")):
            self.assertEqual(tasks[name], {"@type": "AccountMaintenance", "accountId": aid,
                "maintenanceType": "reindex", "status": {"@type": "Pending", "due": "2026-01-01T00:00:00Z"}})
        for ids in ({}, {"alpha": "a1", "beta": "a1"}, {"alpha": "bad/id", "beta": "b2"}):
            with self.assertRaises(ValueError):
                p.restore_reindex(ids)
        self.assertEqual(p.request("Task", "set", {"create": tasks})["methodCalls"][0][0], "x:Task/set")
        with self.assertRaises(ValueError):
            p.request("Task", "destroy", {})

    def test_header_search_enabled_without_losing_default_fields(self):
        settings = p.search_settings()
        self.assertIs(settings["indexEmail"], True)
        self.assertEqual(settings["indexEmailFields"],
            {field: True for field in ("from", "to", "cc", "bcc", "subject",
                                      "body", "attachment", "headers")})
        self.assertEqual(p.request("Search", "set", {})["methodCalls"][0][0], "x:Search/set")
        with self.assertRaises(ValueError):
            p.request("Search", "destroy", {})

    def test_inbound_auth_is_scoped_to_one_high_port(self):
        self.assertEqual(p.inbound_auth(2525),
            {"require": {"else": "local_port != 25 && local_port != 2525"}})
        for value in (25, 0, 65536, True, "2525"):
            with self.assertRaises(ValueError):
                p.inbound_auth(value)
        self.assertEqual(p.request("MtaStageAuth", "set", {})["methodCalls"][0][0],
                         "x:MtaStageAuth/set")
        with self.assertRaises(ValueError):
            p.request("MtaStageAuth", "destroy", {})

    def test_invalid_inputs(self):
        for fn, args in [(p.listeners, (2525,2525,28443)),
                         (p.listeners, (25,2993,28443)),
                         (p.listeners, (True,2993,28443)),
                         (p.bootstrap, (25432,"A"*43,"/etc")),
                         (p.bootstrap, (25432,"A"*43,"/tmp/../etc")),
                         (p.accounts, ("bad/id","A"*43,"B"*43)),
                         (p.accounts, ("valid","A"*43,"A"*43)),
                         (p.request, ("Account","destroy",{})),
                         (p.certificate, ("x","y"))]:
            with self.subTest(fn=fn.__name__), self.assertRaises(ValueError):
                fn(*args)

    def test_method_and_response_fail_closed(self):
        call = p.request("Account", "set", {"create": {}})
        self.assertEqual(call["methodCalls"][0][0], "x:Account/set")
        valid = {"methodResponses": [["x:Account/set", {"created": {"alpha": {"id":"a1"}, "beta": {"id":"b2"}}}, "fixture"]]}
        self.assertEqual(p.created_ids(p.response(valid, "x:Account/set"), ("alpha","beta")), {"alpha":"a1","beta":"b2"})
        for row in [["error", {}, "fixture"], ["x:Account/set", {"notCreated":{"alpha":{}}}, "fixture"],
                    ["x:Account/set", {}, "wrong"]]:
            with self.assertRaises(ValueError):
                p.response({"methodResponses":[row]}, "x:Account/set")
        with self.assertRaises(ValueError):
            p.created_ids({"created":{"alpha":{"id":"same"},"beta":{"id":"same"}}}, ("alpha","beta"))
