"""Offline bootstrap contract tests: synthetic data only, no service or DB I/O."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("private_bootstrap",
    Path(__file__).with_name("elite-private-bootstrap-contract.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class PrivateBootstrapTests(unittest.TestCase):
    def config(self, **changes):
        cfg={"@type":"PostgreSql","host":"127.0.0.1","port":5432,
             "database":m.DB,"authUsername":m.ROLE,
             "authSecret":{"@type":"Value","secret":"fixture_only_"+"x"*40},
             "poolMaxConnections":4,"useTls":False,"allowInvalidCerts":False}
        cfg.update(changes)
        raw=json.dumps(cfg).encode()
        return raw,hashlib.sha256(raw).hexdigest()

    def envelope(self,obj,op,data,tag="kmj-private"):
        return json.dumps({"methodResponses":[[f"x:{obj}/{op}",data,tag]]}).encode()

    def listener_result(self):
        expected=m.listeners()
        ids={name:f"listener-{i}" for i,name in enumerate(expected)}
        result={"list":[dict(settings,id=ids[name]) for name,settings in expected.items()]}
        return result,ids

    def test_exact_datastore(self):
        cfg=m.datastore(*self.config())
        self.assertEqual(cfg["database"],m.DB)
        self.assertEqual(cfg["host"],"127.0.0.1")
        self.assertEqual(cfg["poolMaxConnections"],4)

    def test_wrong_datastore_rejected(self):
        for changes in ({"host":"0.0.0.0"},{"database":"postgres"},
                {"authUsername":"postgres"},{"port":2527},{"port":True},
                {"poolMaxConnections":5},{"poolMaxConnections":4.0},
                {"allowInvalidCerts":True},{"useTls":True},{"extra":True},
                {"authSecret":{"@type":"Value","secret":"too_short"}}):
            with self.subTest(changes=changes),self.assertRaises(m.ContractError):
                m.datastore(*self.config(**changes))

    def test_config_digest_is_required(self):
        raw,_=self.config()
        with self.assertRaises(m.ContractError):
            m.datastore(raw,"0"*64)

    def test_bootstrap_is_private_and_no_public_key_requests(self):
        data=m.bootstrap_properties(*self.config())
        self.assertEqual(data["defaultDomain"],"kmj-elite-staging.test")
        self.assertEqual(data["defaultHostname"],"mail.kmj-elite-staging.test")
        self.assertFalse(data["requestTlsCertificate"])
        self.assertFalse(data["generateDkimKeys"])
        self.assertEqual(data["dnsServer"],{"@type":"Manual"})
        self.assertEqual(data["tracer"]["path"],m.LOG_DIR)

    def test_exact_listener_ports_and_tls(self):
        listeners=m.listeners()
        self.assertEqual(set(listeners),{"kmj-smtp","kmj-imap","kmj-http"})
        for name,port in (("smtp",2527),("imap",1993),("http",28443)):
            row=listeners["kmj-"+name]
            self.assertEqual(row["bind"],{f"127.0.0.1:{port}":True})
            self.assertTrue(row["useTls"])
            self.assertEqual(row["implicitTls"],name!="smtp")
            self.assertFalse(row["socketReusePort"])

    def test_exact_readback(self):
        result,ids=self.listener_result()
        m.require_listener_readback(result,ids)

    def test_listener_drift_or_duplicate_rejected(self):
        for change in ({"bind":{"0.0.0.0:2527":True}},{"useTls":False},
                {"socketReusePort":True},{"maxConnections":16.0},
                {"bind":{"127.0.0.1:2527":1}},{"id":"other"}):
            result,ids=self.listener_result()
            result["list"][0].update(change)
            with self.subTest(change=change),self.assertRaises(m.ContractError):
                m.require_listener_readback(result,ids)
        result,ids=self.listener_result()
        result["list"].append(dict(result["list"][0]))
        with self.assertRaises(m.ContractError):
            m.require_listener_readback(result,ids)

    def test_unexpected_initial_listener_rejected(self):
        m.require_empty_listeners({"list":[]})
        with self.assertRaises(m.ContractError):
            m.require_empty_listeners({"list":[{"id":"existing"}]})

    def test_two_non_admin_accounts_with_different_synthetic_secrets(self):
        result=m.accounts("domain1","a"*40,"b"*40)
        self.assertEqual(set(result),{"alpha","beta"})
        self.assertTrue(all(x["roles"]=={"@type":"User"} for x in result.values()))
        for alpha,beta in (("a"*40,"a"*40),("short","b"*40)):
            with self.assertRaises(m.ContractError):
                m.accounts("domain1",alpha,beta)

    def test_account_readback_rejects_admin_or_wrong_domain(self):
        ids={"alpha":"id-a","beta":"id-b"}
        good={"list":[{"id":ids[n],"name":n,"domainId":"d1","@type":"User",
              "roles":{"@type":"User"}} for n in m.NAMES]}
        m.require_account_readback(good,ids,"d1")
        good["list"][0]["roles"]={"@type":"Admin"}
        with self.assertRaises(m.ContractError):
            m.require_account_readback(good,ids,"d1")

    def test_domain_identity_exact(self):
        self.assertEqual(m.require_domain({"list":[{"name":m.DOMAIN,"id":"d1"}]}),"d1")
        with self.assertRaises(m.ContractError):
            m.require_domain({"list":[{"name":"example.com","id":"d1"}]})
        expected=m.identity("d1","c1")
        m.require_identity({"list":[expected]},"d1","c1")
        with self.assertRaises(m.ContractError):
            m.require_identity({"list":[dict(expected,defaultCertificateId="c2")]},"d1","c1")

    def test_no_auth_policy_modification_or_arbitrary_methods(self):
        for obj,op in (("MtaStageAuth","set"),("Account","destroy"),
                ("SystemSettings","destroy"),("Unknown","set")):
            with self.assertRaises(m.ContractError):
                m.request(obj,op,{})
        body=m.request("Domain","get",{})
        self.assertEqual(body["methodCalls"],[["x:Domain/get",{},"kmj-private"]])

    def test_reject_error_envelopes_partial_updates_and_wrong_tags(self):
        self.assertEqual(m.response(self.envelope("Domain","get",{"list":[]}),
                                    "Domain","get"),{"list":[]})
        for payload in (self.envelope("Domain","get",{"list":[]},tag="wrong"),
                self.envelope("Domain","get",{"notFound":["missing"]}),
                self.envelope("Account","get",{"list":[]}),
                self.envelope("Domain","get",{"notUpdated":{"x":{"type":"invalid"}}}),
                b'{"methodResponses":[["error",{"type":"invalid"},"kmj-private"]]}'):
            with self.assertRaises(m.ContractError):
                m.response(payload,"Domain","get")

    def test_duplicate_json_and_nonfinite_numbers_rejected(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'[] trailing'):
            with self.assertRaises(m.ContractError):
                m.strict_json(raw)

    def test_exact_create_and_update_ids(self):
        m.require_updated({"updated":{"d1":None}},"d1")
        self.assertEqual(m.created_ids({"created":{"a":{"id":"1"},"b":{"id":"2"}}},
                                      ("a","b")),{"a":"1","b":"2"})
        with self.assertRaises(m.ContractError):
            m.require_updated({"updated":{"d1":None,"other":None}},"d1")
        with self.assertRaises(m.ContractError):
            m.created_ids({"created":{"a":{"id":"same"},"b":{"id":"same"}}},("a","b"))

if __name__=="__main__":
    unittest.main()
