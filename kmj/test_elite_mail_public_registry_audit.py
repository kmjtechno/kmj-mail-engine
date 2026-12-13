import importlib.util
import json
import pathlib
import unittest
from unittest.mock import Mock

P=pathlib.Path(__file__).with_name("elite-mail-public-registry-audit.py")
s=importlib.util.spec_from_file_location("registry_audit",P)
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)

class RegistryAuditTests(unittest.TestCase):
    def test_grant_scope_expiry_and_no_write(self):
        stage=Mock();stage.strict.side_effect=json.loads
        e=m.grant(b"driver",{"candidate_pid":7},b"pub",{"proof":"x"},{"cert":"a"},
                  "b"*64,3000,1000)
        raw=lambda x:json.dumps(x).encode()
        self.assertEqual(m.validate(stage,raw(e),e,1001),e)
        for change in ({"public_cutover":True},{"registry_write":True},{"expires_at":2801},
                       {"incumbent_instance_sha256":"c"*64}):
            with self.assertRaises(m.Refused):
                m.validate(stage,raw(dict(e,**change)),e,1001)
        with self.assertRaises(m.Refused):m.validate(stage,raw(e),e,2000)
        with self.assertRaises(m.Refused):m.grant(b"",{},b"",{},{},"",1500,1000)
    def test_exact_native_stateless_registry_read_only(self):
        tr=Mock();proxy=Mock();tls=Mock();milter=Mock()
        proxy.PROPS=["id","name","overrideProxyTrustedNetworks"]
        proxy.private_specs.return_value={"a":{"name":"a"},"b":{"name":"b"},"c":{"name":"c"}}
        proxy.ident.side_effect=lambda v:v
        proxy.same.side_effect=lambda a,b:type(a) is type(b) and a==b
        tls.ident.side_effect=lambda v:v
        tls.HOST="mail.kmjtechno.com";tls.OLD_LEAF="a"*64
        tls.leaf.return_value=tls.OLD_LEAF
        rows=[{"id":str(i),"name":name,"overrideProxyTrustedNetworks":None}
              for i,name in enumerate(("a","b","c"))]
        replies={"NetworkListener":{"list":rows,"notFound":[]},
            "Certificate":{"list":[{"id":"cert","certificate":{"@type":"Text","value":"pem"}}],"notFound":[]},
            "SystemSettings":{"list":[{"id":"singleton","defaultHostname":tls.HOST,
                "defaultCertificateId":"cert","includeSecrets":False}],"notFound":[]}}
        def call(obj,op,args):
            self.assertEqual(op,"get")
            return replies[obj]
        tr.call.side_effect=call
        milter.all_filters.return_value=[{"id":"m"}]
        milter.exact_filter.return_value="m"
        milter.effective_stage.return_value={"id":"singleton","maxMessageSize":{}}
        milter.target_size_matches.return_value=True
        d=m.readonly_baseline(tr,lambda:True,proxy,tls,milter,"m")
        self.assertEqual(d["certificate_id"],"cert")
        self.assertEqual(d["milter_id"],"m")
        self.assertIsNone(d["listener_state"]);self.assertIsNone(d["certificate_state"])
        self.assertIs(d["registry_cas_supported"],False)
        read=milter.all_filters.call_args.args[0]
        with self.assertRaises(m.Refused):read("Certificate","set",{})
        with self.assertRaises(m.Refused):m.readonly_baseline(tr,lambda:True,proxy,tls,milter,"other")
        # Never turn an unexpected state into an authorization token.
        replies["NetworkListener"]["state"]="fake"
        with self.assertRaises(m.Refused):m.readonly_baseline(tr,lambda:True,proxy,tls,milter,"m")
        del replies["NetworkListener"]["state"]
        rows[0]["overrideProxyTrustedNetworks"]={"127.0.0.1":True}
        with self.assertRaises(m.Refused):m.readonly_baseline(tr,lambda:True,proxy,tls,milter,"m")
        rows[0]["overrideProxyTrustedNetworks"]=None
        replies["SystemSettings"]["list"][0]["includeSecrets"]=True
        with self.assertRaises(m.Refused):m.readonly_baseline(tr,lambda:True,proxy,tls,milter,"m")
if __name__=="__main__":unittest.main()
