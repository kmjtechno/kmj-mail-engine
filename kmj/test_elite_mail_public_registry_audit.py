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
    def test_exact_registry_read_only(self):
        tr=Mock();proxy=Mock();tls=Mock();milter=Mock()
        proxy.private_specs.return_value={"a":{},"b":{},"c":{}}
        proxy.observe.return_value=("s",{"1":{"name":"a"},"2":{"name":"b"},"3":{"name":"c"}})
        tls.old_observation.return_value=("t","cert")
        milter.all_filters.return_value=[{"id":"m"}]
        milter.exact_filter.return_value="m"
        milter.effective_stage.return_value={"maxMessageSize":{}}
        milter.target_size_matches.return_value=True
        d=m.readonly_baseline(tr,lambda:True,proxy,tls,milter,"m")
        self.assertEqual(d["certificate_id"],"cert")
        self.assertEqual(d["milter_id"],"m")
        read=proxy.observe.call_args.args[0]
        with self.assertRaises(m.Refused):read("Certificate","set",{})
        tr.call.assert_not_called()
        read("Certificate","get",{"properties":["id","certificate"]})
        tr.call.assert_called_once()
        with self.assertRaises(m.Refused):m.readonly_baseline(tr,lambda:True,proxy,tls,milter,"other")
if __name__=="__main__":unittest.main()
