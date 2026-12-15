"""Offline mark observation regressions; never invoke host networking tools."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("mark_observation",Path(__file__).with_name("elite-mail-public-writer-mark-observation.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
EMPTY=b"conntrack v1.4.8 (conntrack-tools): 0 flow entries have been shown.\n"
def rules(*objects):
    return json.dumps({"nftables":[{"metainfo":{"version":"1.0.9","json_schema_version":1}},*objects]}).encode()
class MarkTests(unittest.TestCase):
    def test_normal_rules(self):
        raw=rules({"table":{"family":"inet","name":"filter"}},{"rule":{"expr":[{"accept":None}]}})
        self.assertRegex(m.inspect_ruleset(raw),r"^[a-f0-9]{64}$")
    def test_mark_read_write_map_rejected(self):
        for obj in ({"rule":{"expr":[{"mangle":{"key":{"ct":{"key":"mark"}},"value":1}}]}},
                    {"rule":{"expr":[{"match":{"left":{"meta":{"key":"mark"}},"right":0,"op":"=="}}]}},
                    {"map":{"type":"mark","map":"verdict"}},
                    {"rule":{"expr":[{"ct mark":1}]}}):
            with self.subTest(obj=obj),self.assertRaisesRegex(m.Refused,"MARK_RULESET_REFERENCE"):
                m.inspect_ruleset(rules(obj))
    def test_malformed_and_unknown_rules_rejected(self):
        for raw in (b'{"nftables":[],"nftables":[]}',b'{"nftables":[]}',
                    rules({"unknown":{}}),b'{"nftables":[{"table":{"x":NaN}}]}'):
            with self.subTest(raw=raw),self.assertRaises(m.Refused):
                m.inspect_ruleset(raw)
    def test_empty_conntrack_only(self):
        self.assertTrue(m.inspect_flow_result(b"",EMPTY,0))
        for out,err,rc in ((b"marked flow",EMPTY,0),(b"",b"",0),
                           (b"",EMPTY,1),(b"",EMPTY.replace(b"0 flow",b"1 flow"),0)):
            with self.subTest(out=out,err=err,rc=rc),self.assertRaises(m.Refused):
                m.inspect_flow_result(out,err,rc)
    def test_observation_does_not_grant_authority(self):
        raw=rules({"table":{"family":"inet","name":"filter"}})
        class NS:
            st_dev=1
            st_ino=2
        with patch.object(m.os,"getuid",return_value=0),patch.object(m.os,"geteuid",return_value=0),patch.object(m.socket,"gethostname",return_value="KMJ-elite"),patch.object(m.os,"stat",return_value=NS()),patch.object(m,"legacy_empty"),patch.object(m,"run_fixed",side_effect=[(raw,b"",0),(b"",EMPTY,0),(b"",EMPTY,0),(raw,b"",0)]) as run:
            result=m.capture()
        self.assertEqual(run.call_count,4)
        self.assertIn("ipv4",run.call_args_list[1].args[0])
        self.assertIn("ipv6",run.call_args_list[2].args[0])
        self.assertTrue(result["filtered_ipv4_and_ipv6_flows_absent"])
        for k in ("exclusive_mark_reservation_verified","physical_writer_exclusion_verified",
                  "signed_live_authority_verified","registry_write_authorized","host_mutation",
                  "production_ready","public_cutover"):
            self.assertIs(result[k],False)
    def test_drift_refuses(self):
        class NS:
            st_dev=1
            st_ino=2
        with patch.object(m.os,"getuid",return_value=0),patch.object(m.os,"geteuid",return_value=0),patch.object(m.socket,"gethostname",return_value="KMJ-elite"),patch.object(m.os,"stat",return_value=NS()),patch.object(m,"legacy_empty"),patch.object(m,"run_fixed",side_effect=[(rules(),b"",0),(b"",EMPTY,0),(b"",EMPTY,0),(rules({"table":{"name":"new"}}),b"",0)]):
            with self.assertRaisesRegex(m.Refused,"MARK_OBSERVATION_DRIFT"):
                m.capture()
if __name__=="__main__":
    unittest.main()
