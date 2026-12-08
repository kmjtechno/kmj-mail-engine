"""No-network tests for the combined reviewed owner release gate."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock
def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
m=load("owner-private-milter-size-release")
h=load("owner-private-milter-release-handoff")
class SizeReleaseTest(unittest.TestCase):
    def test_local_dependency_pins(self):
        for name,pin in m.PINS.items():
            self.assertEqual(h.blob(Path(m.__file__).with_name(name).read_bytes()),pin)
        self.assertEqual(h.blob(Path(m.__file__).with_name(h.INSTALL).read_bytes()),m.INSTALL_PIN)
    def test_review_refusal_precedes_source_reads(self):
        helper=Mock()
        helper.reviewed_admission.side_effect=h.Refused("REVIEW_REQUIRED")
        with self.assertRaisesRegex(h.Refused,"REVIEW_REQUIRED"):
            m.admit(helper,Path("/root/unused"),"a"*40)
        helper.read.assert_not_called()
        helper.fetch.assert_not_called()
if __name__=="__main__":unittest.main()
