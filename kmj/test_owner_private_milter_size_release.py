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
        # This is the immutable reviewed PR76 installer, not the moving main\n        # branch installer updated by a later signed release. Its historical\n        # exact SHA is validated by the PR76 admission source pin.\n        self.assertEqual(m.PR,76)\n        self.assertEqual(m.INSTALL_PIN,"baf2e54194151f9647aa04e3e990a031278fde8e")
    def test_review_refusal_precedes_source_reads(self):
        helper=Mock()
        helper.reviewed_admission.side_effect=h.Refused("REVIEW_REQUIRED")
        with self.assertRaisesRegex(h.Refused,"REVIEW_REQUIRED"):
            m.admit(helper,Path("/root/unused"),"a"*40)
        helper.read.assert_not_called()
        helper.fetch.assert_not_called()
if __name__=="__main__":unittest.main()
