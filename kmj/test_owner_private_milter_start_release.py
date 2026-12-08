"""Offline cross-pin and prior evidence inventory tests."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock
def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
m=load("owner-private-milter-start-release")
h=load("owner-private-milter-release-handoff")
class StartReleaseTest(unittest.TestCase):
    def test_current_dependency_pins(self):
        for name,pin in ((m.HANDOFF,m.HANDOFF_PIN),(h.INSTALL,m.NEW_INSTALL),
                         (m.GUARD,m.NEW_GUARD),(m.CONTRACT,m.CONTRACT_PIN),
                         (m.REGISTRY,m.REGISTRY_PIN)):
            self.assertEqual(h.blob(Path(m.__file__).with_name(name).read_bytes()),pin)
    def test_only_complete_rollback_inventory(self):
        top=set(h.PRIOR_DIR_FILES)|{"registry-snapshot.json","registry-owned-id.json","registry-receipt.json"}
        m.exact_inventory(h,top)
        for bad in (top|{"activation.json"},top-{"registry-receipt.json"},top|{"unknown"}):
            with self.assertRaisesRegex(h.Refused,"START_RELEASE_TRANSACTION_INVENTORY"):
                m.exact_inventory(h,bad)
    def test_review_is_required_before_fresh_source_fetch(self):
        helper=Mock()
        helper.reviewed_admission.side_effect=h.Refused("REVIEW_REQUIRED")
        with self.assertRaisesRegex(h.Refused,"REVIEW_REQUIRED"):
            m.bind_review(helper,Path("/root/unused"),"a"*40)
        helper.fetch.assert_not_called()
        helper.read.assert_not_called()
if __name__=="__main__":unittest.main()
