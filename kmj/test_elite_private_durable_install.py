"""Offline owner installer contract; never touches systemd or host credentials."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch,Mock

spec=importlib.util.spec_from_file_location("durable_install",Path(__file__).with_name(
    "elite-private-durable-install.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class DurableInstallTests(unittest.TestCase):
    def test_review_helper_must_match_before_loading(self):
        with patch.object(m,"fetch",return_value=b"not pinned"),patch.object(m,"module") as load:
            with self.assertRaisesRegex(m.Refused,"DURABLE_INSTALL_REVIEW_PIN"):
                m.reviewed_sources("a"*40,b"installer")
            load.assert_not_called()

    def test_nonroot_or_mutable_checkout_refused(self):
        with patch.object(m.os,"getuid",return_value=1001), \
             patch.object(m,"reviewed_sources") as sources:
            with self.assertRaises(m.Refused):m.main()
            sources.assert_not_called()
        with patch.object(m.os,"getuid",return_value=0), \
             patch.object(m.os,"geteuid",return_value=0), \
             patch.object(m.socket,"gethostname",return_value="KMJ-elite"), \
             patch.object(m.sys,"argv",["script","--prepare-grant","a"*40]), \
             patch.object(m,"reviewed_sources") as sources:
            with self.assertRaisesRegex(m.Refused,"DURABLE_INSTALL_PINNED_RUN_FILE"):m.main()
            sources.assert_not_called()

    def test_missing_signature_refuses_before_install(self):
        c=Mock();c.DURABLE_DIR=Path("/fixed")
        p=Mock();inputs=(p,Mock(),{"candidate_pid":42},{},(),b"key",b"base",b"restore")
        with patch.object(m,"read",side_effect=[b"grant",FileNotFoundError()]):
            with self.assertRaises(FileNotFoundError):m.install_signed(c,b"guard",b"drop",inputs)
        c.authorize_start_transaction.assert_not_called()
        p.write.assert_not_called();p.checked.assert_not_called()

    def test_signature_failure_precedes_writes_and_reload(self):
        c=Mock();c.DURABLE_DIR=Path("/fixed")
        c.authorize_start_transaction.side_effect=ValueError("invalid")
        p=Mock();inputs=(p,Mock(),{"candidate_pid":42},{},(),b"key",b"base",b"restore")
        with patch.object(m,"read",side_effect=[b"grant",b"s"*64]):
            with self.assertRaises(ValueError):m.install_signed(c,b"guard",b"drop",inputs)
        p.write.assert_not_called();p.checked.assert_not_called()

    def test_grant_retry_never_rewrites_existing_authority(self):
        c=Mock();c.DURABLE_DIR=Path("/fixed")
        p=Mock()
        with patch.object(m.os.path,"lexists",return_value=True), \
             patch.object(m,"read",return_value=b"existing"),patch("builtins.print"):
            m.prepare_grant(c,p,{"pin":"a"})
        p.write.assert_not_called()
        c.start_policy.assert_called_once()

if __name__=="__main__":unittest.main()
