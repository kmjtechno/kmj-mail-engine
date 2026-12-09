import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location(
    "requal", Path(__file__).with_name("elite-private-milter-requalification.py"))
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


class RequalificationTests(unittest.TestCase):
    def test_refuses_nonroot(self):
        with patch.object(m.os, "getuid", return_value=1000):
            with self.assertRaisesRegex(RuntimeError, "REQUAL_ELITE_ROOT"):
                m.main()

    def test_refuses_unconfirmed_operation(self):
        with patch.object(m.os, "getuid", return_value=0), \
             patch.object(m.os, "geteuid", return_value=0), \
             patch.object(m.socket, "gethostname", return_value="KMJ-elite"), \
             patch.object(m.sys, "argv", ["requal", "--apply"]):
            with self.assertRaisesRegex(RuntimeError, "REQUAL_OWNER_SCOPE"):
                m.main()

    def test_lock_failure_prevents_qualification(self):
        i = Mock()
        with patch.object(m.os, "open", return_value=123), \
             patch.object(m.os, "close") as close, \
             patch.object(m.fcntl, "flock", side_effect=BlockingIOError):
            with self.assertRaises(BlockingIOError):
                m.requalify(i)
        i.package.assert_not_called()
        close.assert_called_once_with(123)

    def test_directory_failure_prevents_mutation(self):
        i = Mock()
        i.directory.side_effect = RuntimeError("UNTRUSTED")
        with patch.object(m.os, "open") as op:
            with self.assertRaisesRegex(RuntimeError, "UNTRUSTED"):
                m.requalify(i)
        op.assert_not_called()
        i.package.assert_not_called()


if __name__ == "__main__":
    unittest.main()
