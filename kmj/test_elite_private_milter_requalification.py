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

    def test_long_running_signed_start_marker_is_historical_not_a_lease(self):
        from unittest.mock import Mock
        g=Mock()
        g.WINDOW=3600
        grant="a"*64
        inv="b"*32
        doc={"schema":"KMJ_PRIVATE_MILTER_INVOCATION_V1",
             "guard_sha256":"c"*64,"grant_sha256":grant,
             "issued_at":1000,"expires_at":4600,"invocation":inv,
             "bind_ports":[3527,3993,38443],
             "connect_ports":[55433,7357],"public_cutover":False}
        g.marker.side_effect=lambda own, sha, iv, issued, expires:dict(
            doc,grant_sha256=sha,invocation=iv,issued_at=issued,expires_at=expires)
        p=Mock()
        p.strict.return_value=doc
        # Healthy same-PID process can be requalified after the one-hour
        # start authorization expires, without changing its marker.
        m.verify_start_marker(g,p,b"historical","signed",grant,inv,5000)
        for changes,now in (
            ({"issued_at":6000},6001),
            ({"issued_at":1000,"expires_at":4700},6000),
            ({"grant_sha256":"d"*64},5000),
            ({"public_cutover":True},5000),
        ):
            altered=dict(doc,**changes)
            p.strict.return_value=altered
            with self.subTest(changes=changes):
                with self.assertRaises(RuntimeError):
                    m.verify_start_marker(g,p,b"historical","signed",grant,inv,now)
        p.strict.return_value=doc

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
