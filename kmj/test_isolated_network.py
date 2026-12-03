"""Offline regression tests: no real network or mail-server connection."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import isolated_network as guard


HERE = Path(__file__).resolve().parent
V4 = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\nlo 0000007F 00000000 0001 0 0 0 000000FF 0 0 0\n"
DEV = "Inter-| Receive | Transmit\n face | bytes | packets\n    lo: 0 0 0 0 0 0 0 0 0 0\n"
NS = (4, 200)
INIT_NS = (4, 100)


def load_script(filename):
    spec = importlib.util.spec_from_file_location(filename.replace("-", "_"), HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NetworkNamespaceContract(unittest.TestCase):
    def test_accepts_different_namespace_with_only_loopback(self):
        self.assertTrue(guard.isolated_snapshot(NS, INIT_NS, DEV, V4, ""))
        ipv6 = "0 " * 9 + "lo"
        self.assertTrue(guard.isolated_snapshot(NS, INIT_NS, DEV, V4, ipv6))

    def test_refuses_host_namespace_even_if_only_loopback(self):
        self.assertFalse(guard.isolated_snapshot(NS, NS, DEV, V4, ""))

    def test_refuses_untrusted_interfaces_and_routes(self):
        self.assertFalse(guard.isolated_snapshot(NS, INIT_NS, DEV + "eth0: 0 0\n", V4, ""))
        self.assertFalse(guard.isolated_snapshot(NS, INIT_NS, DEV, V4 + "eth0 00000000 0\n", ""))
        self.assertFalse(guard.isolated_snapshot(NS, INIT_NS, DEV, V4, "0 " * 9 + "eth0"))
        self.assertFalse(guard.isolated_snapshot(NS, INIT_NS, DEV, "malformed\n", ""))
        self.assertFalse(guard.isolated_snapshot(NS, INIT_NS, "no interfaces", V4, ""))
        self.assertFalse(guard.isolated_snapshot(NS, INIT_NS, DEV + "lo: 0 0\n", V4, ""))

    def test_validates_real_proc_input_fail_closed(self):
        fixture = {
            "/proc/net/dev": DEV,
            "/proc/net/route": V4,
            "/proc/net/ipv6_route": "",
        }

        def read(path, encoding=None):
            return fixture[str(path)]

        with patch.object(guard.sys, "platform", "linux"), \
                patch.object(guard.os, "geteuid", return_value=1000), \
                patch.object(guard.os, "stat", side_effect=[
                    SimpleNamespace(st_dev=4, st_ino=200),
                    SimpleNamespace(st_dev=4, st_ino=100),
                ]), \
                patch.object(guard.Path, "read_text", read):
            guard.require_isolated_network()

    def test_inherited_nsfs_host_witness_accepts_only_distinct_netns(self):
        fixture = {
            "/proc/net/dev": DEV,
            "/proc/net/route": V4,
            "/proc/net/ipv6_route": "",
        }

        def read(path, encoding=None):
            return fixture[str(path)]

        host = SimpleNamespace(st_dev=4, st_ino=100)
        with patch.object(guard.sys, "platform", "linux"), \
                patch.object(guard.os, "geteuid", return_value=1000), \
                patch.object(guard.os, "stat", return_value=SimpleNamespace(st_dev=4, st_ino=200)), \
                patch.object(guard.os, "fstat", return_value=host), \
                patch.object(guard.os, "readlink", return_value="net:[100]"), \
                patch.object(guard.Path, "read_text", read):
            guard.require_isolated_network(host_netns_fd=9)
            self.assertEqual(guard.os.stat.call_count, 1)
            with patch.object(guard.os, "fstat", return_value=SimpleNamespace(st_dev=4, st_ino=200)), \
                    patch.object(guard.os, "readlink", return_value="net:[200]"):
                with self.assertRaises(ValueError):
                    guard.require_isolated_network(host_netns_fd=9)
            with patch.object(guard.os, "readlink", return_value="/tmp/forged"):
                with self.assertRaises(ValueError):
                    guard.require_isolated_network(host_netns_fd=9)
            for bad_fd in (0, -1, 100, "9", True):
                with self.assertRaises(ValueError):
                    guard.require_isolated_network(host_netns_fd=bad_fd)

    def test_bad_proc_or_root_never_bypass(self):
        with patch.object(guard.os, "geteuid", return_value=0):
            with self.assertRaises(ValueError):
                guard.require_isolated_network()
        with patch.object(guard.sys, "platform", "linux"), \
                patch.object(guard.os, "geteuid", return_value=1000), \
                patch.object(guard.os, "stat", side_effect=OSError("no proc")):
            with self.assertRaises(ValueError):
                guard.require_isolated_network()

    def test_both_real_qualifiers_refuse_before_crypto_or_network(self):
        for filename in ("qualify-unified.py", "qualify-jmap.py"):
            with self.subTest(filename=filename):
                q = load_script(filename)
                with patch.object(q.os, "geteuid", return_value=1000), \
                        patch.object(q, "require_isolated_network",
                                     side_effect=ValueError("not isolated")) as preflight, \
                        patch.object(q.ssl, "create_default_context") as tls, \
                        patch.object(q.smtplib, "SMTP") as smtp:
                    with self.assertRaises(ValueError):
                        q.run({})
                    preflight.assert_called_once_with()
                    tls.assert_not_called()
                    smtp.assert_not_called()


if __name__ == "__main__":
    unittest.main()
