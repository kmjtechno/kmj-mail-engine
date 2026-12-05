"""No host operations: exact generated Unix-to-localhost Milter bridge contract."""
import importlib.util
from pathlib import Path
import unittest

path=Path(__file__).with_name("elite-mail-clamav-loopback-bridge-contract.py")
spec=importlib.util.spec_from_file_location("clamav_milter_bridge",path)
b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
class ClamavMilterBridgeTests(unittest.TestCase):
    def test_bridge_remains_loopback_only(self):
        p=b.preview()
        self.assertEqual(p["status"],"REVIEW_AND_HOST_ADMISSION_REQUIRED")
        self.assertEqual(p["proposed_stalwart_milter_host"],"127.0.0.1")
        self.assertEqual(p["proposed_stalwart_milter_port"],7357)
        self.assertEqual(p["existing_clamav_unix_path"],
                         "/run/clamav/clamav-milter.ctl")
        self.assertIn("ListenStream=127.0.0.1:7357",p["socket_unit"])
        for forbidden in ("ListenStream=0.0.0.0:",
                          "ListenStream=[::]:",
                          "ListenStream=150.242.200.81:",
                          "ListenStream=*:"):
            self.assertNotIn(forbidden,p["socket_unit"])
        self.assertIn("Accept=no",p["socket_unit"])
        self.assertIn("Requires=clamav-milter.service",p["socket_unit"])
        self.assertIn("After=clamav-milter.service",p["socket_unit"])
        self.assertIn("ConditionPathExists=/run/clamav/clamav-milter.ctl",p["socket_unit"])
    def test_no_legacy_mail_config_or_clamav_change(self):
        p=b.preview()
        for key in ("modifies_postfix","modifies_opendkim",
                    "modifies_clamav_milter_config",
                    "activates_a_service","opens_public_port"):
            self.assertIs(p[key],False)
        self.assertIn("ClamAV Milter",p["socket_unit"])
        self.assertNotIn("postconf",p["socket_unit"]+p["service_unit"])
        self.assertNotIn("systemctl restart",p["socket_unit"]+p["service_unit"])
        self.assertNotIn("clamav-milter.conf",p["socket_unit"]+p["service_unit"])
    def test_exact_dependency_and_unix_bridge_source(self):
        p=b.preview()
        u=p["service_unit"]
        for v in ("Type=notify",
                  "Requires=clamav-milter.service",
                  "After=clamav-milter.service",
                  "Requires=kmj-mail-clamav-bridge.socket",
                  "After=kmj-mail-clamav-bridge.socket",
                  "User=clamav","Group=clamav",
                  "ExecStart=/usr/lib/systemd/systemd-socket-proxyd --connections-max=64 /run/clamav/clamav-milter.ctl",
                  "NoNewPrivileges=yes","PrivateNetwork=yes",
                  "PrivateDevices=yes","ProtectSystem=strict",
                  "ProtectHome=yes","CapabilityBoundingSet="):
            self.assertIn(v,u)
        self.assertNotIn("ExecStart=/usr/bin/bash",u)
        self.assertNotIn("ExecStart=/usr/bin/python",u)
    def test_preconditions_deny_install_without_live_owned_socket(self):
        p=b.preview()
        r=p["owner_review_preconditions"]
        self.assertEqual(len(r),len(set(r)))
        for req in ("existing_postfix_opendkim_staging_active",
                    "original_postfix_smtp_milters_unchanged",
                    "original_clamav_milter_unix_identity_readback",
                    "milter_user_clamav_can_connect_to_unix_socket",
                    "real_scanner_is_up_and_current_signatures",
                    "systemd_socket_proxyd_binary_is_expected_root_owned_executable",
                    "loopback_tcp7357_free_ipv4_and_ipv6_not_public",
                    "new_units_absent_or_exactly_identical_never_overwrite",
                    "root_only_atomic_unit_install_and_reload_with_rollback",
                    "systemd_analyze_verify_both_units",
                    "clamav_daemon_and_milter_not_restarted",
                    "postfix_opendkim_and_staging_not_restarted",
                    "tcp_to_existing_unix_milter_handshake_verified",
                    "private_stalwart_real_data_eicar_test_then_clean_accept",
                    "owner_rollback_retains_postfix_open_dkim_clamav_backup"):
            self.assertIn(req,r)
    def test_this_module_is_pure_preview_not_install_tool(self):
        import inspect
        src=inspect.getsource(b)
        for bad in ("subprocess.run(", "os.system(", "os.execve(",
                    "socket.socket(", "open(", "os.replace(", "os.chmod(",
                    "systemctl start","systemctl stop","apt-get install",
                    "postconf -e","pkill","iptables -F"):
            self.assertNotIn(bad,src)
    def test_invalid_argv_is_denied(self):
        import sys
        old=sys.argv
        try:
            sys.argv=["script","--install"]
            with self.assertRaisesRegex(b.Refused,"OFFLINE_PREVIEW_ONLY"):
                b.main()
        finally:
            sys.argv=old
if __name__=="__main__":unittest.main()
