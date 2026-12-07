"""Private native Milter bridge target-switch policy only; no host operations."""
import hashlib
import importlib.util
from pathlib import Path
from unittest.mock import Mock,patch
import unittest

def load(name,file):
    path=Path(__file__).with_name(file)
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

m=load("retarget","elite-mail-native-milter-bridge-retarget.py")
b=load("bridge","elite-mail-clamav-loopback-bridge-install.py")
contract=load("contract","elite-mail-clamav-loopback-bridge-contract.py")
front=load("front","elite-mail-public-frontdoor-contract.py")

class PrivateRetargetTests(unittest.TestCase):
    def test_dependencies_exact_pinned_final_approved_blobs(self):
        base=Path(__file__).parent
        for name,digest in ((m.BRIDGE,m.BRIDGE_BLOB),(m.SCANNER,m.SCANNER_BLOB),
                            (m.CONTRACT,m.CONTRACT_BLOB),(m.BRIDGE_CONTRACT,m.BRIDGE_CONTRACT_BLOB),
                            (m.DATA_QA,m.DATA_QA_BLOB)):
            data=(base/name).read_bytes()
            self.assertEqual(m.git_blob(data),digest)
        self.assertEqual(len({m.OLD_UNIT,m.NEW_UNIT}),2)
        self.assertNotEqual(m.OLD_SOCK,m.NEW_SOCK)

    def test_only_two_existing_bridge_files_changed(self):
        new=m.target_files(b,contract.preview(),1234)
        self.assertEqual(set(new),{m.UNIT_DIR/m.SOCKET,m.UNIT_DIR/m.SERVICE})
        for path,(old,target) in new.items():
            self.assertNotEqual(old,target)
            self.assertNotIn(m.OLD_SOCK.encode(),target)
            self.assertNotIn(b"Requires=clamav-milter.service",target)
            self.assertIn(b"Requires=kmj-mail-native-milter.service",target)
            self.assertIn(b"After=kmj-mail-native-milter.service",target)
            self.assertNotIn(b"0.0.0.0",target)
            self.assertNotIn(b"--connections-max=0",target)
        sock=new[m.UNIT_DIR/m.SOCKET][1]
        svc=new[m.UNIT_DIR/m.SERVICE][1]
        self.assertEqual(sock.count(b"ListenStream=127.0.0.1:7357"),1)
        self.assertIn(b"ConditionPathExists=/run/kmj-mail-native-milter/milter.ctl",sock)
        self.assertIn(b"BindsTo=kmj-mail-clamav-bridge-fence.service",sock)
        self.assertIn(b"PrivateNetwork=yes",svc)
        self.assertIn(b"User=clamav",svc)
        self.assertIn(b"ExecStart=/usr/lib/systemd/systemd-socket-proxyd --connections-max=64 /run/kmj-mail-native-milter/milter.ctl",svc)
        originals=b.units(contract.preview(),1234)
        self.assertEqual(originals[b.RULES],b.fence_rules(1234))
        self.assertEqual(originals[m.UNIT_DIR/b.FENCE],
                         b.units(contract.preview(),1234)[m.UNIT_DIR/b.FENCE])

    def test_full_milter_qa_refusal_keeps_private_bridge_unchanged(self):
        class DirectQa:
            class Refused(RuntimeError):
                pass
            @staticmethod
            def verify_direct():
                raise DirectQa.Refused("MILTER_DATA_ACTION_CLEAN_ACTUAL_74_EMPTY")
        with self.assertRaisesRegex(
            m.Refused, "^RETARGET_MILTER_DATA_ACTION_CLEAN_ACTUAL_74_EMPTY$"
        ):
            m.qualify_direct(DirectQa)

    def test_direct_qa_cannot_treat_tempfail_as_clean_success(self):
        class DirectQa:
            class Refused(RuntimeError):
                pass
            @staticmethod
            def verify_direct():
                return {
                    "scope":"ACTUAL_DEDICATED_MILTER_FULL_TRANSACTION_ONLY",
                    "actual_results":[{"final_action":"t"},{"final_action":"r"}],
                    "native_smtp_data_verified":False,
                }
        with self.assertRaisesRegex(m.Refused,"RETARGET_NATIVE_MILTER_DATA_QA"):
            m.qualify_direct(DirectQa)

    def test_replacements_fail_if_source_differs(self):
        self.assertEqual(m.swap_exact(b"Requires=a.service",b"a.service",b"b.service","BAD"),
                         b"Requires=b.service")
        for raw in (b"Requires=b.service",b"Requires=a.service\nRequires=a.service"):
            with self.assertRaisesRegex(m.Refused,"BAD"):
                m.swap_exact(raw,b"Requires=a.service",b"b.service","BAD")

    def test_preflight_rejects_any_existing_backup_or_active_mail(self):
        bridge=Mock();scanner=Mock()
        with patch.object(m,"verify_live",side_effect=m.Refused("RETARGET_BACKUP_EXISTS")):
            with self.assertRaisesRegex(m.Refused,"RETARGET_BACKUP_EXISTS"):
                m.activate(bridge,scanner,front)
        with patch.object(m,"verify_live",side_effect=m.Refused("RETARGET_INFLIGHT_MILTER_CONNECTION")):
            with self.assertRaisesRegex(m.Refused,"RETARGET_INFLIGHT_MILTER_CONNECTION"):
                m.activate(bridge,scanner,front)

    def test_activation_reports_only_private_retarget_and_never_mail_delivery(self):
        bridge=Mock();scanner=Mock();files=m.target_files(b,contract.preview(),1000)
        with patch.object(m,"verify_live",return_value=("baseline",files,1000,(123,456))),\
             patch.object(m,"snapshot",return_value={"saved":True}) as snap,\
             patch.object(m,"restart_bridge") as restart,\
             patch.object(m,"probe_target") as probe,\
             patch.object(m,"rollback") as rollback:
            result=m.activate(bridge,scanner,front)
        self.assertEqual(result["scope"],"PRIVATE_NATIVE_MILTER_BRIDGE_ONLY")
        self.assertTrue(result["native_milter_target_verified"])
        self.assertTrue(result["uid_fence_preserved"])
        for field in ("candidate_profile_changed","candidate_restart","smtp_data_scan_verified",
                      "boot_enable","public_cutover"):
            self.assertFalse(result[field])
        snap.assert_called_once_with(files,"baseline")
        restart.assert_called_once_with(bridge,files,1000)
        probe.assert_called_once()
        rollback.assert_not_called()

    def test_target_switch_failure_rolls_back_two_unit_files(self):
        files=m.target_files(b,contract.preview(),1000)
        with patch.object(m,"verify_live",return_value=("baseline",files,1000,(123,456))),\
             patch.object(m,"snapshot",return_value={"saved":True}),\
             patch.object(m,"restart_bridge",side_effect=m.Refused("START_FAILED")) as restart,\
             patch.object(m,"rollback") as rollback:
            with self.assertRaisesRegex(m.Refused,"START_FAILED"):
                m.activate(Mock(),Mock(),front)
            rollback.assert_called_once()
            self.assertEqual(rollback.call_args.args[1:],(files,1000))

    def test_no_public_mail_switch_code(self):
        source=Path(m.__file__).read_text()
        for phrase in ("postconf -e","systemctl stop postfix","systemctl stop opendkim",
                       "systemctl disable postfix","git reset --hard","nft flush",
                       "drop database","DROP DATABASE","iptables -F",
                       "127.0.0.1:3527 send-proxy-v2"):
            self.assertNotIn(phrase,source)


    def test_on_demand_proxy_is_activated_before_full_unit_readback(self):
        files=m.target_files(b,contract.preview(),1000)
        scanner=Mock()
        scanner.process.side_effect=[(123,"enforced"),(456,"unconfined")]
        bridge=Mock()
        bridge.protected.return_value="baseline"
        armed=[False]
        def uid(user,mode):
            if (user,mode)==("kmjmailprd","allowed"):
                armed[0]=True
            else:
                self.assertTrue(armed[0])
        def live(active):
            self.assertTrue(armed[0],"socket service must be triggered first")
            self.assertTrue(active)
        bridge.uid_probe.side_effect=uid
        bridge.verify_bridge_units.side_effect=live
        def fake_read(path):
            return files[path][1]
        with patch.object(m,"run",return_value=(
            b"ExecStart=/usr/lib/systemd/systemd-socket-proxyd "
            b"--connections-max=64 /run/kmj-mail-native-milter/milter.ctl\n"
            b"Requires=kmj-mail-native-milter.service\nAfter=kmj-mail-native-milter.service\n"
        )),patch.object(Path,"read_bytes",autospec=True,side_effect=fake_read):
            m.probe_target(bridge,scanner,(123,456),"baseline",files,1000)
        self.assertTrue(armed[0])
        self.assertEqual(bridge.verify_bridge_units.call_count,1)
        self.assertEqual(bridge.uid_probe.call_count,2)

if __name__=="__main__":unittest.main()
