"""No-host-mutation tests for exact private Milter FILDES/AppArmor repair."""
import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

def load(name,path):
    p=Path(__file__).with_name(path)
    spec=importlib.util.spec_from_file_location(name,p)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod

m=load("repair","elite-mail-native-milter-shared-temp-repair.py")
front=load("front","elite-mail-public-frontdoor-contract.py")
scanner=load("scanner","elite-mail-native-scanner-install.py")
direct=load("direct","elite-mail-native-milter-data-qa.py")

class SharedTempTests(unittest.TestCase):
    def test_only_exact_native_milter_config_changes(self):
        p=front.validate_strict_native_scanner(front.strict_native_scanner())
        new=p["config_text"].encode()
        old=new.replace(b"TemporaryDirectory /run/kmj-mail-native-milter\n",b"")
        self.assertNotEqual(old,new)
        self.assertEqual(new.count(b"TemporaryDirectory "),1)
        for item in (b"OnClean Accept",b"OnInfected Reject",b"OnFail Defer",
                     b"ClamdSocket unix:/run/kmj-mail-native-clamd/clamd.ctl",
                     b"MilterSocket unix:/run/kmj-mail-native-milter/milter.ctl"):
            self.assertIn(item,new)
            self.assertIn(item,old)
        self.assertNotIn(b"TemporaryDirectory /tmp",new)
        self.assertEqual(p["native_clamd_socket"],front.NATIVE_CLAMD_SOCKET)
        self.assertIn("PrivateTmp=yes",p["service_text"])
        self.assertIn("PrivateNetwork=yes",p["service_text"])
        self.assertIn("RuntimeDirectoryMode=0700",p["service_text"])

    def test_reviewed_dependency_pins(self):
        base=Path(__file__).parent
        for name,pin in ((m.BRIDGE,m.BRIDGE_PIN),(m.SCANNER,m.SCANNER_PIN),
                         (m.FRONT,m.FRONT_PIN),(m.DATA_QA,m.DATA_QA_PIN)):
            self.assertEqual(m.blob((base/name).read_bytes()),pin)
        self.assertEqual(m.OLD_FRONT_PIN,"55d6e138d892f7173593c3033f26063a187d0026")
        self.assertEqual(m.CLAMD,"kmj-mail-native-clamd.service")
        self.assertEqual(m.UNIT,"kmj-mail-native-milter.service")

    def test_rules_minimal_and_not_apparmor_bypass(self):
        self.assertEqual(m.RULES,(
            b"  /run/kmj-mail-native-milter/ r,\n",
            b"  /run/kmj-mail-native-milter/** r,\n"))
        self.assertEqual(str(m.LOCAL),"/etc/apparmor.d/local/usr.sbin.clamd")
        self.assertEqual(str(m.MILTER_CFG),"/etc/kmj-mail-engine/production-candidate/native-milter.conf")
        self.assertNotIn("PrivateTmp=no",Path(m.__file__).read_text())
        self.assertNotIn("attach_disconnected",Path(m.__file__).read_text())
        self.assertNotIn("AppArmorProfile=unconfined",Path(m.__file__).read_text())

    def test_snapshot_keeps_exact_original_and_target_in_private_dir(self):
        old=b"OnClean Accept\nOnFail Defer\n"
        new=old+b"TemporaryDirectory /run/kmj-mail-native-milter\n"
        oldaa=b"/run/kmj-mail-native-clamd/clamd.ctl rw,\n"
        newaa=oldaa+b"".join(m.RULES)
        with tempfile.TemporaryDirectory() as tmp:
            backup=Path(tmp)/"rollback"
            with patch.object(m,"BACKUP",backup):
                r=m.snapshot(old,new,oldaa,newaa,b"enforce-profile")
                self.assertEqual((backup/"old-native-milter.conf").read_bytes(),old)
                self.assertEqual((backup/"new-native-milter.conf").read_bytes(),new)
                self.assertEqual((backup/"old-apparmor-local").read_bytes(),oldaa)
                self.assertEqual((backup/"new-apparmor-local").read_bytes(),newaa)
                self.assertFalse(r["public_cutover"])
                self.assertFalse(r["incumbent_restart"])
                self.assertEqual(json.loads((backup/"receipt.json").read_text()),r)
                with self.assertRaisesRegex(m.Refused,"REPAIR_BACKUP_ALREADY_EXISTS"):
                    m.snapshot(old,new,oldaa,newaa,b"enforce-profile")

    def test_failed_preflight_never_mutates_host(self):
        fake=Mock()
        with patch.object(m,"prepared",side_effect=m.Refused("REPAIR_APPARMOR_BASELINE")) as prep,\
             patch.object(m,"write_atomic") as write,\
             patch.object(m,"restart") as restart,\
             patch.object(m,"snapshot") as backup:
            with self.assertRaisesRegex(m.Refused,"REPAIR_APPARMOR_BASELINE"):
                m.activate(fake,fake,fake,fake,fake)
            prep.assert_called_once()
            write.assert_not_called()
            restart.assert_not_called()
            backup.assert_not_called()

    def test_scanner_failure_triggers_exact_rollback(self):
        old=b"OnClean Accept\nOnInfected Reject\nOnFail Defer\n"
        new=old+b"TemporaryDirectory /run/kmj-mail-native-milter\n"
        local=b"Allow-old r,\n"
        add=local+b"".join(m.RULES)
        cfg=m.MILTER_CFG
        other=m.ETC/"native-clamd.conf"
        # An execution mock models the concrete original, observed, and
        # restored bytes without touching systemd, AppArmor or production.
        files_old={cfg:(old,0o600),other:(b"clamd original",0o600)}
        files_new={cfg:(new,0o600),other:(b"clamd original",0o600)}
        blob={cfg:old,m.LOCAL:local,m.APPARMOR:b"original profile"}
        def read(path,mode,limit):return blob[path]
        def write(path,target,expected,mode):
            self.assertEqual(blob[path],expected)
            blob[path]=target
        pidc=101;pidm=202
        scanner=Mock()
        scanner.process.side_effect=[(303,"unconfined"),(101,"/usr/sbin/clamd (enforce)"),
                                     (101,"/usr/sbin/clamd (enforce)")]
        direct=Mock()
        direct.verify_direct.side_effect=m.Refused("MILTER_DATA_ACTION_CLEAN_ACTUAL_74_EMPTY")
        bridge=Mock();bridge.protected.return_value="original"
        state=("original",files_old,files_new,local,add,b"original profile",pidc,pidm)
        with patch.object(m,"prepared",return_value=state),\
             patch.object(m,"snapshot") as snap,\
             patch.object(m,"write_atomic",side_effect=write) as mutate,\
             patch.object(m,"read_fixed",side_effect=read),\
             patch.object(m,"apply_policy") as reload,\
             patch.object(m,"restart") as restart:
            with self.assertRaisesRegex(m.Refused,"MILTER_DATA_ACTION_CLEAN_ACTUAL_74_EMPTY"):
                m.activate(bridge,Mock(),Mock(),scanner,direct)
        self.assertEqual(blob[cfg],old)
        self.assertEqual(blob[m.LOCAL],local)
        self.assertEqual(restart.call_count,2)
        self.assertEqual(reload.call_count,2)
        self.assertEqual(mutate.call_count,4)
        snap.assert_called_once()

    def test_never_changes_public_transport_or_smtp(self):
        src=Path(m.__file__).read_text()
        for phrase in ("systemctl stop postfix","systemctl restart postfix",
                       "systemctl disable postfix","postconf -e",
                       "systemctl restart clamav-daemon","systemctl stop opendkim",
                       "DROP DATABASE","nft flush","iptables -F",
                       "TCPSocket 3310","attach_disconnected","apparmor_parser -R"):
            self.assertNotIn(phrase,src)
        self.assertFalse(any("postfix" in arg for arg in ("kmj-mail-native-milter.service",m.CONFIRM)))

if __name__=="__main__":unittest.main()
