"""Offline native scanner admission tests; no real services or host writes."""
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
import zipfile

def load(name,file):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
m=load("install","elite-mail-native-scanner-install.py")
front=load("front","elite-mail-public-frontdoor-contract.py")

class NativeScannerTests(unittest.TestCase):
    def test_exact_reviewed_contract_and_owned_paths(self):
        self.assertEqual(m.git_blob(Path(front.__file__).read_bytes()),m.CONTRACT_BLOB)
        files=m.file_plan(front)
        self.assertEqual(set(files),{m.ETC/"native-clamd.conf",m.ETC/"native-milter.conf",
                                    m.UNITS/m.CLAMD,m.UNITS/m.MILTER})
        for path,(raw,mode) in files.items():
            self.assertEqual(mode,0o600 if path.suffix==".conf" else 0o644)
        clamd=files[m.UNITS/m.CLAMD][0].decode()
        milter=files[m.UNITS/m.MILTER][0].decode()
        for line in ("MemoryHigh=3G","MemoryMax=4G","CPUQuota=400%","TasksMax=128",
                     "User=clamav","PrivateNetwork=yes","ReadOnlyPaths=/var/lib/clamav",
                     "InaccessiblePaths=/run/clamav"):
            self.assertIn(line,clamd.splitlines())
        self.assertIn("MemoryMax=512M",milter.splitlines())
        for unit in (clamd,milter):
            self.assertNotIn("AppArmorProfile=-",unit)
            self.assertNotIn("AppArmorProfile=unconfined",unit)
        with self.assertRaises(m.Refused):m.resource_unit("[Service]\nMemoryMax=0\n",m.CLAMD)
        with self.assertRaises(m.Refused):m.resource_unit("[Service]\n","postfix.service")

    def test_only_exact_absent_targets_admitted(self):
        ok=b"Id="+m.CLAMD.encode()+b"\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n"
        with patch.object(m,"run",return_value=ok):
            m.absent(m.CLAMD)
            with self.assertRaises(m.Refused):m.absent("postfix.service")
        for raw in (ok.replace(b"not-found",b"loaded"),ok.replace(b"inactive",b"active"),
                    ok+b"Id=other\n",ok.replace(m.CLAMD.encode(),b"other.service")):
            with patch.object(m,"run",return_value=raw),self.assertRaises(m.Refused):
                m.absent(m.CLAMD)

    def test_recursion_fixture_small_and_harmless(self):
        raw=m.nested_fixture()
        self.assertLess(len(raw),8192)
        for _ in range(19):
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                self.assertEqual(len(z.infolist()),1)
                self.assertLess(z.infolist()[0].file_size,8192)
                raw=z.read(z.infolist()[0])
        self.assertEqual(raw,m.CLEAN)
        self.assertEqual(len(m.EICAR),68)

    def test_actual_scanner_response_must_contain_all_proofs(self):
        replies=[b"stream: OK",b"stream: Win.Test.EICAR_HDB-1 FOUND",
                 b"stream: Heuristics.Limits.Exceeded.MaxRecursion FOUND",
                 b"stream: Heuristics.Encrypted.Zip FOUND"]
        for i in range(4):
            changed=list(replies)
            changed[i]=b"stream: ERROR"
            with patch.object(m,"scanner_command",side_effect=[b"PONG",b"ClamAV 1.5.4/28204/test"]), \
                 patch.object(m,"scan",side_effect=changed), \
                 patch.object(m,"encrypted_fixture",return_value=b"synthetic"):
                with self.assertRaises(m.Refused):m.scanner_qa(321)
        with patch.object(m,"scanner_command",side_effect=[b"PONG",b"ClamAV 1.5.4/28204/test"]), \
             patch.object(m,"scan",side_effect=replies), \
             patch.object(m,"encrypted_fixture",return_value=b"synthetic"):
            got=m.scanner_qa(321)
            self.assertEqual(got["eicar"],"FOUND")
            self.assertEqual(got["encrypted_archive_alert"],"FOUND")
            self.assertFalse(got["encrypted_document_verified"])

    def test_preflight_failure_never_writes_or_stops(self):
        with patch.object(m,"preflight",side_effect=m.Refused("BLOCKED")), \
             patch.object(m,"write_new") as write,patch.object(m,"rollback") as rollback:
            with self.assertRaises(m.Refused):m.activate(Mock(),front)
            write.assert_not_called();rollback.assert_not_called()

    def test_start_failure_rolls_back_only_new_clamd(self):
        files=m.file_plan(front)
        bridge=Mock()
        bridge.read_root.side_effect=lambda p,*args:files[p][0]
        def write(p,raw,mode,created):created.append(p)
        def run(args,code,timeout=25):
            if code=="SCANNER_CLAMD_START":raise m.Refused(code)
            return b""
        with patch.object(m,"preflight",return_value=("baseline",files)), \
             patch.object(m,"write_new",side_effect=write), \
             patch.object(m,"incumbent",return_value="baseline"), \
             patch.object(m,"run",side_effect=run), \
             patch.object(m,"rollback") as rollback:
            with self.assertRaisesRegex(m.Refused,"SCANNER_CLAMD_START"):
                m.activate(bridge,front)
            rollback.assert_called_once_with(bridge,files,list(files),[m.CLAMD])

    def test_scanner_success_does_not_claim_native_mail_delivery(self):
        files=m.file_plan(front);bridge=Mock()
        bridge.read_root.side_effect=lambda p,*args:files[p][0]
        def write(p,raw,mode,created):created.append(p)
        def file_stat(path):
            mode=files[path][1]
            return Mock(st_mode=mode)
        with patch.object(m,"preflight",return_value=("baseline",files)), \
             patch.object(m,"write_new",side_effect=write), \
             patch.object(m,"incumbent",return_value="baseline"), \
             patch.object(m,"run",return_value=b"") as run, \
             patch.object(m,"ready",side_effect=[(100,"/usr/sbin/clamd (enforce)"),(101,"unconfined")]), \
             patch.object(m,"process",side_effect=[(100,"/usr/sbin/clamd (enforce)"),(101,"unconfined")]), \
             patch.object(m,"scanner_qa",return_value={"clean":"PASS"}), \
             patch.object(m,"memory_available",return_value=20000000), \
             patch.object(m,"milter_qa",return_value=6), \
             patch.object(Path,"lstat",autospec=True,side_effect=file_stat), \
             patch.object(m,"rollback") as rollback:
            got=m.activate(bridge,front)
            for key in ("bridge_retargeted","boot_enable_performed","signature_reload_qualified",
                        "peak_reload_load_verified","actual_native_smtp_data_scan_verified",
                        "candidate_profile_changed","public_cutover"):
                self.assertFalse(got[key])
            self.assertTrue(got["resource_limits_installed"])
            rollback.assert_not_called()
            starts=[c.args[0] for c in run.call_args_list if "start" in c.args[0]]
            self.assertEqual(starts,[[m.SC,"start",m.CLAMD],[m.SC,"start",m.MILTER]])

if __name__=="__main__":unittest.main()
