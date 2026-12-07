"""Offline only; this test never opens a host port or restarts mail."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch, Mock

def load(name):
    p=Path(__file__).with_name(name)
    spec=importlib.util.spec_from_file_location(name.replace("-","_"),p)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
m=load("elite-mail-native-instream-repair.py")
front=load("elite-mail-public-frontdoor-contract.py")
scanner=load("elite-mail-native-scanner-install.py")

class NativeInstreamTests(unittest.TestCase):
    def baseline(self):
        old=scanner.file_plan(front)
        raw,mode=old[m.CONFIG]
        old[m.CONFIG]=(raw.replace(b"TemporaryDirectory /run/kmj-mail-native-milter\n",b""),mode)
        return old
    def test_exact_private_transport_change(self):
        old=self.baseline()
        new=m.plan(old)
        self.assertEqual(set(new)-set(old),{m.UNITS/m.SK,m.UNITS/m.SVC})
        self.assertEqual({p for p in old if old[p]!=new[p]},{m.CONFIG,m.TARGET})
        cfg=new[m.CONFIG][0]
        for line in (b"ClamdSocket tcp:127.0.0.1:7331",b"OnClean Accept",b"OnInfected Reject",b"OnFail Defer"):
            self.assertIn(line,cfg.splitlines())
        self.assertNotIn(b"ClamdSocket unix:",cfg)
        self.assertEqual(new[m.ETC/"native-clamd.conf"],old[m.ETC/"native-clamd.conf"])
        self.assertEqual(new[m.UNITS/m.CLAMD],old[m.UNITS/m.CLAMD])
    def test_relay_is_private_and_has_no_legacy_fallback(self):
        p=m.plan(self.baseline())
        for f in (m.TARGET,m.UNITS/m.SK,m.UNITS/m.SVC):
            unit=p[f][0]
            self.assertIn(b"PrivateNetwork=yes",unit)
            self.assertIn(b"JoinsNamespaceOf=kmj-mail-native-clamd.service",unit)
        socket=p[m.UNITS/m.SK][0]
        self.assertEqual([x for x in socket.splitlines() if x.startswith(b"ListenStream=")],[b"ListenStream=127.0.0.1:7331"])
        proxy=p[m.UNITS/m.SVC][0]
        self.assertIn(b" --connections-max=16 /run/kmj-mail-native-clamd/clamd.ctl",proxy)
        self.assertIn(b"IPAddressDeny=any",proxy)
        self.assertIn(b"IPAddressAllow=127.0.0.1/32",proxy)
        self.assertIn(b"User=clamav",proxy)
        self.assertIn(b"InaccessiblePaths=/run/clamav",proxy)
        self.assertNotIn(b"attach_disconnected",proxy)
    def test_drift_refuses_before_activation(self):
        old=self.baseline()
        raw,mode=old[m.CONFIG]
        old[m.CONFIG]=(raw.replace(b"OnFail Defer",b"OnFail Accept"),mode)
        with self.assertRaisesRegex(m.Refused,"STREAM_ACTIONS"):
            m.plan(old)
    def test_refuse_host_network_namespace(self):
        with patch.object(m,"netid",return_value=(1,1)),patch.object(m,"cmd") as c:
            with self.assertRaisesRegex(m.Refused,"STREAM_HOST_NAMESPACE"):m.isolation(123)
            c.assert_not_called()
    def test_refuse_any_additional_network_interface(self):
        with patch.object(m,"netid",side_effect=[(1,2),(1,1)]),patch.object(m,"cmd",return_value=b"1: lo: UP\n2: eth0: UP\n"):
            with self.assertRaisesRegex(m.Refused,"STREAM_NON_LOOPBACK_INTERFACE"):m.isolation(123)
    def test_refuse_host_listener(self):
        with patch.object(m,"netid",side_effect=[(1,2),(1,1)]),patch.object(m,"cmd",side_effect=[b"1: lo: UP\n",b"LISTEN 0 16 127.0.0.1:7331 0.0.0.0:*\n"]):
            with self.assertRaisesRegex(m.Refused,"STREAM_HOST_LISTENER"):m.isolation(123)
    def test_refuse_bad_direct_verdict(self):
        data=Mock()
        for actions in (("t","r"),("a","a"),("a","t")):
            data.verify_direct.return_value={"scope":"ACTUAL_DEDICATED_MILTER_FULL_TRANSACTION_ONLY","production_cutover":False,"native_smtp_data_verified":False,"actual_results":[{"final_action":a} for a in actions]}
            with self.assertRaisesRegex(m.Refused,"STREAM_REAL_MILTER_ACTIONS"):m.qualify(data)
        data.verify_direct.return_value["actual_results"]=[{"final_action":"a"},{"final_action":"r"}]
        self.assertEqual(m.qualify(data)["actual_results"][0]["final_action"],"a")

if __name__=="__main__":unittest.main()
