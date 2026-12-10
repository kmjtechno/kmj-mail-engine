"""Offline dedicated public HAProxy UID policy, no privileged host operations."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

HERE=Path(__file__).parent
def load(filename,modname):
    spec=importlib.util.spec_from_file_location(modname,HERE/filename)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
m=load("elite-mail-public-proxy-haproxy-identity.py","kmj_proxy_uid_bridge")
base=load("elite-mail-public-frontdoor-contract.py","kmj_immutable_frontdoor")
fence=load("elite-mail-public-proxy-fence.py","kmj_exclusive_fence")

class DedicatedProxyIdentityTests(unittest.TestCase):
    def test_exact_existing_immutable_design_with_only_two_uid_changes(self):
        legacy=base.haproxy_config()
        expected=legacy.replace("    user haproxy\n","    user kmjmailproxy\n").replace(
            "    group haproxy\n","    group kmjmailproxy\n")
        result=m.plan()
        self.assertEqual(result["config_text"],expected)
        self.assertEqual(result["target_account"],fence.ACCOUNT)
        self.assertEqual(result["frontdoor_source_git_blob"],
                         m.blob((HERE/m.FRONTDOOR).read_bytes()))
        self.assertEqual(result["fence_source_git_blob"],
                         m.blob((HERE/m.FENCE).read_bytes()))
        self.assertTrue(result["existing_shared_haproxy_unchanged"])
        self.assertFalse(result["actual_proxy_socket_uid_verified"])
        self.assertFalse(result["actual_public_listener_verified"])
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["public_cutover"])
        self.assertFalse(result["host_mutation"])

    def test_all_proxy_ports_exact_and_no_incumbent_private_backend_use(self):
        text=m.plan()["config_text"]
        self.assertIn("    user kmjmailproxy\n",text)
        self.assertIn("    group kmjmailproxy\n",text)
        self.assertNotIn("    user haproxy\n",text)
        for port,backend in ((25,3528),(465,3529),(587,3530),(993,3994)):
            self.assertEqual(text.count("    bind "+m.HOST_IP+":"+str(port)+"\n"),1)
            self.assertEqual(text.count("127.0.0.1:"+str(backend)+" send-proxy-v2\n"),1)
        for forbidden in ("server stalwart 127.0.0.1:3527 ",
                          "server stalwart 127.0.0.1:3993 ",
                          "server stalwart 127.0.0.1:38443 ",
                          " ssl crt ","0.0.0.0:25","    group haproxy\n"):
            self.assertNotIn(forbidden,text)
        self.assertEqual(fence.PORTS,tuple(n for _,_,n in m.PAIRS))

    def test_reject_changed_pinned_contract_and_fence_before_preview(self):
        source=(HERE/m.FRONTDOOR).read_bytes()
        installed=(HERE/m.FENCE).read_bytes()
        self.assertEqual(m.plan(source,installed)["scope"],
                         "OFFLINE_REVIEWED_DEDICATED_PROXY_CONFIG_ONLY")
        for changed in (source+b"\n",source.replace(
            b'    "    user haproxy",',b'    "    user nobody",')):
            with self.assertRaisesRegex(m.Refused,"REVIEWED_BLOB_DRIFT"):
                m.plan(changed,installed)
        for changed in (installed+b"\n",installed.replace(
            b'ACCOUNT="kmjmailproxy"',b'ACCOUNT="haproxy"')):
            with self.assertRaisesRegex(m.Refused,"REVIEWED_BLOB_DRIFT"):
                m.plan(source,changed)

    def test_cannot_change_uid_or_binds_through_plan(self):
        with patch.object(m,"ACCOUNT","haproxy"):
            with self.assertRaisesRegex(m.Refused,"ACCOUNT_DRIFT"):
                m.plan()
        with patch.object(m,"PAIRS",m.PAIRS+(("bad",25,3599),)):
            with self.assertRaisesRegex(m.Refused,"ACCOUNT_DRIFT"):
                m.plan()
        with patch.object(m,"PAIRS",(("smtp25",25,3527),)+m.PAIRS[1:]):
            with self.assertRaisesRegex(m.Refused,"BIND_DRIFT"):
                m.plan()

if __name__=="__main__":unittest.main()
