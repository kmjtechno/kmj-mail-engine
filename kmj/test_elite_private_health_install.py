"""Offline installation contract; never invoke a host systemd."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("health_install",Path(__file__).with_name(
    "elite-private-health-install.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class InstallTests(unittest.TestCase):
    def test_fixed_artifacts_and_no_override(self):
        raw={name:name.encode() for name in m.ARTIFACTS}
        with patch.object(m,"parents"),patch.object(m.os.path,"lexists",return_value=False):
            self.assertEqual(len(m.plan(raw)),3)
            with self.assertRaises(m.Refused):m.plan(dict(raw,extra=b"bad"))
        with patch.object(m,"parents"),patch.object(m.os.path,"lexists",return_value=True), \
             patch.object(m,"read",return_value=b"unreviewed"):
            with self.assertRaisesRegex(m.Refused,"HEALTH_INSTALL_EXISTING_DIFFERS"):m.plan(raw)

    def test_unit_shadow_and_dropin_refused(self):
        name=m.SERVICE
        raw=("LoadState=loaded\nFragmentPath="+str(m.SYSTEMD/name)+
             "\nDropInPaths=\nNeedDaemonReload=no\nActiveState=inactive\n"
             "UnitFileState=static\nUser=root\nGroup=root\n")
        with patch.object(m,"run",return_value=raw):
            self.assertEqual(m.unit(name,True)["User"],"root")
        for bad in (raw.replace("DropInPaths=\n","DropInPaths=/tmp/other.conf\n"),
                    raw.replace(str(m.SYSTEMD/name),"/tmp/untrusted.service"),
                    raw.replace("User=root","User=www-data")):
            with patch.object(m,"run",return_value=bad):
                with self.assertRaises(m.Refused):m.unit(name,True)
        with patch.object(m,"run") as run:
            with self.assertRaises(m.Refused):m.unit("postfix.service",True)
            run.assert_not_called()

    def test_review_pinned_before_executing_helper(self):
        with patch.object(m,"fetch",return_value=b"unexpected"):
            with self.assertRaisesRegex(m.Refused,"HEALTH_INSTALL_REVIEW_HELPER_PIN"):
                m.review("a"*40,b"installer")

    def test_service_and_timer_only_observe(self):
        root=Path(__file__).parent
        service=(root/"elite-private-health.service.example").read_text()
        timer=(root/"elite-private-health.timer.example").read_text()
        self.assertIn("ExecStart=/usr/bin/python3 -I -B /usr/local/libexec/kmj-mail-engine/elite-private-production-health.py --publish-receipt\n",service)
        self.assertEqual(sum(l.startswith("Exec") for l in service.splitlines()),1)
        for key in ("User=root","Group=root","ProtectSystem=strict","NoNewPrivileges=yes",
                    "RuntimeDirectory=kmj-mail-engine-health","RuntimeDirectoryPreserve=yes",
                    "IPAddressDeny=any"):
            self.assertIn(key+"\n",service)
        self.assertIn("OnUnitInactiveSec=30s\n",timer)
        self.assertIn("Unit=kmj-mail-engine-private-health.service\n",timer)
        self.assertNotIn("production-candidate.service",service+timer)
        self.assertNotIn("Requires=",service+timer)

    def test_unified_release_requires_all_component_checks(self):
        self.assertEqual(m.PR,44)
        providers={name:"github-actions" for name in m.UNIFIED_CHECKS}
        providers["Trivy"]="github-advanced-security"
        m.verify_unified_checks(providers)
        for name in providers:
            changed=dict(providers)
            del changed[name]
            with self.assertRaisesRegex(m.Refused,"UNIFIED_RELEASE_CHECKS_REQUIRED"):
                m.verify_unified_checks(changed)
            changed=dict(providers,**{name:"untrusted"})
            with self.assertRaisesRegex(m.Refused,"UNIFIED_RELEASE_CHECKS_REQUIRED"):
                m.verify_unified_checks(changed)

if __name__=="__main__":unittest.main()
