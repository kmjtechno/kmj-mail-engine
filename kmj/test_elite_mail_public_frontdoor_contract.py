"""Offline protected front door contract: never opens sockets, reads secrets or deploys."""
import importlib.util
from pathlib import Path
import unittest

p=Path(__file__).with_name("elite-mail-public-frontdoor-contract.py")
s=importlib.util.spec_from_file_location("kmj_frontdoor_contract",p)
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)

class FrontdoorTests(unittest.TestCase):
    def test_public_ip_matches_owner_verified_dns_and_mx(self):
        plan=m.plan()
        self.assertEqual(plan["host_ipv4"],"150.242.200.81")
        self.assertEqual(plan["domain"],"mail.kmjtechno.com")
        self.assertEqual(plan["required_public_url"],"https://mail.kmjtechno.com")
        self.assertEqual(plan["status"],"NO_DEPLOYMENT_PERMISSION")
        self.assertFalse(plan["will_mutate_system"])
        self.assertFalse(plan["will_stop_postfix"])
        self.assertFalse(plan["will_modify_dns"])
    def test_dedicated_proxy_listeners_never_replace_original_private_ports(self):
        p=m.plan()
        self.assertEqual(p["existing_private_listeners_untouched"],[3527,3993,38443])
        self.assertEqual(p["proxy_only_bind_ports"],[3528,3529,3530,3994])
        self.assertEqual(len(p["stalwart_listener_props"]),4)
        for name,x in p["stalwart_listener_props"].items():
            self.assertTrue(name.startswith("kmj-public-proxy-"))
            self.assertEqual(x["overrideProxyTrustedNetworks"],{"127.0.0.1":True})
            self.assertFalse(x["socketReusePort"])
            self.assertTrue(x["useTls"])
            self.assertEqual(x["maxConnections"],32)
            self.assertEqual(len(x["bind"]),1)
            self.assertTrue(next(iter(x["bind"])).startswith("127.0.0.1:"))
    def test_exact_passthrough_modes_and_ports(self):
        p=m.plan()
        props=p["stalwart_listener_props"]
        self.assertEqual(props["kmj-public-proxy-smtp25"]["protocol"],"smtp")
        self.assertFalse(props["kmj-public-proxy-smtp25"]["implicitTls"])
        self.assertTrue(props["kmj-public-proxy-submission465"]["implicitTls"])
        self.assertFalse(props["kmj-public-proxy-submission587"]["implicitTls"])
        self.assertTrue(props["kmj-public-proxy-imaps993"]["implicitTls"])
        self.assertEqual(props["kmj-public-proxy-imaps993"]["protocol"],"imap")
    def test_haproxy_forwards_original_client_ip_and_does_not_terminate_tls(self):
        h=m.haproxy_config()
        for public,private in ((25,3528),(465,3529),(587,3530),(993,3994)):
            self.assertIn("bind 150.242.200.81:"+str(public),h)
            self.assertIn("server stalwart 127.0.0.1:"+str(private)+" send-proxy-v2",h)
        for forbidden in ("127.0.0.1:3527","127.0.0.1:3993","127.0.0.1:38443",
                          " send-proxy\n"," ssl crt ","0.0.0.0:25"," stats auth ",
                          "/etc/letsencrypt/live/mail.kmjtechno.com/privkey.pem"):
            self.assertNotIn(forbidden,h)
        self.assertIn("REVIEW-ONLY",h)
    def test_long_lived_imap_idle_does_not_timeout_after_one_minute(self):
        h=m.haproxy_config()
        self.assertIn("timeout client 5m",h)
        self.assertIn("timeout server 5m",h)
        imap_front=h.split("frontend kmj_imaps993",1)[1].split("backend kmj_imaps993_backend",1)[0]
        imap_back=h.split("backend kmj_imaps993_backend",1)[1]
        self.assertIn("timeout client 31m",imap_front)
        self.assertIn("timeout server 31m",imap_back)
        self.assertNotIn("timeout client 60s",h)
        self.assertNotIn("timeout server 60s",h)

    def test_jmap_tls_verifies_internal_ca_and_public_hostname(self):
        n=m.nginx_jmap_location()
        for required in ("location ^~ /jmap/","proxy_pass https://127.0.0.1:38443;",
                         "proxy_ssl_verify on;","proxy_ssl_name mail.kmjtechno.com;",
                         "proxy_ssl_server_name on;",
                         "proxy_ssl_trusted_certificate /etc/nginx/kmj-mail-candidate-backend-ca.pem;",
                         "proxy_set_header Host mail.kmjtechno.com;",
                         "proxy_redirect off;"):
            self.assertIn(required,n)
        self.assertNotIn("proxy_ssl_verify off",n)
        self.assertNotIn("proxy_pass http://",n)
        self.assertNotIn("proxy_set_header Authorization",n)
    def test_public_certificate_handoff_uses_distinct_trust_and_requires_signed_owner(self):
        spec=m.public_certificate_handoff_plan()
        self.assertEqual(spec["hostname"],"mail.kmjtechno.com")
        obj=spec["certificate_object"]
        self.assertEqual(obj["certificate"]["@type"],"File")
        self.assertEqual(obj["privateKey"]["@type"],"File")
        self.assertTrue(obj["certificate"]["filePath"].endswith("/fullchain.pem"))
        self.assertTrue(obj["privateKey"]["filePath"].endswith("/privkey.pem"))
        self.assertNotIn("secret",str(spec))
        self.assertEqual(spec["default_selection_field"],
                         "SystemSettings.defaultCertificateId")
        self.assertTrue(spec["require_effective_service_file_access_and_landlock_readback"])
        self.assertTrue(spec["require_unambiguous_default_and_no_stale_private_cert_selection"])
        self.assertTrue(spec["require_cert_renewal_hook_and_reload_readback"])
        self.assertTrue(spec["private_backend_tls_ca_unchanged"])
        self.assertTrue(spec["require_independent_review_and_exact_owner_signature"])
        self.assertFalse(spec["public_cutover"])
        self.assertFalse(spec["host_mutation"])
        self.assertEqual(m.plan()["public_certificate_handoff_proposal"],spec)

    def test_real_ip_and_public_cert_gates_mandatory(self):
        req=m.proof_requirements()
        self.assertEqual(len(req),len(set(req)))
        for v in (
          "dedicated_registry_listeners_exact_readback",
          "trusted_proxy_only_uid_firewall_confirmed",
          "real_client_ip_spf_antiabuse_preservation",
          "public_mail_hostname_certificate_pinned_and_renewal_verified",
          "public_no_sni_default_certificate_verified",
          "public_jmap_urls_not_loopback",
          "public_port25_owner_handoff_reversible",
          "real_external_sender_spam_malware_and_no_relay",
          "independent_review_exact_source_and_owner_activation"):
            self.assertIn(v,req)
    def test_clamav_mta_milter_fail_closed_on_data_stage(self):
        milter=m.clamav_milter_spec()
        self.assertEqual(milter["host"],"127.0.0.1")
        self.assertEqual(milter["port"],7357)
        self.assertEqual(milter["stages"],{"data":True})
        self.assertEqual(milter["enable"],{
            "else":"true"})
        self.assertIs(milter["tempFailOnError"],True)
        self.assertEqual(milter["protocolVersion"],"v6")
        self.assertEqual(milter["connectTimeout"],"5s")
        self.assertEqual(milter["commandTimeout"],"15s")
        self.assertEqual(milter["dataTimeout"],"60s")
        self.assertNotIn("timeoutConnect",milter)
        self.assertNotIn("timeoutCommand",milter)
        self.assertNotIn("timeoutData",milter)
        self.assertFalse(milter["allowInvalidCerts"])
        self.assertFalse(milter["useTls"])
        self.assertNotIn("hostname",milter)
        self.assertEqual(m.plan()["proposed_clamav_mta_milter"],milter)
    def test_clamav_requires_actual_scanner_and_network_identity_proof(self):
        requirements=m.proof_requirements()
        for item in (
            "clamav_milter_installed_running_loopback_7357",
            "nonroot_stalwart_landlock_connect_7357_verified",
            "mta_milter_registry_exact_readback",
            "smtp_milter_unavailable_tempfail_not_accept",
            "smtp_milter_eicar_reject_and_clean_accept_actual_ingest",
            "built_in_spam_filter_enabled_and_authenticated_source_ip"):
            self.assertIn(item,requirements)

    def test_no_service_root_operations_in_preview_module(self):
        import inspect
        source=inspect.getsource(m)
        for term in ("systemctl stop","pg_dropcluster","iptables -F",
                     "postconf -e","subprocess.run(", "os.system(", "socket.socket(",
                     "os.chmod(", "os.unlink(", "os.replace("):
            self.assertNotIn(term,source)

    def test_native_milter_rejects_instead_of_header_only_quarantine(self):
        policy=m.strict_native_scanner()
        self.assertEqual(m.validate_strict_native_scanner(policy),policy)
        cfg=policy["config_text"]
        for line in ("OnInfected Reject","OnFail Defer","OnClean Accept",
                     "MilterSocket unix:"+m.NATIVE_MILTER_SOCKET,
                     "ClamdSocket unix:"+m.NATIVE_CLAMD_SOCKET,"MilterSocketMode 600",
                     "Foreground yes","FixStaleSocket no","AddHeader No",
                     "TemporaryDirectory /run/kmj-mail-native-milter"):
            self.assertIn(line,cfg.splitlines())
        for option in ("OnInfected Quarantine","LocalNet","AllowList","SkipAuthenticated",
                       "VirusAction","MilterSocket inet:"):
            self.assertNotIn(option,cfg)
        self.assertNotEqual(policy["unix_socket"],"/run/clamav/clamav-milter.ctl")
        self.assertTrue(policy["bridge_target_switch_required"])
        self.assertFalse(policy["existing_bridge_negotiation_proves_scanning"])
        self.assertFalse(policy["host_mutation"])
        self.assertFalse(policy["public_cutover"])

    def test_native_smtp_cap_has_headroom_below_clamd_milter_limit(self):
        policy=m.strict_native_scanner()
        self.assertEqual(policy["smtp_raw_message_max_bytes"],20*1024*1024)
        self.assertEqual(policy["milter_max_bytes"],25*1024*1024)
        self.assertEqual(policy["proposed_mta_stage_data_patch"],
                         {"maxMessageSize":{"else":"20971520"}})
        self.assertEqual(policy["required_clamd_observations"]["StreamMaxLength_min_bytes"],
                         policy["milter_max_bytes"])
        self.assertTrue(policy["required_clamd_observations"]["AlertExceedsMax"])
        for update in (
            {"smtp_raw_message_max_bytes":0},
            {"smtp_raw_message_max_bytes":25*1024*1024},
            {"milter_max_bytes":10*1024*1024},
            {"proposed_mta_stage_data_patch":{"maxMessageSize":{"else":"0"}}},
            {"config_text":policy["config_text"].replace("OnInfected Reject","OnInfected Quarantine")},
            {"config_text":policy["config_text"]+"SkipAuthenticated .*\n"},
            {"config_text":policy["config_text"].replace("TemporaryDirectory /run/kmj-mail-native-milter","TemporaryDirectory /tmp")},
            {"host_mutation":True},
        ):
            with self.subTest(update=update),self.assertRaises(m.Refused):
                m.validate_strict_native_scanner(dict(policy,**update))

    def test_dedicated_nonroot_unit_and_private_config_credential(self):
        policy=m.strict_native_scanner()
        text=policy["service_text"]
        for line in ("User=clamav","Group=clamav","PrivateNetwork=yes",
                     "RestrictAddressFamilies=AF_UNIX","IPAddressDeny=any",
                     "NoNewPrivileges=yes","ProtectSystem=strict",
                     "RuntimeDirectory=kmj-mail-native-milter","RuntimeDirectoryMode=0700",
                     "LoadCredential=native-milter.conf:"+m.NATIVE_MILTER_CONFIG,
                     "ExecStart=/usr/sbin/clamav-milter --config-file=%d/native-milter.conf"):
            self.assertIn(line,text.splitlines())
        self.assertNotIn("/etc/clamav/clamav-milter.conf",text)
        self.assertEqual(m.plan()["proposed_native_scanner_policy"],policy)
        for req in ("dedicated_native_milter_reject_not_header_only_quarantine",
                    "native_smtp_size_bounded_below_scanner_and_stream_limits",
                    "scanner_limit_and_exclusion_policy_verified",
                    "reviewed_bridge_retarget_and_exact_rollback"):
            self.assertIn(req,m.proof_requirements())


    def test_strict_clamd_does_not_reuse_incumbent_policy_or_socket(self):
        policy=m.strict_native_scanner()
        daemon=policy["dedicated_clamd"]
        self.assertEqual(daemon,m.strict_native_clamd())
        self.assertEqual(policy["native_clamd_socket"],m.NATIVE_CLAMD_SOCKET)
        self.assertNotEqual(m.NATIVE_CLAMD_SOCKET,m.LEGACY_CLAMD_SOCKET)
        cfg=daemon["config_text"].splitlines()
        for line in ("LocalSocket "+m.NATIVE_CLAMD_SOCKET,"LocalSocketMode 600",
                     "FixStaleSocket no","DatabaseDirectory "+m.SIGNATURE_DB,
                     "AlertExceedsMax yes","AlertEncryptedArchive yes",
                     "AlertEncryptedDoc yes","ScanMail yes","ScanArchive yes",
                     "StreamMaxLength 25M","MaxFileSize 25M","MaxScanSize 100M",
                     "MaxRecursion 16","MaxFiles 10000","MaxThreads 4","MaxQueue 16"):
            self.assertIn(line,cfg)
        self.assertFalse(any(line.startswith(("TCPSocket ","TCPAddr ","ExcludePath "))
                             for line in cfg))
        self.assertIn("ClamdSocket unix:"+m.NATIVE_CLAMD_SOCKET,policy["config_text"])
        self.assertNotIn(m.LEGACY_CLAMD_SOCKET,policy["config_text"])
        self.assertTrue(daemon["signature_database_read_only"])
        self.assertTrue(daemon["no_legacy_scanner_fallback"])
        self.assertTrue(daemon["resource_qualification_required"])
        self.assertFalse(daemon["public_cutover"])
        self.assertFalse(daemon["host_mutation"])
        self.assertTrue(daemon["legacy_clamd_unchanged"])

    def test_strict_clamd_and_milter_nonroot_dependency_and_no_fallback(self):
        policy=m.strict_native_scanner()
        daemon=policy["dedicated_clamd"]
        for text in (policy["service_text"],daemon["service_text"]):
            for line in ("User=clamav","Group=clamav","PrivateNetwork=yes",
                         "RestrictAddressFamilies=AF_UNIX","IPAddressDeny=any",
                         "ProtectSystem=strict","InaccessiblePaths=/run/clamav"):
                self.assertIn(line,text.splitlines())
        for line in ("ReadOnlyPaths="+m.SIGNATURE_DB,
                     "RuntimeDirectory=kmj-mail-native-clamd","RuntimeDirectoryMode=0700",
                     "LoadCredential=native-clamd.conf:"+m.NATIVE_CLAMD_CONFIG,
                     "ExecStart=/usr/sbin/clamd --config-file=%d/native-clamd.conf"):
            self.assertIn(line,daemon["service_text"].splitlines())
        self.assertIn("Requires="+m.NATIVE_CLAMD_UNIT,policy["service_text"].splitlines())
        self.assertIn("After="+m.NATIVE_CLAMD_UNIT,policy["service_text"].splitlines())
        self.assertNotIn("Requires=clamav-daemon.service",policy["service_text"])
        for update in (
            {"no_legacy_scanner_fallback":False},
            {"signature_database_read_only":False},
            {"config_text":daemon["config_text"].replace("AlertExceedsMax yes","AlertExceedsMax no")},
            {"config_text":daemon["config_text"].replace("AlertEncryptedArchive yes","AlertEncryptedArchive no")},
            {"config_text":daemon["config_text"].replace("AlertEncryptedDoc yes","AlertEncryptedDoc no")},
            {"config_text":daemon["config_text"]+"TCPSocket 3310\n"},
            {"config_text":daemon["config_text"].replace(m.NATIVE_CLAMD_SOCKET,m.LEGACY_CLAMD_SOCKET)},
            {"resource_qualification_required":False},
        ):
            with self.subTest(update=update),self.assertRaises(m.Refused):
                m.validate_strict_native_scanner(dict(policy,dedicated_clamd=dict(daemon,**update)))

if __name__=="__main__":unittest.main()
