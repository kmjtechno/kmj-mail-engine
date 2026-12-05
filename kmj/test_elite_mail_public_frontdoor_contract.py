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
    def test_no_service_root_operations_in_preview_module(self):
        import inspect
        source=inspect.getsource(m)
        for term in ("systemctl stop","pg_dropcluster","iptables -F",
                     "postconf -e","subprocess.run(", "os.system(", "socket.socket(",
                     "os.chmod(", "os.unlink(", "os.replace("):
            self.assertNotIn(term,source)
if __name__=="__main__":unittest.main()
