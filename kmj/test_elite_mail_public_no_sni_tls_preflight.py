"""No network/root mutations: deterministic TLS preflight regressions."""
import hashlib
import importlib.util
import io
from pathlib import Path
import ssl
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("kmj_no_sni_preflight",
    Path(__file__).with_name("elite-mail-public-no-sni-tls-preflight.py"))
p=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

class FakeTLS:
    def __init__(self,cert=None,der=b"trusted-leaf",protocol="TLSv1.3"):
        self.cert=cert if cert is not None else {"subjectAltName":(("DNS",p.HOST),)}
        self.der=der
        self.protocol=protocol
    def __enter__(self):return self
    def __exit__(self,*_):return False
    def getpeercert(self,binary_form=False):return self.der if binary_form else self.cert
    def version(self):return self.protocol

class FakeConnection:
    def __init__(self,wire=b""):
        self.wire=wire
        self.sent=[]
    def __enter__(self):return self
    def __exit__(self,*_):return False
    def settimeout(self,x):assert x==12
    def makefile(self,mode,buffering=0):
        assert mode=="rb" and buffering==0
        return io.BytesIO(self.wire)
    def sendall(self,value):self.sent.append(value)

class FakeContext:
    def __init__(self):
        self.server_names=[]
    def wrap_socket(self,sock,server_hostname):
        self.server_names.append(server_hostname)
        return FakeTLS()

class Contract(unittest.TestCase):
    def test_smtp_response_multiline_framing(self):
        self.assertEqual(p.smtp_reply(io.BytesIO(b"250-first\r\n250 STARTTLS\r\n")),
                         (250,[b"first",b"STARTTLS"]))
        for raw in (b"220 ready\n",b"220-ready\r\n550 fail\r\n",
                    b"220-"+b"a"*1024+b"\r\n",
                    b"220-not-terminated\r\n"):
            with self.subTest(raw=raw[:20]):
                with self.assertRaises(p.Refused):
                    p.smtp_reply(io.BytesIO(raw))
    def test_no_sni_on_both_paths(self):
        ctx=FakeContext()
        incumbent=FakeConnection(b"220 ready\r\n250-hi\r\n250 STARTTLS\r\n220 go\r\n")
        native=FakeConnection()
        with patch.object(p.socket,"create_connection",side_effect=[incumbent,native]) as conn:
            a=p.incumbent_starttls(ctx)
            b=p.private_https(ctx)
        self.assertEqual(conn.call_args_list[0].args[0],p.INCUMBENT)
        self.assertEqual(conn.call_args_list[1].args[0],p.PRIVATE)
        self.assertEqual(ctx.server_names,[None,None])
        self.assertEqual(incumbent.sent,[p.EHLO,b"STARTTLS\r\n"])
        self.assertTrue(p.report(a,b)["current_leaf_handoff_compatible"])
    def test_wrong_certificate_hostname_is_rejected(self):
        bad=FakeTLS(cert={"subjectAltName":(("DNS","other.invalid"),)})
        with self.assertRaisesRegex(p.Refused,"TLS_PREFLIGHT_HOSTNAME"):
            p.checked_peer(bad)
    def test_san_wildcard_is_one_label_only(self):
        wild={"subjectAltName":(("DNS","*.kmjtechno.com"),)}
        self.assertTrue(p.certificate_hostname_matches(wild))
        for bad in ({"subjectAltName":(("DNS","*.com"),)},
                    {"subject":((("commonName",p.HOST),),)},
                    {"subjectAltName":(("DNS","other.kmjtechno.com"),)},
                    {"subjectAltName":(("DNS","*mail.kmjtechno.com"),)}):
            with self.subTest(cert=bad):
                with self.assertRaises(p.Refused):
                    p.certificate_hostname_matches(bad)
    def test_unsupported_tls_protocol_is_rejected(self):
        with self.assertRaisesRegex(p.Refused,"TLS_PREFLIGHT_VERSION"):
            p.checked_peer(FakeTLS(protocol="TLSv1.1"))
    def test_certificate_fingerprint_not_dependent_on_serialized_pem(self):
        a=p.checked_peer(FakeTLS(der=b"leaf-A"))
        self.assertEqual(a["leaf_sha256"],hashlib.sha256(b"leaf-A").hexdigest())
        self.assertFalse(p.report(a,p.checked_peer(FakeTLS(der=b"leaf-B")))
                         ["current_leaf_handoff_compatible"])
    def test_only_complete_matching_leaf_passes_preflight(self):
        a=p.checked_peer(FakeTLS())
        report=p.report(a,a)
        self.assertTrue(report["current_leaf_handoff_compatible"])
        self.assertFalse(report["certificate_renewal_handoff_verified"])
        self.assertFalse(report["production_ready"])
        self.assertFalse(report["host_mutation"])
        self.assertFalse(report["public_cutover"])
        for bad in ({},None,dict(a,trust_hostname_verified=False),
                    dict(a,sni_sent=True),dict(a,leaf_sha256="0"*64)):
            with self.subTest(bad=bad):
                self.assertFalse(p.report(a,bad)["current_leaf_handoff_compatible"])
    def test_trust_policy_must_remain_cert_required(self):
        c=p.context()
        self.assertEqual(c.verify_mode,ssl.CERT_REQUIRED)
        self.assertFalse(c.check_hostname)
        self.assertEqual(c.minimum_version,ssl.TLSVersion.TLSv1_2)
    def test_failed_peer_never_proves_tls(self):
        def fail(_):
            raise ssl.SSLError("certificate verify failed")
        self.assertEqual(p.safe_peer(fail,None),
                         {"trust_hostname_verified":False,"sni_sent":False})
    def test_unexpected_tls_typeerror_is_bounded_and_fail_closed(self):
        def unsupported_runtime(_):
            raise TypeError("sensitive exception data must never be printed")
        result=p.safe_peer(unsupported_runtime,None)
        self.assertEqual(result,{"trust_hostname_verified":False,"sni_sent":False,
            "failure":"TLS_PREFLIGHT_TYPE_ERROR","source_line":0})
        self.assertFalse(p.report(p.checked_peer(FakeTLS()),result)
                         ["current_leaf_handoff_compatible"])
        self.assertNotIn("sensitive",str(result))

    def test_public_ca_and_private_ca_are_distinct_and_never_authorize_cutover(self):
        from contextlib import redirect_stdout
        import json
        public_ctx=FakeContext()
        private_ctx=FakeContext()
        public={"trust_hostname_verified":True,"leaf_sha256":"a"*64,"sni_sent":False}
        native={"trust_hostname_verified":True,"leaf_sha256":"b"*64,"sni_sent":False}
        out=io.StringIO()
        with patch.object(p,"context",return_value=public_ctx), \
             patch.object(p,"private_context",return_value=private_ctx), \
             patch.object(p,"safe_peer",side_effect=[public,native]), \
             redirect_stdout(out):
            p.main(["--preflight"])
        result=json.loads(out.getvalue())
        self.assertTrue(result["private_backend_ca_verified"])
        self.assertFalse(result["current_leaf_handoff_compatible"])
        self.assertFalse(result["public_native_default_certificate_verified"])
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["public_cutover"])

    def test_private_ca_failure_is_fail_closed_even_when_public_tls_valid(self):
        from contextlib import redirect_stdout
        import json
        public={"trust_hostname_verified":True,"leaf_sha256":"a"*64,"sni_sent":False}
        out=io.StringIO()
        with patch.object(p,"context",return_value=FakeContext()), \
             patch.object(p,"private_context",side_effect=OSError("no private CA")), \
             patch.object(p,"safe_peer",return_value=public), \
             redirect_stdout(out):
            p.main(["--preflight"])
        result=json.loads(out.getvalue())
        self.assertFalse(result["private_backend_ca_verified"])
        self.assertFalse(result["current_leaf_handoff_compatible"])
        self.assertFalse(result["public_cutover"])
        self.assertEqual(result["private_native_https"]["failure"],
                         "TLS_PREFLIGHT_PRIVATE_CA_UNTRUSTED")

    def test_context_typeerror_is_categorized(self):
        with patch.object(p,"context",side_effect=TypeError("sensitive")):
            with self.assertRaisesRegex(p.Refused,"TLS_PREFLIGHT_CONTEXT_TYPE_ERROR"):
                p.main(["--preflight"])

    def test_starttls_missing_denied_before_tls(self):
        sock=FakeConnection(b"220 ready\r\n250 SMTP AUTH\r\n")
        ctx=FakeContext()
        with patch.object(p.socket,"create_connection",return_value=sock):
            with self.assertRaisesRegex(p.Refused,"TLS_PREFLIGHT_STARTTLS_CAPABILITY"):
                p.incumbent_starttls(ctx)
        self.assertEqual(ctx.server_names,[])
        self.assertEqual(sock.sent,[p.EHLO])
if __name__=="__main__":unittest.main()
