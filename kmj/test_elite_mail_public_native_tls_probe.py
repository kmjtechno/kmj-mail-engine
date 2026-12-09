"""Pure tests of signed-stage native SNI/no-SNI TLS probe primitives."""
import hashlib
import importlib.util
import io
from pathlib import Path
import struct
import unittest

path=Path(__file__).with_name("elite-mail-public-native-tls-probe.py")
spec=importlib.util.spec_from_file_location("kmj_native_tls_probe",path)
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)

class FakeTLS:
    def __init__(self,cert=None,der=b"public-le-afternoon",ver="TLSv1.3"):
        self.cert=cert or {"subjectAltName":(("DNS",p.HOST),)}
        self.der=der;self.ver=ver
    def getpeercert(self,binary_form=False):
        return self.der if binary_form else self.cert
    def version(self):return self.ver

class NativeTlsProbe(unittest.TestCase):
    def test_proxy_v2_header_exact_and_no_host_mutation(self):
        raw=p.header()
        self.assertEqual(len(raw),28)
        self.assertTrue(raw.startswith(p.SIGNATURE))
        magic,ver,family,length,source,dest,sport,dport=struct.unpack(
            "!12sBBH4s4sHH",raw)
        self.assertEqual((ver,family,length),(0x21,0x11,12))
        self.assertEqual(dest,b"\x7f\x00\x00\x01")
        self.assertEqual(dport,3528)
        self.assertNotEqual(source,dest)
        self.assertEqual(sport,44137)
    def test_smtp_reply_multiline_and_starttls(self):
        self.assertEqual(p.reply(io.BytesIO(b"250-Hello\r\n250 STARTTLS\r\n")),
                         (250,[b"Hello",b"STARTTLS"]))
        for raw in (b"220 ready\n",b"220-x\r\n250 ok\r\n",b"220-"+b"x"*1024+b"\r\n"):
            with self.subTest(raw=raw[:20]),self.assertRaises(p.Refused):
                p.reply(io.BytesIO(raw))
    def test_no_sni_peer_uses_ca_trusted_der_fingerprint(self):
        f=FakeTLS()
        out=p.peer(f,hashlib.sha256(f.der).hexdigest())
        self.assertTrue(out["matches_expected_leaf"])
        self.assertTrue(out["public_trust_and_hostname_verified"])
        self.assertEqual(out["protocol"],"TLSv1.3")
    def test_private_ca_leaf_and_wrong_hostname_fail_closed(self):
        f=FakeTLS()
        with self.assertRaisesRegex(p.Refused,"TLS_PROBE_PUBLIC_LEAF_MISMATCH"):
            p.peer(f,"f"*64)
        wrong=FakeTLS(cert={"subjectAltName":(("DNS","unrelated.invalid"),)})
        with self.assertRaisesRegex(p.Refused,"TLS_PROBE_PEER_HOSTNAME"):
            p.peer(wrong,hashlib.sha256(wrong.der).hexdigest())
    def test_private_weak_tls_rejected(self):
        f=FakeTLS(ver="TLSv1.0")
        with self.assertRaisesRegex(p.Refused,"TLS_PROBE_UNSUPPORTED_TLS"):
            p.peer(f,hashlib.sha256(f.der).hexdigest())
    def test_wildcard_matches_single_label_only(self):
        self.assertTrue(p.hostname_ok({"subjectAltName":(("DNS","*.kmjtechno.com"),)}))
        with self.assertRaises(p.Refused):
            p.hostname_ok({"subjectAltName":(("DNS","*.com"),)})
    def test_fixed_host_and_no_smtp_message_sent(self):
        src=path.read_text()
        self.assertEqual(p.BACKEND,("127.0.0.1",3528))
        self.assertEqual(p.HOST,"mail.kmjtechno.com")
        for bad in ("MAIL FROM","RCPT TO","DATA\\r\\n","AUTH PLAIN","systemctl stop",
                    "subprocess.run(","os.replace(","os.unlink("):
            self.assertNotIn(bad,src)
if __name__=="__main__":unittest.main()
