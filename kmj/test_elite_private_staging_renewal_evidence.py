"""Disposable real PKI tests; no production host or private credentials."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location("evidence",HERE/"elite-private-staging-renewal-evidence.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        root=Path(cls.tmp.name)
        cls.bundles=[]
        for index in range(2):
            d=root/str(index);d.mkdir()
            def openssl(*args):
                subprocess.run(["/usr/bin/openssl",*args],cwd=d,check=True,capture_output=True)
            openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","7","-subj","/CN=fixture",
                    "-keyout","ca.key","-out","ca.pem","-addext","basicConstraints=critical,CA:TRUE",
                    "-addext","keyUsage=critical,keyCertSign,cRLSign")
            openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+m.HOST,
                    "-keyout","server.key","-out","server.csr")
            (d/"ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:"+m.HOST+"\n")
            openssl("x509","-req","-in","server.csr","-CA","ca.pem","-CAkey","ca.key",
                    "-CAcreateserial","-days","3","-extfile","ext","-out","server.pem")
            cls.bundles.append(tuple((d/n).read_bytes() for n in ("ca.pem","server.pem","server.key")))
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def test_actual_chain_and_keypair(self):
        ca,leaf,key=self.bundles[0]
        result=m.pair(ca,leaf,key,historical=False)
        self.assertEqual(result["ca_sha256"],m.renew.sha(ca))
        self.assertEqual(result["leaf_sha256"],m.renew.sha(leaf))
        self.assertEqual(result["key_sha256"],m.renew.sha(key))
        self.assertEqual(len(result["leaf_der_sha256"]),64)
    def test_wrong_ca_and_key_refused(self):
        ca,leaf,key=self.bundles[0]
        with self.assertRaises(m.Refused):m.pair(self.bundles[1][0],leaf,key,historical=False)
        with self.assertRaises(m.Refused):m.pair(ca,leaf,self.bundles[1][2],historical=False)
    def test_reject_other_paths_before_file_access(self):
        for bundle,backup in [
            (Path("/tmp/kmj-staging-tls-renewal-12345678"),Path("/root/kmj-staging-backup-12345678/staging.pgdump")),
            (Path("/root/kmj-staging-tls-renewal-12345678"),Path("/root/kmj-staging-backup-12345678/other.pgdump")),
            (Path("/root/production"),Path("/root/kmj-staging-backup-12345678/staging.pgdump"))]:
            with self.assertRaises(m.Refused):m.bundle_paths(bundle,backup)
    def test_non_elite_fails_before_read(self):
        with patch.object(m.socket,"gethostname",return_value="other"),patch.object(m,"bundle_paths") as p:
            with self.assertRaises(m.Refused):m.collect(Path("/root/a"),Path("/root/b"),"a"*64,"b"*64,"c"*64)
            p.assert_not_called()
if __name__=="__main__":unittest.main()
