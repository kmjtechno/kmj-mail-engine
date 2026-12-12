import importlib.util
import pathlib
import tempfile
import unittest

P=pathlib.Path(__file__).with_name("elite-mail-public-credential-stage.py")
s=importlib.util.spec_from_file_location("credential_stage",P)
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)

class CredentialStageTests(unittest.TestCase):
    def expected(self):
        return m.request(b"reviewed",{"candidate_pid":7},b"public key",
                         {"generation":3,"leaf_sha256":"a"*64},1000)
    def test_grant_exact_scope_and_window(self):
        e=self.expected()
        self.assertEqual(m.validate_grant(m.canonical(e),e,1001),e)
        for changes in ({"public_cutover":True},{"scope":"LIVE"},{"expires_at":1901},
                        {"certificate":{"generation":4}},{"issued_at":1002}):
            with self.assertRaises(m.Refused):
                m.validate_grant(m.canonical(dict(e,**changes)),e,1001)
        with self.assertRaises(m.Refused):
            m.validate_grant(m.canonical(e),e,1900)
    def test_duplicate_grant_refused(self):
        with self.assertRaises(m.Refused):m.strict(b'{"scope":1,"scope":2}')
    def test_only_same_fixed_certbot_generation(self):
        a=m.ARCHIVE
        self.assertEqual(m.generation(a/"fullchain7.pem",a/"privkey7.pem"),7)
        for c,k in ((a/"fullchain7.pem",a/"privkey8.pem"),
                    (a/"fullchain0.pem",a/"privkey0.pem"),
                    (pathlib.Path("/tmp/fullchain7.pem"),a/"privkey7.pem")):
            with self.assertRaises(m.Refused):m.generation(c,k)
    def test_never_admit_existing_artifact_including_dangling_link(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/"target"
            m.absent(p);p.symlink_to("missing")
            with self.assertRaises(m.Refused):m.absent(p)
            p.unlink();p.write_bytes(b"old")
            with self.assertRaises(m.Refused):m.absent(p)
            self.assertEqual(p.read_bytes(),b"old")
if __name__=="__main__":unittest.main()
