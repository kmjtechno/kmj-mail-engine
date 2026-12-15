"""Recovery observation request and strict API scope tests; no host mutations."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch,Mock
HERE=Path(__file__).parent
def load(name):
    p=HERE/(name+".py");s=importlib.util.spec_from_file_location(name,p)
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
m=load("elite-private-staging-recovery-observation")
rotation=load("elite-private-staging-tls-rotation")
class Tests(unittest.TestCase):
    def args(self):
        return dict(attempt="kmj-stage-observe-"+"a"*32,pr=112,head="b"*40,
             review_sha="c"*64,source_pins={n:"d"*64 for n in m.FILES},
             evidence_sha="e"*64,issued=100,expires=999)
    def test_request_bounded_read_only(self):
        a=m.request(**self.args())
        self.assertEqual(a["registry_methods"],["SystemSettings/get","Certificate/get"])
        self.assertFalse(a["registry_write_authorized"])
        self.assertEqual(a["recovery_port"],28444)
        for changes in ({"expires":1001},{"attempt":"production"},{"source_pins":{}},{"pr":111}):
            with self.assertRaises(m.Refused):m.request(**dict(self.args(),**changes))
    def test_signed_request_rejects_tamper_and_expiry(self):
        args=self.args();doc=m.request(**args);raw=m.canonical(doc)
        verifier=Mock()
        with patch.object(m,"KEY_SHA",m.sha(b"key")):
            m.verify_request(raw,b"sig",b"key",doc,101,verifier)
            verifier.verify_signature_bytes.assert_called_once_with(b"key",raw,b"sig")
            for kw in ({"raw":raw+b" "},{"now":999},{"key":b"wrong"}):
                values=dict(raw=raw,sig=b"sig",key=b"key",expected=doc,now=101,renew=verifier)
                values.update(kw)
                with self.assertRaises(m.Refused):m.verify_request(**values)
    def test_only_exact_get_projections(self):
        wire=Mock();orchestration=Mock();call=m.read_only_call(orchestration,wire)
        call("Certificate","get",{"properties":["id","certificate"]})
        orchestration.call.assert_called_once_with(wire,"Certificate","get",{"properties":["id","certificate"]})
        for obj,op,args in [
            ("Certificate","set",{"update":{}}),("SystemSettings","set",{}),
            ("Certificate","get",{"properties":["id","privateKey"]}),
            ("Account","get",{}),("SystemSettings","get",{"properties":["includeSecrets"]})]:
            with self.assertRaises(m.Refused):call(obj,op,args)
        self.assertEqual(orchestration.call.call_count,1)
    def test_observation_drift_and_guard(self):
        call=Mock(return_value={"list":[{"id":"sys","defaultHostname":rotation.HOST,
                "defaultCertificateId":"cert","includeSecrets":False}]})
        p={"leaf_der_sha256":"a"*64}
        with patch.object(rotation,"observe",side_effect=[p,p]):
            self.assertEqual(m.read_projection(call,lambda:True,rotation,"a"*64),p)
        with patch.object(rotation,"observe",side_effect=[p,{"leaf_der_sha256":"b"*64}]):
            with self.assertRaisesRegex(m.Refused,"DRIFT"):m.read_projection(call,lambda:True,rotation,"a"*64)
        with self.assertRaises(m.Refused):m.read_projection(call,lambda:False,rotation,"a"*64)
    def test_production_db_rejected_without_query(self):
        cfg={"database":"kmj_mail_engine_staging","authUsername":"kmj_mail_engine_staging_svc","host":"127.0.0.1","port":55433}
        with patch.object(m.subprocess,"run") as p:
            with self.assertRaises(m.Refused):m.pg_scope(cfg,idle=True)
            p.assert_not_called()
    def test_db_scope_fixed_read_only(self):
        cfg={"database":"kmj_mail_engine_staging","authUsername":"kmj_mail_engine_staging_svc","host":"127.0.0.1","port":5432}
        with patch.object(m.subprocess,"run",return_value=Mock(returncode=0,stdout=b"t\n")) as p:
            m.pg_scope(cfg,idle=True)
            argv=p.call_args.args[0]
            self.assertIn("5432",argv)
            self.assertIn("default_transaction_read_only=on",p.call_args.kwargs["env"]["PGOPTIONS"])
            self.assertIn("pg_stat_activity",argv[-1])
            p.return_value.stdout=b"f\n"
            with self.assertRaises(m.Refused):m.pg_scope(cfg,idle=False)
if __name__=="__main__":unittest.main()
