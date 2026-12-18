"""Offline regressions for signed driver and staging writer lease; no host changes."""
import importlib.util,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock,patch
def load(name):
    p=Path(__file__).with_name(name+".py");s=importlib.util.spec_from_file_location(name,p)
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
d=load("elite-private-staging-rotation-driver")
l=d.lease;f=d.fence
class Tests(unittest.TestCase):
    def test_fences_scope_and_inverse(self):
        api=f.plan();db=f.db_plan(1234,5432)
        self.assertIn(b"tcp dport 28444",api)
        self.assertNotIn(b"55433",api+db)
        self.assertIn(b"tcp dport 5432 meta skuid 1234 drop",db)
        self.assertTrue(f.verify(f.expected(),f.digest())["exact_table_readback_verified"])
        self.assertTrue(f.db_verify(f.db_expected(1234,5432),1234,5432,l.sha(db)))
        with self.assertRaises(f.Refused):f.db_plan(1234,55433)
        with self.assertRaises(f.Refused):f.verify(f.expected()+b"extra",f.digest())
        self.assertEqual(f.inverse(),b"delete table inet kmj_mail_staging_writer\n")
    def test_correlate_ignores_unrelated_shared_pg(self):
        boot=Mock();db="127.0.0.1:5432";peer="127.0.0.1:44444";rec="127.0.0.1:28444";client="127.0.0.1:44445"
        rows=[(peer,db,{12}),(db,peer,{34}),(rec,client,{12}),(client,rec,{56}),
              ("127.0.0.1:44446",db,{77}),(db,"127.0.0.1:44446",{78})]
        boot.socket_rows.return_value=rows
        with patch.object(l,"run",return_value=b"fixture"):
            l.correlate(boot,5432,12,56,{34:44444})
            boot.socket_rows.return_value=rows+[("127.0.0.1:44447",db,{12})]
            with self.assertRaisesRegex(l.Refused,"FOREIGN_DB"):l.correlate(boot,5432,12,56,{34:44444})
            boot.socket_rows.return_value=rows[:-2]+[(client,rec,{99})]
            with self.assertRaises(l.Refused):l.correlate(boot,5432,12,56,{34:44444})
    def test_actual_rehearsal_prefix_and_exact_staging_block(self):
        stage=l.hba_block("kmj_mail_engine_staging","kmj_mail_engine_staging_svc")
        rehearsal=l.hba_block("kmj_rehearsal_44cc72666d15","kmj_rehearsal_44cc72666d15")
        other=l.hba_block("kmj_rehearsal_a892b0d5d851","kmj_rehearsal_a892b0d5d851")
        self.assertEqual(l.verify_hba_prefix(stage),1)
        self.assertEqual(l.verify_hba_prefix(rehearsal+stage+other),6)
        self.assertEqual(l.verify_hba_prefix(rehearsal+other+stage),11)
        self.assertEqual(l.verify_hba_prefix(rehearsal+stage+[
            ["local",["all"],["all"],None,None,"peer"]]),6)
    def test_hba_unsafe_precedence_never_accepted(self):
        import copy
        stage=l.hba_block("kmj_mail_engine_staging","kmj_mail_engine_staging_svc")
        r=l.hba_block("kmj_rehearsal_44cc72666d15","kmj_rehearsal_44cc72666d15")
        for field,value in ((2,["all"]),(2,["+admins"]),(2,["/.*"]),(2,["kmj_mail_engine_staging_svc"]),(1,["all"]),(5,"trust")):
            bad=copy.deepcopy(r);bad[0][field]=value
            with self.subTest(field=field,value=value),self.assertRaises(l.Refused):
                l.verify_hba_prefix(bad+stage)
        for bad in (r[:4]+stage,r+r+stage,list(reversed(r))+stage,
                    r+stage[:4],r+stage[:1]+stage[2:]+stage[1:2],r*410+stage):
            with self.assertRaises(l.Refused):l.verify_hba_prefix(bad)
    def test_qualification_reuses_strict_prefix_validator(self):
        q=d.load("elite-private-qualification")
        boot=Mock()
        stage=l.hba_block("kmj_mail_engine_staging","kmj_mail_engine_staging_svc")
        rehearsal=l.hba_block("kmj_rehearsal_44cc72666d15","kmj_rehearsal_44cc72666d15")
        # A valid prefix proceeds to the unchanged role-policy query.
        boot.sql.side_effect=[json.dumps(rehearsal+stage),"0","f"]
        with self.assertRaisesRegex(q.Refused,"PRIVATE_PG_ROLE_DRIFT"):q.pg_isolation(boot,{})
        self.assertEqual(boot.sql.call_count,3)
        boot.reset_mock()
        boot.sql.side_effect=[json.dumps([["local",["all"],["all"],None,None,"trust"]]+stage)]
        with self.assertRaisesRegex(ValueError,"STAGING_LEASE_HBA_UNSAFE_PRECEDENCE"):
            q.pg_isolation(boot,{})
        self.assertEqual(boot.sql.call_count,1)
    def test_reviewed_head_has_one_canonical_writer_check(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/kmj-staging-writer-fence.yml").read_text()
        self.assertEqual(workflow.count("branches: [main]"),1)
        self.assertIn("  pull_request:",workflow)
        self.assertEqual(workflow.count("  staging-writer-kernel:"),1)
        self.assertNotIn("branches: [feat/",workflow)
        self.assertNotIn("branches: [fix/",workflow)
    def test_prewrite_unit_preconditions(self):
        boot=Mock();qualification=Mock();act=Mock()
        inactive={"ActiveState":"inactive","MainPID":"0"}
        boot.show.return_value=inactive
        qualification.identity.return_value=inactive
        act.show.return_value={"ActiveState":"failed","MainPID":"0"}
        with patch.object(d.os.path,"lexists",return_value=False):
            self.assertTrue(d.verify_quiescent_units(boot,qualification,act))
            boot.ports_free.assert_called_once_with(boot.PORTS)
            qualification.identity.return_value={"ActiveState":"failed","MainPID":"0"}
            with self.assertRaisesRegex(d.Refused,"ROTATION_QUAL_UNIT_NOT_INACTIVE"):
                d.verify_quiescent_units(boot,qualification,act)
            qualification.identity.return_value=inactive
            boot.show.return_value={"ActiveState":"active","MainPID":"123"}
            with self.assertRaisesRegex(d.Refused,"ROTATION_RECOVERY_NOT_INACTIVE"):
                d.verify_quiescent_units(boot,qualification,act)
        boot.show.return_value=inactive
        with patch.object(d.os.path,"lexists",return_value=True):
            with self.assertRaisesRegex(d.Refused,"ROTATION_EXISTING_RECOVERY_CREDENTIAL"):
                d.verify_quiescent_units(boot,qualification,act)
    def test_wrong_db_port_fails_before_query(self):
        with patch.object(l,"run") as run:
            with self.assertRaises(l.Refused):l.db_sessions(55433)
            run.assert_not_called()
    def test_publication_preserves_old_and_new(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);a=p/"attempt";a.mkdir();target=p/"receipt";target.write_bytes(b"old")
            j=Mock(return_value=True)
            def newfile(path,raw,mode): 
                with path.open("xb") as out:out.write(raw)
            with patch.object(d.ev,"read",side_effect=lambda path,*_:path.read_bytes()),patch.object(d.obs,"write_new",side_effect=newfile),patch.object(d.os,"fchown"):
                d.publish(a,j,[("receipt",target,b"old",b"new",0,0o600)])
            self.assertEqual(target.read_bytes(),b"new")
            self.assertEqual((a/"receipt.old").read_bytes(),b"old")
            self.assertEqual((a/"receipt.new").read_bytes(),b"new")
            self.assertEqual(j.call_args_list[0].args[0]["phase"],"PUBLICATION_INTENT")
    def test_publication_predecessor_drift_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);a=p/"attempt";a.mkdir();target=p/"receipt";target.write_bytes(b"foreign")
            with patch.object(d.ev,"read",side_effect=lambda path,*_:path.read_bytes()):
                with self.assertRaisesRegex(d.Refused,"PUBLICATION_DRIFT"):d.publish(a,Mock(),[("receipt",target,b"old",b"new",0,0o600)])
            self.assertEqual(target.read_bytes(),b"foreign")
    def test_non_elite_refuses_before_capture(self):
        with patch.object(d.os,"getuid",return_value=0),patch.object(d.os,"geteuid",return_value=0),patch.object(d.socket,"gethostname",return_value="other"),patch.object(d,"capture") as c:
            with self.assertRaisesRegex(d.Refused,"ROTATION_ROOT"):d.main()
            c.assert_not_called()
    def test_db_verify_pinned_deleted_cgroup_inode_only_after_stop(self):
        db=f.db_plan(1234,5432);digest=l.sha(db)
        deleted=f.db_expected(1234,5432,cgroup_ino=43135705)
        self.assertIn(b"socket cgroupv2 level 2 43135705 accept",deleted)
        self.assertTrue(f.db_verify(deleted,1234,5432,digest,cgroup_ino=43135705))
        with self.assertRaises(f.Refused):
            f.db_verify(deleted,1234,5432,digest)
        with self.assertRaises(f.Refused):
            f.db_verify(deleted,1234,5432,digest,cgroup_ino=43135706)
if __name__=="__main__":unittest.main()
