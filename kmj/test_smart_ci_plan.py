import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
import subprocess
import tempfile
spec = importlib.util.spec_from_file_location("planner", Path(__file__).with_name("smart_ci_plan.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
def record(path=b"kmj/owner-private-milter-release-handoff.py", mode=b":100644 100644", status=b"M"):
    return mode+b" "+b"a"*40+b" "+b"b"*40+b" "+status+b"\0"+path+b"\0"
class Planner(unittest.TestCase):
    def test_python_pr(self):
        self.assertEqual(m.choose("pull_request",record()+record(b"kmj/test_owner.py")),"fast-pr")
    def test_all_non_pr_builds_full(self):
        for event in ("push","workflow_dispatch","merge_group","pull_request_target"):
            self.assertEqual(m.choose(event,record()),"full")
    def test_unknown_core_workflow_and_mixed_full(self):
        for path in (b"crates/main/src/main.rs",b"Cargo.lock",b"kmj/build-community.sh",b".github/workflows/kmj-community-build.yml",b"kmj/sub/a.py",b"kmj/a.py\n"):
            self.assertEqual(m.choose("pull_request",record()+record(path)),"full")
    def test_mode_status_truncation_full(self):
        for data in (b"",record()[:-1],record(mode=b":100644 120000"),record(status=b"A"),record(status=b"D"),record(status=b"R100"),record()+b"invalid\0"):
            self.assertEqual(m.choose("pull_request",data),"full")
    def test_identity_or_fetch_failure_full(self):
        with patch.object(m,"git",return_value=b"c"*40+b"\n"):
            self.assertEqual(m.plan("pull_request","a"*40,"b"*40),"full")
        with patch.object(m,"git",side_effect=subprocess.CalledProcessError(1,["git"])):
            self.assertEqual(m.plan("pull_request","a"*40,"b"*40),"full")
        self.assertEqual(m.plan("pull_request","", "b"*40),"full")
    def test_exact_git_plan(self):
        with patch.object(m,"git",side_effect=[b"b"*40+b"\n",b"",record()]) as g:
            self.assertEqual(m.plan("pull_request","a"*40,"b"*40),"fast-pr")
            self.assertEqual(g.call_args_list[1].args,("fetch","--no-tags","--depth=1","origin","a"*40))
    def test_real_git_exact_diff_and_unknown_change(self):
        # Use disposable repositories and actual Git objects, not only mocks
        # of the raw format. No network, owner checkout or service access.
        with tempfile.TemporaryDirectory(prefix="kmj-smart-ci-") as d:
            root=Path(d)
            source=root/"source"
            work=root/"work"
            source.mkdir()
            def run(cwd,*args):
                return subprocess.run(["git",*args],cwd=cwd,check=True,
                    capture_output=True,timeout=30).stdout
            def commit(cwd,message):
                run(cwd,"add","--all")
                run(cwd,"-c","user.name=KMJ Test","-c","user.email=ci@example.invalid",
                    "-c","commit.gpgsign=false","commit","-m",message)
                return run(cwd,"rev-parse","HEAD").decode().strip()
            run(source,"init","-b","main")
            (source/"kmj").mkdir()
            script=source/"kmj"/"test_example.py"
            script.write_text("VALUE = 1\n",encoding="utf-8")
            lock=source/"Cargo.lock"
            lock.write_text("# original\n",encoding="utf-8")
            base=commit(source,"base")
            script.write_text("VALUE = 2\n",encoding="utf-8")
            head=commit(source,"python only")
            run(root,"clone","--depth=1",source.as_uri(),str(work))
            with patch.object(m,"git",side_effect=lambda *a:run(work,*a)):
                self.assertEqual(m.plan("pull_request",base,head),"fast-pr")
                self.assertEqual(m.plan("push",base,head),"full")
                self.assertEqual(m.plan("pull_request",base,base),"full")
            lock.write_text("# changed\n",encoding="utf-8")
            mixed=commit(source,"mixed lockfile")
            run(work,"fetch","--depth=1","origin",mixed)
            run(work,"checkout","--detach",mixed)
            with patch.object(m,"git",side_effect=lambda *a:run(work,*a)):
                self.assertEqual(m.plan("pull_request",base,mixed),"full")
if __name__=="__main__":
    unittest.main()
