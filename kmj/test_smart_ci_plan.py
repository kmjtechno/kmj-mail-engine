import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
import subprocess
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
if __name__=="__main__":
    unittest.main()
