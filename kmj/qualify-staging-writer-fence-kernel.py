#!/usr/bin/python3
"""New staging-only packet-path QA, never a live Elite command."""
import hashlib, json, os, socket, sys
from pathlib import Path
import importlib.util
def load(name):
    p=Path(__file__).with_name(name)
    s=importlib.util.spec_from_file_location(name,p)
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
qa=load("ci-public-writer-kernel-smoke.py")
f=load("elite-private-staging-writer-fence.py")
def main():
    qa.need(os.getuid()==os.geteuid()==0 and
         os.environ.get("GITHUB_ACTIONS")=="true" and
         os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
         socket.gethostname().split(".")[0].lower()!="kmj-elite" and
         os.readlink("/proc/self/ns/net")!=os.readlink("/proc/1/ns/net"),
         "STAGING_CI_DISPOSABLE_NAMESPACE_REQUIRED")
    links=qa.run(["/usr/sbin/ip","-o","link","show"]).decode().splitlines()
    qa.need(len(links)==1 and links[0].split(": ",2)[1]=="lo","STAGING_CI_LOOPBACK_ONLY")
    qa.need(not qa.run(["/usr/sbin/nft","list","tables"]).strip(),"STAGING_CI_EMPTY_NAMESPACE")
    root=Path("/sys/fs/cgroup/system.slice")
    scope=root/f.SCOPE;recovery=root/f.RECOVERY
    uid=65532;port=15432
    created=[];children=[]
    try:
        for p in (scope,recovery):
            qa.need(not os.path.lexists(p),"STAGING_CI_CGROUP_COLLISION");p.mkdir();created.append(p)
        qa.run(["/usr/sbin/ip","link","set","lo","up"])
        children.append(qa.server(f.PORT,recovery,uid))
        children.append(qa.server(port,None,0))
        qa.probe(f.PORT,None,0,True)
        qa.probe(port,None,uid,True)
        def nft(*args,data=None):return qa.run(["/usr/sbin/nft",*args],data)
        for batch in (f.plan(),f.db_plan(uid,port)):
            nft("-c","-f","-",data=batch);nft("-f","-",data=batch)
        f.verify(nft("-n","-y","list","table","inet",f.TABLE),f.digest())
        f.db_verify(nft("-n","-y","list","table","inet",f.DB_TABLE),uid,port,
                    hashlib.sha256(f.db_plan(uid,port)).hexdigest())
        qa.probe(f.PORT,scope,0,True)
        for cg,who in ((None,0),(recovery,0),(scope,uid),(None,uid)):
            qa.probe(f.PORT,cg,who,False)
        qa.probe(port,recovery,uid,True)
        qa.probe(port,scope,uid,False)
        qa.probe(port,None,uid,False)
        qa.probe(port,scope,0,True)
        qa.probe(port,None,65533,True)
        nft("-f","-",data=f.db_inverse());nft("-f","-",data=f.inverse())
        qa.need(not nft("list","tables").strip(),"STAGING_CI_INVERSE_NOT_EMPTY")
        qa.probe(f.PORT,None,0,True)
        qa.probe(port,None,uid,True)
        print(json.dumps({"scope":"DISPOSABLE_LINUX_NETWORK_NAMESPACE","api_scope_positive":"PASS",
              "api_foreign_root_denied":"PASS","staging_uid_db_positive":"PASS",
              "staging_uid_other_cgroup_denied":"PASS","shared_db_other_uid":"PASS",
              "exact_readback_and_inverse":"PASS","physical_elite_verified":False},sort_keys=True))
    finally:
        import signal
        for pid in children:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            os.waitpid(pid,0)
        for p in reversed(created):p.rmdir()
if __name__=="__main__":main()
