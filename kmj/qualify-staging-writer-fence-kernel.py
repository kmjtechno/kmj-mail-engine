#!/usr/bin/python3
"""Real packet-path QA in disposable Linux namespace; never an Elite command."""
import importlib.util
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("fence",HERE/"elite-private-staging-writer-fence.py")
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
def need(ok,code):
    if not ok:raise RuntimeError(code)
def run(args,**kw):return subprocess.run(args,check=True,timeout=15,**kw)
def nft(*args,raw=None):return run(["/usr/sbin/nft",*args],input=raw,capture_output=True).stdout
def connect(port,expected):
    with socket.socket() as s:
        s.settimeout(.7)
        try:s.connect(("127.0.0.1",port))
        except OSError:
            need(expected=="denied","STAGING_POSITIVE_TCP_FAILED")
        else:need(expected=="allowed","STAGING_NEGATIVE_TCP_ALLOWED")
def put(pid,path):
    (path/"cgroup.procs").write_text(str(pid))
def child():
    connect(int(sys.argv[2]),sys.argv[3])
def launch(path,port,result,uid=None):
    # Fork in the namespace; child does not connect until moved into cgroup.
    rd,wr=os.pipe();pid=os.fork()
    if pid==0:
        os.close(wr)
        try:
            need(os.read(rd,1)==b"1","SYNC")
            os.close(rd)
            if uid is not None:os.setgroups([]);os.setgid(uid);os.setuid(uid)
            connect(port,result)
            os._exit(0)
        except BaseException:os._exit(1)
    os.close(rd)
    try:put(pid,path);os.write(wr,b"1")
    finally:os.close(wr)
    _,status=os.waitpid(pid,0)
    need(os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,"STAGING_PACKET_PATH_"+result.upper())
def main():
    # Caller must pass host namespace descriptor; no mutation if namespace
    # identity matches. Private namespace, only loopback, empty nft ruleset.
    need(os.geteuid()==0 and len(sys.argv)==2,"ISOLATED_ROOT_REQUIRED")
    host=os.fstat(int(sys.argv[1]));current=os.stat("/proc/self/ns/net")
    need((host.st_dev,host.st_ino)!=(current.st_dev,current.st_ino),"HOST_NETNS_REFUSED")
    links=json.loads(run(["/usr/sbin/ip","-j","link","show"],capture_output=True).stdout)
    need(len(links)==1 and links[0]["ifname"]=="lo","NONLOOPBACK_NAMESPACE")
    need(not nft("list","ruleset").strip(),"NONEMPTY_NAMESPACE_RULESET")
    run(["/usr/sbin/ip","link","set","lo","up"])
    root=Path("/sys/fs/cgroup/system.slice")
    scope=root/f.SCOPE;recovery=root/f.RECOVERY
    # GitHub runner only; never use an existing real cgroup name.
    need(root.is_dir() and not scope.exists() and not recovery.exists(),"CGROUP_COLLISION")
    scope.mkdir();recovery.mkdir()
    uid=pwd.getpwnam("nobody").pw_uid
    # Fence contract rejects nobody; use a distinct unused numeric UID in QA.
    uid=60123
    port=15432
    listeners=[]
    try:
        for p in (f.PORT,port):
            s=socket.socket();s.bind(("127.0.0.1",p));s.listen(32);listeners.append(s)
        nft("-c","-f","-",raw=f.plan());nft("-f","-",raw=f.plan())
        f.verify(nft("-n","-y","list","table","inet",f.TABLE),f.digest())
        launch(scope,f.PORT,"allowed")
        # Recovery cgroup is not the root writer scope.
        launch(recovery,f.PORT,"denied")
        plan=f.db_plan(uid,port)
        nft("-c","-f","-",raw=plan);nft("-f","-",raw=plan)
        import hashlib
        f.db_verify(nft("-n","-y","list","table","inet",f.DB_TABLE),uid,port,hashlib.sha256(plan).hexdigest())
        launch(recovery,port,"allowed",uid)
        launch(scope,port,"denied",uid)
        launch(scope,port,"allowed") # shared PG other UID unaffected
        nft("-f","-",raw=f.db_inverse());nft("-f","-",raw=f.inverse())
        need(not nft("list","ruleset").strip(),"INVERSE_NOT_EMPTY")
        print(json.dumps({"scope":"DISPOSABLE_LINUX_NETWORK_NAMESPACE","api_scope_positive":"PASS",
              "api_foreign_root_denied":"PASS","staging_uid_db_positive":"PASS",
              "staging_uid_other_cgroup_denied":"PASS","shared_db_other_uid":"PASS",
              "exact_readback_and_inverse":"PASS","physical_elite_verified":False},sort_keys=True))
    finally:
        for s in listeners:s.close()
        for p in (recovery,scope):p.rmdir()
if __name__=="__main__":main()
