#!/usr/bin/python3
"""Disposable hosted CI kernel qualification; never run on Elite.

Requires a fresh network namespace, two create-only test cgroups on the
ephemeral GitHub-hosted runner, and synthetic TCP echo endpoints. No real
mail, DB, credential, service, host firewall or owner signing operation.
"""
import importlib.util
import os
from pathlib import Path
import select
import signal
import socket
import stat
import subprocess

def load(name):
    path=Path(__file__).with_name(name)
    spec=importlib.util.spec_from_file_location(name.replace("-","_"),path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def need(condition,reason):
    if not condition:
        raise RuntimeError(reason)

def run(args, data=None):
    p=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        timeout=15,check=False,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    need(p.returncode==0,"WRITER_CI_COMMAND_FAILED:"+Path(args[0]).name+
         ":"+p.stderr.decode("utf-8","replace")[:1000])
    return p.stdout

def enter(cgroup,uid):
    if cgroup is not None:
        (cgroup/"cgroup.procs").write_text(str(os.getpid())+"\n")
    if uid:
        os.setgroups([])
        os.setgid(uid)
        os.setuid(uid)
    need(os.getuid()==os.geteuid()==uid,"WRITER_CI_UID")

def server(port, cgroup, uid):
    rd,wr=os.pipe()
    pid=os.fork()
    if pid==0:
        os.close(rd)
        try:
            enter(cgroup,uid)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1",port))
                listener.listen(8)
                os.write(wr,b"R")
                os.close(wr)
                while True:
                    conn,_=listener.accept()
                    with conn:
                        conn.settimeout(2)
                        try:
                            if conn.recv(1)==b"K":
                                conn.sendall(b"M")
                        except OSError:
                            pass
        except BaseException:
            os._exit(11)
    os.close(wr)
    try:
        ready=bool(select.select([rd],[],[],5)[0]) and os.read(rd,1)==b"R"
    finally:
        os.close(rd)
    if not ready:
        try:os.kill(pid,signal.SIGKILL)
        except ProcessLookupError:pass
        os.waitpid(pid,0)
        raise RuntimeError("WRITER_CI_SYNTHETIC_LISTENER")
    return pid

def probe(port,cgroup,uid,allowed):
    pid=os.fork()
    if pid==0:
        try:
            enter(cgroup,uid)
        except BaseException:
            os._exit(12)
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=1.2) as conn:
                conn.settimeout(1.2)
                conn.sendall(b"K")
                received=conn.recv(1)
                # Unexpected EOF is not an acceptable denial witness.
                os._exit(0 if allowed and received==b"M" else 13)
        except (TimeoutError,ConnectionRefusedError):
            os._exit(0 if not allowed else 14)
        except BaseException:
            os._exit(15)
    _,status=os.waitpid(pid,0)
    need(os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,
         "WRITER_CI_PROBE_FAILED:"+str(port)+":"+str(uid)+":"+str(allowed)+":"+str(status))

def main():
    # Fail before network or cgroup changes on a real host, self-hosted
    # runner, shared network namespace or existing named cgroup.
    need(os.getuid()==os.geteuid()==0 and
         os.environ.get("GITHUB_ACTIONS")=="true" and
         os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
         socket.gethostname().split(".")[0].lower()!="kmj-elite" and
         os.readlink("/proc/self/ns/net")!=os.readlink("/proc/1/ns/net"),
         "WRITER_CI_DISPOSABLE_NAMESPACE_REQUIRED")
    interfaces=run(["/usr/sbin/ip","-o","link","show"]).decode().splitlines()
    need(len(interfaces)==1 and interfaces[0].split(": ",2)[1]=="lo",
         "WRITER_CI_LOOPBACK_ONLY")
    need(not run(["/usr/sbin/nft","list","tables"]).strip(),
         "WRITER_CI_EMPTY_NAMESPACE_REQUIRED")
    m=load("elite-mail-public-writer-preflight.py")
    old=load("elite-mail-public-egress-fence.py")
    uid=65532
    groups=[m.CGROOT/m.RECOVERY,m.CGROOT/m.WRITER]
    created=[];children=[]
    try:
        for group in groups:
            need(not os.path.lexists(group),"WRITER_CI_CGROUP_COLLISION")
            group.mkdir()
            created.append(group)
            info=group.lstat()
            need(stat.S_ISDIR(info.st_mode) and info.st_uid==0,"WRITER_CI_CGROUP_OWNER")
        recovery,writer=groups
        run(["/usr/sbin/ip","link","set","lo","up"])
        children.append(server(m.DB_PORT,None,0))
        children.append(server(m.RECOVERY_PORT,recovery,uid))
        # Both services must work before filtering, so a closed port cannot
        # masquerade as a successful denial.
        probe(m.DB_PORT,None,0,True)
        probe(m.RECOVERY_PORT,None,0,True)
        plan=m.fence_plan(uid)
        run(["/usr/sbin/nft","-c","-f","-"],plan)
        run(["/usr/sbin/nft","-f","-"],plan)
        raw=run(["/usr/sbin/nft","-n","-y","list","table","inet",m.MAINTENANCE_TABLE])
        # These are synthetic, namespace-local rule definitions only.
        # Emit a diagnostic before refusing renderer drift; no host data.
        try:
            m.verify_fence_readback(raw,uid)
        except m.Refused:
            print("KMJ_WRITER_CI_EXPECTED_RULES_BEGIN",flush=True)
            print(m.expected_fence_readback(uid).decode("ascii"),flush=True)
            print("KMJ_WRITER_CI_OBSERVED_RULES_BEGIN",flush=True)
            print(raw.decode("ascii"),flush=True)
            print("KMJ_WRITER_CI_CGROUP_PINS="+str([g.stat().st_ino for g in groups]),flush=True)
            print("KMJ_WRITER_CI_RULES_END",flush=True)
            raise
        probe(m.DB_PORT,recovery,uid,True)
        probe(m.RECOVERY_PORT,writer,0,True)
        for port,cg,who in ((m.DB_PORT,None,0),(m.DB_PORT,None,uid),
                            (m.DB_PORT,writer,0),(m.DB_PORT,recovery,0),
                            (m.RECOVERY_PORT,None,0),(m.RECOVERY_PORT,None,uid),
                            (m.RECOVERY_PORT,recovery,uid),(m.RECOVERY_PORT,writer,uid)):
            probe(port,cg,who,False)
        # Prove that an earlier accept does not bypass the original signed
        # egress policy's later drop, using the original policy generator.
        historical=old.rules(uid,old.normalized_networks(old.SPECIAL))
        result=m.egress_compatibility(historical,m.sha(historical),uid)
        need(result["new_owner_signed_policy_required"] is True,"WRITER_CI_EGRESS_CONFLICT")
        run(["/usr/sbin/nft","-f","-"],historical)
        probe(m.DB_PORT,recovery,uid,True)
        probe(m.RECOVERY_PORT,writer,0,False)
        # ONLY within this disposable namespace, evaluate the prospective
        # narrow reply rule. Production requires separate signed transition.
        test_rule=(f"insert rule inet {m.EGRESS_TABLE} candidate_output ").encode()+m.recovery_egress_reply_plan(uid)
        run(["/usr/sbin/nft","-c","-f","-"],test_rule)
        run(["/usr/sbin/nft","-f","-"],test_rule)
        # Synthetic namespace-only diagnostic counters (no verdicts).
        # They distinguish missing socket attribution on a reply from a
        # conntrack mismatch; do not relax any production policy.
        diag="kmj_writer_ci_diagnostic"
        prefix=f"add rule inet {diag} observe "
        parts=[f"tcp sport {m.RECOVERY_PORT}",
               'oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1',
               f"meta skuid {uid}",
               f'socket cgroupv2 level 2 "system.slice/{m.RECOVERY}"',
               "ct direction reply","ct state established"]
        diagnostic=(f"create table inet {diag}\n"
                    f"add chain inet {diag} observe {{ type filter hook output priority -156; policy accept; }}\n"
                    +"".join(prefix+" ".join(parts[:i])+" counter\n"
                             for i in range(1,len(parts)+1))).encode()
        run(["/usr/sbin/nft","-f","-"],diagnostic)
        try:
            probe(m.RECOVERY_PORT,writer,0,True)
        except RuntimeError:
            print("KMJ_WRITER_CI_REPLY_COUNTERS_BEGIN",flush=True)
            print(run(["/usr/sbin/nft","-n","-y","list","table","inet",diag]).decode(),flush=True)
            print(run(["/usr/sbin/nft","-n","-y","list","table","inet",m.EGRESS_TABLE]).decode(),flush=True)
            print("KMJ_WRITER_CI_REPLY_COUNTERS_END",flush=True)
            raise
        probe(m.RECOVERY_PORT,None,0,False)
        probe(m.RECOVERY_PORT,recovery,uid,False)
        probe(m.DB_PORT,None,uid,False)
        print("KMJ_WRITER_DISPOSABLE_KERNEL_READBACK=PASS")
        print("KMJ_WRITER_DISPOSABLE_TCP_ISOLATION=PASS")
        print("KMJ_WRITER_HISTORICAL_EGRESS_CONFLICT_AND_SCOPED_REPLY=PASS")
        print("KMJ_WRITER_ELITE_HOST_QUALIFICATION=NOT_EXECUTED")
    finally:
        for pid in children:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            os.waitpid(pid,0)
        for group in reversed(created):
            group.rmdir()
        # The fresh network namespace and its private rules disappear with
        # the last process. Never flush/delete the host nftables ruleset.

if __name__=="__main__":
    main()
