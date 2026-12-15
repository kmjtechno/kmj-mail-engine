#!/usr/bin/python3
"""Real Linux TCP/ss peer fixture, never Elite or production.

Requires disposable loopback-only network namespace, non-root and inherited
host namespace descriptor. Uses separate child process and actual kernel fd
inodes. No registry request, credentials, nft mutation or public traffic.
"""
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from isolated_network import require_isolated_network

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("peer",HERE/"elite-mail-public-connected-recovery-peer.py")
peer=importlib.util.module_from_spec(spec)
spec.loader.exec_module(peer)

def need(ok,code):
    if not ok:raise RuntimeError(code)

def child():
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1",peer.PORT))
        listener.listen(2)
        print("READY",flush=True)
        conn,_=listener.accept()
        with conn:
            print("CONNECTED",flush=True)
            # A second connection is used only as an adverse kernel snapshot.
            extra,_=listener.accept()
            with extra:
                print("EXTRA",flush=True)
                sys.stdin.buffer.read(1)

def line(proc,expected):
    import select
    need(bool(select.select([proc.stdout],[],[],5)[0]),"FIXTURE_CHILD_TIMEOUT")
    need(proc.stdout.readline().strip()==expected,"FIXTURE_CHILD_STATE")

def run(fd):
    need(os.getuid()==os.geteuid()!=0,"FIXTURE_NONROOT_REQUIRED")
    require_isolated_network(host_netns_fd=fd)
    with subprocess.Popen([sys.executable,"-B",str(Path(__file__).resolve()),"--child",str(fd)],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},pass_fds=(fd,),start_new_session=True) as proc:
        try:
            line(proc,b"READY")
            with socket.create_connection(("127.0.0.1",peer.PORT),timeout=5) as client:
                line(proc,b"CONNECTED")
                cfd,ino,port=peer.local_identity(client)
                def read():
                    return subprocess.check_output(["/usr/bin/ss","-H","-n","-t","-p","-e",
                        "state","established","( sport = :38444 or dport = :38444 )"],
                        env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},timeout=5)
                # ss can race accept(); bounded readback only, no message retries.
                deadline=time.monotonic()+5
                while True:
                    try:
                        pair=peer.pair_rows(read(),port,os.getpid(),cfd,ino,proc.pid)
                        break
                    except peer.Refused:
                        need(time.monotonic()<deadline,"FIXTURE_PEER_NOT_OBSERVED")
                        time.sleep(.05)
                need(os.readlink(f"/proc/{pair[0]}/fd/{pair[1]}")==f"socket:[{pair[2]}]",
                     "FIXTURE_ACTUAL_PEER_FD")
                with socket.create_connection(("127.0.0.1",peer.PORT),timeout=5):
                    line(proc,b"EXTRA")
                    try:
                        peer.pair_rows(read(),port,os.getpid(),cfd,ino,proc.pid)
                    except peer.Refused as e:
                        need(str(e)=="PEER_SS_FOREIGN_OR_DUPLICATE","FIXTURE_WRONG_REFUSAL")
                    else:raise RuntimeError("FIXTURE_EXTRA_CONNECTION_ACCEPTED")
                    proc.stdin.write(b"x");proc.stdin.flush()
            proc.wait(timeout=5)
            need(proc.returncode==0,"FIXTURE_CHILD_EXIT")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=3)
                except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=3)
    return {"scope":"DISPOSABLE_LINUX_TCP_SOCKET_ONLY",
            "real_socket_pair_and_fd_inode":"PASS","foreign_connection_rejected":"PASS",
            "physical_elite_writer_exclusion_verified":False,"production_ready":False}

if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--child":
        # Child also must run as non-root. Only the already isolated
        # parent can launch this fixture in the hosted QA workflow.
        need(os.getuid()==os.geteuid()!=0,"FIXTURE_NONROOT_REQUIRED")
        require_isolated_network(host_netns_fd=int(sys.argv[2]))
        child()
    else:
        try:
            need(len(sys.argv)==3 and sys.argv[1]=="--host-netns-fd","FIXTURE_ARGUMENT")
            print(json.dumps(run(int(sys.argv[2])),sort_keys=True))
        except Exception:
            print("KMJ_CONNECTED_PEER_REAL_SOCKET_FIXTURE=FAIL",file=sys.stderr)
            raise SystemExit(1)
