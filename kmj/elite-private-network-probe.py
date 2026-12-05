#!/usr/bin/python3
"""Host enforcement probe: transient service, fake local sockets, no mail/DB changes.
Run from a trusted root-owned review directory with the exact network module.
The test compares actual behavior with mandatory port and address restrictions.
"""
import errno
import importlib.util
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys
import uuid

HERE=Path(__file__).resolve().parent
SPEC=importlib.util.spec_from_file_location("network",HERE/"elite-private-network-confinement.py")
network=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(network)
SC="/usr/bin/systemctl"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}
def need(ok,reason):
    if not ok:raise RuntimeError(reason)
def listen(address,port):
    s=socket.socket()
    try:s.bind((address,port));s.listen(8);return s
    except BaseException:s.close();raise
def refused(call,reason,extra=()):
    try:call()
    except OSError as e:need(e.errno in (errno.EACCES,errno.EPERM,*extra),reason+"_ERRNO")
    else:raise RuntimeError(reason+"_ALLOWED")
def child(mode,good,bad,forbidden):
    acct=pwd.getpwnam(network.USER)
    need(os.getuid()==os.geteuid()==acct.pw_uid and os.getgid()==os.getegid()==acct.pw_gid,"SERVICE_UID")
    abi=network.restrict_network(network.PORTS[mode],(good,))
    for family,kind,proto in ((socket.AF_INET,socket.SOCK_DGRAM,0),
                              (socket.AF_INET,socket.SOCK_RAW,0),
                              (socket.AF_INET6,socket.SOCK_STREAM,0)):
        refused(lambda:socket.socket(family,kind,proto).close(),"NON_TCP_SOCKET",
                (errno.EAFNOSUPPORT,) if family==socket.AF_INET6 else ())
    held=[]
    try:
        for port in network.PORTS[mode]:held.append(listen("127.0.0.1",port))
        refused(lambda:listen("127.0.0.1",forbidden).close(),"FORBIDDEN_BIND")
        with socket.create_connection(("127.0.0.1",good),timeout=3):pass
        with socket.socket() as s:
            refused(lambda:s.connect(("127.0.0.1",bad)),"FORBIDDEN_CONNECT")
        with socket.socket() as s:
            s.settimeout(2)
            try:s.connect(("127.0.0.2",good))
            except OSError:pass
            else:raise RuntimeError("FORBIDDEN_ADDRESS_CONNECTED")
    finally:
        for s in held:s.close()
    print("KMJ_NETWORK_PROBE="+json.dumps({"mode":mode,"landlock_abi":abi,
        "approved_ports":"PASS","forbidden_bind":"DENIED","forbidden_connect":"DENIED",
        "approved_address":"PASS","forbidden_address":"DENIED","non_tcp_sockets":"DENIED"},sort_keys=True),flush=True)
def probe(mode):
    good=listen("127.0.0.1",0);bad=listen("127.0.0.1",0)
    g=good.getsockname()[1];b=bad.getsockname()[1]
    denied=listen("127.0.0.2",g)
    # Positive control: the denied-address endpoint is actually reachable
    # without the unit IP policy, not merely a missing route or listener.
    with socket.create_connection(("127.0.0.2",g),timeout=2):pass
    control,_=denied.accept();control.close()
    with socket.socket() as s:s.bind(("127.0.0.1",0));f=s.getsockname()[1]
    need(f not in (g,b,*network.PORTS[mode]),"PORT_COLLISION")
    name="kmj-mail-network-probe-"+uuid.uuid4().hex[:12]+".service"
    args=["/usr/bin/systemd-run","--unit="+name,"--wait","--pipe","--collect","--service-type=exec",
        "-p","User=kmjmailstg","-p","Group=kmjmailstg",
        "-p","NoNewPrivileges=yes","-p","CapabilityBoundingSet=","-p","AmbientCapabilities=",
        "-p","PrivateTmp=yes","-p","ProtectSystem=strict","-p","ProtectHome=yes",
        "-p","PrivateDevices=yes","-p","RestrictAddressFamilies=AF_UNIX AF_INET",
        "-p","IPAddressDeny=any","-p","IPAddressAllow=127.0.0.1/32",
        "-p","RuntimeMaxSec=20","-p","KillMode=control-group",
        "/usr/bin/python3","-I","-B",str(Path(__file__).resolve()),"--child",mode,str(g),str(b),str(f)]
    # Do not include systemd BPF bind restrictions here: prove the new
    # Landlock layer independently, with the actual systemd IP filter active.
    try:
        p=subprocess.run(args,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=40)
        lines=p.stdout.decode("ascii",errors="replace").splitlines()
        safe=[line for line in lines if line.startswith("KMJ_NETWORK_PROBE=") and len(line)<1000]
        for line in safe:print(line,flush=True)
        need(p.returncode==0 and len(safe)==1 and safe[0].startswith("KMJ_NETWORK_PROBE={"),"SERVICE_PROBE_FAILED")
        good.settimeout(2);conn,_=good.accept();conn.close()
        for s in (bad,denied):
            s.setblocking(False)
            try:conn,_=s.accept()
            except BlockingIOError:pass
            else:conn.close();raise RuntimeError("FORBIDDEN_ENDPOINT_RECEIVED_CONNECTION")
    finally:
        subprocess.run([SC,"stop",name],env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        for s in (good,bad,denied):s.close()
def main():
    if sys.argv[1:2]==["--child"] and len(sys.argv)==6:
        child(sys.argv[2],*map(int,sys.argv[3:]));return
    need(sys.argv[1:]==["--verify-host-only"] and os.getuid()==os.geteuid()==0 and
         socket.gethostname().split(".")[0]=="KMJ-elite","FIXED_ELITE_ROOT_SCOPE")
    probe("recovery");probe("steady")
    print("KMJ_MAIL_NETWORK_ENFORCEMENT=LANDLOCK_SECCOMP_AND_HOST_IP_FILTER_PASS",flush=True)
if __name__=="__main__":
    try:main()
    except BaseException as e:
        print("KMJ_NETWORK_PROBE=BLOCKED_"+(str(e) if isinstance(e,RuntimeError) else type(e).__name__),flush=True)
        sys.exit(2)
