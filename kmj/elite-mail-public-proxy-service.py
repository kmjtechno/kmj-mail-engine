#!/usr/bin/python3
"""Dedicated successor HAProxy profile and real-process readback.

The historical frontdoor/scanner contract is immutable: its generic haproxy
account must never be deployed with the new UID fence. This successor is a
distinct reviewed source package. Only a separately signed host transaction
may provision its account, install a persistent fence and startup guard,
or start the service after exact rollback and port-25 handoff approval.
No standalone installer/start/stop CLI is provided.

The worker starts as the dedicated UID from systemd, with only the low-port
bind capability. There is no privileged HAProxy master, no generic haproxy
account, no daemon fork, no incumbent service edit, and no TLS termination.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys

ACCOUNT="kmjmailproxy"
UNIT="kmj-mail-public-proxy.service"
FENCE_UNIT="kmj-mail-public-proxy-fence.service"
CGROUP="/system.slice/"+UNIT
BINARY=Path("/usr/sbin/haproxy")
CONFIG=Path("/etc/kmj-mail-engine/public-proxy/haproxy.cfg")
UNIT_PATH=Path("/etc/systemd/system")/UNIT
GUARD=Path("/usr/local/libexec/kmj-mail-engine/elite-public-proxy-start-guard.py")
PUBLIC_IP="150.242.200.81"
TCP=(("smtp25",25,3528),("submission465",465,3529),
     ("submission587",587,3530),("imaps993",993,3994))
PORTS=tuple(x[2] for x in TCP)
PUBLIC_PORTS=tuple(x[1] for x in TCP)
PRIVATE_PORTS=(3527,3993,38443)
ORIGINAL_FRONTDOOR_BLOB="0f7ecb2c3a05c08fa4eeeea2049d95e9b4f4a445"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C",
     "SYSTEMD_PAGER":"cat"}
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def root_scope():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "PROXY_SERVICE_ELITE_ROOT")
def config():
    lines=["# Dedicated KMJ public mail successor. Signed host start required.",
        "global","    maxconn 128","",
        "defaults","    mode tcp","    timeout connect 5s",
        "    timeout client 5m","    timeout server 5m",""]
    for label,public,backend in TCP:
        long_idle=label=="imaps993"
        lines.extend(["frontend kmj_"+label,
            "    bind "+PUBLIC_IP+":"+str(public),
            *(["    timeout client 31m"] if long_idle else []),
            "    default_backend kmj_"+label+"_backend","",
            "backend kmj_"+label+"_backend",
            *(["    timeout server 31m"] if long_idle else []),
            "    server native 127.0.0.1:"+str(backend)+" send-proxy-v2",""])
    return ("\n".join(lines).rstrip()+"\n").encode("ascii")
def unit():
    return ("[Unit]\nDescription=KMJ dedicated native public mail TCP proxy\n"
            "BindsTo="+FENCE_UNIT+" kmj-mail-engine-production-candidate.service\n"
            "After="+FENCE_UNIT+" kmj-mail-engine-production-candidate.service\n"
            "[Service]\nType=exec\nUser="+ACCOUNT+"\nGroup="+ACCOUNT+"\n"
            "ExecStartPre=+/usr/bin/python3 -I -B "+str(GUARD)+" --authorize-systemd-start\n"
            "ExecStartPre="+str(BINARY)+" -c -f "+str(CONFIG)+"\n"
            "ExecStart="+str(BINARY)+" -db -f "+str(CONFIG)+"\n"
            "NoNewPrivileges=yes\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
            "AmbientCapabilities=CAP_NET_BIND_SERVICE\n"
            "RestrictAddressFamilies=AF_UNIX AF_INET\n"
            "ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n"
            "PrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n"
            "ProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n"
            "UMask=0077\nRestart=no\nTimeoutStopSec=15s\nKillMode=control-group\n").encode("ascii")
def reviewed_frontdoor_blob():
    # A report claiming the historical contract is immutable must verify
    # its actual on-disk blob, not merely repeat an expected SHA constant.
    path=Path(__file__).with_name("elite-mail-public-frontdoor-contract.py")
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and 0<st.st_size<=262144,
         "PROXY_SERVICE_FRONTDOOR_FILE")
    raw=path.read_bytes()
    digest=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    need(len(raw)==st.st_size and digest==ORIGINAL_FRONTDOOR_BLOB,
         "PROXY_SERVICE_FRONTDOOR_PIN")
    return digest

def plan(frontdoor,registry,fence):
    """Cross-check independently pinned dependencies; never edit old source."""
    reviewed_frontdoor_blob()
    expected={label:("imap" if public==993 else "smtp",public,backend,
                       public in (465,993)) for label,public,backend in TCP}
    need(frontdoor.TCP==expected and frontdoor.PUBLIC_IP==PUBLIC_IP and
         set(frontdoor.BACKENDS)==set(PORTS) and fence.ACCOUNT==ACCOUNT and
         tuple(fence.PORTS)==PORTS and registry.proxy_specs()==frontdoor.listeners(),
         "PROXY_SERVICE_DEPENDENCY_DRIFT")
    need(not set(PORTS)&set(PRIVATE_PORTS),"PROXY_SERVICE_PRIVATE_PORT_COLLISION")
    cfg,svc=config(),unit()
    need(b"User=kmjmailproxy\n" in svc and b"Group=kmjmailproxy\n" in svc
         and cfg.count(b" send-proxy-v2\n")==4 and b" daemon" not in cfg
         and b" ssl " not in cfg and b" user haproxy" not in cfg
         and b" group haproxy" not in cfg,"PROXY_SERVICE_EXCLUSIVE_ACCOUNT")
    return {"scope":"SOURCE_ONLY_DEDICATED_PUBLIC_PROXY_SUCCESSOR",
            "original_frontdoor_blob":ORIGINAL_FRONTDOOR_BLOB,
            "original_scanner_contract_unchanged":True,
            "dedicated_uid_account":ACCOUNT,"unit_name":UNIT,"fence_unit":FENCE_UNIT,
            "config_path":str(CONFIG),"config_sha256":sha(cfg),
            "unit_sha256":sha(svc),"guard_path":str(GUARD),
            "public_ip":PUBLIC_IP,"public_ports":list(PUBLIC_PORTS),
            "backend_ports":list(PORTS),"private_ports_unchanged":list(PRIVATE_PORTS),
            "signed_start_guard_required":True,"persistent_fence_required":True,
            "exclusive_account_and_socket_readback_required":True,
            "actual_native_restart_required":True,"external_mail_qa_required":True,
            "host_mutation":False,"public_cutover":False,"production_ready":False}
def run(args,code):
    p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,timeout=15,env=ENV,check=False)
    need(p.returncode==0 and len(p.stdout)<=1048576,code)
    return p.stdout
def fixed_file(path,mode,bound=262144):
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "PROXY_SERVICE_FILE_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=bound,
             "PROXY_SERVICE_FILE_IDENTITY")
        raw=f.read(bound+1)
    need(len(raw)==s.st_size,"PROXY_SERVICE_FILE_DRIFT")
    return raw
FIELDS=("Id","LoadState","ActiveState","SubState","MainPID","ControlGroup",
        "FragmentPath","DropInPaths","NeedDaemonReload","User","Group",
        "NoNewPrivileges","Type","ExecStart","CapabilityBoundingSet",
        "AmbientCapabilities","BindsTo","After")
def state():
    raw=run(["/usr/bin/systemctl","show","--all","--no-pager",
             "--property="+",".join(FIELDS),"--",UNIT],"PROXY_SERVICE_UNIT_QUERY")
    d={}
    for line in raw.decode("utf-8","strict").splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in FIELDS and k not in d,"PROXY_SERVICE_UNIT_FIELDS")
        d[k]=v
    need(set(d)==set(FIELDS),"PROXY_SERVICE_UNIT_FIELDS")
    return d
def validate_state(d):
    expected={"Id":UNIT,"LoadState":"loaded","ActiveState":"active","SubState":"running",
        "ControlGroup":CGROUP,"FragmentPath":str(UNIT_PATH),"DropInPaths":"",
        "NeedDaemonReload":"no","User":ACCOUNT,"Group":ACCOUNT,"NoNewPrivileges":"yes",
        "Type":"exec","CapabilityBoundingSet":"cap_net_bind_service",
        "AmbientCapabilities":"cap_net_bind_service"}
    need(type(d) is dict and set(d)==set(FIELDS) and all(d[k]==v for k,v in expected.items())
         and type(d["MainPID"]) is str and re.fullmatch("[1-9][0-9]{0,9}",d["MainPID"])
         and int(d["MainPID"])>1,"PROXY_SERVICE_EFFECTIVE_UNIT")
    need(all(x in d[k].split() for k in ("BindsTo","After")
             for x in (FENCE_UNIT,"kmj-mail-engine-production-candidate.service")),
         "PROXY_SERVICE_DEPENDENCIES")
    cmd=str(BINARY)+" -db -f "+str(CONFIG)
    need(d["ExecStart"].count("{ path=")==1 and
         d["ExecStart"].startswith(("{ path="+str(BINARY)+" ; argv[]= "+cmd+" ;",
                                   "{ path="+str(BINARY)+" ; argv[]="+cmd+" ;"))
         and "ignore_errors=no" in d["ExecStart"],"PROXY_SERVICE_EXEC")
    return int(d["MainPID"])
def instance(pid):
    p=Path("/proc")/str(pid)
    raw=(p/"stat").read_bytes();fields=raw.rsplit(b")",1)[-1].split()
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    need(len(raw)<=8192 and len(fields)>19 and fields[19].isdigit() and
         re.fullmatch("[a-f0-9-]{36}",boot),"PROXY_SERVICE_INSTANCE")
    return sha(boot.encode()+b":"+fields[19])
def process(pid,uid):
    p=Path("/proc")/str(pid);pin=instance(pid)
    binary=BINARY.stat();actual=(p/"exe").stat()
    need(stat.S_ISREG(binary.st_mode) and binary.st_uid==0 and not binary.st_mode&0o022
         and (binary.st_dev,binary.st_ino)==(actual.st_dev,actual.st_ino)
         and os.readlink(p/"exe")==str(BINARY),"PROXY_SERVICE_BINARY_IDENTITY")
    need((p/"cgroup").read_text()=="0::"+CGROUP+"\n",
         "PROXY_SERVICE_PROCESS_CGROUP")
    raw=(p/"status").read_text();values={}
    wanted=("Uid","Gid","Groups","CapEff","CapPrm","CapBnd","CapAmb","NoNewPrivs")
    for line in raw.splitlines():
        k,_,v=line.partition(":")
        if k in wanted:
            need(k not in values,"PROXY_SERVICE_PROCESS_FIELDS");values[k]=v.split()
    need(set(values)==set(wanted) and values["Uid"]==values["Gid"]==[str(uid)]*4
         and set(values["Groups"])<={str(uid)} and values["NoNewPrivs"]==["1"],
         "PROXY_SERVICE_PROCESS_IDENTITY")
    # Only CAP_NET_BIND_SERVICE (10) may be effective, permitted, ambient,
    # or in the bounding set. No general root or network administration.
    for key in ("CapEff","CapPrm","CapBnd","CapAmb"):
        need(len(values[key])==1 and re.fullmatch("[0-9a-fA-F]{1,16}",values[key][0])
             and int(values[key][0],16)&~(1<<10)==0,"PROXY_SERVICE_CAPABILITY")
    need(instance(pid)==pin,"PROXY_SERVICE_PROCESS_DRIFT")
    return (pin,binary.st_dev,binary.st_ino)
def listener_rows(raw):
    rows=[]
    for line in raw.decode("ascii","strict").splitlines():
        fields=line.split(maxsplit=5)
        need(len(fields) in (5,6) and fields[0]=="LISTEN","PROXY_SERVICE_SOCKET_FORMAT")
        host,sep,port=fields[3].rpartition(":")
        need(sep and host and port.isdigit() and 0<int(port)<=65535,"PROXY_SERVICE_SOCKET_ADDRESS")
        if host.startswith("[") and host.endswith("]"):host=host[1:-1]
        ids=frozenset(int(x) for x in re.findall(r"\bpid=([0-9]+)(?=[,)\s])",fields[5] if len(fields)==6 else ""))
        rows.append((host,int(port),ids));need(len(rows)<=4096,"PROXY_SERVICE_SOCKET_BOUND")
    return tuple(rows)
def validate_listeners(rows,pid):
    # Every public listener has exactly one owner. Wildcards, duplicate
    # address/port rows, foreign owners and extra service listeners refuse.
    mine=[r for r in rows if pid in r[2] or r[1] in PUBLIC_PORTS]
    need(len(mine)==4 and set(mine)=={(PUBLIC_IP,p,frozenset({pid})) for p in PUBLIC_PORTS},
         "PROXY_SERVICE_PUBLIC_SOCKET_SCOPE")
    return True
def verify_running(fence,guard,*,expected_guard_sha256):
    """Actual readback only, callable from the signed successor host driver.
    This is post-bind evidence, NOT permission to start or stop the incumbent.
    No standalone public verification flags can substitute for this guard.
    """
    root_scope()
    need(callable(guard) and guard() is True and
         type(expected_guard_sha256) is str and re.fullmatch("[a-f0-9]{64}",expected_guard_sha256),
         "PROXY_SERVICE_SIGNED_GUARD")
    need(fixed_file(CONFIG,0o644)==config() and fixed_file(UNIT_PATH,0o644)==unit()
         and sha(fixed_file(GUARD,0o444))==expected_guard_sha256,
         "PROXY_SERVICE_INSTALLED_PIN")
    need(fence.ACCOUNT==ACCOUNT and tuple(fence.PORTS)==PORTS,"PROXY_SERVICE_FENCE_SCOPE")
    uid=fence.identity();rules=fence.observe(uid)
    before=state();pid=validate_state(before);pin=process(pid,uid)
    rows=listener_rows(run(["/usr/bin/ss","-H","-ltnp"],"PROXY_SERVICE_SOCKET_QUERY"))
    validate_listeners(rows,pid)
    need(state()==before and process(pid,uid)==pin and fence.identity()==uid
         and fence.observe(uid)==rules and
         validate_listeners(listener_rows(run(["/usr/bin/ss","-H","-ltnp"],
                                            "PROXY_SERVICE_SOCKET_RECHECK")),pid)
         and guard() is True,"PROXY_SERVICE_RUNNING_DRIFT")
    return {"scope":"ACTUAL_DEDICATED_PROXY_SOCKET_OWNERSHIP_ONLY",
            "dedicated_uid_verified":True,"exact_four_public_listener_owners_verified":True,
            "proxy_fence_exact_readback":True,"tls_passthrough_qa_verified":False,
            "actual_proxy_v2_source_ip_verified":False,"external_delivery_verified":False,
            "production_ready":False,"public_cutover_authorized":False}
if __name__=="__main__":
    print("KMJ_PUBLIC_PROXY_SERVICE=LIBRARY_ONLY_SIGNED_HOST_DRIVER_REQUIRED")
    sys.exit(2)
