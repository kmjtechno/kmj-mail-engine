#!/usr/bin/python3
"""Owner-reviewed, private Milter bridge activation only.

Run from a root-private directory with exact independently reviewed bytes.
No public listener, registry, mail submission, incumbent service restart,
credential, candidate configuration, or boot enable. A subsequent reviewed
native network/profile change and real SMTP DATA acceptance are required.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import struct
import subprocess
import sys
import time

CONTRACT="elite-mail-clamav-loopback-bridge-contract.py"
CONTRACT_SHA="4b7bc2f2073d1f7fd425bb2def952c056625da6399a6bc06a6fddddbb6c579fa"
SOCKET="kmj-mail-clamav-bridge.socket"
SERVICE="kmj-mail-clamav-bridge.service"
FENCE="kmj-mail-clamav-bridge-fence.service"
TABLE="kmj_mail_clamav_bridge"
CHAIN="local_output"
RULES=Path("/etc/kmj-mail-engine/production-candidate/milter-bridge.nft")
UNIT_DIR=Path("/etc/systemd/system")
MILTER=Path("/run/clamav/clamav-milter.ctl")
MILTER_UNIT="clamav-milter.service"
MILTER_CGROUP="/system.slice/clamav-milter.service"
CGROUP_ROOT=Path("/sys/fs/cgroup")
PROTECTED=("postfix.service","opendkim.service","clamav-daemon.service",
           "clamav-milter.service","kmj-mail-engine-staging.service",
           "kmj-mail-engine-production-candidate.service")
SYSTEMCTL="/usr/bin/systemctl"
NFT="/usr/sbin/nft"
GENERATOR_DIRS=tuple(Path("/run/systemd")/name for name in
                     ("generator.early","generator","generator.late"))
GENERATED_MILTER=GENERATOR_DIRS[-1]/MILTER_UNIT
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C","SYSTEMD_PAGER":"cat"}
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)

def run(args,*,data=None,timeout=20,code="BRIDGE_COMMAND_FAILED",generated_verify=False):
    env=ENV
    if generated_verify:
        # This is the fixed, root-controlled offline verification path,
        # not a caller-supplied environment or a bypass of unit validation.
        need(args==unit_verify_command(),"BRIDGE_VERIFY_COMMAND_SCOPE")
        env=dict(ENV,SYSTEMD_UNIT_PATH=":".join(map(str,GENERATOR_DIRS))+":")
    try:
        result=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              env=env,timeout=timeout,check=False)
    except (OSError,subprocess.TimeoutExpired):
        raise Refused(code) from None
    need(result.returncode==0 and len(result.stdout)<=1048576,code)
    return result.stdout

def trusted_dir(path):
    need(path.is_absolute() and path.resolve()==path,"BRIDGE_PATH_SCOPE")
    for p in (*reversed(path.parents),path):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "BRIDGE_ROOT_DIRECTORY")

def read_root(path,limit):
    trusted_dir(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1
             and not s.st_mode&0o022 and 0<s.st_size<=limit,"BRIDGE_ROOT_FILE")
        raw=f.read(limit+1)
        need(len(raw)==s.st_size,"BRIDGE_ROOT_FILE_SIZE")
        return raw

def contract():
    own=Path(__file__)
    need(own.is_absolute() and stat.S_IMODE(own.parent.lstat().st_mode)==0o700,
         "BRIDGE_PRIVATE_REVIEW_DIRECTORY")
    read_root(own,131072)
    raw=read_root(own.with_name(CONTRACT),65536)
    need(hashlib.sha256(raw).hexdigest()==CONTRACT_SHA,"BRIDGE_CONTRACT_PIN")
    ns={"__name__":"reviewed_bridge_contract"}
    exec(compile(raw,CONTRACT,"exec"),ns)
    return ns["preview"]()

def fence_rules(uid):
    need(type(uid) is int and 0<uid<2**32-1,"BRIDGE_CANDIDATE_UID")
    return ("table inet "+TABLE+" {\n"
            " chain "+CHAIN+" {\n"
            "  type filter hook output priority -150; policy accept;\n"
            "  ip daddr 127.0.0.1 tcp dport 7357 meta skuid != { 0, "+str(uid)+" } reject with tcp reset\n"
            " }\n}\n").encode("ascii")

def units(plan,uid):
    socket_text=plan["socket_unit"].replace("[Unit]\n","[Unit]\nBindsTo="+FENCE+"\nAfter="+FENCE+"\n")
    service_text=plan["service_unit"].replace("[Unit]\n","[Unit]\nBindsTo="+SOCKET+"\n")
    fence=("[Unit]\nDescription=KMJ private Milter local UID fence\n"
           "Before="+SOCKET+"\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
           "ExecStart="+NFT+" -f "+str(RULES)+"\n"
           "ExecStop="+NFT+" delete table inet "+TABLE+"\n")
    need("ListenStream=127.0.0.1:7357\n" in socket_text and
         socket_text.count("ListenStream=")==1 and "BindsTo="+FENCE+"\n" in socket_text
         and "BindsTo="+SOCKET+"\n" in service_text,"BRIDGE_EXACT_UNITS")
    return {RULES:fence_rules(uid),UNIT_DIR/FENCE:fence.encode(),
            UNIT_DIR/SERVICE:service_text.encode(),UNIT_DIR/SOCKET:socket_text.encode()}

UNIT_COMMON=("Id","LoadState","ActiveState","SubState","InvocationID",
             "UnitFileState","FragmentPath","DropInPaths","NeedDaemonReload")
UNIT_SERVICE=("MainPID","ControlGroup")
UNIT_SOCKET=("Listen","Accept","Triggers")
UNIT_LABEL={SOCKET:"SOCKET",SERVICE:"PROXY",FENCE:"FENCE",
            "postfix.service":"POSTFIX","opendkim.service":"OPENDKIM",
            "clamav-daemon.service":"CLAMD",MILTER_UNIT:"MILTER",
            "kmj-mail-engine-staging.service":"STAGING",
            "kmj-mail-engine-production-candidate.service":"CANDIDATE"}

def unit_fields(name):
    need(name in UNIT_LABEL,"BRIDGE_UNIT_SCOPE")
    return UNIT_COMMON+(UNIT_SOCKET if name==SOCKET else UNIT_SERVICE)

def parse_unit(name,raw):
    fields=unit_fields(name)
    code="BRIDGE_UNIT_FIELDS_"+UNIT_LABEL[name]
    data={}
    for line in raw.decode("ascii").splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in fields and k not in data,code)
        data[k]=v
    need({"Id","LoadState","ActiveState","SubState"}<=set(data)
         and data["Id"]==name,code)
    if data["LoadState"]=="not-found":
        # Missing units have only a generic Unit object on some systemd
        # versions. They need not expose Service or Socket properties.
        # Never infer that a failed, masked, loaded or active unit is absent.
        need(name in (SOCKET,SERVICE,FENCE)
             and data["ActiveState"]=="inactive" and data["SubState"]=="dead"
             and data.get("MainPID","") in ("","0")
             and not data.get("ControlGroup") and not data.get("FragmentPath")
             and not data.get("DropInPaths") and not data.get("Listen")
             and data.get("InvocationID","") in ("","0"*32),
             "BRIDGE_UNIT_NOT_ABSENT_"+UNIT_LABEL[name])
    else:
        need(data["LoadState"]=="loaded" and set(data)==set(fields)
             and data["FragmentPath"] and data["UnitFileState"]
             and (re.fullmatch(r"[0-9a-f]{32}",data["InvocationID"])
                  or (data["InvocationID"]=="" and data["ActiveState"]=="inactive"))
             and data["NeedDaemonReload"] in ("yes","no"),code)
        if name!=SOCKET:
            need(re.fullmatch(r"[0-9]{1,10}",data["MainPID"]),code)
    return data

def unit(name):
    fields=unit_fields(name)
    # --all preserves empty generic properties; service-only properties
    # must not be requested for .socket units.
    raw=run([SYSTEMCTL,"show","--all","--no-pager","--property="+",".join(fields),
             "--",name],code="BRIDGE_UNIT_QUERY_"+UNIT_LABEL[name])
    return parse_unit(name,raw)

def verify_bridge_units(active):
    states={name:unit(name) for name in (SOCKET,SERVICE,FENCE)}
    for name,data in states.items():
        need(data["LoadState"]=="loaded"
             and data["FragmentPath"]==str(UNIT_DIR/name)
             and not data["DropInPaths"] and data["NeedDaemonReload"]=="no",
             "BRIDGE_UNIT_EFFECTIVE_"+UNIT_LABEL[name])
    sk=states[SOCKET]
    need(sk["Listen"]=="127.0.0.1:7357 (Stream)" and sk["Accept"]=="no"
         and sk["Triggers"]==SERVICE,"BRIDGE_SOCKET_EFFECTIVE_CONFIG")
    if active:
        need(sk["ActiveState"]=="active" and sk["SubState"] in ("listening","running")
             and states[FENCE]["ActiveState"]=="active"
             and states[FENCE]["SubState"]=="exited"
             and states[SERVICE]["ActiveState"]=="active"
             and states[SERVICE]["SubState"]=="running"
             and int(states[SERVICE]["MainPID"])>1,
             "BRIDGE_RUNTIME_STATE")
    else:
        need(all(data["ActiveState"]=="inactive" and data["SubState"]=="dead"
                 for data in states.values()),"BRIDGE_PRESTART_UNIT_STATE")

def protected():
    states={name:unit(name) for name in PROTECTED}
    need(all(s["LoadState"]=="loaded" and s["ActiveState"]=="active"
             and s["NeedDaemonReload"]=="no"
             for s in states.values()),"BRIDGE_EXISTING_SERVICE_NOT_ACTIVE")
    need(all(states[name]["SubState"]=="running" and int(states[name]["MainPID"])>1
             for name in PROTECTED if name not in ("postfix.service",MILTER_UNIT)),
         "BRIDGE_EXISTING_PROCESS")
    pid,identity=resolve_milter(states[MILTER_UNIT])
    return (states,hashlib.sha256(run(["/usr/sbin/postconf","-h","smtpd_milters"])).hexdigest(),
            pid,identity)

def fds(pid):
    out=set()
    for i,fd in enumerate((Path("/proc")/str(pid)/"fd").iterdir()):
        need(i<8192,"BRIDGE_FD_BOUND")
        try:link=os.readlink(fd)
        except FileNotFoundError:continue
        m=re.fullmatch(r"socket:\[([0-9]+)\]",link)
        if m:out.add(m[1])
    return out

def listener_inodes(raw):
    found=[]
    for line in raw.splitlines()[1:]:
        p=line.split(maxsplit=7)
        if len(p)==8 and p[7] in (str(MILTER),"/var/run/clamav/clamav-milter.ctl"):
            if p[4]=="0001" and p[5]=="01" and int(p[3],16)&0x10000:
                need(p[6].isdigit(),"BRIDGE_MILTER_INODE")
                found.append(p[6])
    need(len(found)==1,"BRIDGE_MILTER_LISTENER")
    return found[0]

def cgroup_pids(path):
    need(path==MILTER_CGROUP,"BRIDGE_MILTER_CGROUP")
    with (CGROUP_ROOT/path.lstrip("/")/"cgroup.procs").open() as stream:
        raw=stream.read(65537)
    parts=raw.split()
    need(len(raw)<=65536 and 0<len(parts)<=256
         and all(re.fullmatch(r"[1-9][0-9]{0,9}",v) for v in parts),
         "BRIDGE_MILTER_CGROUP_PIDS")
    pids=tuple(map(int,parts))
    need(len(set(pids))==len(pids) and all(pid>1 for pid in pids),
         "BRIDGE_MILTER_CGROUP_PIDS")
    return pids

def unix_milter_inode():
    with Path("/proc/net/unix").open() as stream:
        raw=stream.read(8388609)
    need(len(raw)<=8388608,"BRIDGE_UNIX_BOUND")
    return listener_inodes(raw)

def resolve_milter(state):
    """Generated SysV unit may report MainPID=0 despite a live daemon.
    Never infer a process from its name or accept an unbound socket owner.
    Pin one unique listener holder inside the exact active unit cgroup.
    """
    need(state["ActiveState"]=="active" and state["SubState"]=="running"
         and state["ControlGroup"]==MILTER_CGROUP
         and re.fullmatch(r"[0-9]{1,10}",state["MainPID"]),
         "BRIDGE_MILTER_UNIT_IDENTITY")
    main=int(state["MainPID"])
    inode=unix_milter_inode()
    holders=[pid for pid in cgroup_pids(state["ControlGroup"]) if inode in fds(pid)]
    need(len(holders)==1 and main in (0,holders[0]),"BRIDGE_MILTER_UNIQUE_HOLDER")
    pid=holders[0]
    identity=milter_identity(pid)
    need(identity[-1]==inode and unix_milter_inode()==inode
         and pid in cgroup_pids(state["ControlGroup"]),
         "BRIDGE_MILTER_LISTENER_DRIFT")
    return pid,identity

def milter_identity(pid):
    account=pwd.getpwnam("clamav")
    s=MILTER.lstat()
    parent=MILTER.parent.lstat()
    need(stat.S_ISSOCK(s.st_mode) and s.st_uid in (0,account.pw_uid)
         and stat.S_ISDIR(parent.st_mode) and parent.st_uid in (0,account.pw_uid)
         and not parent.st_mode&0o002,"BRIDGE_MILTER_SOCKET_OWNER")
    p=Path("/proc")/str(pid)
    exe=os.readlink(p/"exe")
    st=(p/"exe").stat()
    need(exe in ("/usr/sbin/clamav-milter","/usr/bin/clamav-milter")
         and stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
         "BRIDGE_MILTER_EXECUTABLE")
    start=(p/"stat").read_text().rsplit(")",1)[1].split()[19]
    need("0::"+MILTER_CGROUP in (p/"cgroup").read_text().splitlines(),
         "BRIDGE_MILTER_PROCESS_CGROUP")
    ids={}
    for line in (p/"status").read_text().splitlines():
        key,sep,value=line.partition(":")
        if key in ("Uid","Gid"):
            values=value.split()
            need(sep and key not in ids and len(values)==4
                 and all(v.isascii() and v.isdigit() for v in values),
                 "BRIDGE_MILTER_CREDENTIALS")
            ids[key]=tuple(map(int,values))
    need(set(ids)=={"Uid","Gid"} and ids["Uid"][1] in (0,account.pw_uid)
         and ids["Gid"][1] in (0,account.pw_gid),"BRIDGE_MILTER_CREDENTIALS")
    inode=unix_milter_inode()
    need(inode in fds(pid) and (p/"stat").read_text().rsplit(")",1)[1].split()[19]==start,
         "BRIDGE_MILTER_PROCESS_LISTENER")
    return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,start,
            st.st_dev,st.st_ino,ids["Uid"],ids["Gid"],inode)

def exact(sock,n):
    raw=b""
    while len(raw)<n:
        chunk=sock.recv(n-len(raw))
        need(bool(chunk),"BRIDGE_MILTER_TRUNCATED")
        raw+=chunk
    return raw

def negotiate(sock,verify_connected=None):
    # Same V6 option flags as the signed Stalwart source. No envelope or DATA.
    sock.sendall(struct.pack("!IBIII",13,ord("O"),6,0xff,0x42))
    length=struct.unpack("!I",exact(sock,4))[0]
    need(length==13,"BRIDGE_MILTER_FRAME")
    code,version,actions,protocol=struct.unpack("!BIII",exact(sock,length))
    need(code==ord("O") and 2<=version<=6 and actions&~0xff==0,
         "BRIDGE_MILTER_NEGOTIATION")
    if verify_connected is not None:verify_connected()
    sock.sendall(b"\x00\x00\x00\x01Q")
    return (version,actions,protocol)

def reciprocal_established(raw,client_inode):
    """Match the connected UNIX stream by reciprocal kernel socket inodes.

    The listener inode and the established server-side inode are distinct.
    Process names and ss's optional users annotation are NOT trusted for
    ownership; the caller must check the actual server inode in /proc FD.
    """
    need(re.fullmatch(r"[1-9][0-9]*",client_inode),"BRIDGE_CLIENT_INODE")
    rows=[]
    for line in raw.splitlines():
        p=line.split()
        if len(p)>=8 and p[0]=="u_str" and p[5].isdigit() and p[7].isdigit():
            rows.append(p[:8])
    clients=[r for r in rows if r[5]==client_inode]
    if not clients:return None
    need(len(clients)==1,"BRIDGE_CLIENT_SOCKET_AMBIGUOUS")
    client=clients[0]
    need(client[1]=="ESTAB" and client[4]=="*" and client[6]=="*"
         and client[7] not in ("0",client_inode),"BRIDGE_CLIENT_SOCKET_STATE")
    server_inode=client[7]
    servers=[r for r in rows if r[5]==server_inode]
    if not servers:return None
    need(len(servers)==1,"BRIDGE_SERVER_SOCKET_AMBIGUOUS")
    server=servers[0]
    need(server[1]=="ESTAB" and server[4] in
         (str(MILTER),"/var/run/clamav/clamav-milter.ctl")
         and server[6]=="*" and server[7]==client_inode,
         "BRIDGE_SERVER_SOCKET_RECIPROCAL")
    # An inconsistent one-way reference or second endpoint is not evidence.
    need(sum(r[7]==client_inode for r in rows)==1
         and sum(r[7]==server_inode for r in rows)==1,
         "BRIDGE_SERVER_SOCKET_AMBIGUOUS")
    return server_inode

def exited_root_parent(peer,pid,state):
    # Specific generated forking unit case. A live unrelated root process,
    # PID 1 or reused PID must not enter this path. Absence alone grants no
    # trust: reciprocal connection ownership is mandatory below.
    old,uid,gid=peer
    return (old>1 and old!=pid and (uid,gid)==(0,0)
            and state["MainPID"]=="0"
            and state["ControlGroup"]==MILTER_CGROUP
            and not os.path.lexists("/proc/"+str(old)))

def forked_connection_owner(sock,pid,before,peer,expected_server=None):
    deadline=time.monotonic()+3
    while True:
        state=unit("clamav-milter.service")
        need(exited_root_parent(peer,pid,state),"BRIDGE_MILTER_FORK_PEER_CHANGED")
        need(resolve_milter(state)==(pid,before),"BRIDGE_MILTER_DRIFT")
        need(sock.getpeername() in (str(MILTER),"/var/run/clamav/clamav-milter.ctl"),
             "BRIDGE_MILTER_CONNECTED_PATH")
        inode=str(os.fstat(sock.fileno()).st_ino)
        need(inode in fds(os.getpid()),"BRIDGE_CLIENT_SOCKET_OWNERSHIP")
        raw=run(["/usr/bin/ss","-H","-xanp"],timeout=max(0.1,deadline-time.monotonic()))
        server=reciprocal_established(raw.decode("utf-8","strict"),inode)
        if server is not None:
            need(server!=before[-1],"BRIDGE_MILTER_LISTENER_NOT_CONNECTION")
            if server in fds(pid):
                need(expected_server is None or server==expected_server,
                     "BRIDGE_MILTER_CONNECTION_DRIFT")
                need(resolve_milter(unit("clamav-milter.service"))==(pid,before)
                     and server in fds(pid)
                     and str(os.fstat(sock.fileno()).st_ino)==inode
                     and inode in fds(os.getpid())
                     and struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,
                         socket.SO_PEERCRED,12))==peer,
                     "BRIDGE_MILTER_CONNECTION_DRIFT")
                need(exited_root_parent(peer,pid,unit("clamav-milter.service")),
                     "BRIDGE_MILTER_FORK_PEER_CHANGED")
                return server
        # connect may return before accept() creates a daemon FD.
        need(expected_server is None and time.monotonic()<deadline,
             "BRIDGE_MILTER_CONNECTION_NOT_OWNED")
        time.sleep(0.05)

def direct_milter(pid):
    before=milter_identity(pid)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(5);sock.connect(str(MILTER))
        peer=struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if (peer==(pid,before[-3][1],before[-2][1])
                or (peer==(1,0,0) and before[-1] in fds(1))):
            result=negotiate(sock)
        else:
            state=unit("clamav-milter.service")
            need(exited_root_parent(peer,pid,state),"BRIDGE_MILTER_PEER")
            server=forked_connection_owner(sock,pid,before,peer)
            def verify():
                forked_connection_owner(sock,pid,before,peer,server)
            result=negotiate(sock,verify)
    need(milter_identity(pid)==before,"BRIDGE_MILTER_DRIFT")
    return result

# Run an independently scoped, fixed protocol probe under the real caller UID.
# A connect is not treated as a mail ingestion or malware rejection witness.
PROBE=r"""
import socket,struct,sys
def exact(s,n):
    out=b""
    while len(out)<n:
        x=s.recv(n-len(out))
        if not x:raise RuntimeError("EOF")
        out+=x
    return out
mode=sys.argv[1]
assert mode in ("unix","allowed","denied")
with socket.socket(socket.AF_UNIX if mode=="unix" else socket.AF_INET,socket.SOCK_STREAM) as s:
    s.settimeout(5)
    try:
        s.connect("/run/clamav/clamav-milter.ctl" if mode=="unix" else ("127.0.0.1",7357))
    except ConnectionRefusedError:
        assert mode=="denied"
        print("DENIED")
        raise SystemExit(0)
    assert mode!="denied"
    s.sendall(struct.pack("!IBIII",13,ord("O"),6,0xff,0x42))
    assert struct.unpack("!I",exact(s,4))[0]==13
    code,version,actions,protocol=struct.unpack("!BIII",exact(s,13))
    assert code==ord("O") and 2<=version<=6 and actions&~0xff==0
    s.sendall(b"\x00\x00\x00\x01Q")
    print("NEGOTIATED")
"""
def uid_probe(user,mode):
    need((user,mode) in (("clamav","unix"),("kmjmailprd","allowed"),("nobody","denied")),
         "BRIDGE_PROBE_SCOPE")
    raw=run(["/usr/sbin/runuser","-u",user,"--","/usr/bin/python3","-I","-B","-c",PROBE,mode],
            timeout=15,code="BRIDGE_UID_PROBE_"+mode.upper())
    need(raw==(b"DENIED\n" if mode=="denied" else b"NEGOTIATED\n"),"BRIDGE_UID_PROBE")

def ports():
    rows=[]
    for line in run(["/usr/bin/ss","-H","-ltnp"]).decode().splitlines():
        fields=line.split()
        need(len(fields)>=5,"BRIDGE_PORT_FIELDS")
        rows.append((fields[3],line))
    return rows

def table_present():
    raw=run([NFT,"list","tables"]).decode("ascii")
    return "table inet "+TABLE in raw.splitlines()

def fence_matches(raw,uid):
    try:
        rows=json.loads(raw)["nftables"]
        if type(rows) is not list or not 3<=len(rows)<=4 or any(
                type(x) is not dict or len(x)!=1 or
                next(iter(x)) not in ("metainfo","table","chain","rule") for x in rows):
            return False
        groups={k:[x[k] for x in rows if k in x] for k in ("table","chain","rule")}
        if any(len(v)!=1 for v in groups.values()):return False
        t,c,r=(groups[k][0] for k in ("table","chain","rule"))
        if any(x.get("family")!="inet" for x in (t,c,r)):return False
        if t.get("name")!=TABLE or c.get("table")!=TABLE or r.get("table")!=TABLE:return False
        if (c.get("name"),c.get("type"),c.get("hook"),c.get("prio"),c.get("policy"),r.get("chain"))!=(CHAIN,"filter","output",-150,"accept",CHAIN):return False
        expressions=r.get("expr")
        if type(expressions) is not list or len(expressions)!=4:return False
        a,b,d,e=expressions
        return (a=={"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"127.0.0.1"}}
                and b=={"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":7357}}
                and d.get("match",{}).get("op")=="!="
                and d["match"]["left"]=={"meta":{"key":"skuid"}}
                and type(d["match"]["right"]["set"]) is list
                and len(d["match"]["right"]["set"])==2
                and all(type(v) is int for v in d["match"]["right"]["set"])
                and set(d["match"]["right"]["set"])=={0,uid}
                and e=={"reject":{"type":"tcp reset"}})
    except (ValueError,KeyError,TypeError,AttributeError):return False

def verify_fence(uid):
    need(fence_matches(run([NFT,"-j","-n","list","table","inet",TABLE],
                           code="BRIDGE_NFT_QUERY"),uid),"BRIDGE_FENCE_READBACK")

def preflight(plan):
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "BRIDGE_ELITE_ROOT")
    uid=pwd.getpwnam("kmjmailprd").pw_uid
    need(uid>0 and uid!=pwd.getpwnam("nobody").pw_uid,"BRIDGE_CANDIDATE_UID")
    baseline=protected()
    pid=baseline[2]
    direct_milter(pid);uid_probe("clamav","unix")
    print("BRIDGE_EXISTING_MILTER_NEGOTIATION=PASS",flush=True)
    files=units(plan,uid)
    for path in files:
        trusted_dir(path.parent)
        need(not os.path.lexists(path),"BRIDGE_FILE_EXISTS")
    for name in (SOCKET,SERVICE,FENCE):
        state=unit(name)
        need(state["LoadState"]=="not-found" and state["ActiveState"]=="inactive",
             "BRIDGE_UNIT_EXISTS")
    print("BRIDGE_TARGET_UNITS_ABSENT=PASS",flush=True)
    rows=ports()
    need(not any(a.endswith(":7357") for a,_ in rows)
         and any(a=="150.242.200.81:25" and '"master"' in line for a,line in rows),
         "BRIDGE_PORT_OWNERSHIP")
    need(not table_present(),"BRIDGE_FENCE_EXISTS")
    exe=Path(plan["service_unit"].split("ExecStart=",1)[1].split()[0])
    es=exe.stat()
    need(exe==Path("/usr/lib/systemd/systemd-socket-proxyd") and
         stat.S_ISREG(es.st_mode) and es.st_uid==0 and not es.st_mode&0o022
         and os.access(exe,os.X_OK),"BRIDGE_PROXYD_IDENTITY")
    run([NFT,"-c","-f","-"],data=files[RULES],code="BRIDGE_NFT_SYNTAX")
    print("BRIDGE_NFT_SYNTAX=PASS",flush=True)
    need(protected()==baseline,"BRIDGE_INCUMBENT_DRIFT")
    return uid,baseline,files

def write_new(path,raw,created):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
    created.append(path)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    need(read_root(path,65536)==raw,"BRIDGE_FILE_READBACK")

def rollback(created,started,uid,files):
    if started:
        run([SYSTEMCTL,"stop",SOCKET,SERVICE],timeout=30)
        need(not any(a.endswith(":7357") for a,_ in ports()),"BRIDGE_ROLLBACK_LISTENER")
        run([SYSTEMCTL,"stop",FENCE],timeout=30)
        if table_present():
            verify_fence(uid)
            run([NFT,"delete","table","inet",TABLE])
        need(not table_present(),"BRIDGE_ROLLBACK_FENCE")
    for path in reversed(created):
        need(read_root(path,65536)==files[path],"BRIDGE_ROLLBACK_FILE_DRIFT")
        path.unlink()
    if created:run([SYSTEMCTL,"daemon-reload"],timeout=30)

def unit_verify_command():
    return ["/usr/bin/systemd-analyze","verify",str(UNIT_DIR/FENCE),
            str(UNIT_DIR/SERVICE),str(UNIT_DIR/SOCKET)]

def verify_unit_files():
    state=unit(MILTER_UNIT)
    need(state["LoadState"]=="loaded" and state["ActiveState"]=="active"
         and state["NeedDaemonReload"]=="no","BRIDGE_VERIFY_MILTER_STATE")
    generated=state["UnitFileState"]=="generated"
    if generated:
        # The generated SysV unit actually loaded by PID1 must be the
        # root-owned fixed file resolved by offline systemd verification.
        need(state["FragmentPath"]==str(GENERATED_MILTER),
             "BRIDGE_VERIFY_GENERATED_FRAGMENT")
        for directory in GENERATOR_DIRS:
            if os.path.lexists(directory):
                trusted_dir(directory)
                candidate=directory/MILTER_UNIT
                need(candidate==GENERATED_MILTER or not os.path.lexists(candidate),
                     "BRIDGE_VERIFY_GENERATED_SHADOW")
        raw=read_root(GENERATED_MILTER,65536)
        run(unit_verify_command(),timeout=30,code="BRIDGE_UNIT_VERIFY_GENERATED",
            generated_verify=True)
        need(read_root(GENERATED_MILTER,65536)==raw and unit(MILTER_UNIT)==state,
             "BRIDGE_VERIFY_GENERATED_DRIFT")
    else:
        run(unit_verify_command(),timeout=30,code="BRIDGE_UNIT_VERIFY")
        need(unit(MILTER_UNIT)==state,"BRIDGE_VERIFY_MILTER_DRIFT")
    print("BRIDGE_UNIT_VERIFY=PASS",flush=True)

def activate(plan):
    uid,baseline,files=preflight(plan)
    created=[];started=False
    try:
        for path,raw in files.items():write_new(path,raw,created)
        verify_unit_files()
        run([SYSTEMCTL,"daemon-reload"],timeout=30,code="BRIDGE_DAEMON_RELOAD")
        verify_bridge_units(False)
        need(protected()==baseline and not table_present() and
             not any(a.endswith(":7357") for a,_ in ports()),"BRIDGE_PRESTART_DRIFT")
        started=True
        run([SYSTEMCTL,"start",SOCKET],timeout=30,code="BRIDGE_SOCKET_START")
        verify_fence(uid)
        need([a for a,_ in ports() if a.endswith(":7357")]==["127.0.0.1:7357"],
             "BRIDGE_LOCAL_BIND")
        uid_probe("kmjmailprd","allowed")
        uid_probe("nobody","denied")
        verify_fence(uid)
        need(protected()==baseline,"BRIDGE_INCUMBENT_DRIFT")
        verify_bridge_units(True)
    except BaseException:
        try:rollback(created,started,uid,files)
        except BaseException:
            print("KMJ_MILTER_BRIDGE=ROLLBACK_REVIEW_REQUIRED",flush=True)
            raise
        print("KMJ_MILTER_BRIDGE=ROLLED_BACK",flush=True)
        raise
    return {"scope":"PRIVATE_MILTER_BRIDGE_ONLY","bridge_active":True,
            "uid_fence_verified":True,"milter_negotiation_verified":True,
            "candidate_service_network_confinement_qualified":False,
            "fence_continuous_enforcement_qualified":False,
            "unrelated_local_uid_denied":True,"incumbent_services_unchanged":True,
            "boot_enable_performed":False,"candidate_profile_changed":False,
            "actual_native_smtp_data_scan_verified":False,"public_cutover":False}

def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "BRIDGE_ELITE_ROOT")
    mode=sys.argv[1:]
    need(mode in (["--preflight"],["--activate-private-bridge","--confirm",
          "OWNER_ACTIVATE_PRIVATE_MILTER_BRIDGE_ONLY"]),"BRIDGE_OWNER_SCOPE")
    plan=contract()
    lockdir=Path("/etc/kmj-mail-engine/production-candidate")
    trusted_dir(lockdir)
    # Directory flock avoids a caller-selected path or lock-file write in preflight.
    fd=os.open(lockdir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if mode==["--preflight"]:
            preflight(plan)
            result={"scope":"PRIVATE_MILTER_BRIDGE_PREFLIGHT","ready":True,
                    "host_mutation":False,"public_cutover":False}
        else:result=activate(plan)
        print(json.dumps(result,sort_keys=True),flush=True)
    finally:os.close(fd)
if __name__=="__main__":
    try:main()
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        code=str(exc) if isinstance(exc,Refused) else type(exc).__name__
        print("KMJ_MILTER_BRIDGE=BLOCKED_"+code,file=sys.stderr,flush=True)
        sys.exit(2)
