#!/usr/bin/python3
"""Fixed Elite connected recovery-peer identity observation.

Pass the actual connected socket before sending any credentials or registry
request. This library never connects, sends, receives, or grants a writer
lease. The independently signed driver still needs the physical fence,
exclusive mark reservation, privilege boundary and fresh owner authority.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat

spec = importlib.util.spec_from_file_location(
    "writer_preflight", Path(__file__).with_name("elite-mail-public-writer-preflight.py"))
pre = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pre)

PORT = 38444
MAX_OUTPUT = 262144
class Refused(RuntimeError):
    pass

def need(ok, code):
    if not ok:
        raise Refused(code)

def positive(value):
    return type(value) is int and 0 < value < 2**63

def pin(value):
    return type(value) is tuple and len(value)==2 and all(positive(x) for x in value)

def local_identity(sock):
    """Read kernel socket identity; no network traffic."""
    need(isinstance(sock,socket.socket) and sock.family==socket.AF_INET
         and sock.type==socket.SOCK_STREAM and sock.proto in (0,socket.IPPROTO_TCP),
         "PEER_SOCKET_TYPE")
    fd=sock.fileno()
    need(type(fd) is int and fd>=0,"PEER_FD")
    local=sock.getsockname()
    remote=sock.getpeername()
    need(type(local) is tuple and len(local)==2 and local[0]=="127.0.0.1"
         and type(local[1]) is int and 0<local[1]<=65535
         and local[1] not in (PORT,pre.DB_PORT)
         and remote==("127.0.0.1",PORT),"PEER_ENDPOINT_SCOPE")
    st=os.fstat(fd)
    need(stat.S_ISSOCK(st.st_mode) and positive(st.st_ino),"PEER_SOCKET_INODE")
    need(os.readlink(f"/proc/self/fd/{fd}")==f"socket:[{st.st_ino}]",
         "PEER_FD_INODE_DRIFT")
    return fd,st.st_ino,local[1]

def pair_rows(raw,local_port,writer_pid,writer_fd,writer_ino,recovery_pid):
    """Require exactly the two matching TCP directions and one owner each.

    The independently observed inode must match the actual caller's fd;
    the peer inode is verified against the native process fd separately.
    Reject extra, duplicate, ambiguous and unfamiliar ss output.
    """
    need(type(raw) is bytes and 0<len(raw)<=MAX_OUTPUT,"PEER_SS_BOUND")
    need(pre.pid_value(writer_pid) and pre.pid_value(recovery_pid)
         and writer_pid!=recovery_pid and positive(writer_ino)
         and pre.port_value(local_port) and local_port not in (PORT,pre.DB_PORT)
         and type(writer_fd) is int and writer_fd>=0,"PEER_EXPECTED_IDENTITY")
    client=f"127.0.0.1:{local_port}"
    server=f"127.0.0.1:{PORT}"
    found={}
    try:
        for line in raw.decode("ascii").splitlines():
            prefix,sep,rest=line.partition(" users:")
            need(bool(sep),"PEER_SS_OWNER_FORMAT")
            endpoints=[v for v in prefix.split() if re.fullmatch(r"(?:[0-9.]+|\[[0-9A-Fa-f:%]+\]|\*):(?:[0-9]+|\*)",v)]
            need(len(endpoints)==2,"PEER_SS_ENDPOINT_FORMAT")
            direction=tuple(endpoints)
            need(direction in ((client,server),(server,client))
                 and direction not in found,"PEER_SS_FOREIGN_OR_DUPLICATE")
            owner=re.match(r'^\(\("[^"\\\r\n]{1,128}",pid=([0-9]{1,10}),fd=([0-9]{1,10})\)\)(?:\s|$)',rest)
            need(owner is not None,"PEER_SS_OWNER_FORMAT")
            pid,fd=map(int,owner.groups())
            inodes=re.findall(r"(?:^|\s)ino:([0-9]{1,20})(?=\s|$)",rest[owner.end():])
            need(len(inodes)==1 and positive(int(inodes[0])),"PEER_SS_INODE_FORMAT")
            ino=int(inodes[0])
            if direction==(client,server):
                need((pid,fd,ino)==(writer_pid,writer_fd,writer_ino),"PEER_WRITER_IDENTITY")
            else:
                need(pid==recovery_pid and ino!=writer_ino and fd>=0,"PEER_RECOVERY_IDENTITY")
            found[direction]=(pid,fd,ino)
    except UnicodeError:
        raise Refused("PEER_SS_ENCODING") from None
    need(set(found)=={(client,server),(server,client)},"PEER_SS_PAIR_INCOMPLETE")
    return found[(server,client)]

def observe(sock, *, expected_recovery_pid, expected_recovery_cgroup,
            expected_writer_cgroup):
    """Fixed read-only live observation; called only inside reviewed driver."""
    need(os.getuid()==os.geteuid()==0 and
         socket.gethostname().split(".")[0]=="KMJ-elite","PEER_ELITE_ROOT")
    need(pre.pid_value(expected_recovery_pid) and pin(expected_recovery_cgroup)
         and pin(expected_writer_cgroup) and expected_recovery_cgroup!=expected_writer_cgroup,
         "PEER_PIN_FORMAT")
    writer_pid=os.getpid()
    try:
        uid=pwd.getpwnam(pre.ACCOUNT).pw_uid
        need(uid!=0,"PEER_NATIVE_UID")
        def identities():
            recovery=pre.systemd(pre.RECOVERY)
            steady=pre.systemd(pre.STEADY)
            need(recovery["ActiveState"]=="active" and recovery["SubState"]=="running"
                 and recovery["MainPID"]==str(expected_recovery_pid)
                 and recovery["ControlGroup"]==f"/system.slice/{pre.RECOVERY}"
                 and steady["ActiveState"]=="inactive" and steady["SubState"]=="dead"
                 and steady["MainPID"]=="0","PEER_UNIT_DRIFT")
            w=pre.identity(writer_pid,pre.WRITER,0)
            r=pre.identity(expected_recovery_pid,pre.RECOVERY,uid)
            need(w[2:]==expected_writer_cgroup and r[2:]==expected_recovery_cgroup
                 and pre.cgroup_pin(pre.WRITER)==expected_writer_cgroup
                 and pre.cgroup_pin(pre.RECOVERY)==expected_recovery_cgroup,
                 "PEER_CGROUP_DRIFT")
            need(pre.native_processes(uid)=={expected_recovery_pid},"PEER_FOREIGN_NATIVE_PROCESS")
            return w,r
        def snapshot():
            before=identities()
            local=local_identity(sock)
            raw=pre.run(["/usr/bin/ss","-H","-n","-t","-p","-e","state","established",
                        "( sport = :38444 or dport = :38444 )"])
            pid,fd,ino=pair_rows(raw,local[2],writer_pid,local[0],local[1],expected_recovery_pid)
            need(os.readlink(f"/proc/{pid}/fd/{fd}")==f"socket:[{ino}]",
                 "PEER_RECOVERY_FD_INODE_DRIFT")
            need(local_identity(sock)==local and identities()==before,"PEER_SNAPSHOT_DRIFT")
            return before,local,(pid,fd,ino)
        first=snapshot()
        second=snapshot()
        need(first==second,"PEER_DOUBLE_SNAPSHOT_DRIFT")
        # Bind the observation without exposing PID, FD or port in the receipt.
        witness=hashlib.sha256(json.dumps(first,separators=(",",":")).encode()).hexdigest()
        return {"schema":"KMJ_CONNECTED_RECOVERY_PEER_OBSERVATION_V1",
                "witness_sha256":witness,"connected_socket_pair_verified":True,
                "writer_and_recovery_fd_inode_verified":True,
                "cgroup_pins_matched":True,"double_snapshot_matched":True,
                "physical_writer_exclusion_verified":False,
                "signed_live_authority_verified":False,"registry_write_authorized":False,
                "host_mutation":False,"public_cutover":False,"production_ready":False}
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,pre.Refused):
        raise Refused("PEER_OBSERVATION_REFUSED") from None
