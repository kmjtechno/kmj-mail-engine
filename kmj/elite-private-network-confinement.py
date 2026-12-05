#!/usr/bin/python3
"""Fail-closed private mail TCP port confinement, inherited across exec.
Landlock ABI 4+, plus seccomp to deny non-TCP Internet sockets and io_uring.
IP address filtering remains a separate mandatory systemd host qualification.
No root operations, no network listeners, and no production changes on import.
"""
import ctypes
import errno
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import struct
import sys

SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BINARY=Path("/opt/kmj-mail-engine/staging/releases")/SOURCE/"kmj-mail-engine"
USER="kmjmailstg"
PORTS={"recovery":(28444,),"steady":(2527,1993,28443)}
DB="kmj_mail_engine_staging"
ROLE="kmj_mail_engine_staging_svc"
PR_SET_NO_NEW_PRIVS=38
PR_SET_SECCOMP=22
SECCOMP_MODE_FILTER=2

class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)

def private_credential_access(fd,s,uid):
    if not os.fstatvfs(fd).f_flag&os.ST_RDONLY:return False
    mode=stat.S_IMODE(s.st_mode)
    if mode in (0o400,0o600):return s.st_uid==uid
    if mode!=0o440 or s.st_uid!=0 or s.st_gid!=0:return False
    try:
        acl=os.getxattr(fd,"system.posix_acl_access")
        expected={(1,4,0xffffffff),(2,4,uid),(4,0,0xffffffff),
                  (16,4,0xffffffff),(32,0,0xffffffff)}
        return (len(acl)==44 and struct.unpack_from("<I",acl)[0]==2 and
                set(struct.iter_unpack("<HHI",acl[4:]))==expected)
    except (OSError,ValueError,struct.error):return False

def read_pg_port(path,uid):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=8192
             and private_credential_access(f.fileno(),s,uid),"PRIVATE_CONFIG_ACCESS")
        raw=f.read(8193)
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"DUPLICATE_CONFIG_KEY");out[k]=v
        return out
    d=json.loads(raw,object_pairs_hook=unique)
    need(type(d) is dict and set(d)=={"@type","host","port","database","authUsername",
         "authSecret","poolMaxConnections","useTls","allowInvalidCerts"} and
         d["@type"]=="PostgreSql" and d["host"]=="127.0.0.1" and d["database"]==DB and
         d["authUsername"]==ROLE and type(d["port"]) is int and 1<=d["port"]<=65535 and
         d["port"] not in (2527,1993,28443,28444) and d["useTls"] is False and
         d["allowInvalidCerts"] is False and type(d["poolMaxConnections"]) is int and
         d["poolMaxConnections"]==4,"PRIVATE_CONFIG_SCHEMA")
    return d["port"]

def ports_valid(bind_ports,connect_ports):
    for ports in (bind_ports,connect_ports):
        need(type(ports) in (tuple,list) and bool(ports) and
             all(type(p) is int and 1<=p<=65535 for p in ports) and
             len(set(ports))==len(ports),"INVALID_NETWORK_PORTS")

def libc_handle():
    need(sys.platform=="linux" and sys.byteorder=="little" and
         os.uname().machine in ("x86_64","aarch64"),"UNSUPPORTED_NETWORK_ARCH")
    libc=ctypes.CDLL(None,use_errno=True)
    libc.syscall.restype=ctypes.c_long
    libc.prctl.restype=ctypes.c_int
    return libc

def install_landlock(libc,bind_ports,connect_ports):
    abi=libc.syscall(444,None,0,1)
    need(abi>=4,"LANDLOCK_ABI4_REQUIRED")
    attr=(ctypes.c_uint64*2)(0,3)
    fd=libc.syscall(444,ctypes.byref(attr),16,0)
    need(fd>=0,"LANDLOCK_RULESET_FAILED")
    try:
        for access,ports in ((1,bind_ports),(2,connect_ports)):
            for p in ports:
                rule=(ctypes.c_uint64*2)(access,p)
                need(libc.syscall(445,fd,2,ctypes.byref(rule),0)==0,"LANDLOCK_RULE_FAILED")
        need(libc.prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)==0,"NO_NEW_PRIVS_FAILED")
        need(libc.syscall(446,fd,0)==0,"LANDLOCK_RESTRICT_FAILED")
    finally:os.close(fd)
    return abi

def socket_filter_program(machine):
    # seccomp_data: nr @0, arch @4, lower u32 of args 0/1/2 @16/24/32.
    # AF_UNIX is needed for systemd notify. Permit only IPv4 TCP stream sockets.
    # Prevent io_uring socket creation and x32/foreign-arch syscall bypass.
    arch,nr={"x86_64":(0xc000003e,41),"aarch64":(0xc00000b7,198)}[machine]
    rows=[];labels={}
    def label(name):labels[name]=len(rows)
    def emit(code,k):rows.append((code,0,0,k))
    def branch(code,k,yes,no):rows.append((code,yes,no,k))
    emit(0x20,4);branch(0x15,arch,"native","kill")
    label("native");emit(0x20,0)
    if machine=="x86_64":
        branch(0x45,0x40000000,"deny","io_setup")
    label("io_setup");branch(0x15,425,"deny","io_enter")
    label("io_enter");branch(0x15,426,"deny","io_register")
    label("io_register");branch(0x15,427,"deny","is_socket")
    label("is_socket");branch(0x15,nr,"family","allow")
    label("family");emit(0x20,16);branch(0x15,socket.AF_UNIX,"allow","ipv4")
    label("ipv4");branch(0x15,socket.AF_INET,"type","deny")
    label("type");emit(0x20,24);emit(0x54,0xf);branch(0x15,socket.SOCK_STREAM,"protocol","deny")
    label("protocol");emit(0x20,32);branch(0x15,0,"allow","tcp")
    label("tcp");branch(0x15,socket.IPPROTO_TCP,"allow","deny")
    label("deny");emit(0x06,0x00050000|errno.EPERM)
    label("allow");emit(0x06,0x7fff0000)
    label("kill");emit(0x06,0x80000000)
    out=[]
    for i,(code,jt,jf,k) in enumerate(rows):
        if isinstance(jt,str):jt=labels[jt]-i-1
        if isinstance(jf,str):jf=labels[jf]-i-1
        need(0<=jt<=255 and 0<=jf<=255,"SECCOMP_BRANCH")
        out.append((code,jt,jf,k))
    return out

def install_socket_filter(libc):
    class Filter(ctypes.Structure):
        _fields_=[("code",ctypes.c_ushort),("jt",ctypes.c_ubyte),
                  ("jf",ctypes.c_ubyte),("k",ctypes.c_uint32)]
    class Program(ctypes.Structure):
        _fields_=[("len",ctypes.c_ushort),("filter",ctypes.POINTER(Filter))]
    rows=socket_filter_program(os.uname().machine)
    filters=(Filter*len(rows))(*(Filter(*row) for row in rows))
    program=Program(len(rows),filters)
    need(libc.prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,ctypes.byref(program),0,0)==0,
         "SECCOMP_SOCKET_FILTER_FAILED")

def restrict_network(bind_ports,connect_ports):
    need(os.getuid()==os.geteuid()!=0,"NONROOT_NETWORK_POLICY_REQUIRED")
    need(len(list(Path("/proc/self/task").iterdir()))==1,"SINGLE_THREAD_REQUIRED")
    ports_valid(bind_ports,connect_ports)
    libc=libc_handle()
    abi=install_landlock(libc,bind_ports,connect_ports)
    install_socket_filter(libc)
    return abi

def steady():
    need(sys.argv[1:] in (["--steady"],["--qualification"]),"FIXED_STEADY_OPERATION")
    acct=pwd.getpwnam(USER)
    need(os.getuid()==os.geteuid()==acct.pw_uid and os.getgid()==os.getegid()==acct.pw_gid,
         "SERVICE_UID_REQUIRED")
    unit="kmj-mail-engine-staging.service" if sys.argv[1]=="--steady" else "kmj-mail-engine-qualification.service"
    cred=Path("/run/credentials")/unit
    need(os.environ.get("CREDENTIALS_DIRECTORY")==str(cred),"SYSTEMD_CREDENTIAL_DIRECTORY")
    port=read_pg_port(cred/"config.json",acct.pw_uid)
    # The steady unit has its independent activation receipt preflight.
    # The separately reviewed fixed qualification supervisor must validate
    # signed admission and policy before starting the temporary test unit.
    # Both use the same inherited confinement and fixed credential path.
    restrict_network(PORTS["steady"],(port,))
    print("KMJ_MAIL_NETWORK_CONFINEMENT=LANDLOCK_TCP_SECCOMP_ACTIVE",flush=True)
    env={"PATH":"/usr/bin:/bin","HOME":"/var/lib/kmj-mail-engine/staging/data","LANG":"C",
         "STALWART_HOSTNAME":"mail.kmj-elite-staging.test",
         "STALWART_PUBLIC_URL":"https://127.0.0.1:28443"}
    if "NOTIFY_SOCKET" in os.environ:env["NOTIFY_SOCKET"]=os.environ["NOTIFY_SOCKET"]
    os.execve(BINARY,[str(BINARY),"--config",str(cred/"config.json")],env)

if __name__=="__main__":
    try:steady()
    except BaseException:
        print("KMJ_MAIL_NETWORK_CONFINEMENT=REFUSED",flush=True);sys.exit(2)
