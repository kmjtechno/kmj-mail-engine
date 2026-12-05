#!/usr/bin/python3
"""Fixed non-root launcher for the separately admitted private recovery unit."""
import hashlib
import os
from pathlib import Path
import pwd
import re
import stat
import sys

SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BINARY=Path("/opt/kmj-mail-engine/staging/releases")/SOURCE/"kmj-mail-engine"
DIGEST="dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33"
DATA=Path("/var/lib/kmj-mail-engine/staging/data")
CREDENTIALS=Path("/run/credentials/kmj-mail-engine-recovery.service")

def need(ok):
    if not ok:raise ValueError("RECOVERY_LAUNCH_REFUSED")

def private_credential_access(fd, s, service_uid):
    """Recognize only systemd read-only owner-only or exact named-user ACL."""
    if not os.fstatvfs(fd).f_flag & os.ST_RDONLY:
        return False
    mode=stat.S_IMODE(s.st_mode)
    if mode in (0o400,0o600):
        return s.st_uid==service_uid
    if mode!=0o440 or s.st_uid!=0 or s.st_gid!=0:
        return False
    import struct
    try:
        acl=os.getxattr(fd,"system.posix_acl_access")
        expected={(1,4,0xffffffff),(2,4,service_uid),(4,0,0xffffffff),
                  (16,4,0xffffffff),(32,0,0xffffffff)}
        return (len(acl)==44 and struct.unpack_from("<I",acl)[0]==2
                and set(struct.iter_unpack("<HHI",acl[4:]))==expected)
    except (OSError,ValueError,struct.error):
        return False

def launch():
    acct=pwd.getpwnam("kmjmailstg")
    need(len(sys.argv)==1 and acct.pw_uid>0 and
         os.getuid()==os.geteuid()==acct.pw_uid and
         os.getgid()==os.getegid()==acct.pw_gid)
    need(os.environ.get("CREDENTIALS_DIRECTORY")==str(CREDENTIALS))
    for p in BINARY.parents:
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022)
    fd=os.open(BINARY,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_gid==acct.pw_gid
             and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o550
             and s.st_size==92545472 and hashlib.file_digest(f,"sha256").hexdigest()==DIGEST)
    s=CREDENTIALS.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid in (0,acct.pw_uid) and not s.st_mode&0o022)
    fd=os.open(CREDENTIALS/"recovery-admin",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid in (0,acct.pw_uid)
             and s.st_nlink==1 and 32<=s.st_size<=129)
        need(private_credential_access(f.fileno(),s,acct.pw_uid))
        password=f.read(130).decode("ascii").rstrip("\n")
        need(re.fullmatch("[A-Za-z0-9_-]{32,128}",password) is not None)
    s=DATA.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==acct.pw_uid
         and s.st_gid==acct.pw_gid and stat.S_IMODE(s.st_mode)==0o700)
    cfg=DATA/"recovery-config.json"
    if os.path.lexists(cfg):
        s=cfg.lstat()
        need(stat.S_ISREG(s.st_mode) and s.st_uid==acct.pw_uid and
             s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600)
    env={"PATH":"/usr/bin:/bin","HOME":str(DATA),"LANG":"C",
         "STALWART_HOSTNAME":"mail.kmj-elite-staging.test",
         "STALWART_RECOVERY_MODE":"1","STALWART_RECOVERY_MODE_BIND":"127.0.0.1",
         "STALWART_RECOVERY_MODE_PORT":"28444",
         "STALWART_RECOVERY_ADMIN":"admin:"+password,
         "STALWART_PUBLIC_URL":"https://127.0.0.1:28443"}
    if "NOTIFY_SOCKET" in os.environ:env["NOTIFY_SOCKET"]=os.environ["NOTIFY_SOCKET"]
    # Load fixed root-installed confinement module before applying restrictions.
    import importlib.util
    policy=Path("/usr/local/libexec/kmj-mail-engine/elite-private-network-confinement.py")
    for parent in policy.parents:
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022)
    s=policy.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o7022)
    spec=importlib.util.spec_from_file_location("kmj_mail_network_confinement",policy)
    network=importlib.util.module_from_spec(spec);spec.loader.exec_module(network)
    pg_port=network.read_pg_port(CREDENTIALS/"config.json",acct.pw_uid)
    network.restrict_network(network.PORTS["recovery"],(pg_port,))
    print("KMJ_MAIL_NETWORK_CONFINEMENT=LANDLOCK_TCP_SECCOMP_ACTIVE",flush=True)
    os.chdir(DATA)
    os.execve(BINARY,[str(BINARY),"--config",str(cfg)],env)

if __name__=="__main__":
    try:launch()
    except BaseException:
        print("KMJ_MAIL_RECOVERY_LAUNCH=REFUSED",flush=True)
        sys.exit(2)
