#!/usr/bin/python3
"""Private staging TLS material, separate from production DNS/certificates.

Called only by the admitted, reviewed staging supervisor. Generates a new CA
and short-lived leaf for 127.0.0.1 and the exact .test hostname. Does not
install trust globally, start services, open network connections or publish
keys. Caller supplies an empty, trusted root-only directory.
"""
import hashlib
import os
from pathlib import Path
import stat
import subprocess

HOST="mail.kmj-elite-staging.test"
OPENSSL="/usr/bin/openssl"
NAMES=("ca.pem","server.pem","server.key")

class Refused(ValueError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)
def trusted_directory(root):
    need(root.is_absolute() and root.resolve()==root,"TLS_PATH_INVALID")
    for p in reversed(root.parents):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "TLS_PARENT_UNTRUSTED")
    s=root.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and
         stat.S_IMODE(s.st_mode)==0o700 and not any(root.iterdir()),
         "TLS_DIRECTORY_NOT_EMPTY_OR_TRUSTED")
def run(root,*args):
    p=subprocess.run([OPENSSL,*args],cwd=root,env={"PATH":"/usr/bin:/bin",
        "LC_ALL":"C","HOME":str(root),"OPENSSL_CONF":"/dev/null"},
        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,timeout=40)
    need(p.returncode==0,"OPENSSL_TLS_STEP_FAILED")
def syncdir(root):
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def generate(root):
    root=Path(root)
    need(os.getuid()==os.geteuid()==0,"ROOT_TLS_SUPERVISOR_ONLY")
    trusted_directory(root)
    temporary=("ca.key","ca.srl","server.csr","server.ext")
    previous=os.umask(0o077)
    try:
        with (root/"server.ext").open("x",encoding="ascii") as f:
            f.write("basicConstraints=critical,CA:FALSE\n"
                    "keyUsage=critical,digitalSignature,keyEncipherment\n"
                    "extendedKeyUsage=serverAuth\n"
                    "subjectAltName=IP:127.0.0.1,DNS:"+HOST+"\n")
        run(root,"req","-x509","-newkey","rsa:3072","-nodes",
            "-keyout","ca.key","-out","ca.pem","-days","7","-sha256",
            "-subj","/CN=KMJ Elite Private Staging CA",
            "-addext","basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext","keyUsage=critical,keyCertSign,cRLSign")
        run(root,"req","-new","-newkey","rsa:2048","-nodes",
            "-keyout","server.key","-out","server.csr","-sha256",
            "-subj","/CN="+HOST)
        run(root,"x509","-req","-in","server.csr","-CA","ca.pem",
            "-CAkey","ca.key","-CAcreateserial","-days","3","-sha256",
            "-extfile","server.ext","-out","server.pem")
        for args in (("-verify_ip","127.0.0.1"),("-verify_hostname",HOST)):
            run(root,"verify","-CAfile","ca.pem","-purpose","sslserver",
                *args,"server.pem")
        for name in temporary:(root/name).unlink()
        for name in NAMES:
            fd=os.open(root/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as f:
                s=os.fstat(f.fileno())
                need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1
                     and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<16384,
                     "TLS_FILE_METADATA")
                os.fsync(f.fileno())
        syncdir(root)
        return {"scope":"PRIVATE_TLS_MATERIAL_ONLY",
            "ca_sha256":hashlib.sha256((root/"ca.pem").read_bytes()).hexdigest(),
            "leaf_sha256":hashlib.sha256((root/"server.pem").read_bytes()).hexdigest(),
            "ip_and_hostname_verified":True,"ca_key_retained":False,
            "live_tls_handshake_verified":False,"production_ready":False}
    except BaseException:
        # Directory was empty and root-owned. Remove only our exact files.
        for name in (*temporary,*NAMES):
            p=root/name
            if os.path.lexists(p):p.unlink()
        syncdir(root)
        raise
    finally:os.umask(previous)

# No standalone execution or caller-selectable service.
