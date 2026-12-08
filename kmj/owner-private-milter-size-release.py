#!/usr/bin/python3
"""One reviewed Elite owner command: exact size rollback, then fresh private activation."""
import argparse
import os
from pathlib import Path
import re
import socket
import types

PR=76
HANDOFF="owner-private-milter-release-handoff.py"
RECOVERY="owner-private-milter-size-recovery.py"
REGISTRY="elite-private-milter-registry-transaction.py"
PINS={HANDOFF:"478a283d076916d8e0d8dfdcae2ef133e71f7820",
      RECOVERY:"3a1560f903fa70e31384f2991d69d5fd778323e5",
      REGISTRY:"4347b46d2b19c19ed9ac923a2ba337dd38ef5099"}
INSTALL_PIN="baf2e54194151f9647aa04e3e990a031278fde8e"
CONFIRM="OWNER_RECOVER_SIZE_AND_ACTIVATE_PRIVATE_MILTER_ONLY"
def load_handoff(path):
    # Bootstrap the already reviewed helper from exact root-owned bytes.
    import hashlib
    import stat
    for parent in reversed(path.parents):
        st=parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:
            raise RuntimeError("SIZE_RELEASE_PATH")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno());raw=stream.read(262145)
        if not (stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and
                st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and
                0<st.st_size==len(raw)<=262144):
            raise RuntimeError("SIZE_RELEASE_INODE")
    if hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=PINS[HANDOFF]:
        raise RuntimeError("SIZE_RELEASE_HANDOFF_PIN")
    h=types.ModuleType("reviewed_owner_handoff");h.__file__=str(path)
    exec(compile(raw,str(path),"exec"),h.__dict__)
    return h
def admit(h,root,head):
    h.need(re.fullmatch("[0-9a-f]{40}",head) is not None,"SIZE_RELEASE_HEAD")
    receipt=h.reviewed_admission(PR,head)
    # The exact final reviewed head cannot be embedded in its own bytes.
    # Bind this script and all local inputs to that reviewed source via GET.
    name=Path(__file__).name
    for n in (name,*PINS):
        raw=h.read(root/n,(0o600,),262144)
        h.need(h.fetch("https://raw.githubusercontent.com/"+h.REPO+"/"+head+"/kmj/"+n,262144)==raw,
               "SIZE_RELEASE_REVIEWED_SOURCE_DRIFT")
        if n in PINS:h.need(h.blob(raw)==PINS[n],"SIZE_RELEASE_LOCAL_PIN")
    h.PR=PR;h.HEAD=head
    h.PINS=dict(h.PINS,**{h.INSTALL:INSTALL_PIN,REGISTRY:PINS[REGISTRY]})
    # Verify every source before touching recovery; the original helper repeats
    # this with a new protected stage when it prepares and signs the fresh grant.
    for n,pin in h.PINS.items():
        original=n.startswith("original-")
        ref=h.OLD if original else head
        raw=h.fetch("https://raw.githubusercontent.com/"+h.REPO+"/"+ref+"/kmj/"+n.removeprefix("original-"),262144)
        h.need(h.blob(raw)==pin,"SIZE_RELEASE_FRESH_SOURCE_PIN")
    h.reviewed_admission(h.PREFLIGHT_PR,h.PREFLIGHT_HEAD)
    return receipt
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--head",required=True)
    parser.add_argument("--old-stage",required=True,type=Path)
    parser.add_argument("--owner-key",required=True,type=Path)
    parser.add_argument("--confirm",required=True,choices=[CONFIRM])
    a=parser.parse_args()
    if os.getuid()!=0 or os.geteuid()!=0 or socket.gethostname().split(".")[0]!="KMJ-elite":
        raise RuntimeError("SIZE_RELEASE_ELITE_ROOT")
    os.umask(0o077)
    root=Path(__file__).resolve().parent
    h=load_handoff(root/HANDOFF)
    receipt=admit(h,root,a.head)
    print("SIZE_RELEASE_EXACT_REVIEW_PASS="+str(receipt["head"]),flush=True)
    fd=h.open_root(a.owner_key,(0o400,0o600),16384)
    try:h.matching_key(fd,h.public_pin())
    finally:os.close(fd)
    raw=h.read(root/RECOVERY,(0o600,),262144)
    h.need(h.blob(raw)==PINS[RECOVERY],"SIZE_RELEASE_RECOVERY_PIN")
    r=types.ModuleType("reviewed_size_recovery");r.__file__=str(root/RECOVERY)
    exec(compile(raw,r.__file__,"exec"),r.__dict__)
    r.recover(a.old_stage)
    h.install(a.owner_key,False)
if __name__=="__main__":
    try:main()
    except Exception as e:
        reason=str(e)
        print("SIZE_RELEASE_BLOCKED="+(reason if re.fullmatch("[A-Z0-9_]{1,128}",reason) else type(e).__name__.upper()),flush=True)
        raise SystemExit(2)
