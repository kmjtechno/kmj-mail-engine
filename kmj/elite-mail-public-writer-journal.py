#!/usr/bin/python3
"""Signed maintenance reservation and durable registry write journal.

Library only. A separately reviewed root driver must establish physical
writer exclusion (recovery socket and database access) and verify live
authority. The shared flock is cooperative, NOT an exclusive database
writer guarantee. No service/network/registry changes are made here.
An unresolved reservation is intentionally never removed or replayed.
"""
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import time

SOURCE = "052c22c7e25eb66057a0c99593dc7804e4aadf2a"
ETC = Path("/etc/kmj-mail-engine/production-candidate")
KEY = Path("/etc/kmj-mail-engine/staging/owner-ed25519.pub")
MARKER = "public-registry-writer-reservation.json"
SCOPE = "OWNER_NATIVE_PUBLIC_REGISTRY_MAINTENANCE_ONLY"
CGROUP = "/system.slice/kmj-mail-public-writer.scope"
WINDOW = 1800
HEX = re.compile(r"[a-f0-9]{64}")
SHA = re.compile(r"[a-f0-9]{40}")
ID = re.compile(r"[A-Za-z0-9_-]{1,255}")
PINS = ("driver_sha256", "historical_grant_sha256", "backup_witness_sha256",
        "registry_baseline_sha256", "fence_policy_sha256", "credential_stage_sha256",
        "candidate_instance_sha256", "expected_public_leaf_sha256",
        "writer_exclusion_policy_sha256", "old_tls_material_sha256")
SCHEMAS = {
    "KMJ_STATELESS_LISTENER_CREATE_INTENT_V1": "source_sha name before_sha256 requested",
    "KMJ_STATELESS_LISTENER_OWNED_V1": "source_sha name id before_sha256",
    "KMJ_STATELESS_LISTENER_COMPLETE_V1": "source_sha before after owned registry_cas_supported production_ready",
    "KMJ_STATELESS_LISTENER_DESTROY_INTENT_V1": "source_sha name id before_sha256",
    "KMJ_STATELESS_LISTENER_ROLLBACK_COMPLETE_V1": "record_sha256 registry_readback_restored native_restart_verified production_ready",
    "KMJ_STATELESS_TLS_INTENT_V1": "source_sha phase certificate_id old_leaf_sha256 expected_public_leaf_sha256",
    "KMJ_STATELESS_TLS_COMPLETE_V1": "source_sha phase certificate_id certificate_readback_verified old_leaf_sha256 expected_public_leaf_sha256 registry_cas_supported private_key_readback_verified native_restart_verified production_ready",
}
MAX_ENTRY = 131072
MAX_ENTRIES = 64

class Refused(RuntimeError):
    pass

def need(ok, code):
    if not ok:
        raise Refused(code)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",",":"), allow_nan=False)+"\n").encode()

def strict(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_ENTRY, "WRITER_JSON_BOUND")
    def unique(pairs):
        out = {}
        for k,v in pairs:
            need(k not in out, "WRITER_JSON_DUPLICATE")
            out[k] = v
        return out
    def invalid(_):
        raise Refused("WRITER_JSON_NONFINITE")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)

def directory(path, private=False):
    for p in (*reversed(path.parents), path):
        s = p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid == s.st_gid == 0
             and not s.st_mode & 0o022, "WRITER_ROOT_DIRECTORY")
    if private:
        need(stat.S_IMODE(path.lstat().st_mode) == 0o700, "WRITER_PRIVATE_DIRECTORY")

def read_at(fd, name, modes, maximum=MAX_ENTRY):
    need(type(name) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",name)
         and name not in (".",".."), "WRITER_FILE_NAME")
    f = os.open(name, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(f,"rb") as stream:
        s = os.fstat(stream.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == s.st_gid == 0 and s.st_nlink == 1
             and stat.S_IMODE(s.st_mode) in modes and 0 < s.st_size <= maximum,
             "WRITER_FILE_IDENTITY")
        raw = stream.read(maximum+1)
        after = os.fstat(stream.fileno())
        need(len(raw)==s.st_size and (s.st_size,s.st_mtime_ns,s.st_ctime_ns)
             == (after.st_size,after.st_mtime_ns,after.st_ctime_ns), "WRITER_FILE_DRIFT")
        return raw

def write_new(fd, name, raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_ENTRY, "WRITER_ENTRY_BOUND")
    f = os.open(name, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o400, dir_fd=fd)
    with os.fdopen(f,"wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(fd)
    need(read_at(fd,name,(0o400,)) == raw, "WRITER_WRITE_READBACK")

def signature(key, raw, sig):
    need(len(sig)==64 and 0 < len(key) <= 4096, "WRITER_SIGNATURE_FORMAT")
    with tempfile.TemporaryFile() as k, tempfile.TemporaryFile() as d, tempfile.TemporaryFile() as s:
        for f,value in ((k,key),(d,raw),(s,sig)):
            f.write(value); f.flush(); f.seek(0)
        fds = (k.fileno(),d.fileno(),s.fileno())
        result = subprocess.run(["/usr/bin/openssl","pkeyutl","-verify","-rawin","-pubin",
            "-inkey",f"/proc/self/fd/{fds[0]}","-in",f"/proc/self/fd/{fds[1]}",
            "-sigfile",f"/proc/self/fd/{fds[2]}"],pass_fds=fds,stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,check=False,
            env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        need(result.returncode==0,"WRITER_SIGNATURE_INVALID")

def validate(raw, expected, now):
    doc = strict(raw)
    fields = {"schema","scope","host","source_sha","operation","attempt",
              "owner_public_key_sha256","module_git_blobs","issued_at","expires_at",
              "public_cutover"} | set(PINS)
    need(type(doc) is dict and type(expected) is dict and set(doc)==set(expected)==fields
         and all(type(doc[k]) is type(v) and doc[k]==v for k,v in expected.items()
                 if k not in ("issued_at","expires_at")), "WRITER_GRANT_DRIFT")
    need(doc["schema"]=="KMJ_PUBLIC_WRITER_GRANT_V1" and doc["scope"]==SCOPE
         and doc["host"]=="KMJ-elite" and doc["source_sha"]==SOURCE
         and doc["operation"] in ("apply","rollback")
         and doc["public_cutover"] is False
         and type(doc["attempt"]) is str
         and re.fullmatch(r"kmj-mail-public-writer\.[A-Za-z0-9]{8,32}",doc["attempt"]),
         "WRITER_GRANT_SCOPE")
    need(all(type(doc[k]) is str and HEX.fullmatch(doc[k])
             for k in (*PINS,"owner_public_key_sha256")), "WRITER_GRANT_PIN")
    pins=doc["module_git_blobs"]
    need(type(pins) is dict and 2<=len(pins)<=32 and all(
         type(k) is str and re.fullmatch(r"elite-[a-z0-9-]+\.py",k)
         and type(v) is str and SHA.fullmatch(v) for k,v in pins.items()),
         "WRITER_MODULE_PINS")
    issued,expires=doc["issued_at"],doc["expires_at"]
    need(type(issued) is type(expires) is int and 0<issued<=now<expires<=issued+WINDOW
         and expires<=expected["expires_at"],"WRITER_GRANT_WINDOW")
    return doc

def safe_row(row):
    need(type(row) is dict and row.get("schema") in SCHEMAS
         and row.get("public_cutover") is False and row.get("source_sha",SOURCE)==SOURCE,
         "WRITER_JOURNAL_SCOPE")
    need(set(row)=={"schema","public_cutover"}|set(SCHEMAS[row["schema"]].split()),
         "WRITER_JOURNAL_FIELDS")
    for k in ("registry_cas_supported","native_restart_verified","production_ready","private_key_readback_verified"):
        if k in row:need(row[k] is False,"WRITER_JOURNAL_FALSE_CLAIM")
    # Recursively exclude secret fields and PEM material even if a future
    # caller accidentally includes an entire registry request in a receipt.
    def walk(v,depth=0):
        need(depth<=12,"WRITER_JOURNAL_DEPTH")
        if type(v) is dict:
            for k,x in v.items():
                need(type(k) is str and (k=="private_key_readback_verified" and x is False or not any(s in k.lower() for s in
                     ("password","privatekey","private_key","secret","credential","authorization"))),
                     "WRITER_JOURNAL_SECRET_FIELD")
                walk(x,depth+1)
        elif type(v) is list:
            for x in v: walk(x,depth+1)
        elif type(v) is str:
            need(len(v)<=1024 and "-----BEGIN" not in v and "\n" not in v,
                 "WRITER_JOURNAL_STRING")
        else:
            need(v is None or type(v) in (int,bool), "WRITER_JOURNAL_TYPE")
    walk(row)
    need(len(canonical(row))<=MAX_ENTRY//2,"WRITER_JOURNAL_BOUND")

class Reservation:
    """One-shot reservation; keep marker and journal even after failure.

    expected and authority must be obtained by the pinned host driver from
    actual predecessor evidence, not from the grant itself. physical() must
    independently recheck writer exclusion in the recovery environment.
    This class never interprets a callback as proof of physical exclusion.
    """
    def __init__(self, attempt, expected, historical_key_hash, authority, physical):
        need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
             and Path("/proc/self/cgroup").read_text()=="0::"+CGROUP+"\n",
             "WRITER_ELITE_SCOPE")
        need(isinstance(attempt,Path) and type(expected) is dict,"WRITER_ATTEMPT_TYPE")
        need(attempt.parent==Path("/root") and attempt.name==expected.get("attempt")
             and callable(authority) and callable(physical), "WRITER_ATTEMPT_SCOPE")
        directory(attempt,True); directory(ETC); directory(KEY.parent)
        self.attempt,self.expected,self.authority,self.physical=attempt,copy.deepcopy(expected),authority,physical
        self.efd=self.afd=self.jfd=None
        self.pid=os.getpid()
        self.closed=False; self.poisoned=False; self.entries=[]
        try:
            self.efd=os.open(ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            fcntl.flock(self.efd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.afd=os.open(attempt,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            kfd=os.open(KEY.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:self.key=read_at(kfd,KEY.name,(0o400,0o444,0o600,0o644),4096)
            finally:os.close(kfd)
            need(sha(self.key)==historical_key_hash==expected.get("owner_public_key_sha256"),
                 "WRITER_HISTORICAL_KEY_PIN")
            self.raw=read_at(self.afd,"writer-grant.json",(0o400,))
            self.sig=read_at(self.afd,"writer-grant.sig",(0o400,),64)
            self.doc=validate(self.raw,self.expected,int(time.time()))
            signature(self.key,self.raw,self.sig)
            need(self.authority() is True,"WRITER_PREDECESSOR_AUTHORITY")
            self.marker=canonical({"schema":"KMJ_PUBLIC_WRITER_RESERVATION_V1",
                "grant_sha256":sha(self.raw),"attempt":attempt.name,
                "operation":self.doc["operation"],"public_cutover":False})
            # Existing unresolved or completed marker is not replaced here.
            write_new(self.efd,MARKER,self.marker)
            os.mkdir("writer-journal",mode=0o700,dir_fd=self.afd)
            os.fsync(self.afd)
            self.jfd=os.open("writer-journal",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=self.afd)
        except BaseException:
            self.close(); raise
    def check(self):
        need(not self.closed and not self.poisoned and self.pid==os.getpid(),"WRITER_LEASE_STATE")
        for fd,path in ((self.efd,ETC),(self.afd,self.attempt),(self.jfd,self.attempt/"writer-journal")):
            s,t=os.fstat(fd),path.lstat()
            need(stat.S_ISDIR(t.st_mode) and (s.st_dev,s.st_ino)==(t.st_dev,t.st_ino)
                 and t.st_uid==t.st_gid==0 and not t.st_mode&0o022,"WRITER_DIRECTORY_DRIFT")
        need(read_at(self.efd,MARKER,(0o400,))==self.marker
             and read_at(self.afd,"writer-grant.json",(0o400,))==self.raw
             and read_at(self.afd,"writer-grant.sig",(0o400,),64)==self.sig,
             "WRITER_AUTHORITY_DRIFT")
        kfd=os.open(KEY.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:need(read_at(kfd,KEY.name,(0o400,0o444,0o600,0o644),4096)==self.key,
                 "WRITER_OWNER_KEY_DRIFT")
        finally:os.close(kfd)
        validate(self.raw,self.expected,int(time.time()))
        need(self.authority() is True,"WRITER_PREDECESSOR_AUTHORITY")
        return True
    def guard(self):
        try:
            self.check()
            need(self.physical() is True,"WRITER_PHYSICAL_EXCLUSION_REQUIRED")
            self.verify_journal()
            return True
        except BaseException:
            self.poisoned=True
            raise
    def verify_journal(self):
        names=[f"{i:04d}.json" for i in range(1,len(self.entries)+1)]
        need(sorted(os.listdir(self.jfd))==names,"WRITER_JOURNAL_UNEXPECTED_ENTRY")
        for name,digest in zip(names,self.entries):
            need(sha(read_at(self.jfd,name,(0o400,)))==digest,"WRITER_JOURNAL_DRIFT")
    def journal(self,row):
        try:
            self.guard();safe_row(row)
            need(len(self.entries)<MAX_ENTRIES,"WRITER_JOURNAL_LIMIT")
            entry=canonical({"schema":"KMJ_PUBLIC_WRITER_JOURNAL_ENTRY_V1",
                "sequence":len(self.entries)+1,"previous_sha256":self.entries[-1] if self.entries else None,
                "grant_sha256":sha(self.raw),"row":row})
            # Validate the entire prospective transaction prefix before
            # the durable append. A malformed or repeated intent poisons
            # the reservation before a caller can proceed with another write.
            previous = tuple(read_at(self.jfd, f"{i:04d}.json", (0o400,))
                             for i in range(1, len(self.entries)+1))
            inspect_journal((*previous, entry),
                expected_grant_sha256=sha(self.raw), operation=self.doc["operation"],
                expected_tail_sha256=sha(entry))
            write_new(self.jfd,f"{len(self.entries)+1:04d}.json",entry)
            self.entries.append(sha(entry))
            self.guard()
            return True
        except BaseException:
            self.poisoned=True
            raise
    def close(self):
        self.closed=True
        for name in ("jfd","afd","efd"):
            fd=getattr(self,name,None)
            if fd is not None:
                os.close(fd);setattr(self,name,None)
        # No unlink, marker removal, automatic restart, or replay.
    def __enter__(self):return self
    def __exit__(self,*_):self.close()


# Historical journal inspection is deliberately independent of the live
# Reservation object: a crash loses its in-memory digests and lease.
PROXY_NAMES = tuple("kmj-public-proxy-" + name for name in
                    ("smtp25", "submission465", "submission587", "imaps993"))


def inspect_journal(entries, *, expected_grant_sha256, operation,
                    expected_tail_sha256=None):
    """Inspect a bounded immutable snapshot, never resume or release a writer.

    The caller must obtain the grant digest and any tail anchor independently.
    A hash chain without a trusted tail cannot establish completeness or
    authenticity. Even a complete record does not establish current registry
    state, physical writer exclusion, restart, rollback or delivery. An
    interrupted write (including an acknowledged create) is not replayable.
    This function has no filesystem, network or service side effects.
    """
    def hex_value(v):
        return type(v) is str and HEX.fullmatch(v) is not None

    def id_value(v):
        return type(v) is str and ID.fullmatch(v) is not None

    def insist(ok):
        need(ok, "WRITER_INSPECTION_TRANSACTION_DRIFT")

    need(type(entries) in (list, tuple) and len(entries) <= MAX_ENTRIES
         and hex_value(expected_grant_sha256)
         and type(operation) is str and operation in ("apply", "rollback")
         and (expected_tail_sha256 is None or hex_value(expected_tail_sha256)),
         "WRITER_INSPECTION_SCOPE")

    tail = None
    tls = None
    tls_complete = False
    listener_complete = False
    pending_create = None
    create_pairs = []
    destroys = []
    listener_started = False

    def listener_open():
        return listener_started and not listener_complete

    for index, raw in enumerate(entries, 1):
        entry = strict(raw)
        need(type(entry) is dict and set(entry) == {
            "schema", "sequence", "previous_sha256", "grant_sha256", "row"}
             and entry["schema"] == "KMJ_PUBLIC_WRITER_JOURNAL_ENTRY_V1"
             and type(entry["sequence"]) is int and entry["sequence"] == index
             and entry["previous_sha256"] == tail
             and entry["grant_sha256"] == expected_grant_sha256
             and canonical(entry) == raw,
             "WRITER_INSPECTION_CHAIN")
        row = entry["row"]
        need(type(row) is dict and type(row.get("schema")) is str,
             "WRITER_INSPECTION_ROW")
        safe_row(row)
        kind = row["schema"]

        if kind == "KMJ_STATELESS_TLS_INTENT_V1":
            insist(not listener_open() and tls is None and not tls_complete
                   and row["phase"] == operation and id_value(row["certificate_id"])
                   and hex_value(row["old_leaf_sha256"])
                   and hex_value(row["expected_public_leaf_sha256"])
                   and row["old_leaf_sha256"] != row["expected_public_leaf_sha256"])
            tls = row
        elif kind == "KMJ_STATELESS_TLS_COMPLETE_V1":
            insist(tls is not None and not tls_complete
                   and row["certificate_readback_verified"] is True
                   and all(row[k] == tls[k] for k in
                           ("phase", "certificate_id", "old_leaf_sha256",
                            "expected_public_leaf_sha256")))
            tls_complete = True
        elif kind == "KMJ_STATELESS_LISTENER_CREATE_INTENT_V1":
            insist(operation == "apply" and not listener_complete
                   and (tls is None or tls_complete) and pending_create is None
                   and len(create_pairs) < len(PROXY_NAMES)
                   and row["name"] == PROXY_NAMES[len(create_pairs)]
                   and hex_value(row["before_sha256"])
                   and type(row["requested"]) is dict
                   and row["requested"].get("name") == row["name"]
                   and "id" not in row["requested"])
            pending_create = row
            listener_started = True
        elif kind == "KMJ_STATELESS_LISTENER_OWNED_V1":
            insist(operation == "apply" and pending_create is not None
                   and id_value(row["id"])
                   and row["id"] not in [ack["id"] for _, ack in create_pairs]
                   and row["name"] == pending_create["name"]
                   and row["before_sha256"] == pending_create["before_sha256"])
            create_pairs.append((pending_create, row))
            pending_create = None
        elif kind == "KMJ_STATELESS_LISTENER_COMPLETE_V1":
            insist(operation == "apply" and not listener_complete
                   and pending_create is None and len(create_pairs) == len(PROXY_NAMES)
                   and type(row["before"]) is dict and len(row["before"]) == 3
                   and type(row["after"]) is dict and type(row["owned"]) is dict)
            state = copy.deepcopy(row["before"])
            insist(all(id_value(k) and type(v) is dict and v.get("id") == k
                       for k, v in state.items()))
            owned = {}
            for intent, ack in create_pairs:
                insist(sha(canonical(state)) == intent["before_sha256"]
                       and ack["id"] not in state)
                state[ack["id"]] = {"id": ack["id"], **intent["requested"]}
                owned[intent["name"]] = ack["id"]
            insist(canonical(row["after"]) == canonical(state)
                   and canonical(row["owned"]) == canonical(owned))
            listener_complete = True
        elif kind == "KMJ_STATELESS_LISTENER_DESTROY_INTENT_V1":
            insist(operation == "rollback" and not listener_complete
                   and (tls is None or tls_complete)
                   and len(destroys) < len(PROXY_NAMES)
                   and row["name"] == PROXY_NAMES[-1-len(destroys)]
                   and id_value(row["id"]) and row["id"] not in destroys
                   and hex_value(row["before_sha256"]))
            destroys.append(row["id"])
            listener_started = True
        elif kind == "KMJ_STATELESS_LISTENER_ROLLBACK_COMPLETE_V1":
            insist(operation == "rollback" and not listener_complete
                   and len(destroys) == len(PROXY_NAMES)
                   and hex_value(row["record_sha256"])
                   and row["registry_readback_restored"] is True)
            listener_complete = True
        else:
            raise Refused("WRITER_INSPECTION_ROW")
        tail = sha(raw)

    if expected_tail_sha256 is not None:
        need(tail == expected_tail_sha256, "WRITER_INSPECTION_TAIL_DRIFT")
    incomplete = listener_open() or (tls is not None and not tls_complete)
    if incomplete:
        state = "INCOMPLETE_TRANSACTION_RECONCILIATION_REQUIRED"
    elif tls_complete and listener_complete:
        state = "BOTH_COMPLETION_RECORDS_PRESENT"
    elif tls_complete or listener_complete:
        state = "PARTIAL_COMPLETION_RECORDS_PRESENT"
    else:
        state = "NO_JOURNAL_ENTRIES"
    return {
        "schema": "KMJ_PUBLIC_WRITER_JOURNAL_INSPECTION_V1",
        "state": state,
        "entry_count": len(entries),
        "tail_anchor_matched": expected_tail_sha256 is not None,
        "listener_completion_record_present": listener_complete,
        "tls_completion_record_present": tls_complete,
        "reconciliation_required": True,
        "grant_signature_verified": False,
        "physical_writer_exclusion_verified": False,
        "registry_readback_verified": False,
        "native_restart_verified": False,
        "rollback_verified": False,
        "replay_authorized": False,
        "reservation_release_authorized": False,
        "public_cutover": False,
        "production_ready": False,
    }


def _directory_identity(fd, path, private=False):
    """Correlate an opened directory with the current no-follow path."""
    a, b = os.fstat(fd), path.lstat()
    need(stat.S_ISDIR(a.st_mode) and stat.S_ISDIR(b.st_mode)
         and (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
         and a.st_uid == a.st_gid == b.st_uid == b.st_gid == 0
         and not (a.st_mode | b.st_mode) & 0o7022
         and (not private or stat.S_IMODE(a.st_mode) == stat.S_IMODE(b.st_mode) == 0o700),
         "WRITER_SNAPSHOT_DIRECTORY_DRIFT")


def _read_journal_entries(fd):
    names = sorted(os.listdir(fd))
    need(len(names) <= MAX_ENTRIES
         and names == [f"{i:04d}.json" for i in range(1, len(names)+1)],
         "WRITER_SNAPSHOT_ENTRY_SET")
    result = tuple(read_at(fd, name, (0o400,)) for name in names)
    need(sorted(os.listdir(fd)) == names, "WRITER_SNAPSHOT_ENTRY_DRIFT")
    return result


def capture_reserved_journal(attempt_name, *, expected_grant_sha256,
                             expected_owner_key_sha256, operation,
                             expected_tail_sha256=None):
    """Fixed Elite root-only historical observation; never a recovery executor.

    Caller pins the historical grant and owner key from independent evidence.
    The expired grant can be authenticated historically but cannot authorize
    any new operation. An optional independent tail anchor detects truncation.
    The existing cooperative directory lock is held only during observation;
    it cannot prove exclusive database access or current registry state.
    No raw rows, credentials, paths, grant bytes or private data are returned.
    """
    need(os.getuid() == os.geteuid() == 0
         and socket.gethostname().split(".")[0] == "KMJ-elite",
         "WRITER_SNAPSHOT_ELITE_ROOT")
    need(type(attempt_name) is str
         and re.fullmatch(r"kmj-mail-public-writer\.[A-Za-z0-9]{8,32}", attempt_name)
         and type(expected_grant_sha256) is str and HEX.fullmatch(expected_grant_sha256)
         and type(expected_owner_key_sha256) is str and HEX.fullmatch(expected_owner_key_sha256)
         and operation in ("apply", "rollback")
         and (expected_tail_sha256 is None or
              type(expected_tail_sha256) is str and HEX.fullmatch(expected_tail_sha256)),
         "WRITER_SNAPSHOT_SCOPE")
    attempt = Path("/root") / attempt_name
    efd = afd = kfd = jfd = None
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        directory(ETC)
        directory(attempt, True)
        directory(KEY.parent)
        efd = os.open(ETC, flags)
        # The same cooperative lock as the writer. Never wait or claim it.
        try:
            fcntl.flock(efd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("WRITER_SNAPSHOT_ACTIVE_RESERVATION") from None
        afd = os.open(attempt, flags)
        kfd = os.open(KEY.parent, flags)
        _directory_identity(efd, ETC)
        _directory_identity(afd, attempt, True)
        _directory_identity(kfd, KEY.parent)
        key = read_at(kfd, KEY.name, (0o400, 0o444, 0o600, 0o644), 4096)
        grant = read_at(afd, "writer-grant.json", (0o400,))
        sig = read_at(afd, "writer-grant.sig", (0o400,), 64)
        need(sha(key) == expected_owner_key_sha256
             and sha(grant) == expected_grant_sha256, "WRITER_SNAPSHOT_PIN_DRIFT")
        doc = strict(grant)
        need(type(doc) is dict and type(doc.get("issued_at")) is int
             and doc.get("attempt") == attempt_name and doc.get("operation") == operation
             and doc.get("owner_public_key_sha256") == expected_owner_key_sha256,
             "WRITER_SNAPSHOT_GRANT_SCOPE")
        # Shape and historical time-window validation only; never extend
        # an expired grant or treat caller-supplied time as live authority.
        validate(grant, doc, doc["issued_at"])
        signature(key, grant, sig)
        marker = canonical({"schema": "KMJ_PUBLIC_WRITER_RESERVATION_V1",
                            "grant_sha256": expected_grant_sha256,
                            "attempt": attempt_name, "operation": operation,
                            "public_cutover": False})
        need(read_at(efd, MARKER, (0o400,)) == marker, "WRITER_SNAPSHOT_MARKER_DRIFT")
        journal_path = attempt / "writer-journal"
        try:
            jfd = os.open("writer-journal", flags, dir_fd=afd)
        except FileNotFoundError:
            jfd = None
        if jfd is None:
            # Marker can survive a crash before the journal directory exists.
            # An absent directory is uncertainty, not an empty safe operation.
            entries = ()
        else:
            _directory_identity(jfd, journal_path, True)
            entries = _read_journal_entries(jfd)
        result = inspect_journal(entries,
            expected_grant_sha256=expected_grant_sha256,
            operation=operation, expected_tail_sha256=expected_tail_sha256)
        _directory_identity(efd, ETC)
        _directory_identity(afd, attempt, True)
        _directory_identity(kfd, KEY.parent)
        need(read_at(efd, MARKER, (0o400,)) == marker
             and read_at(afd, "writer-grant.json", (0o400,)) == grant
             and read_at(afd, "writer-grant.sig", (0o400,), 64) == sig
             and read_at(kfd, KEY.name, (0o400, 0o444, 0o600, 0o644), 4096) == key,
             "WRITER_SNAPSHOT_AUTHORITY_DRIFT")
        if jfd is None:
            try:
                os.stat("writer-journal", dir_fd=afd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise Refused("WRITER_SNAPSHOT_DIRECTORY_APPEARED")
        else:
            _directory_identity(jfd, journal_path, True)
            need(_read_journal_entries(jfd) == entries, "WRITER_SNAPSHOT_ENTRY_DRIFT")
            _directory_identity(jfd, journal_path, True)
        result.update({
            "historical_grant_signature_verified": True,
            "live_grant_verified": False,
            "cooperative_lock_observed": True,
            "journal_directory_present": jfd is not None,
            "snapshot_readback_matched": True,
            "host_mutation": False,
        })
        return result
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        raise Refused("WRITER_SNAPSHOT_READ_REFUSED") from None
    finally:
        for fd in (jfd, kfd, afd, efd):
            if fd is not None:
                os.close(fd)
