#!/usr/bin/python3
"""Signed stateless native prebind start guard and 7-port loopback launcher.

Successor to elite-mail-public-native-prebind.py for Stalwart 1.2.0 stateless
registry (KMJ_NATIVE_PREBIND_REGISTRY_WITNESS_V2). Preserves every historical
unit, grant, profile, binary and scanner source untouched. No public port bind,
no Internet egress, no DNS change, and no Postfix cutover.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types

BASE = Path("/usr/local/libexec/kmj-mail-engine")
SELF = BASE / "elite-mail-public-stateless-prebind-start.py"
UNIT = "kmj-mail-engine-production-candidate.service"
DROPIN = Path("/etc/systemd/system") / (UNIT + ".d") / "98-kmj-public-prebind.conf"
CGROUP = "/system.slice/" + UNIT
DIR = Path("/etc/kmj-mail-engine/production-candidate/public-prebind")
PROXY_DIR = Path("/etc/kmj-mail-engine/public-proxy")
CERT_NAME = "kmj-public-fullchain.pem"
KEY_NAME = "kmj-public-privkey.pem"
CERT = PROXY_DIR / CERT_NAME
KEY = PROXY_DIR / KEY_NAME
MARKER = "stateless-prebind-invocation.json"
SOURCE = "052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BIND = (3527, 3528, 3529, 3530, 3993, 3994, 38443)
CONNECT = (55433, 38891)
HEX = re.compile(r"[a-f0-9]{64}")

class Refused(RuntimeError):
    pass

def need(ok, code):
    if not ok:
        raise Refused(code)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()

def strict(raw, maximum=65536):
    need(type(raw) is bytes and 0 < len(raw) <= maximum, "STATELESS_PREBIND_JSON_BOUND")
    def unique(pairs):
        out = {}
        for k, v in pairs:
            need(k not in out, "STATELESS_PREBIND_JSON_DUPLICATE")
            out[k] = v
        return out
    def invalid(_):
        raise Refused("STATELESS_PREBIND_JSON_NONFINITE")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)

def trusted(path, mode, maximum=262144, gid=0):
    for p in (*reversed(path.parents), path.parent):
        s = p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
             "STATELESS_PREBIND_PARENT")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_gid == gid
             and s.st_nlink == 1 and stat.S_IMODE(s.st_mode) == mode
             and 0 < s.st_size <= maximum, "STATELESS_PREBIND_FILE_ID")
        raw = f.read(maximum + 1)
        need(len(raw) == s.st_size, "STATELESS_PREBIND_FILE_DRIFT")
        return raw

def dropin():
    return (
        "[Unit]\n"
        "Requires=kmj-mail-public-proxy-fence.service\n"
        "After=kmj-mail-public-proxy-fence.service\n"
        "[Service]\n"
        "LoadCredential=" + CERT_NAME + ":" + str(CERT) + "\n"
        "LoadCredential=" + KEY_NAME + ":" + str(KEY) + "\n"
        "ExecStartPre=\n"
        "ExecStartPre=+/usr/bin/python3 -I -B " + str(SELF) + " --authorize-systemd-start\n"
        "ExecStart=\n"
        "ExecStart=/usr/bin/python3 -I -B " + str(SELF) + " --prebind-child\n"
    ).encode("ascii")

def validate_grant(raw, now, owner_key_sha):
    doc = strict(raw, 8192)
    req_hashes = {
        "helper_sha256", "dropin_sha256", "config_sha256",
        "cert_sha256", "key_sha256", "leaf_sha256",
        "historical_milter_grant_sha256", "historical_milter_receipt_sha256",
        "registry_witness_sha256", "backup_witness_sha256",
    }
    need(type(doc) is dict and set(doc) == {
        "schema", "scope", "host", "source_sha", "owner_public_key_sha256",
        "issued_at", "expires_at", "hashes", "registry_cas_supported",
        "internet_egress_authorized", "public_cutover",
    }, "STATELESS_PREBIND_GRANT_SHAPE")
    need(doc["schema"] == "KMJ_STATELESS_PREBIND_START_GRANT_V1"
         and doc["scope"] == "NATIVE_LOOPBACK_PREBIND_ONLY"
         and doc["host"] == "KMJ-elite" and doc["source_sha"] == SOURCE
         and doc["owner_public_key_sha256"] == owner_key_sha
         and doc["registry_cas_supported"] is False
         and doc["internet_egress_authorized"] is False
         and doc["public_cutover"] is False, "STATELESS_PREBIND_GRANT_SCOPE")
    h = doc["hashes"]
    need(type(h) is dict and set(h) == req_hashes
         and all(type(h[k]) is str and HEX.fullmatch(h[k]) for k in req_hashes),
         "STATELESS_PREBIND_GRANT_HASHES")
    issued, expires = doc["issued_at"], doc["expires_at"]
    need(type(issued) is int and type(expires) is int
         and 0 < issued <= now < expires <= issued + 30 * 86400,
         "STATELESS_PREBIND_GRANT_WINDOW")
    return doc

def load_module(path, mode=0o444):
    raw = trusted(path, mode)
    mod = types.ModuleType(path.stem.replace("-", "_"))
    mod.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), mod.__dict__)
    return mod, raw

def make_marker(own, grant_raw, doc, inv, now):
    h = doc["hashes"]
    return {
        "schema": "KMJ_STATELESS_PREBIND_INVOCATION_V1",
        "scope": "NATIVE_LOOPBACK_PREBIND_ONLY",
        "helper_sha256": sha(own),
        "grant_sha256": sha(grant_raw),
        "config_sha256": h["config_sha256"],
        "cert_sha256": h["cert_sha256"],
        "key_sha256": h["key_sha256"],
        "invocation": inv,
        "bind_ports": list(BIND),
        "connect_ports": list(CONNECT),
        "issued_at": now,
        "expires_at": now + 300,
        "internet_egress_authorized": False,
        "public_cutover": False,
    }

def check_marker(raw, own, inv, now):
    d = strict(raw, 8192)
    fixed = {
        "schema": "KMJ_STATELESS_PREBIND_INVOCATION_V1",
        "scope": "NATIVE_LOOPBACK_PREBIND_ONLY",
        "helper_sha256": sha(own),
        "invocation": inv,
        "bind_ports": list(BIND),
        "connect_ports": list(CONNECT),
        "internet_egress_authorized": False,
        "public_cutover": False,
    }
    keys = {"grant_sha256", "config_sha256", "cert_sha256", "key_sha256"}
    need(type(d) is dict and set(d) == set(fixed) | keys | {"issued_at", "expires_at"}
         and all(type(d[k]) is type(v) and d[k] == v for k, v in fixed.items())
         and all(type(d[k]) is str and HEX.fullmatch(d[k]) for k in keys)
         and type(d["issued_at"]) is int and type(d["expires_at"]) is int
         and d["issued_at"] <= now < d["expires_at"] <= d["issued_at"] + 300,
         "STATELESS_PREBIND_MARKER")
    return d

def verify_sig(pub, raw, sig):
    need(len(sig) == 64 and 0 < len(pub) <= 4096, "STATELESS_PREBIND_SIG_FORMAT")
    with tempfile.TemporaryFile() as k, tempfile.TemporaryFile() as d, tempfile.TemporaryFile() as s:
        for f, b in ((k, pub), (d, raw), (s, sig)):
            f.write(b); f.flush(); f.seek(0)
        fds = (k.fileno(), d.fileno(), s.fileno())
        res = subprocess.run([
            "/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
            "-inkey", f"/proc/self/fd/{fds[0]}", "-in", f"/proc/self/fd/{fds[1]}",
            "-sigfile", f"/proc/self/fd/{fds[2]}",
        ], pass_fds=fds, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=10, check=False,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        need(res.returncode == 0, "STATELESS_PREBIND_SIG_INVALID")

def authorize():
    need(os.getuid() == os.geteuid() == 0 and Path(__file__).resolve() == SELF
         and socket.gethostname().split(".")[0] == "KMJ-elite",
         "STATELESS_PREBIND_ELITE_ROOT")
    a, _ = load_module(BASE / "elite-private-milter-admission-contract.py")
    g, _ = load_module(BASE / "elite-private-milter-durable-start.py")
    handoff, _ = load_module(BASE / "elite-mail-public-stateless-prebind-handoff.py")
    d, p, _boot, pins, until = a.original_authority()
    admission = p.old("elite-private-runtime-install.py").load_admission()
    with admission.trusted_file(admission.KEY, 4096) as f:
        pub = f.read(4097)
    need(sha(pub) == pins["owner_public_key_sha256"], "STATELESS_PREBIND_OWNER_KEY")
    raw = trusted(DIR / "stateless-prebind-grant.json", 0o400, 8192)
    sig = trusted(DIR / "stateless-prebind-grant.sig", 0o400, 64)
    doc = validate_grant(raw, int(time.time()), sha(pub))
    need(doc["expires_at"] <= until, "STATELESS_PREBIND_WINDOW")
    verify_sig(pub, raw, sig)
    h = doc["hashes"]
    own = trusted(SELF, 0o444)
    drop = trusted(DROPIN, 0o644, 65536)
    need(sha(own) == h["helper_sha256"] and drop == dropin()
         and sha(drop) == h["dropin_sha256"], "STATELESS_PREBIND_ARTIFACT_PIN")
    old_grant = trusted(g.ADMISSION / "grant.json", 0o400, 8192)
    old_receipt = trusted(g.ADMISSION / "registry-receipt.json", 0o400, 8192)
    need(sha(old_grant) == h["historical_milter_grant_sha256"]
         and sha(old_receipt) == h["historical_milter_receipt_sha256"],
         "STATELESS_PREBIND_HISTORICAL_PIN")
    cfg = p.read(p.ETC / "config.json", 8192, 0o600)
    need(sha(cfg) == h["config_sha256"], "STATELESS_PREBIND_CONFIG_PIN")
    cert = trusted(CERT, 0o400, 65536)
    key = trusted(KEY, 0o400, 65536)
    need(sha(cert) == h["cert_sha256"] and sha(key) == h["key_sha256"],
         "STATELESS_PREBIND_TLS_PIN")
    reg_raw = trusted(DIR / "registry-witness.json", 0o400, 65536)
    bak_raw = trusted(DIR / "backup-witness.json", 0o400, 65536)
    need(sha(reg_raw) == h["registry_witness_sha256"]
         and sha(bak_raw) == h["backup_witness_sha256"],
         "STATELESS_PREBIND_WITNESS_PIN")
    reg_doc = handoff.validate_v2_witness(
        strict(reg_raw, 65536),
        expected_milter_id=a.strict(old_receipt)["milter_id"],
        expected_cert_id=strict(reg_raw, 65536)["readback"]["certificate_id"],
    )
    need(reg_doc["public_cutover"] is False, "STATELESS_PREBIND_NO_CUTOVER")
    acct = pwd.getpwnam(p.USER)
    parent = p.RUNTIME.parent
    d.root_directory(parent, 0o750, acct.pw_gid)
    out = parent / MARKER
    if os.path.lexists(out):
        os.unlink(out)
    p.write(out, canonical(make_marker(own, raw, doc, g.invocation(), int(time.time()))),
            0o440, acct.pw_gid)
    print("KMJ_STATELESS_PREBIND_START=SIGNED_LOOPBACK_ONLY", flush=True)

def credential(p, acct, name):
    need(name in (CERT_NAME, KEY_NAME), "STATELESS_PREBIND_CRED_NAME")
    directory = Path("/run/credentials") / UNIT
    need(os.environ.get("CREDENTIALS_DIRECTORY") == str(directory),
         "STATELESS_PREBIND_CRED_DIR")
    guard = p.old("elite-private-recovery-launch.py")
    fd = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and 0 < s.st_size <= 65536
             and guard.private_credential_access(f.fileno(), s, acct.pw_uid),
             "STATELESS_PREBIND_CRED_ACCESS")
        raw = f.read(65537)
    need(len(raw) == s.st_size, "STATELESS_PREBIND_CRED_DRIFT")
    return raw

def launch():
    need(Path(__file__).resolve() == SELF
         and socket.gethostname().split(".")[0] == "KMJ-elite",
         "STATELESS_PREBIND_INSTALLED_CHILD")
    acct = pwd.getpwnam("kmjmailprd")
    need(os.getuid() == os.geteuid() == acct.pw_uid != 0
         and os.getgid() == os.getegid() == acct.pw_gid
         and Path("/proc/self/cgroup").read_text() == "0::" + CGROUP + "\n",
         "STATELESS_PREBIND_CHILD_IDENTITY")
    g, _ = load_module(BASE / "elite-private-milter-durable-start.py")
    own = trusted(SELF, 0o444)
    profile = trusted(g.PROFILE, 0o444)
    need(sha(profile) == g.PROFILE_SHA, "STATELESS_PREBIND_PROFILE_PIN")
    p = g.module(g.PROFILE, profile)
    doc = check_marker(trusted(p.RUNTIME.parent / MARKER, 0o440, 8192, acct.pw_gid),
                       own, g.invocation(), int(time.time()))
    cfg = p.credential("config.json", acct, UNIT)
    parsed = p.strict(cfg)
    need(parsed == p.config(parsed["authSecret"]["secret"])
         and sha(cfg) == doc["config_sha256"]
         and sha(credential(p, acct, CERT_NAME)) == doc["cert_sha256"]
         and sha(credential(p, acct, KEY_NAME)) == doc["key_sha256"],
         "STATELESS_PREBIND_CRED_PIN")
    p.parents(p.RUNTIME)
    with os.fdopen(os.open(p.RUNTIME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_gid == acct.pw_gid
             and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o550
             and st.st_size == p.BINARY_BYTES
             and hashlib.file_digest(f, "sha256").hexdigest() == p.BINARY_SHA,
             "STATELESS_PREBIND_BINARY")
    p.old("elite-private-network-confinement.py").restrict_network(BIND, CONNECT)
    env = dict(p.ENV, HOME=str(p.DATA / "data"), STALWART_HOSTNAME=p.HOST,
               STALWART_PUBLIC_URL="https://127.0.0.1:38443")
    if "NOTIFY_SOCKET" in os.environ:
        env["NOTIFY_SOCKET"] = os.environ["NOTIFY_SOCKET"]
    os.execve(p.RUNTIME, [str(p.RUNTIME), "--config",
                          str(Path("/run/credentials") / UNIT / "config.json")], env)

if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--render-dropin"]:
            print(dropin().decode("ascii"), end="")
        elif sys.argv[1:] == ["--authorize-systemd-start"]:
            authorize()
        elif sys.argv[1:] == ["--prebind-child"]:
            launch()
        else:
            raise Refused("STATELESS_PREBIND_FIXED_OPERATION")
    except Exception as e:
        reason = str(e) if type(e) is Refused else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,128}", reason):
            reason = "STATELESS_PREBIND_REFUSED"
        print("STATELESS_PREBIND_START_BLOCKED=" + reason, flush=True)
        sys.exit(2)
