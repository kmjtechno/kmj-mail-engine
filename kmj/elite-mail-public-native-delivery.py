#!/usr/bin/python3
"""Signed native public delivery start guard and egress-fenced launcher (Stage B).

Successor to elite-mail-public-stateless-prebind-start.py for Stage B
(99-kmj-public-delivery.conf). Keeps all historical private/prebind units,
grants, profiles and binaries untouched. Requires an active signed
kmj-mail-public-proxy-fence.service and exact live kmj_mail_public_egress
nftables readback before allowing outbound TCP 25/53 via Landlock ABI 4+
and IPv4-TCP-only seccomp confinement. Never touches Postfix port 25.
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
SELF = BASE / "elite-mail-public-native-delivery.py"
UNIT = "kmj-mail-engine-production-candidate.service"
FENCE_UNIT = "kmj-mail-public-proxy-fence.service"
DROPIN = Path("/etc/systemd/system") / (UNIT + ".d") / "99-kmj-public-delivery.conf"
CGROUP = "/system.slice/" + UNIT
DIR = Path("/etc/kmj-mail-engine/production-candidate/public-delivery")
PROXY_DIR = Path("/etc/kmj-mail-engine/public-proxy")
CERT_NAME = "kmj-public-fullchain.pem"
KEY_NAME = "kmj-public-privkey.pem"
CERT = PROXY_DIR / CERT_NAME
KEY = PROXY_DIR / KEY_NAME
MARKER = "native-delivery-invocation.json"
SOURCE = "052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BIND = (3527, 3528, 3529, 3530, 3993, 3994, 38443)
CONNECT = (25, 53, 55433, 7357)
HEX = re.compile(r"[a-f0-9]{64}")
EGRESS_BLOB = "06982a2884fc1e137e1b4c1c007c7bcd2059a0c6"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C",
       "SYSTEMD_PAGER": "cat"}

REQ_HASHES = frozenset((
    "helper_sha256",
    "dropin_sha256",
    "config_sha256",
    "cert_sha256",
    "key_sha256",
    "leaf_sha256",
    "egress_rules_sha256",
    "egress_blocks_sha256",
    "egress_registry_receipt_sha256",
    "backup_witness_sha256",
))


class Refused(RuntimeError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def canonical(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def strict(raw, maximum=65536):
    need(type(raw) is bytes and 0 < len(raw) <= maximum, "NATIVE_DELIVERY_JSON_BOUND")

    def unique(pairs):
        out = {}
        for k, v in pairs:
            need(k not in out, "NATIVE_DELIVERY_JSON_DUPLICATE")
            out[k] = v
        return out

    def invalid(_):
        raise Refused("NATIVE_DELIVERY_JSON_NONFINITE")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def trusted(path, mode, maximum=262144, gid=0):
    for p in (*reversed(path.parents), path.parent):
        s = p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
             "NATIVE_DELIVERY_PARENT")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_gid == gid
             and s.st_nlink == 1 and stat.S_IMODE(s.st_mode) == mode
             and 0 < s.st_size <= maximum, "NATIVE_DELIVERY_FILE_ID")
        raw = f.read(maximum + 1)
        need(len(raw) == s.st_size, "NATIVE_DELIVERY_FILE_DRIFT")
        return raw


def dropin():
    return (
        "[Unit]\n"
        "Requires=" + FENCE_UNIT + "\n"
        "After=" + FENCE_UNIT + "\n"
        "[Service]\n"
        "LoadCredential=" + CERT_NAME + ":" + str(CERT) + "\n"
        "LoadCredential=" + KEY_NAME + ":" + str(KEY) + "\n"
        "ExecStartPre=\n"
        "ExecStartPre=+/usr/bin/python3 -I -B " + str(SELF) + " --authorize-systemd-start\n"
        "ExecStart=\n"
        "ExecStart=/usr/bin/python3 -I -B " + str(SELF) + " --delivery-child\n"
    ).encode("ascii")


def validate_grant(raw, now, owner_key_sha):
    doc = strict(raw, 8192)
    need(type(doc) is dict and set(doc) == {
        "schema", "scope", "host", "source_sha", "owner_public_key_sha256",
        "issued_at", "expires_at", "bind_ports", "connect_ports", "hashes",
        "registry_cas_supported", "internet_egress_authorized", "public_cutover",
    }, "NATIVE_DELIVERY_GRANT_SHAPE")
    need(doc["schema"] == "KMJ_NATIVE_DELIVERY_START_GRANT_V1"
         and doc["scope"] == "NATIVE_PUBLIC_DELIVERY_EGRESS_ONLY"
         and doc["host"] == "KMJ-elite" and doc["source_sha"] == SOURCE
         and doc["owner_public_key_sha256"] == owner_key_sha
         and doc["bind_ports"] == list(BIND)
         and doc["connect_ports"] == list(CONNECT)
         and doc["registry_cas_supported"] is False
         and doc["internet_egress_authorized"] is True
         and doc["public_cutover"] is False, "NATIVE_DELIVERY_GRANT_SCOPE")
    h = doc["hashes"]
    need(type(h) is dict and set(h) == REQ_HASHES
         and all(type(h[k]) is str and HEX.fullmatch(h[k]) for k in REQ_HASHES),
         "NATIVE_DELIVERY_GRANT_HASHES")
    issued, expires = doc["issued_at"], doc["expires_at"]
    need(type(now) is int and type(issued) is int and type(expires) is int
         and 0 < issued <= now < expires <= issued + 30 * 86400,
         "NATIVE_DELIVERY_GRANT_WINDOW")
    return doc


def load_module(path, mode=0o444, expected_blob=None):
    raw = trusted(path, mode)
    if expected_blob is not None:
        need(blob(raw) == expected_blob, "NATIVE_DELIVERY_MODULE_PIN")
    mod = types.ModuleType(path.stem.replace("-", "_"))
    mod.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), mod.__dict__)
    return mod, raw


def make_marker(own, grant_raw, doc, inv, now):
    h = doc["hashes"]
    return {
        "schema": "KMJ_NATIVE_DELIVERY_INVOCATION_V1",
        "scope": "NATIVE_PUBLIC_DELIVERY_EGRESS_ONLY",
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
        "internet_egress_authorized": True,
        "public_cutover": False,
    }


def check_marker(raw, own, inv, now):
    d = strict(raw, 8192)
    fixed = {
        "schema": "KMJ_NATIVE_DELIVERY_INVOCATION_V1",
        "scope": "NATIVE_PUBLIC_DELIVERY_EGRESS_ONLY",
        "helper_sha256": sha(own),
        "invocation": inv,
        "bind_ports": list(BIND),
        "connect_ports": list(CONNECT),
        "internet_egress_authorized": True,
        "public_cutover": False,
    }
    keys = {"grant_sha256", "config_sha256", "cert_sha256", "key_sha256"}
    need(type(d) is dict and set(d) == set(fixed) | keys | {"issued_at", "expires_at"}
         and all(type(d[k]) is type(v) and d[k] == v for k, v in fixed.items())
         and all(type(d[k]) is str and HEX.fullmatch(d[k]) for k in keys)
         and type(now) is int and type(d["issued_at"]) is int and type(d["expires_at"]) is int
         and d["issued_at"] <= now < d["expires_at"] <= d["issued_at"] + 300,
         "NATIVE_DELIVERY_MARKER")
    return d


def verify_sig(pub, raw, sig):
    need(len(sig) == 64 and 0 < len(pub) <= 4096, "NATIVE_DELIVERY_SIG_FORMAT")
    with tempfile.TemporaryFile() as k, tempfile.TemporaryFile() as d, tempfile.TemporaryFile() as s:
        for f, b in ((k, pub), (d, raw), (s, sig)):
            f.write(b)
            f.flush()
            f.seek(0)
        fds = (k.fileno(), d.fileno(), s.fileno())
        res = subprocess.run([
            "/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
            "-inkey", f"/proc/self/fd/{fds[0]}", "-in", f"/proc/self/fd/{fds[1]}",
            "-sigfile", f"/proc/self/fd/{fds[2]}",
        ], pass_fds=fds, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=10, check=False, env=ENV)
        need(res.returncode == 0, "NATIVE_DELIVERY_SIG_INVALID")


def verify_fence_active():
    fields = ("Id", "LoadState", "ActiveState", "SubState", "Result", "ExecMainStatus")
    res = subprocess.run(
        ["/usr/bin/systemctl", "show", "--all", "--no-pager",
         "--property=" + ",".join(fields), "--", FENCE_UNIT],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env=ENV, timeout=15, check=False,
    )
    need(res.returncode == 0 and 0 < len(res.stdout) <= 8192, "NATIVE_DELIVERY_FENCE_QUERY")
    obs = {}
    for line in res.stdout.decode("utf-8", "strict").splitlines():
        k, sep, v = line.partition("=")
        need(sep and k in fields and k not in obs, "NATIVE_DELIVERY_FENCE_FIELDS")
        obs[k] = v
    need(obs == {
        "Id": FENCE_UNIT, "LoadState": "loaded", "ActiveState": "active",
        "SubState": "exited", "Result": "success", "ExecMainStatus": "0",
    }, "NATIVE_DELIVERY_FENCE_INACTIVE")


def authorize():
    need(os.getuid() == os.geteuid() == 0 and Path(__file__).resolve() == SELF
         and socket.gethostname().split(".")[0] == "KMJ-elite",
         "NATIVE_DELIVERY_ELITE_ROOT")
    verify_fence_active()
    a, _ = load_module(BASE / "elite-private-milter-admission-contract.py")
    g, _ = load_module(BASE / "elite-private-milter-durable-start.py")
    egress, _ = load_module(
        BASE / "elite-mail-public-egress-fence-numeric.py", 0o444, EGRESS_BLOB
    )
    d, p, _boot, pins, until = a.original_authority()
    admission = p.old("elite-private-runtime-install.py").load_admission()
    with admission.trusted_file(admission.KEY, 4096) as f:
        pub = f.read(4097)
    need(sha(pub) == pins["owner_public_key_sha256"], "NATIVE_DELIVERY_OWNER_KEY")
    raw = trusted(DIR / "native-delivery-grant.json", 0o400, 8192)
    sig = trusted(DIR / "native-delivery-grant.sig", 0o400, 64)
    now = int(time.time())
    doc = validate_grant(raw, now, sha(pub))
    need(doc["expires_at"] <= until, "NATIVE_DELIVERY_WINDOW")
    verify_sig(pub, raw, sig)
    h = doc["hashes"]
    own = trusted(SELF, 0o444)
    drop = trusted(DROPIN, 0o644, 65536)
    need(sha(own) == h["helper_sha256"] and drop == dropin()
         and sha(drop) == h["dropin_sha256"], "NATIVE_DELIVERY_ARTIFACT_PIN")
    cfg = p.read(p.ETC / "config.json", 8192, 0o600)
    need(sha(cfg) == h["config_sha256"], "NATIVE_DELIVERY_CONFIG_PIN")
    cert = trusted(CERT, 0o400, 65536)
    key = trusted(KEY, 0o400, 65536)
    need(sha(cert) == h["cert_sha256"] and sha(key) == h["key_sha256"],
         "NATIVE_DELIVERY_TLS_PIN")
    reg_raw = trusted(DIR / "egress-registry-receipt.json", 0o400, 65536)
    bak_raw = trusted(PROXY_DIR / "native-backup-restore-witness.json", 0o400, 65536)
    need(sha(reg_raw) == h["egress_registry_receipt_sha256"]
         and sha(bak_raw) == h["backup_witness_sha256"],
         "NATIVE_DELIVERY_RECEIPT_PIN")
    reg_doc = strict(reg_raw, 65536)
    need(reg_doc.get("schema") == "KMJ_STATELESS_EGRESS_REGISTRY_COMPLETE_V1"
         and reg_doc.get("public_cutover") is False,
         "NATIVE_DELIVERY_EGRESS_RECEIPT_SCHEMA")
    native_uid = egress.identity()
    blocks = egress.read_blocks()
    need(sha(egress.canonical(list(blocks))) == h["egress_blocks_sha256"]
         and sha(egress.rules(native_uid, blocks)) == h["egress_rules_sha256"],
         "NATIVE_DELIVERY_EGRESS_RULE_PIN")
    egress.observe(native_uid, blocks)
    acct = pwd.getpwnam(p.USER)
    parent = p.RUNTIME.parent
    d.root_directory(parent, 0o750, acct.pw_gid)
    out = parent / MARKER
    if os.path.lexists(out):
        os.unlink(out)
    p.write(out, canonical(make_marker(own, raw, doc, g.invocation(), int(time.time()))),
            0o440, acct.pw_gid)
    print("KMJ_NATIVE_DELIVERY_START=SIGNED_EGRESS_FENCED", flush=True)


def credential(p, acct, name):
    need(name in (CERT_NAME, KEY_NAME), "NATIVE_DELIVERY_CRED_NAME")
    directory = Path("/run/credentials") / UNIT
    need(os.environ.get("CREDENTIALS_DIRECTORY") == str(directory),
         "NATIVE_DELIVERY_CRED_DIR")
    guard = p.old("elite-private-recovery-launch.py")
    fd = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and 0 < s.st_size <= 65536
             and guard.private_credential_access(f.fileno(), s, acct.pw_uid),
             "NATIVE_DELIVERY_CRED_ACCESS")
        raw = f.read(65537)
    need(len(raw) == s.st_size, "NATIVE_DELIVERY_CRED_DRIFT")
    return raw


def launch():
    need(Path(__file__).resolve() == SELF
         and socket.gethostname().split(".")[0] == "KMJ-elite",
         "NATIVE_DELIVERY_INSTALLED_CHILD")
    acct = pwd.getpwnam("kmjmailprd")
    need(os.getuid() == os.geteuid() == acct.pw_uid != 0
         and os.getgid() == os.getegid() == acct.pw_gid
         and Path("/proc/self/cgroup").read_text() == "0::" + CGROUP + "\n",
         "NATIVE_DELIVERY_CHILD_IDENTITY")
    g, _ = load_module(BASE / "elite-private-milter-durable-start.py")
    own = trusted(SELF, 0o444)
    profile = trusted(g.PROFILE, 0o444)
    need(sha(profile) == g.PROFILE_SHA, "NATIVE_DELIVERY_PROFILE_PIN")
    p = g.module(g.PROFILE, profile)
    marker = check_marker(
        trusted(p.RUNTIME.parent / MARKER, 0o440, 8192, acct.pw_gid),
        own, g.invocation(), int(time.time()),
    )
    cfg = p.credential("config.json", acct, p.STEADY_UNIT)
    cert = credential(p, acct, CERT_NAME)
    key = credential(p, acct, KEY_NAME)
    need(sha(cfg) == marker["config_sha256"]
         and sha(cert) == marker["cert_sha256"]
         and sha(key) == marker["key_sha256"],
         "NATIVE_DELIVERY_CRED_PIN")
    parsed = p.strict(cfg)
    need(parsed == p.config(parsed["authSecret"]["secret"]), "NATIVE_DELIVERY_CONFIG_SCHEMA")
    p.parents(p.RUNTIME)
    fd = os.open(p.RUNTIME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_gid == acct.pw_gid
             and s.st_nlink == 1 and stat.S_IMODE(s.st_mode) == 0o550
             and s.st_size == p.BINARY_BYTES
             and hashlib.file_digest(f, "sha256").hexdigest() == p.BINARY_SHA,
             "NATIVE_DELIVERY_BINARY")
    p.old("elite-private-network-confinement.py").restrict_network(BIND, CONNECT)
    env = dict(p.ENV, HOME=str(p.DATA / "data"), STALWART_HOSTNAME=p.HOST,
               STALWART_PUBLIC_URL="https://127.0.0.1:38443")
    if "NOTIFY_SOCKET" in os.environ:
        env["NOTIFY_SOCKET"] = os.environ["NOTIFY_SOCKET"]
    cred = Path("/run/credentials") / p.STEADY_UNIT / "config.json"
    os.execve(p.RUNTIME, [str(p.RUNTIME), "--config", str(cred)], env)


def main():
    if sys.argv[1:] == ["--authorize-systemd-start"]:
        authorize()
    elif sys.argv[1:] == ["--delivery-child"]:
        launch()
    else:
        raise Refused("NATIVE_DELIVERY_OPERATION")


if __name__ == "__main__":
    try:
        main()
    except BaseException as e:
        reason = str(e) if isinstance(e, Refused) else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,128}", reason):
            reason = type(e).__name__.upper()
        print("KMJ_NATIVE_DELIVERY_START=BLOCKED_" + reason, flush=True)
        sys.exit(2)
