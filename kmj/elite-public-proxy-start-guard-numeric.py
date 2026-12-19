#!/usr/bin/python3
"""Single-use owner-signed public proxy start guard (V2 numeric fence successor).

Successor to elite-public-proxy-start-guard.py pinning the numeric nftables
readback modules (elite-mail-public-egress-fence-numeric.py and
elite-mail-public-persistent-fence-numeric.py) and KMJ_PERSISTENT_FENCE_READBACK_V2.
Never stops Postfix, starts services, changes DNS/registry, signs grants, or
claims external delivery. Only systemd may consume the signed start grant while
the exact delivery-qualified native candidate is running and public ports
{25, 465, 587, 993} are free.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types

BASE = Path("/usr/local/libexec/kmj-mail-engine")
SELF = BASE / "elite-public-proxy-start-guard-numeric.py"
CANDIDATE = "kmj-mail-engine-production-candidate.service"
RECOVERY = "kmj-mail-engine-production-candidate-recovery.service"
FENCE_UNIT = "kmj-mail-public-proxy-fence.service"
FENCE_PATH = Path("/etc/systemd/system") / FENCE_UNIT
DIR = Path("/etc/kmj-mail-engine/public-proxy")
GRANT = DIR / "public-proxy-start-grant.json"
GRANT_SIG = DIR / "public-proxy-start-grant.sig"
DELIVERY_WITNESS = DIR / "native-delivery-qualification.json"
DELIVERY_SIGNATURE = DIR / "native-delivery-qualification.sig"
DELIVERY_LAUNCHER = BASE / "elite-mail-public-native-delivery.py"
DELIVERY_DROPIN = Path("/etc/systemd/system") / (CANDIDATE + ".d") / "99-kmj-public-delivery.conf"
CLAIMS = Path("/run/kmj-mail-public-proxy-claims")
SOURCE = "052c22c7e25eb66057a0c99593dc7804e4aadf2a"
PORTS = (3527, 3528, 3529, 3530, 3993, 3994, 38443)
PUBLIC = (25, 465, 587, 993)
HEX = re.compile(r"[a-f0-9]{64}")
WINDOW = 900
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C",
       "SYSTEMD_PAGER": "cat"}

PINS = {
    "elite-private-milter-admission-contract.py": "bf7dbabadf48df6652cecc6b23b7c2e7a43c4b4f",
    "elite-mail-public-proxy-service.py": "21ec411d1be83d3d2c9feb1d5a1207fa09a7a32f",
    "elite-mail-public-proxy-fence.py": "b1b9f9538b0dea802ccfceef15de4b550da92ede",
    "elite-mail-public-egress-fence-numeric.py": "06982a2884fc1e137e1b4c1c007c7bcd2059a0c6",
    "elite-mail-public-persistent-fence-numeric.py": "f43a050545d8aa5738335942649d34a45f2dd788",
}

HASHES = frozenset((
    "owner_public_key_sha256",
    "guard_sha256",
    "unit_sha256",
    "config_sha256",
    "haproxy_binary_sha256",
    "fence_unit_sha256",
    "proxy_rules_sha256",
    "egress_rules_sha256",
    "egress_blocks_sha256",
    "certificate_leaf_sha256",
    "candidate_instance_sha256",
    "delivery_qualification_sha256",
    "delivery_signature_sha256",
    "delivery_launcher_sha256",
    "delivery_dropin_sha256",
))

DELIVERY_CHECKS = frozenset((
    "tcp_resolver_dnssec_positive_and_bogus_verified",
    "dnsbl_actual_resolver_compatible",
    "dane_valid_and_invalid_tls_policy_verified",
    "mta_sts_verified_and_invalid_policy_fail_closed",
    "direct_mx_native_delivery_to_authorized_external_test_recipient",
    "native_egress_and_forbidden_destinations_verified",
    "native_jmap_public_url_and_private_client_trust_verified",
    "native_scanner_and_account_isolation_requalified",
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


def canonical(d):
    return (json.dumps(d, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def strict(raw, bound=65536):
    need(type(raw) is bytes and 0 < len(raw) <= bound, "PUBLIC_PROXY_JSON_BOUND")

    def unique(rows):
        d = {}
        for k, v in rows:
            need(k not in d, "PUBLIC_PROXY_DUPLICATE_JSON")
            d[k] = v
        return d

    def invalid(_):
        raise Refused("PUBLIC_PROXY_NONFINITE_JSON")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def parents(path):
    for p in reversed(path.parents):
        st = p.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
             "PUBLIC_PROXY_PARENT")


def read(path, mode, bound=262144):
    parents(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == st.st_gid == 0
             and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == mode
             and 0 < st.st_size <= bound, "PUBLIC_PROXY_FILE")
        raw = f.read(bound + 1)
    need(len(raw) == st.st_size, "PUBLIC_PROXY_FILE_DRIFT")
    return raw


def module(name):
    need(name in PINS, "PUBLIC_PROXY_MODULE")
    path = BASE / name
    raw = read(path, 0o444)
    need(blob(raw) == PINS[name], "PUBLIC_PROXY_SOURCE_PIN")
    m = types.ModuleType(name.replace("-", "_"))
    m.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), m.__dict__)
    return m


def run(args, code, timeout=15):
    p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, env=ENV, timeout=timeout, check=False)
    need(p.returncode == 0 and len(p.stdout) <= 65536, code)
    return p.stdout


def systemd(unit_name, fields):
    raw = run(["/usr/bin/systemctl", "show", "--all", "--no-pager",
               "--property=" + ",".join(fields), "--", unit_name],
              "PUBLIC_PROXY_SYSTEMD")
    d = {}
    for line in raw.decode("utf-8", "strict").splitlines():
        k, sep, v = line.partition("=")
        need(sep and k in fields and k not in d, "PUBLIC_PROXY_SYSTEMD_FIELDS")
        d[k] = v
    need(set(d) == set(fields), "PUBLIC_PROXY_SYSTEMD_FIELDS")
    return d


def unit_for_guard(service):
    raw = service.unit()
    old_guard = str(service.GUARD).encode("ascii")
    new_guard = str(SELF).encode("ascii")
    need(raw.count(old_guard) == 1, "PUBLIC_PROXY_UNIT_TEMPLATE")
    return raw.replace(old_guard, new_guard, 1)


def validate_grant(raw, now, key_hash):
    d = strict(raw, 16384)
    need(type(d) is dict and set(d) == {
        "schema", "scope", "host", "source_sha", "issued_at", "expires_at",
        "nonce", "candidate_pid", "proxy_uid", "native_uid",
        "module_git_blobs", "hashes",
        "incoming_outage_owner_authorized", "public_cutover",
    }, "PUBLIC_PROXY_GRANT_SHAPE")
    need(d["schema"] == "KMJ_PUBLIC_PROXY_START_GRANT_V2"
         and d["scope"] == "SINGLE_USE_PUBLIC_PROXY_START_ONLY"
         and d["host"] == "KMJ-elite" and d["source_sha"] == SOURCE
         and d["module_git_blobs"] == PINS
         and d["incoming_outage_owner_authorized"] is True
         and d["public_cutover"] is True
         and type(d["nonce"]) is str and re.fullmatch("[a-f0-9]{32}", d["nonce"])
         and d["nonce"] != "0" * 32
         and type(d["candidate_pid"]) is int and d["candidate_pid"] > 1
         and type(d["proxy_uid"]) is int and 1 <= d["proxy_uid"] < 2**32 - 1
         and type(d["native_uid"]) is int and 1 <= d["native_uid"] < 2**32 - 1
         and d["proxy_uid"] != d["native_uid"],
         "PUBLIC_PROXY_GRANT_SCOPE")
    need(type(now) is int and type(d["issued_at"]) is int and type(d["expires_at"]) is int
         and 0 < d["issued_at"] <= now < d["expires_at"] <= d["issued_at"] + WINDOW,
         "PUBLIC_PROXY_GRANT_WINDOW")
    h = d["hashes"]
    need(type(h) is dict and set(h) == HASHES
         and all(type(v) is str and HEX.fullmatch(v) for v in h.values())
         and h["owner_public_key_sha256"] == key_hash,
         "PUBLIC_PROXY_GRANT_HASHES")
    return d


def validate_fence_receipt(raw, proxy_hash=None, egress_hash=None):
    d = strict(raw)
    need(type(d) is dict and set(d) == {
        "schema", "proxy_restored", "egress_restored",
        "proxy_readback_sha256", "egress_rules_sha256", "both_exact_fences_verified",
        "actual_native_restart_verified", "actual_egress_qualification",
        "external_delivery_verified", "public_cutover", "production_ready",
    } and d["schema"] == "KMJ_PERSISTENT_FENCE_READBACK_V2"
         and type(d["proxy_restored"]) is bool and type(d["egress_restored"]) is bool
         and d["both_exact_fences_verified"] is True
         and all(d[k] is False for k in (
             "actual_native_restart_verified", "actual_egress_qualification",
             "external_delivery_verified", "public_cutover", "production_ready",
         ))
         and all(type(d[k]) is str and HEX.fullmatch(d[k]) for k in
                 ("proxy_readback_sha256", "egress_rules_sha256"))
         and (proxy_hash is None or d["proxy_readback_sha256"] == proxy_hash)
         and (egress_hash is None or d["egress_rules_sha256"] == egress_hash),
         "PUBLIC_PROXY_PERSISTENT_FENCE_RECEIPT")
    return d


def fence_unit(expected, proxy_hash=None, egress_hash=None):
    persistent = module("elite-mail-public-persistent-fence-numeric.py")
    raw = read(FENCE_PATH, 0o644, 65536)
    need(raw == persistent.unit() and sha(raw) == expected, "PUBLIC_PROXY_FENCE_UNIT_PIN")
    d = systemd(FENCE_UNIT, ("Id", "LoadState", "ActiveState", "SubState", "MainPID",
                             "FragmentPath", "DropInPaths", "NeedDaemonReload",
                             "InvocationID", "Result", "ExecMainStatus"))
    inv = d.pop("InvocationID")
    need(d == {
        "Id": FENCE_UNIT, "LoadState": "loaded", "ActiveState": "active",
        "SubState": "exited", "MainPID": "0", "FragmentPath": str(FENCE_PATH),
        "DropInPaths": "", "NeedDaemonReload": "no", "Result": "success",
        "ExecMainStatus": "0",
    } and re.fullmatch("[a-f0-9]{32}", inv) and inv != "0" * 32,
        "PUBLIC_PROXY_PERSISTENT_FENCE_UNIT")
    journal = persistent.RUNTIME / inv
    parents(journal)
    s = journal.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == s.st_gid == 0
         and stat.S_IMODE(s.st_mode) == 0o700, "PUBLIC_PROXY_PERSISTENT_FENCE_JOURNAL")
    names = sorted(p.name for p in journal.iterdir())
    need(1 <= len(names) <= 64 and names == [str(i).zfill(3) + ".json" for i in range(1, len(names) + 1)],
         "PUBLIC_PROXY_PERSISTENT_FENCE_JOURNAL")
    receipt = validate_fence_receipt(read(journal / names[-1], 0o400, 65536), proxy_hash, egress_hash)
    need(systemd(FENCE_UNIT, ("InvocationID", "ActiveState", "Result")) == {
        "InvocationID": inv, "ActiveState": "active", "Result": "success",
    }, "PUBLIC_PROXY_PERSISTENT_FENCE_INVOCATION_DRIFT")
    return receipt


def delivery_evidence(raw, now, pid, instance, leaf, blocks, rules, launcher_hash, dropin_hash):
    d = strict(raw, 16384)
    need(type(d) is dict and set(d) == {
        "schema", "scope", "host", "source_sha", "candidate_pid",
        "candidate_instance_sha256", "candidate_invocation", "launcher_sha256",
        "dropin_sha256", "certificate_leaf_sha256", "egress_blocks_sha256",
        "egress_rules_sha256", "verified_at", "expires_at", "checks",
        "public_cutover", "external_inbound_verified", "production_ready",
    }, "PUBLIC_PROXY_DELIVERY_EVIDENCE_FIELDS")
    need(d["schema"] == "KMJ_NATIVE_DELIVERY_QUALIFICATION_V1"
         and d["scope"] == "ACTUAL_NATIVE_DELIVERY_PRECUTOVER_ONLY"
         and d["host"] == "KMJ-elite" and d["source_sha"] == SOURCE
         and type(d["candidate_pid"]) is int and d["candidate_pid"] == pid and pid > 1
         and d["candidate_instance_sha256"] == instance
         and type(d["candidate_invocation"]) is str
         and re.fullmatch("[a-f0-9]{32}", d["candidate_invocation"])
         and d["candidate_invocation"] != "0" * 32
         and d["launcher_sha256"] == launcher_hash
         and d["dropin_sha256"] == dropin_hash
         and d["certificate_leaf_sha256"] == leaf
         and d["egress_blocks_sha256"] == blocks
         and d["egress_rules_sha256"] == rules
         and type(now) is int and type(d["verified_at"]) is int and type(d["expires_at"]) is int
         and 0 < d["verified_at"] <= now < d["expires_at"] <= d["verified_at"] + 1800
         and d["public_cutover"] is False
         and d["external_inbound_verified"] is False
         and d["production_ready"] is False
         and type(d["checks"]) is dict and set(d["checks"]) == DELIVERY_CHECKS
         and all(v is True for v in d["checks"].values()),
         "PUBLIC_PROXY_DELIVERY_QUALIFICATION")
    return d


def delivery_unit(pid, inv):
    fields = ("Id", "LoadState", "ActiveState", "SubState", "MainPID", "InvocationID",
              "DropInPaths", "NeedDaemonReload", "User", "Group",
              "ExecStart", "ExecStartPre", "NoNewPrivileges")
    d = systemd(CANDIDATE, fields)
    expected_dropins = " ".join(str(DELIVERY_DROPIN.with_name(n)) for n in (
        "90-kmj-durable-start.conf", "95-kmj-native-milter-start.conf",
        "98-kmj-public-prebind.conf", "99-kmj-public-delivery.conf",
    ))
    need(d["Id"] == CANDIDATE and d["LoadState"] == "loaded" and d["ActiveState"] == "active"
         and d["SubState"] == "running" and d["MainPID"] == str(pid) and d["InvocationID"] == inv
         and d["DropInPaths"] == expected_dropins and d["NeedDaemonReload"] == "no"
         and d["User"] == d["Group"] == "kmjmailprd" and d["NoNewPrivileges"] == "yes",
         "PUBLIC_PROXY_NATIVE_DELIVERY_PROFILE_REQUIRED")
    for field, operation in (("ExecStart", "--delivery-child"), ("ExecStartPre", "--authorize-systemd-start")):
        argv = "/usr/bin/python3 -I -B " + str(DELIVERY_LAUNCHER) + " " + operation
        value = d[field]
        need(value.count("argv[]=") == 1 and "argv[]=" + argv + " ;" in value,
             "PUBLIC_PROXY_NATIVE_DELIVERY_ARGV")
    return d


def qualified_delivery(admission, key, *, pid, instance, leaf, blocks, rules, expected=None):
    raw = read(DELIVERY_WITNESS, 0o400, 16384)
    sig = read(DELIVERY_SIGNATURE, 0o400, 64)
    launcher = read(DELIVERY_LAUNCHER, 0o444)
    drop = read(DELIVERY_DROPIN, 0o644, 65536)
    pins = {
        "delivery_qualification_sha256": sha(raw),
        "delivery_signature_sha256": sha(sig),
        "delivery_launcher_sha256": sha(launcher),
        "delivery_dropin_sha256": sha(drop),
    }
    need(len(sig) == 64 and (expected is None or all(expected.get(k) == v for k, v in pins.items())),
         "PUBLIC_PROXY_DELIVERY_PIN_DRIFT")
    doc = delivery_evidence(raw, int(time.time()), pid, instance, leaf, blocks, rules,
                            pins["delivery_launcher_sha256"], pins["delivery_dropin_sha256"])
    with tempfile.TemporaryFile() as k, tempfile.TemporaryFile() as proof, tempfile.TemporaryFile() as sign:
        for stream, data in ((k, key), (proof, raw), (sign, sig)):
            stream.write(data)
            stream.flush()
            stream.seek(0)
        admission.verify_signature(k, proof, sign)
    state = delivery_unit(pid, doc["candidate_invocation"])
    need(read(DELIVERY_WITNESS, 0o400, 16384) == raw and read(DELIVERY_SIGNATURE, 0o400, 64) == sig
         and read(DELIVERY_LAUNCHER, 0o444) == launcher and read(DELIVERY_DROPIN, 0o644, 65536) == drop
         and delivery_unit(pid, doc["candidate_invocation"]) == state
         and int(time.time()) < doc["expires_at"],
         "PUBLIC_PROXY_DELIVERY_FINAL_DRIFT")
    return pins


def validate_socket_scope(rows, pid):
    expected = {("127.0.0.1", p, frozenset({pid})) for p in PORTS}
    observed = [r for r in rows if r[1] in PORTS or pid in r[2]]
    need(len(observed) == 7 and set(observed) == expected
         and not any(r[1] in PUBLIC for r in rows),
         "PUBLIC_PROXY_SOCKET_SCOPE")


def parse_listeners(raw):
    rows = []
    for line in raw.decode("utf-8", "strict").splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        local = cols[3]
        if ":" not in local:
            continue
        host, port_str = local.rsplit(":", 1)
        if not port_str.isdigit():
            continue
        pids = frozenset(int(m) for m in re.findall(r"pid=([0-9]+)", line))
        rows.append((host.strip("[]"), int(port_str), pids))
    return rows


def process_instance(pid):
    stat_raw = (Path("/proc") / str(pid) / "stat").read_bytes()
    exe_raw = os.readlink(f"/proc/{pid}/exe").encode("utf-8")
    return sha(stat_raw.split(b")", 1)[1].split()[19] + b":" + exe_raw)


def binary_hash(path):
    parents(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022
             and s.st_nlink == 1 and 0 < s.st_size <= 67108864, "PUBLIC_PROXY_BINARY")
        return hashlib.file_digest(f, "sha256").hexdigest()


def claim(nonce, inv, raw):
    need(type(nonce) is str and re.fullmatch("[a-f0-9]{32}", nonce) and nonce != "0" * 32
         and type(inv) is str and re.fullmatch("[a-f0-9]{32}", inv) and inv != "0" * 32,
         "PUBLIC_PROXY_CLAIM_SCOPE")
    parents(CLAIMS)
    try:
        CLAIMS.mkdir(mode=0o700)
    except FileExistsError:
        pass
    st = CLAIMS.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == st.st_gid == 0
         and stat.S_IMODE(st.st_mode) == 0o700, "PUBLIC_PROXY_CLAIM_DIRECTORY")
    p = CLAIMS / (nonce + ".json")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "wb") as f:
        f.write(canonical({
            "schema": "KMJ_PUBLIC_PROXY_START_CLAIM_V2",
            "invocation": inv,
            "grant_sha256": sha(raw),
            "consumed_at": int(time.time()),
        }))
        f.flush()
        os.fsync(f.fileno())
    dfd = os.open(CLAIMS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def root_context():
    need(os.getuid() == os.geteuid() == 0 and Path(__file__).resolve() == SELF
         and socket.gethostname().split(".")[0] == "KMJ-elite",
         "PUBLIC_PROXY_ELITE_ROOT")
    a = module("elite-private-milter-admission-contract.py")
    service = module("elite-mail-public-proxy-service.py")
    fence = module("elite-mail-public-proxy-fence.py")
    egress = module("elite-mail-public-egress-fence-numeric.py")
    _d, p, _, pins, old_until = a.original_authority()
    admission = p.old("elite-private-runtime-install.py").load_admission()
    with admission.trusted_file(admission.KEY, 4096) as f:
        key = f.read(4097)
    need(sha(key) == pins["owner_public_key_sha256"], "PUBLIC_PROXY_OWNER_KEY")
    return service, fence, egress, admission, key, old_until


def exact_artifacts(service):
    own = read(SELF, 0o444)
    unit_raw = read(service.UNIT_PATH, 0o644)
    cfg = read(service.CONFIG, 0o644)
    need(unit_raw == unit_for_guard(service) and cfg == service.config(),
         "PUBLIC_PROXY_ARTIFACT_PIN")
    return {
        "guard_sha256": sha(own),
        "unit_sha256": sha(unit_raw),
        "config_sha256": sha(cfg),
        "haproxy_binary_sha256": binary_hash(service.BINARY),
        "fence_unit_sha256": sha(read(FENCE_PATH, 0o644, 65536)),
    }


def proxy_invocation(service):
    fields = ("Id", "LoadState", "ActiveState", "SubState", "MainPID", "ControlPID",
              "ControlGroup", "FragmentPath", "DropInPaths", "NeedDaemonReload",
              "InvocationID", "User", "Group", "Type", "ExecStartPre", "ExecStart")
    d = systemd(service.UNIT, fields)
    inv = d["InvocationID"]
    need(re.fullmatch("[a-f0-9]{32}", inv) and inv != "0" * 32
         and os.environ.get("INVOCATION_ID") == inv
         and d["Id"] == service.UNIT and d["LoadState"] == "loaded"
         and d["ActiveState"] == "activating" and d["SubState"] == "start-pre"
         and str(os.getpid()) in (d["MainPID"], d["ControlPID"])
         and d["ControlGroup"] == service.CGROUP
         and d["FragmentPath"] == str(service.UNIT_PATH)
         and d["DropInPaths"] == "" and d["NeedDaemonReload"] == "no"
         and d["User"] == d["Group"] == service.ACCOUNT and d["Type"] == "exec",
         "PUBLIC_PROXY_SYSTEMD_INVOCATION")
    need(Path("/proc/self/cgroup").read_text() == "0::" + service.CGROUP + "\n",
         "PUBLIC_PROXY_SYSTEMD_CGROUP")
    guard_argv = "/usr/bin/python3 -I -B " + str(SELF) + " --authorize-systemd-start"
    need(d["ExecStartPre"].count("argv[]=") == 1
         and "argv[]=" + guard_argv + " ;" in d["ExecStartPre"],
         "PUBLIC_PROXY_GUARD_ARGV")
    return inv


def authorize():
    service, fence, egress, admission, key, old_until = root_context()
    inv = proxy_invocation(service)
    raw = read(GRANT, 0o400, 16384)
    sig = read(GRANT_SIG, 0o400, 64)
    now = int(time.time())
    g = validate_grant(raw, now, sha(key))
    need(g["expires_at"] <= old_until, "PUBLIC_PROXY_GRANT_AUTHORITY_WINDOW")
    with tempfile.TemporaryFile() as k, tempfile.TemporaryFile() as doc, tempfile.TemporaryFile() as s:
        for stream, data in ((k, key), (doc, raw), (s, sig)):
            stream.write(data)
            stream.flush()
            stream.seek(0)
        admission.verify_signature(k, doc, s)
    h = g["hashes"]
    arts = exact_artifacts(service)
    need(all(h[k] == v for k, v in arts.items()), "PUBLIC_PROXY_ARTIFACT_DRIFT")
    proxy_uid = fence.identity()
    native_uid = egress.identity()
    blocks = egress.read_blocks()
    proxy_rules = fence.rules(proxy_uid)
    egress_rules = egress.rules(native_uid, blocks)
    need(proxy_uid == g["proxy_uid"] and native_uid == g["native_uid"]
         and sha(proxy_rules) == h["proxy_rules_sha256"]
         and sha(egress_rules) == h["egress_rules_sha256"]
         and sha(egress.canonical(list(blocks))) == h["egress_blocks_sha256"],
         "PUBLIC_PROXY_FENCE_RULE_DRIFT")
    proxy_raw = fence.observe(proxy_uid)
    egress.observe(native_uid, blocks)
    fence_unit(h["fence_unit_sha256"], sha(proxy_raw), h["egress_rules_sha256"])
    pid = g["candidate_pid"]
    inst = process_instance(pid)
    need(inst == h["candidate_instance_sha256"], "PUBLIC_PROXY_CANDIDATE_INSTANCE_DRIFT")
    qualified_delivery(
        admission, key, pid=pid, instance=inst,
        leaf=h["certificate_leaf_sha256"], blocks=h["egress_blocks_sha256"],
        rules=h["egress_rules_sha256"], expected=h,
    )
    rows = parse_listeners(run(["/usr/sbin/ss", "-H", "-ltnp"], "PUBLIC_PROXY_SS"))
    validate_socket_scope(rows, pid)
    claim(g["nonce"], inv, raw)
    print("KMJ_PUBLIC_PROXY_START_GUARD=AUTHORIZED_SINGLE_USE_V2", flush=True)


def prepare(leaf_sha256):
    need(type(leaf_sha256) is str and HEX.fullmatch(leaf_sha256), "PUBLIC_PROXY_LEAF_SHA")
    service, fence, egress, admission, key, old_until = root_context()
    arts = exact_artifacts(service)
    proxy_uid = fence.identity()
    native_uid = egress.identity()
    blocks = egress.read_blocks()
    proxy_rules = fence.rules(proxy_uid)
    egress_rules = egress.rules(native_uid, blocks)
    proxy_raw = fence.observe(proxy_uid)
    egress.observe(native_uid, blocks)
    fence_unit(arts["fence_unit_sha256"], sha(proxy_raw), sha(egress_rules))
    cand = systemd(CANDIDATE, ("ActiveState", "SubState", "MainPID"))
    need(cand["ActiveState"] == "active" and cand["SubState"] == "running"
         and cand["MainPID"].isdigit() and int(cand["MainPID"]) > 1,
         "PUBLIC_PROXY_CANDIDATE_INACTIVE")
    pid = int(cand["MainPID"])
    inst = process_instance(pid)
    del_pins = qualified_delivery(
        admission, key, pid=pid, instance=inst, leaf=leaf_sha256,
        blocks=sha(egress.canonical(list(blocks))), rules=sha(egress_rules),
    )
    now = int(time.time())
    req = {
        "schema": "KMJ_PUBLIC_PROXY_START_GRANT_V2",
        "scope": "SINGLE_USE_PUBLIC_PROXY_START_ONLY",
        "host": "KMJ-elite",
        "source_sha": SOURCE,
        "issued_at": now,
        "expires_at": min(now + WINDOW, old_until),
        "nonce": secrets.token_hex(16),
        "candidate_pid": pid,
        "proxy_uid": proxy_uid,
        "native_uid": native_uid,
        "module_git_blobs": PINS,
        "incoming_outage_owner_authorized": True,
        "public_cutover": True,
        "hashes": {
            "owner_public_key_sha256": sha(key),
            **arts,
            "proxy_rules_sha256": sha(proxy_rules),
            "egress_rules_sha256": sha(egress_rules),
            "egress_blocks_sha256": sha(egress.canonical(list(blocks))),
            "certificate_leaf_sha256": leaf_sha256,
            "candidate_instance_sha256": inst,
            **del_pins,
        },
    }
    print(canonical(req).decode("ascii"), end="", flush=True)


def main():
    if sys.argv[1:] == ["--authorize-systemd-start"]:
        authorize()
    elif len(sys.argv) == 3 and sys.argv[1] == "--prepare-grant-request":
        prepare(sys.argv[2])
    else:
        raise Refused("PUBLIC_PROXY_OPERATION")


if __name__ == "__main__":
    try:
        main()
    except BaseException as e:
        reason = str(e) if isinstance(e, Refused) else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,128}", reason):
            reason = type(e).__name__.upper()
        print("KMJ_PUBLIC_PROXY_START_GUARD=BLOCKED_" + reason, flush=True)
        sys.exit(2)
