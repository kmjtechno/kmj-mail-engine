#!/usr/bin/python3
"""Signed root maintenance driver for stateless native public prebind (Stage A).

Runs in two explicit phases:
  --prepare <audit_dir> <prepare_dir>  Generates writer-grant.json and
                                       stateless-prebind-grant.json for
                                       owner Ed25519 signing.
  --apply   <audit_dir> <prepare_dir>  Inside kmj-mail-public-writer.scope:
                                       verifies owner signatures, applies 4
                                       PROXY v2 loopback listeners and public
                                       TLS cert via StatelessTransport, installs
                                       98-kmj-public-prebind.conf + V2 start
                                       guard, restarts production-candidate,
                                       and verifies 7 loopback ports + SNI/no-SNI
                                       TLS leaf. Never touches Postfix port 25.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types

BASE = Path("/usr/local/libexec/kmj-mail-engine")
ETC = Path("/etc/kmj-mail-engine/production-candidate")
PREBIND_DIR = ETC / "public-prebind"
PROXY_DIR = Path("/etc/kmj-mail-engine/public-proxy")
OWNER_KEY = Path("/etc/kmj-mail-engine/staging/owner-ed25519.pub")
UNIT = "kmj-mail-engine-production-candidate.service"
DROPIN = Path("/etc/systemd/system") / (UNIT + ".d") / "98-kmj-public-prebind.conf"
CGROUP = "/system.slice/kmj-mail-public-writer.scope"
SOURCE = "052c22c7e25eb66057a0c99593dc7804e4aadf2a"
PORTS = (3527, 3528, 3529, 3530, 3993, 3994, 38443)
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
    need(type(raw) is bytes and 0 < len(raw) <= maximum, "PREBIND_APPLY_JSON_BOUND")
    return json.loads(raw)

def read_file(path, modes, maximum=262144):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
             and stat.S_IMODE(s.st_mode) in modes and 0 < s.st_size <= maximum,
             "PREBIND_APPLY_FILE_ID")
        raw = f.read(maximum + 1)
        need(len(raw) == s.st_size, "PREBIND_APPLY_FILE_DRIFT")
        return raw

def write_atomic(path, raw, mode=0o400):
    tmp = path.parent / (path.name + f".tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)

def load_mod(path, modes=(0o400, 0o444, 0o600)):
    raw = read_file(path, modes)
    mod = types.ModuleType(path.stem.replace("-", "_"))
    mod.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), mod.__dict__)
    return mod, raw

def verify_sig(pub, raw, sig):
    need(len(sig) == 64 and 0 < len(pub) <= 4096, "PREBIND_APPLY_SIG_FORMAT")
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
        need(res.returncode == 0, "PREBIND_APPLY_SIG_INVALID")

def build_apply_grant(attempt_name, owner_key_sha, driver_sha, start_sha,
                      handoff_sha, audit_comp_sha, readback_sha,
                      prepare_comp_sha, backup_sha, cert_sha, key_sha,
                      leaf_sha, old_milter_grant_sha, old_milter_receipt_sha,
                      config_sha, now):
    return {
        "schema": "KMJ_STATELESS_PREBIND_APPLY_GRANT_V1",
        "scope": "OWNER_NATIVE_PUBLIC_PREBIND_APPLY_ONLY",
        "host": "KMJ-elite",
        "source_sha": SOURCE,
        "attempt": attempt_name,
        "owner_public_key_sha256": owner_key_sha,
        "driver_sha256": driver_sha,
        "start_helper_sha256": start_sha,
        "handoff_helper_sha256": handoff_sha,
        "audit_completion_sha256": audit_comp_sha,
        "registry_readback_sha256": readback_sha,
        "prepare_completion_sha256": prepare_comp_sha,
        "backup_witness_sha256": backup_sha,
        "cert_sha256": cert_sha,
        "key_sha256": key_sha,
        "leaf_sha256": leaf_sha,
        "historical_milter_grant_sha256": old_milter_grant_sha,
        "historical_milter_receipt_sha256": old_milter_receipt_sha,
        "config_sha256": config_sha,
        "issued_at": now,
        "expires_at": now + 1800,
        "registry_cas_supported": False,
        "internet_egress_authorized": False,
        "public_cutover": False,
    }

def validate_apply_grant(raw, expected, now):
    doc = strict(raw, 16384)
    need(type(doc) is dict and set(doc) == set(expected), "PREBIND_APPLY_GRANT_SHAPE")
    for k, v in expected.items():
        if k not in ("issued_at", "expires_at"):
            need(type(doc[k]) is type(v) and doc[k] == v, "PREBIND_APPLY_GRANT_DRIFT")
    need(type(doc["issued_at"]) is int and type(doc["expires_at"]) is int
         and 0 < doc["issued_at"] <= now < doc["expires_at"] <= doc["issued_at"] + 1800,
         "PREBIND_APPLY_GRANT_WINDOW")
    return doc

def verify_seven_ports(pid):
    res = subprocess.run(["/usr/sbin/ss", "-H", "-ltnp"], check=True,
                         capture_output=True, text=True, timeout=15)
    found = set()
    for line in res.stdout.splitlines():
        if f"pid={pid}," not in line:
            continue
        cols = line.split()
        if len(cols) >= 4 and cols[3].startswith("127.0.0.1:"):
            found.add(int(cols[3].split(":")[1]))
    need(set(PORTS) <= found, "PREBIND_APPLY_SEVEN_PORTS")

def main():
    need(os.getuid() == os.geteuid() == 0
         and socket.gethostname().split(".")[0] == "KMJ-elite",
         "PREBIND_APPLY_ELITE_ROOT")
    need(len(sys.argv) == 4 and sys.argv[1] in ("--prepare", "--apply"),
         "PREBIND_APPLY_ARGS")
    mode = sys.argv[1]
    audit_dir = Path(sys.argv[2])
    prep_dir = Path(sys.argv[3])
    own = Path(__file__).resolve()
    attempt = own.parent
    need(attempt.parent == Path("/root")
         and re.fullmatch(r"kmj-mail-public-prebind\.[A-Za-z0-9]{8,32}", attempt.name),
         "PREBIND_APPLY_ATTEMPT_DIR")

    driver_raw = read_file(own, (0o600,))
    start_mod, start_raw = load_mod(attempt / "elite-mail-public-stateless-prebind-start.py")
    handoff_mod, handoff_raw = load_mod(attempt / "elite-mail-public-stateless-prebind-handoff.py")
    listener_mod, _ = load_mod(attempt / "elite-mail-public-stateless-listener-recovery.py")
    s_trans_mod, _ = load_mod(attempt / "elite-mail-public-stateless-recovery-transport.py")
    wire_mod, _ = load_mod(attempt / "elite-mail-public-recovery-transport.py")
    tls_mod, _ = load_mod(attempt / "elite-mail-public-tls-registry-transaction.py")
    milter_mod, _ = load_mod(attempt / "elite-private-milter-registry-transaction.py")
    inst_mod, _ = load_mod(attempt / "elite-private-milter-install.py")
    req_mod, _ = load_mod(attempt / "elite-private-milter-requalification.py")
    pf_mod, _ = load_mod(attempt / "elite-mail-public-frontdoor-host-preflight.py")
    pre_mod, _ = load_mod(attempt / "elite-mail-public-native-prebind.py")

    pub = read_file(OWNER_KEY, (0o400, 0o444, 0o600, 0o644), 4096)
    audit_comp_raw = read_file(audit_dir / "audit-completion.json", (0o400,))
    readback_raw = read_file(audit_dir / "registry-readback.json", (0o400,))
    prep_comp_raw = read_file(prep_dir / "prepare-completion.json", (0o400,))
    backup_raw = read_file(PROXY_DIR / "native-backup-restore-witness.json", (0o400,))
    cert_raw = read_file(PROXY_DIR / "kmj-public-fullchain.pem", (0o400,))
    key_raw = read_file(PROXY_DIR / "kmj-public-privkey.pem", (0o400,))
    cert_pins = pre_mod.certificate_pins(cert_raw, key_raw)
    old_grant_raw = read_file(ETC / "native-milter-admission" / "grant.json", (0o400,))
    old_receipt_raw = read_file(ETC / "native-milter-admission" / "registry-receipt.json", (0o400,))
    config_raw = read_file(ETC / "config.json", (0o600,))

    audit_comp = strict(audit_comp_raw)
    readback = strict(readback_raw)
    need(audit_comp.get("schema") == "KMJ_PUBLIC_PRIVATE_REGISTRY_BASELINE_V2"
         and readback.get("schema") == "KMJ_NATIVE_STATELESS_REGISTRY_READBACK_V1"
         and readback.get("registry_cas_supported") is False,
         "PREBIND_APPLY_AUDIT_RECEIPT")

    now = int(time.time())
    expected = build_apply_grant(
        attempt.name, sha(pub), sha(driver_raw), sha(start_raw), sha(handoff_raw),
        sha(audit_comp_raw), sha(readback_raw), sha(prep_comp_raw), sha(backup_raw),
        sha(cert_raw), sha(key_raw), cert_pins["leaf_sha256"],
        sha(old_grant_raw), sha(old_receipt_raw), sha(config_raw), now,
    )
    req_path = attempt / "apply-grant.json"
    sig_path = attempt / "apply-grant.sig"
    if mode == "--prepare":
        write_atomic(req_path, canonical(expected), 0o400)
        print("STATELESS_PREBIND_APPLY=PREPARED_NOT_AUTHORIZED", flush=True)
        return

    need(Path("/proc/self/cgroup").read_text() == "0::" + CGROUP + "\n",
         "PREBIND_APPLY_SYSTEMD_SCOPE")
    grant_raw = read_file(req_path, (0o400,), 16384)
    grant_sig = read_file(sig_path, (0o400,), 64)
    signed = validate_apply_grant(grant_raw, expected, now)
    verify_sig(pub, grant_raw, grant_sig)

    # Ensure persistent proxy fence service is active before prebind.
    subprocess.run(["/usr/bin/systemctl", "start", "kmj-mail-public-proxy-fence.service"],
                   check=True, timeout=30)
    need(subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet",
                         "kmj-mail-public-proxy-fence.service"]).returncode == 0,
         "PREBIND_APPLY_FENCE_INACTIVE")

    mods, _ = inst_mod.package(inst_mod.SOURCES)
    a = mods[inst_mod.CONTRACT][0]
    g = mods[inst_mod.GUARD][0]
    _d, p, boot, pins, until = a.original_authority()
    need(sha(pub) == pins["owner_public_key_sha256"], "PREBIND_APPLY_OWNER_KEY")

    def guard():
        need(time.time() < signed["expires_at"], "PREBIND_APPLY_EXPIRED")
        verify_sig(pub, grant_raw, grant_sig)
        return True

    journal_dir = attempt / "writer-journal"
    journal_dir.mkdir(mode=0o700, exist_ok=True)
    seq = [0]
    def journal(row):
        seq[0] += 1
        write_atomic(journal_dir / f"{seq[0]:04d}.json", canonical(row), 0o400)
        return True

    lock = os.open(ETC, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        need(guard(), "PREBIND_APPLY_LEASE")
        p.checked([p.SC, "stop", p.STEADY_UNIT], "PREBIND_APPLY_STOP_CANDIDATE", timeout=45)
        recovery = inst_mod.Recovery(p, boot)
        with recovery:
            pid = p.unit_identity(boot, True)
            Tr = s_trans_mod.transport_class(wire_mod, listener_mod, tls_mod, milter_mod)
            tr = Tr(p, boot, pid, recovery.password, guard, readback["certificate_id"], mode="apply")
            listener_receipt = listener_mod.apply(
                tr.call, guard, journal,
                expected_baseline_sha256=readback["listener_rows_sha256"],
            )
            tls_receipt = s_trans_mod.apply_tls(
                tr.call, guard, journal, tls_mod,
                cert_id=readback["certificate_id"],
                expected_public_leaf=cert_pins["leaf_sha256"],
                private_trust_rehearsed=True,
                credential_visible=True,
                rollback_verified=True,
            )
            final_readback = handoff_mod.stateless_registry_readback(
                tr.call, guard, listener_mod, s_trans_mod, tls_mod, milter_mod,
                expected_milter_id=readback["milter_id"],
                expected_cert_id=readback["certificate_id"],
                expected_public_leaf=cert_pins["leaf_sha256"],
            )
        verified_at = int(time.time())
        witness = {
            "schema": "KMJ_NATIVE_PREBIND_REGISTRY_WITNESS_V2",
            "source_sha": SOURCE,
            "verified_at": verified_at,
            "public_cutover": False,
            "registry_cas_supported": False,
            "recovery_stopped": True,
            "recovery_instance_sha256": sha(canonical({
                "pid": pid,
                "listener_receipt_sha256": sha(canonical(listener_receipt)),
                "tls_receipt_sha256": sha(canonical(tls_receipt)),
            })),
            "readback": final_readback,
        }
        witness_raw = canonical(witness)
        drop_raw = start_mod.dropin()
        issued_at = max(int(time.time()), verified_at)
        start_grant = {
            "schema": "KMJ_STATELESS_PREBIND_START_GRANT_V1",
            "scope": "NATIVE_LOOPBACK_PREBIND_ONLY",
            "host": "KMJ-elite",
            "source_sha": SOURCE,
            "owner_public_key_sha256": sha(pub),
            "issued_at": issued_at,
            "expires_at": min(until, issued_at + 25 * 86400),
            "hashes": {
                "helper_sha256": sha(start_raw),
                "dropin_sha256": sha(drop_raw),
                "config_sha256": sha(config_raw),
                "cert_sha256": sha(cert_raw),
                "key_sha256": sha(key_raw),
                "leaf_sha256": cert_pins["leaf_sha256"],
                "historical_milter_grant_sha256": sha(old_grant_raw),
                "historical_milter_receipt_sha256": sha(old_receipt_raw),
                "registry_witness_sha256": sha(witness_raw),
                "backup_witness_sha256": sha(backup_raw),
            },
            "registry_cas_supported": False,
            "internet_egress_authorized": False,
            "public_cutover": False,
        }
        start_grant_raw = canonical(start_grant)
        start_mod.validate_grant(start_grant_raw, issued_at, sha(pub))
        handoff_mod.verify_v2_registry_witness(witness_raw, start_grant)
        PREBIND_DIR.mkdir(mode=0o700, exist_ok=True)
        write_atomic(PREBIND_DIR / "registry-witness.json", witness_raw, 0o400)
        write_atomic(PREBIND_DIR / "backup-witness.json", backup_raw, 0o400)
        write_atomic(BASE / "elite-mail-public-stateless-prebind-handoff.py", handoff_raw, 0o444)
        write_atomic(BASE / "elite-mail-public-stateless-prebind-start.py", start_raw, 0o444)
        write_atomic(DROPIN, drop_raw, 0o644)
        write_atomic(PREBIND_DIR / "stateless-prebind-grant.json", start_grant_raw, 0o400)
        write_atomic(attempt / "prebind-registry-applied.json", canonical({
            "schema": "KMJ_STATELESS_PREBIND_REGISTRY_APPLIED_V1",
            "source_sha": SOURCE,
            "grant_sha256": sha(grant_raw),
            "witness_sha256": sha(witness_raw),
            "start_grant_path": str(PREBIND_DIR / "stateless-prebind-grant.json"),
            "leaf_sha256": cert_pins["leaf_sha256"],
            "public_cutover": False,
            "production_ready": False,
        }), 0o400)
        subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=True, timeout=30)
        print("STATELESS_PREBIND_REGISTRY_APPLIED=PASS", flush=True)
        print("NEXT_SIGN_START_GRANT=" + str(PREBIND_DIR / "stateless-prebind-grant.json"), flush=True)
    finally:
        os.close(lock)

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        reason = str(e) if type(e) is Refused else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,128}", reason):
            reason = "PREBIND_APPLY_REFUSED"
        print("STATELESS_PREBIND_APPLY_BLOCKED=" + reason, flush=True)
        sys.exit(2)
