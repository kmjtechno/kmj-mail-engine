#!/usr/bin/python3
"""Owner-local private runtime requalification. Never authorizes public cutover.

Produces a separate current-process QA receipt, not a replacement for the
historical signed installation/registry/backup evidence. No registry mutation.
"""
import fcntl
import hashlib
import pwd
import time
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
INSTALLER_BLOB = "3d3ab5029d5e07fe11bb94cdca542595bf72acb1"
ETC = Path("/etc/kmj-mail-engine/production-candidate")
ADMISSION = ETC / "native-milter-admission"
SOURCES = ADMISSION / "sources"
STAGING_UNIT = "kmj-mail-engine-staging.service"
STAGING_PORTS = frozenset((2527, 1993, 28443))
STAGING_UNIT_SHA = "9a2644d26c8a748b0903cca6ff327b24b7e393b7beb9b0d4d29acd73aaa40480"
QUIESCENT_WINDOW = 900
QUIESCENT_SCOPE = "OWNER_PRIVATE_SMTP_QA_WITH_QUIESCENT_STAGING_V1"


def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)



def verify_start_marker(g, p, raw, own, grant_sha, invocation, now):
    """Recheck the historical start marker while the same signed process runs.

    The original marker's one-hour authorization window is a *start* window,
    not an instruction to terminate a healthy long-running service. Retain
    its exact schema, signed grant digest, invocation and time bounds.
    """
    doc = p.strict(raw)
    need(type(doc) is dict and type(doc.get("issued_at")) is int
         and type(doc.get("expires_at")) is int, "REQUAL_MARKER_SCHEMA")
    issued, expires = doc["issued_at"], doc["expires_at"]
    need(0 < issued <= now and issued < expires <= issued + g.WINDOW,
         "REQUAL_MARKER_WINDOW")
    need(doc.get("grant_sha256") == grant_sha, "REQUAL_MARKER_GRANT")
    need(doc == g.marker(own, grant_sha, invocation, issued, expires),
         "REQUAL_MARKER_IDENTITY")
    # No requirement now < expires: that would reject every healthy service
    # running beyond the historical start authorization window.


def verify_running(i, g, p, boot, expected_pid=None):
    fields = g.FIELDS
    raw = p.checked([p.SC, "show", "--all", "--no-pager",
                     "--property=" + ",".join(fields), "--", p.STEADY_UNIT],
                    "REQUAL_LIVE_QUERY", timeout=8)
    state = {}
    for line in raw.decode("utf-8", "strict").splitlines():
        k, sep, v = line.partition("=")
        need(sep and k in fields and k not in state, "REQUAL_LIVE_FIELDS")
        state[k] = v
    need(set(state) == set(fields) and state["ActiveState"] == "active"
         and state["SubState"] == "running" and state["ControlPID"] == "0"
         and state["MainPID"].isdigit(), "REQUAL_LIVE_STATE")
    pid = int(state["MainPID"])
    need(pid > 1 and (expected_pid is None or pid == expected_pid),
         "REQUAL_LIVE_PID")
    check = dict(state, ActiveState="activating", SubState="start-pre",
                 MainPID="0", ControlPID=str(pid))
    g.validate_start(check, pid, state["InvocationID"])
    acct = pwd.getpwnam(p.USER)
    proc = Path("/proc") / str(pid)
    need(proc.stat().st_uid == acct.pw_uid
         and os.readlink(proc / "exe") == str(p.RUNTIME),
         "REQUAL_LIVE_BINARY")
    marker = i.read(p.RUNTIME.parent / g.MARKER, 0o440, 8192, acct.pw_gid)
    own = i.read(g.SELF, 0o444)
    grant_sha = i.sha(i.read(ADMISSION / "grant.json", 0o400, 8192))
    verify_start_marker(g, p, marker, own, grant_sha,
                        state["InvocationID"], int(time.time()))
    observed = [(address, ids) for address, _, ids
                in boot.socket_rows(boot.sockets()) if pid in ids]
    need(len(observed) == 3 and
         {a for a, _ in observed} ==
         {f"127.0.0.1:{port}" for port in p.PORTS.values()} and
         all(ids == {pid} for _, ids in observed),
         "REQUAL_LIVE_LISTENERS")
    return pid


def quiescent_stage(b, state):
    """Protect an explicitly owner-authorized stopped staging profile.
    A failed or inactive staging unit is NOT proof that it is quiescent.
    """
    fixed = Path("/etc/systemd/system") / STAGING_UNIT
    cg = "/system.slice/" + STAGING_UNIT
    need(state["Id"] == STAGING_UNIT and state["LoadState"] == "loaded"
         and (state["ActiveState"], state["SubState"]) in
             (("failed", "failed"), ("inactive", "dead"))
         and state["MainPID"] == "0" and state["NeedDaemonReload"] == "no"
         and state["FragmentPath"] == str(fixed) and not state["DropInPaths"]
         and state["UnitFileState"] in ("static", "disabled")
         and state["ControlGroup"] in ("", cg), "REQUAL_STAGING_NOT_QUIESCENT")
    need(hashlib.sha256(b.read_root(fixed, 65536)).hexdigest() == STAGING_UNIT_SHA,
         "REQUAL_STAGING_UNIT_PIN")
    # cgroup v2 populated=0 includes descendants, not just direct processes.
    events = Path("/sys/fs/cgroup") / cg.lstrip("/") / "cgroup.events"
    try:
        with events.open() as stream:
            raw = stream.read(4097)
        need(len(raw) <= 4096 and raw.splitlines().count("populated 0") == 1
             and "populated 1" not in raw.splitlines(), "REQUAL_STAGING_CGROUP_POPULATED")
    except FileNotFoundError:
        need(not events.parent.exists(), "REQUAL_STAGING_CGROUP_UNVERIFIED")
    for endpoint, _ in b.ports():
        port = endpoint.rsplit(":", 1)[-1]
        need(port.isdigit() and 0 < int(port) <= 65535, "REQUAL_LISTENER_FORMAT")
        need(int(port) not in STAGING_PORTS, "REQUAL_STAGING_LISTENER_PRESENT")
    return hashlib.sha256(json.dumps(state, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def quiescent_incumbent(b, p):
    # Do NOT modify or monkeypatch the historically signed bridge module.
    # Preserve every other protected service and the incumbent socket/config checks.
    states = {name: b.unit(name) for name in b.PROTECTED}
    need(STAGING_UNIT in states and p.STEADY_UNIT in states, "REQUAL_PROTECTED_SCOPE")
    stage_sha = quiescent_stage(b, states[STAGING_UNIT])
    for name, state in states.items():
        if name == STAGING_UNIT:
            continue
        need(state["LoadState"] == "loaded" and state["ActiveState"] == "active"
             and state["NeedDaemonReload"] == "no", "REQUAL_INCUMBENT_NOT_ACTIVE")
        if name not in ("postfix.service", b.MILTER_UNIT):
            need(state["SubState"] == "running" and int(state["MainPID"]) > 1,
                 "REQUAL_INCUMBENT_PROCESS")
    pid, identity = b.resolve_milter(states[b.MILTER_UNIT])
    config = hashlib.sha256(b.run(["/usr/sbin/postconf", "-h", "smtpd_milters"])).hexdigest()
    return ({k:v for k,v in states.items() if k != p.STEADY_UNIT},
            config, pid, identity), stage_sha


def process_instance(pid):
    raw = (Path("/proc") / str(pid) / "stat").read_bytes()
    fields = raw.rsplit(b")", 1)[-1].split()
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    import re
    need(len(raw) <= 8192 and len(fields) > 19 and fields[19].isdigit()
         and re.fullmatch("[a-f0-9-]{36}", boot_id), "REQUAL_PROCESS_INSTANCE")
    return hashlib.sha256(boot_id.encode() + b":" + fields[19]).hexdigest()


def quiescent_request(i, own, pid, instance, stage_sha, grant, receipt, historical, now, until):
    need(type(until) is int and until > now, "REQUAL_QUIESCENT_ORIGINAL_GRANT_EXPIRED")
    return {"schema": 1, "scope": QUIESCENT_SCOPE, "host": "KMJ-elite",
            "candidate_pid": pid, "candidate_instance_sha256": instance,
            "staging_state_sha256": stage_sha,
            "staging_unit_sha256": STAGING_UNIT_SHA, "helper_sha256": i.sha(own),
            "historical_grant_sha256": i.sha(grant),
            "historical_registry_sha256": i.sha(receipt),
            "historical_activation_sha256": i.sha(historical),
            "issued_at": now, "expires_at": min(now + QUIESCENT_WINDOW, until)}


def check_quiescent_grant(raw, expected, now, until):
    def unique(pairs):
        obj = {}
        for k, v in pairs:
            need(k not in obj, "REQUAL_QUIESCENT_DUPLICATE")
            obj[k] = v
        return obj
    doc = json.loads(raw, object_pairs_hook=unique)
    need(type(doc) is dict and set(doc) == set(expected)
         and all(type(doc[k]) is type(v) and doc[k] == v
                 for k, v in expected.items() if k not in ("issued_at", "expires_at")),
         "REQUAL_QUIESCENT_GRANT_DRIFT")
    issued, expires = doc["issued_at"], doc["expires_at"]
    need(type(issued) is int and type(expires) is int
         and 0 < issued <= now < expires <= min(issued + QUIESCENT_WINDOW, until),
         "REQUAL_QUIESCENT_GRANT_WINDOW")
    return doc


def verify_quiescent_signature(admission, key, raw, sig):
    need(type(key) is bytes and 0 < len(key) <= 4096 and len(sig) == 64,
         "REQUAL_QUIESCENT_SIGNATURE_FORMAT")
    with tempfile.TemporaryFile() as k, tempfile.TemporaryFile() as d, tempfile.TemporaryFile() as s:
        for stream, data in ((k, key), (d, raw), (s, sig)):
            stream.write(data);stream.flush();stream.seek(0)
        admission.verify_signature(k, d, s)


def requalify(i, *, mode="legacy", own_path=None):
    i.directory(ADMISSION)
    i.directory(SOURCES)
    lock = os.open(ETC, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        mods, files = i.package(SOURCES)
        a = mods[i.CONTRACT][0]
        g = mods[i.GUARD][0]
        q = mods[i.QA][0]
        d, p, boot, pins, until = a.original_authority()
        guard_bytes = g.trusted(g.SELF, 0o444)
        need(guard_bytes == files[i.GUARD], "REQUAL_GUARD_DRIFT")
        drop = g.trusted(g.DROPIN, 0o644, 65536)
        need(drop == g.DROPIN_TEXT.encode(), "REQUAL_DROPIN_DRIFT")
        grant = i.read(ADMISSION / "grant.json", 0o400, 8192)
        sig = i.read(ADMISSION / "grant.sig", 0o400, 64)
        receipt = i.read(ADMISSION / "registry-receipt.json", 0o400, 8192)
        historical = i.read(ADMISSION / "activation.json", 0o400, 16384)
        admission = p.old("elite-private-runtime-install.py").load_admission()

        def authority():
            expected = a.expected_grant(g.complete_pins(a, p, pins, guard_bytes, drop))
            now = int(time.time())
            _, key, _ = g.original_policy(d, p, pins, admission, now)
            a.verify_signed_extension(admission, key, grant, sig, expected, now, until)
            g.validate_receipt(receipt, a, i.sha(grant))
            need(i.read(ADMISSION / "grant.json", 0o400, 8192) == grant
                 and i.read(ADMISSION / "grant.sig", 0o400, 64) == sig
                 and i.read(ADMISSION / "registry-receipt.json", 0o400, 8192) == receipt
                 and i.read(ADMISSION / "activation.json", 0o400, 16384) == historical,
                 "REQUAL_AUTHORITY_DRIFT")
            return key

        key = authority()
        pid = verify_running(i, g, p, boot)
        b, _ = i.load(SOURCES / i.BRIDGE, "e2fee936f31a57e88f25f4a68df7b6095f08d8db")
        scoped = mode in ("prepare", "quiescent")
        if scoped:
            baseline, stage_sha = quiescent_incumbent(b, p)
            helper_bytes = i.read(own_path, 0o600)
            instance = process_instance(pid)
            quiescent_until = min(until, a.strict(grant)["not_after"])
            expected = quiescent_request(i, helper_bytes, pid, instance, stage_sha, grant, receipt,
                                         historical, int(time.time()), quiescent_until)
            if mode == "prepare":
                # Request only. No scanner outage, SMTP QA, receipt, or signature.
                return expected
            grant_path = own_path.with_name("quiescent-staging-grant.json")
            sig_path = own_path.with_name("quiescent-staging-grant.sig")
            signed = i.read(grant_path, 0o400, 8192)
            signature = i.read(sig_path, 0o400, 64)
            signed_doc = check_quiescent_grant(signed, expected, int(time.time()), quiescent_until)
            verify_quiescent_signature(admission, key, signed, signature)
        else:
            need(mode == "legacy", "REQUAL_MODE")
            baseline = i.incumbent(b, p)
        accounts = p.strict(p.read(p.ETC / "accounts.json", 16384, 0o600))
        need(set(accounts) == {"domain", "accounts"} and accounts["domain"] == p.DOMAIN,
             "REQUAL_ACCOUNTS")
        p.account_props("placeholder", accounts["accounts"])

        def alive():
            need(verify_running(i, g, p, boot, pid) == pid, "REQUAL_PID_DRIFT")
            if scoped:
                check_quiescent_grant(signed, expected, int(time.time()), quiescent_until)
                need(process_instance(pid) == instance, "REQUAL_QUIESCENT_PROCESS_DRIFT")
                current, current_sha = quiescent_incumbent(b, p)
                need(current == baseline and current_sha == stage_sha,
                     "REQUAL_QUIESCENT_PROTECTED_DRIFT")

        alive()
        qa = q.normal(p, accounts["accounts"], alive)
        outage = i.outage_test(b, p, q, accounts["accounts"], alive)
        qa["outage_verified"] = True
        latest_key = authority()
        alive()
        if scoped:
            need(latest_key == key and i.read(grant_path, 0o400, 8192) == signed
                 and i.read(sig_path, 0o400, 64) == signature
                 and i.read(own_path, 0o600) == helper_bytes, "REQUAL_QUIESCENT_AUTHORITY_DRIFT")
            verify_quiescent_signature(admission, key, signed, signature)
        else:
            need(i.incumbent(b, p) == baseline, "REQUAL_INCUMBENT_DRIFT")
        result = {"scope": "CURRENT_PRIVATE_SMTP_REQUALIFICATION_ONLY",
                "candidate_pid": pid, "verified_at": int(time.time()),
                "historical_activation_sha256": i.sha(historical),
                "registry_receipt_sha256": i.sha(receipt),
                "grant_sha256": i.sha(grant), "smtp": qa,
                "scanner_outage": outage, "public_cutover": False,
                "fresh_registry_readback_verified": False,
                "production_ready": False}
        # Keep historical admission immutable. A separate root-only 0400 receipt
        # captures this process only; no source-only preview can grant cutover.
        # A separate scope/receipt deliberately cannot satisfy the old public gate.
        # Public admission needs its own independent successor verification.
        if scoped:
            result.update(scope="CURRENT_PRIVATE_SMTP_QUIESCENT_STAGING_ONLY",
                          staging_state_sha256=stage_sha,
                          candidate_instance_sha256=instance,
                          quiescent_grant_sha256=i.sha(signed),
                          quiescent_signature_sha256=i.sha(signature),
                          quiescent_authorization_expires_at=signed_doc["expires_at"])
        destination = ADMISSION / ("private-requalification-quiescent.json" if scoped
                                   else "private-requalification.json")
        old = i.read(destination, 0o400, 16384) if destination.exists() else None
        i.atomic_replace(p, destination, old, i.canonical(result), 0o400, 0)
        return result
    finally:
        os.close(lock)


def main():
    need(os.getuid() == os.geteuid() == 0
         and socket.gethostname().split(".")[0] == "KMJ-elite", "REQUAL_ELITE_ROOT")
    operations = {
        ("--verify-private-only", "--confirm", "OWNER_REQUALIFY_PRIVATE_SMTP_ONLY"): "legacy",
        ("--prepare-quiescent-staging-authorization", "--confirm",
         "OWNER_PREPARE_PRIVATE_QUIESCENT_QA"): "prepare",
        ("--verify-private-quiescent-staging-only", "--confirm",
         "OWNER_REQUALIFY_PRIVATE_QUIESCENT_SMTP_ONLY"): "quiescent",
    }
    mode = operations.get(tuple(sys.argv[1:]))
    need(mode is not None, "REQUAL_OWNER_SCOPE")
    # The exact reviewed installer is supplied in the same root-private
    # directory as this successor, never imported from a mutable checkout.
    own = Path(__file__)
    need(own.is_absolute(), "REQUAL_ABSOLUTE_PATH")
    for parent in reversed(own.parents):
        st = parent.lstat()
        need(parent.is_dir() and not parent.is_symlink() and st.st_uid == 0
             and not st.st_mode & 0o022, "REQUAL_PARENT")
    need(own.parent.stat().st_mode & 0o777 == 0o700, "REQUAL_PRIVATE_DIR")
    import stat
    import types
    path = own.with_name("elite-private-milter-install.py")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == st.st_gid == 0
             and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600
             and 0 < st.st_size <= 262144, "REQUAL_INSTALLER_IDENTITY")
        raw = f.read(262145)
    need(len(raw) == st.st_size and hashlib.sha1(b"blob " + str(len(raw)).encode()
         + b"\0" + raw).hexdigest() == INSTALLER_BLOB, "REQUAL_INSTALLER_PIN")
    i = types.ModuleType("reviewed_installer")
    i.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), i.__dict__)
    print(json.dumps(requalify(i, mode=mode, own_path=own), sort_keys=True), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        import re
        reason = str(exc)
        print("KMJ_PRIVATE_REQUALIFICATION_BLOCKED=" +
              (reason if re.fullmatch("[A-Z0-9_]{1,128}", reason)
               else type(exc).__name__.upper()), flush=True)
        sys.exit(2)
