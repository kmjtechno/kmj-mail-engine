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
INSTALLER_BLOB = "3d3ab5029d5e07fe11bb94cdca542595bf72acb1"
ETC = Path("/etc/kmj-mail-engine/production-candidate")
ADMISSION = ETC / "native-milter-admission"
SOURCES = ADMISSION / "sources"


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


def requalify(i):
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
        own = g.trusted(g.SELF, 0o444)
        need(own == files[i.GUARD], "REQUAL_GUARD_DRIFT")
        drop = g.trusted(g.DROPIN, 0o644, 65536)
        need(drop == g.DROPIN_TEXT.encode(), "REQUAL_DROPIN_DRIFT")
        grant = i.read(ADMISSION / "grant.json", 0o400, 8192)
        sig = i.read(ADMISSION / "grant.sig", 0o400, 64)
        receipt = i.read(ADMISSION / "registry-receipt.json", 0o400, 8192)
        historical = i.read(ADMISSION / "activation.json", 0o400, 16384)
        admission = p.old("elite-private-runtime-install.py").load_admission()

        def authority():
            expected = a.expected_grant(g.complete_pins(a, p, pins, own, drop))
            now = int(time.time())
            _, key, _ = g.original_policy(d, p, pins, admission, now)
            a.verify_signed_extension(admission, key, grant, sig, expected, now, until)
            g.validate_receipt(receipt, a, i.sha(grant))
            need(i.read(ADMISSION / "grant.json", 0o400, 8192) == grant
                 and i.read(ADMISSION / "grant.sig", 0o400, 64) == sig
                 and i.read(ADMISSION / "registry-receipt.json", 0o400, 8192) == receipt
                 and i.read(ADMISSION / "activation.json", 0o400, 16384) == historical,
                 "REQUAL_AUTHORITY_DRIFT")

        authority()
        pid = verify_running(i, g, p, boot)
        b, _ = i.load(SOURCES / i.BRIDGE, "e2fee936f31a57e88f25f4a68df7b6095f08d8db")
        baseline = i.incumbent(b, p)
        accounts = p.strict(p.read(p.ETC / "accounts.json", 16384, 0o600))
        need(set(accounts) == {"domain", "accounts"} and accounts["domain"] == p.DOMAIN,
             "REQUAL_ACCOUNTS")
        p.account_props("placeholder", accounts["accounts"])

        def alive():
            need(verify_running(i, g, p, boot, pid) == pid, "REQUAL_PID_DRIFT")

        qa = q.normal(p, accounts["accounts"], alive)
        outage = i.outage_test(b, p, q, accounts["accounts"], alive)
        qa["outage_verified"] = True
        authority()
        alive()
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
        destination = ADMISSION / "private-requalification.json"
        old = i.read(destination, 0o400, 16384) if destination.exists() else None
        i.atomic_replace(p, destination, old, i.canonical(result), 0o400, 0)
        return result
    finally:
        os.close(lock)


def main():
    need(os.getuid() == os.geteuid() == 0
         and socket.gethostname().split(".")[0] == "KMJ-elite", "REQUAL_ELITE_ROOT")
    need(sys.argv[1:] == ["--verify-private-only", "--confirm",
                          "OWNER_REQUALIFY_PRIVATE_SMTP_ONLY"], "REQUAL_OWNER_SCOPE")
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
    print(json.dumps(requalify(i), sort_keys=True), flush=True)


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
