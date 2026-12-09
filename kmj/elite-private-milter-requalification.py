#!/usr/bin/python3
"""Owner-local private runtime requalification. Never authorizes public cutover.

Produces a separate current-process QA receipt, not a replacement for the
historical signed installation/registry/backup evidence. No registry mutation.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import time

INSTALLER_BLOB = "3d3ab5029d5e07fe11bb94cdca542595bf72acb1"
ETC = Path("/etc/kmj-mail-engine/production-candidate")
ADMISSION = ETC / "native-milter-admission"
SOURCES = ADMISSION / "sources"


def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)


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
        pid = i.verify_live(g, p, boot)
        b, _ = i.load(SOURCES / i.BRIDGE, "e2fee936f31a57e88f25f4a68df7b6095f08d8db")
        baseline = i.incumbent(b, p)
        accounts = p.strict(p.read(p.ETC / "accounts.json", 16384, 0o600))
        need(set(accounts) == {"domain", "accounts"} and accounts["domain"] == p.DOMAIN,
             "REQUAL_ACCOUNTS")
        p.account_props("placeholder", accounts["accounts"])

        def alive():
            need(i.verify_live(g, p, boot, pid) == pid, "REQUAL_PID_DRIFT")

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
        # Distinct root-owned receipt. Never replace historical activation or
        # registry evidence. Exact predecessor CAS supports safe PID refresh.
        target = ADMISSION / "current-private-qualification.json"
        old = i.read(target, 0o400, 65536) if os.path.lexists(target) else None
        if old is not None:
            prev = p.strict(old)
            need(type(prev) is dict and
                 prev.get("scope") == "CURRENT_PRIVATE_SMTP_REQUALIFICATION_ONLY" and
                 prev.get("public_cutover") is False and
                 prev.get("production_ready") is False and
                 prev.get("historical_activation_sha256") == i.sha(historical) and
                 prev.get("registry_receipt_sha256") == i.sha(receipt) and
                 prev.get("grant_sha256") == i.sha(grant),
                 "REQUAL_PREVIOUS_RECEIPT_DRIFT")
        authority()
        alive()
        i.atomic_replace(p, target, old, i.canonical(result), 0o400, 0)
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
