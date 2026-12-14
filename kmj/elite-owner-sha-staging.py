#!/usr/bin/env python3
"""Owner-operated SHA-only PRIVATE staging approval/admission candidate.

ALTERNATIVE POLICY UNDER REVIEW. This program does not install, start, or
deploy the mail engine; it never touches PostgreSQL, Postfix, DNS, firewall,
mailboxes, networking or production. Current Ed25519 admission policy remains
authoritative until an independent review accepts this alternate trust model.
"""
import argparse
import hashlib
import json
import os
import re
import socket
import stat
import sys
import time

SOURCE = "052c22c7e25eb66057a0c99593dc7804e4aadf2a"
RUN_ID = 47483593533
LOCK = "eb4daee49c75b7de8bd159dcc2804856e0d2d9ce9a51bf5927302a72ebcdf434"
BINARY = "dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33"
BINARY_BYTES = 92545472
MANIFEST = "500dcb4515a33a9e4a59bfad4285a72c67e2dda850f4e523e8530035b293a297"
CANDIDATE = "/var/lib/kmj-mail-engine/staging/candidates/" + SOURCE
APPROVAL = "/etc/kmj-mail-engine/staging/owner-sha-private-approval.json"
SCOPE = "ELITE_PRIVATE_STAGING_INTENT_ONLY"
MANIFEST_FIELDS = frozenset(("schema", "scope", "host", "source_sha",
    "cargo_lock_sha256", "binary_sha256", "binary_bytes", "ci_run_id",
    "issued_at", "expires_at"))
APPROVAL_FIELDS = frozenset(("schema", "scope", "host", "source_sha",
    "cargo_lock_sha256", "binary_sha256", "binary_bytes", "ci_run_id",
    "manifest_sha256", "approved_at", "expires_at", "method"))
MAX_APPROVAL_AGE = 8 * 3600


class Refused(Exception):
    pass


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def no_duplicate_json(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def load_json(data):
    try:
        return json.loads(data.decode("utf-8", "strict"),
                          object_pairs_hook=no_duplicate_json)
    except (json.JSONDecodeError, UnicodeError):
        raise Refused("INVALID_JSON") from None


def inspect_manifest(raw, now):
    need(hashlib.sha256(raw).hexdigest() == MANIFEST, "MANIFEST_SHA_MISMATCH")
    data = load_json(raw)
    need(type(data) is dict and set(data) == MANIFEST_FIELDS, "MANIFEST_FIELDS")
    need(type(data["schema"]) is int and data["schema"] == 1 and
         data["scope"] == "ELITE_STAGING_ONLY" and data["host"] == "KMJ-elite" and
         data["source_sha"] == SOURCE and data["cargo_lock_sha256"] == LOCK and
         data["binary_sha256"] == BINARY and
         type(data["binary_bytes"]) is int and data["binary_bytes"] == BINARY_BYTES and
         type(data["ci_run_id"]) is int and data["ci_run_id"] == RUN_ID,
         "MANIFEST_IS_NOT_PINNED_RELEASE")
    issued, expires = data["issued_at"], data["expires_at"]
    need(type(issued) is int and type(expires) is int and
         issued <= now < expires <= issued + 86400, "MANIFEST_EXPIRED_OR_INVALID")
    return data


def make_approval(manifest, now):
    return {"schema": 1, "scope": SCOPE, "host": "KMJ-elite",
            "source_sha": SOURCE, "cargo_lock_sha256": LOCK,
            "binary_sha256": BINARY, "binary_bytes": BINARY_BYTES,
            "ci_run_id": RUN_ID, "manifest_sha256": MANIFEST,
            "approved_at": now,
            "expires_at": min(now + MAX_APPROVAL_AGE, manifest["expires_at"]),
            "method": "EXPLICIT_LOCAL_ROOT_OPERATOR_EXACT_SHA"}


def inspect_approval(data, manifest, now):
    obj = load_json(data)
    need(type(obj) is dict and set(obj) == APPROVAL_FIELDS,
         "OWNER_APPROVAL_FIELDS")
    need(type(obj["schema"]) is int and obj["schema"] == 1 and
         obj["scope"] == SCOPE and obj["host"] == "KMJ-elite" and
         obj["source_sha"] == SOURCE and obj["cargo_lock_sha256"] == LOCK and
         obj["binary_sha256"] == BINARY and
         type(obj["binary_bytes"]) is int and obj["binary_bytes"] == BINARY_BYTES and
         type(obj["ci_run_id"]) is int and obj["ci_run_id"] == RUN_ID and
         obj["manifest_sha256"] == MANIFEST and
         obj["method"] == "EXPLICIT_LOCAL_ROOT_OPERATOR_EXACT_SHA",
         "OWNER_APPROVAL_NOT_PINNED")
    approved, expires = obj["approved_at"], obj["expires_at"]
    need(type(approved) is int and type(expires) is int and
         approved <= now < expires <= approved + MAX_APPROVAL_AGE and
         expires <= manifest["expires_at"], "OWNER_APPROVAL_EXPIRED")
    return obj


def require_root_host():
    need(os.getuid() == 0 and os.geteuid() == 0 and
         socket.gethostname().split(".")[0] == "KMJ-elite",
         "ROOT_ON_KMJ_ELITE_REQUIRED")


def trusted_parents(path):
    parent = os.path.dirname(path)
    while parent:
        entry = os.lstat(parent)
        need(stat.S_ISDIR(entry.st_mode) and entry.st_uid == 0 and
             not entry.st_mode & 0o022, "UNTRUSTED_PARENT")
        if parent == "/":
            break
        parent = os.path.dirname(parent)


def trusted_open(path, exact_bytes=None, maximum=None, root_only=False):
    trusted_parents(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and
             st.st_nlink == 1 and not st.st_mode & 0o022 and st.st_size > 0,
             "UNTRUSTED_ROOT_FILE")
        if exact_bytes is not None:
            need(st.st_size == exact_bytes, "FILE_BYTES_MISMATCH")
        if maximum is not None:
            need(st.st_size <= maximum, "FILE_TOO_LARGE")
        if root_only:
            need(stat.S_IMODE(st.st_mode) in (0o400, 0o600),
                 "APPROVAL_MUST_BE_ROOT_ONLY")
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_limited(fd, limit):
    os.lseek(fd, 0, os.SEEK_SET)
    data = bytearray()
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        need(len(data) + len(chunk) <= limit, "FILE_EXCEEDS_LIMIT")
        data.extend(chunk)
    return bytes(data)


def check_candidate(now):
    manifest_fd = binary_fd = None
    try:
        manifest_fd = trusted_open(CANDIDATE + "/manifest.json", maximum=8192)
        doc = inspect_manifest(read_limited(manifest_fd, 8192), now)
        binary_fd = trusted_open(CANDIDATE + "/kmj-mail-engine",
                                 exact_bytes=BINARY_BYTES)
        observed = hashlib.sha256()
        size = 0
        while True:
            block = os.read(binary_fd, 1024 * 1024)
            if not block:
                break
            size += len(block)
            need(size <= BINARY_BYTES, "BINARY_SIZE_EXCEEDED")
            observed.update(block)
        need(size == BINARY_BYTES and observed.hexdigest() == BINARY,
             "BINARY_SHA256_MISMATCH")
        return doc
    finally:
        if manifest_fd is not None:
            os.close(manifest_fd)
        if binary_fd is not None:
            os.close(binary_fd)


def read_owner_approval(manifest, now):
    fd = trusted_open(APPROVAL, maximum=4096, root_only=True)
    try:
        return inspect_approval(read_limited(fd, 4096), manifest, now)
    finally:
        os.close(fd)


def approve(manifest, now):
    need(sys.stdin.isatty(), "INTERACTIVE_ROOT_OPERATOR_REQUIRED")
    need(not os.path.lexists(APPROVAL), "OWNER_APPROVAL_ALREADY_EXISTS_NO_OVERWRITE")
    phrase = "APPROVE_PRIVATE_STAGING_052c22c7"
    entered = input("Type " + phrase + " to authorize this SHA for PRIVATE STAGING INTENT ONLY: ")
    need(entered == phrase, "OWNER_DID_NOT_APPROVE")
    trusted_parents(APPROVAL)
    doc = make_approval(manifest, now)
    need(doc["expires_at"] > now, "APPROVAL_EXPIRED")
    raw = (json.dumps(doc, sort_keys=True,
                      separators=(",", ":")) + "\n").encode("utf-8")
    need(len(raw) <= 4096, "APPROVAL_TOO_LARGE")
    created = False
    try:
        fd = os.open(APPROVAL, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o400)
        created = True
        try:
            os.fchmod(fd, 0o400)
            need(os.write(fd, raw) == len(raw), "APPROVAL_SHORT_WRITE")
            os.fsync(fd)
        finally:
            os.close(fd)
        read_owner_approval(manifest, now)
    except BaseException:
        if created:
            try:
                os.unlink(APPROVAL)
            except OSError:
                pass
        raise


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("inspect", "approve"), required=True)
    args = parser.parse_args(argv)
    require_root_host()
    now = int(time.time())
    manifest = check_candidate(now)
    approval_verified = False
    if args.mode == "approve":
        approve(manifest, now)
        approval_verified = True
    else:
        try:
            read_owner_approval(manifest, now)
            approval_verified = True
        except FileNotFoundError:
            approval_verified = False
    result = {
        "scope": SCOPE,
        "source_sha": SOURCE,
        "ci_run_id": RUN_ID,
        "candidate_binary_sha256_verified": BINARY,
        "candidate_manifest_sha256_verified": MANIFEST,
        "owner_root_approval_verified": approval_verified,
        "manual_windows_pem_required": False,
        "independent_ci_validation_in_this_script": False,
        "postgres_isolation_verified": False,
        "staging_service_installed": False,
        "staging_started": False,
        "production_ready": False,
        "production_modified": False,
        "status": ("OWNER_SHA_PRIVATE_STAGING_INTENT_ONLY_NOT_DEPLOYED"
                   if approval_verified else
                   "PINNED_CANDIDATE_OK_ROOT_APPROVAL_MISSING_NOT_DEPLOYED")
    }
    print("KMJ_ELITE_OWNER_SHA_APPROVAL=" +
          json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Refused as exc:
        print("KMJ_ELITE_OWNER_SHA_APPROVAL=REFUSED_" + str(exc), file=sys.stderr)
        raise SystemExit(2)
    except (OSError, ValueError, UnicodeError) as exc:
        print("KMJ_ELITE_OWNER_SHA_APPROVAL=REFUSED_IO_OR_INVALID_INPUT",
              file=sys.stderr)
        raise SystemExit(2)
