#!/usr/bin/env python3
"""Read-only Elite staging artifact admission. Never installs, starts or deploys."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

BASE = Path("/var/lib/kmj-mail-engine/staging/candidates")
KEY = Path("/etc/kmj-mail-engine/staging/owner-ed25519.pub")
OPENSSL = "/usr/bin/openssl"
MAX_BINARY = 256 * 1024 * 1024
FIELDS = {"schema", "scope", "host", "source_sha", "cargo_lock_sha256",
          "binary_sha256", "binary_bytes", "ci_run_id", "issued_at", "expires_at"}


class Refused(ValueError):
    pass


def need(ok, stage):
    if not ok:
        raise Refused(stage)


def digest_hex(value, length):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None


def unique(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "DUPLICATE_FIELD")
        out[key] = value
    return out


def manifest(raw, sha, now):
    need(len(raw) <= 8192, "MANIFEST_SIZE")
    try:
        data = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError):
        raise Refused("MANIFEST_JSON") from None
    need(isinstance(data, dict) and set(data) == FIELDS, "MANIFEST_FIELDS")
    need(type(data["schema"]) is int and data["schema"] == 1, "SCHEMA")
    need(data["scope"] == "ELITE_STAGING_ONLY" and data["host"] == "KMJ-elite", "SCOPE")
    need(digest_hex(sha, 40) and data["source_sha"] == sha, "SOURCE_SHA")
    need(all(digest_hex(data[k], 64) for k in ("binary_sha256", "cargo_lock_sha256")), "DIGEST")
    need(type(data["binary_bytes"]) is int and 0 < data["binary_bytes"] <= MAX_BINARY, "BINARY_SIZE")
    need(type(data["ci_run_id"]) is int and data["ci_run_id"] > 0, "CI_RUN_ID")
    issued, expiry = data["issued_at"], data["expires_at"]
    need(type(issued) is int and type(expiry) is int and
         issued <= now < expiry <= issued + 86400, "APPROVAL_WINDOW")
    return data


def trusted_parents(path):
    need(path.is_absolute(), "ABSOLUTE_PATH")
    for parent in reversed(path.parents):
        s = parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
             "UNTRUSTED_DIRECTORY")


def trusted_file(path, maximum):
    trusted_parents(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        s = os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and
             not s.st_mode & 0o7022 and 0 < s.st_size <= maximum, "UNTRUSTED_FILE")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def hash_stream(file, maximum):
    digest = hashlib.sha256()
    total = 0
    for chunk in iter(lambda: file.read(1024 * 1024), b""):
        total += len(chunk)
        need(total <= maximum, "BINARY_SIZE")
        digest.update(chunk)
    return digest.hexdigest(), total


def openssl(args, fds):
    return subprocess.run([OPENSSL, *args], pass_fds=tuple(fds),
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=10, check=False,
                          env={"PATH": "/usr/bin:/bin", "LANG": "C"})


def procfd(file):
    return "/proc/self/fd/" + str(file.fileno())


def verify_signature(key, raw, signature):
    # Ed25519 SubjectPublicKeyInfo is exactly the fixed algorithm OID plus
    # a 32-byte public key. Reject other key types before verifying.
    result = openssl(["pkey", "-pubin", "-in", procfd(key), "-outform", "DER"], [key.fileno()])
    need(result.returncode == 0 and len(result.stdout) == 44 and
         result.stdout.startswith(bytes.fromhex("302a300506032b6570032100")), "OWNER_KEY")
    key.seek(0)
    need(os.fstat(signature.fileno()).st_size == 64, "SIGNATURE_SIZE")
    result = openssl(["pkeyutl", "-verify", "-pubin", "-inkey", procfd(key),
                      "-rawin", "-in", procfd(raw), "-sigfile", procfd(signature)],
                     [key.fileno(), raw.fileno(), signature.fileno()])
    need(result.returncode == 0, "SIGNATURE")


def admit(sha):
    need(os.geteuid() == 0 and socket.gethostname().split(".")[0] == "KMJ-elite", "ELITE_ROOT_REQUIRED")
    need(digest_hex(sha, 40), "SOURCE_SHA")
    candidate = BASE / sha
    with trusted_file(KEY, 4096) as key, \
         trusted_file(candidate / "manifest.json", 8192) as raw, \
         trusted_file(candidate / "manifest.sig", 64) as sig, \
         trusted_file(candidate / "kmj-mail-engine", MAX_BINARY) as binary:
        data = manifest(raw.read(8193), sha, int(time.time()))
        raw.seek(0)
        verify_signature(key, raw, sig)
        observed, size = hash_stream(binary, MAX_BINARY)
        need(observed == data["binary_sha256"] and size == data["binary_bytes"], "BINARY_MISMATCH")
    return {"scope": "ELITE_STAGING_ARTIFACT_ADMISSION_ONLY", "source_sha": sha,
            "binary_sha256": observed, "ci_run_id_attested_by_owner": data["ci_run_id"],
            "owner_signature_verified": True, "binary_verified": True,
            "ci_independently_verified": False, "installed": False,
            "production_ready": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-sha", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(admit(args.source_sha), sort_keys=True))
        return 0
    except Refused as exc:
        print("KMJ_ELITE_STAGING_ADMISSION=REFUSED:" + str(exc), file=sys.stderr)
    except (OSError, subprocess.SubprocessError):
        print("KMJ_ELITE_STAGING_ADMISSION=REFUSED:IO_OR_CRYPTO", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
