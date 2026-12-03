#!/usr/bin/env python3
"""Bounded, read-only integrity witness for disposable native KMJ exports.

The v1.2.0 backup writer emits one LZ4 frame per backed-up subspace, with
magic 123, subspace byte, little-endian schema version and LEB128 key/value
lengths. Search subspaces m/y/z are intentionally excluded by upstream.
This is NOT an import, restored mailbox proof, or production backup tool.
"""
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import subprocess
import sys
import tempfile

from isolated_network import require_isolated_network

SPACES = "abcdefghijklnopqrstuvwx"
NAMES = {"subspace_" + s for s in SPACES}
LIMIT = 32 * 1024 * 1024
LZ4 = "/usr/bin/lz4"


class InvalidExport(Exception):
    pass


def require(value, reason):
    if not value:
        raise InvalidExport(reason)


def read_exact(stream, n):
    require(0 <= n <= LIMIT, "RECORD_BOUND")
    data = stream.read(n)
    require(len(data) == n, "TRUNCATED_RECORD")
    return data


def length(stream, initial):
    value = 0
    byte = initial
    for i in range(5):
        value |= (byte & 127) << (7 * i)
        if not byte & 128:
            require(i == 0 or byte != 0, "NONCANONICAL_LENGTH")
            require(value <= LIMIT, "RECORD_BOUND")
            return value
        byte = read_exact(stream, 1)[0]
    raise InvalidExport("LEB128_BOUND")


def records(stream, space):
    head = read_exact(stream, 6)
    require(head[:2] == bytes((123, ord(space))), "HEADER_MISMATCH")
    version = int.from_bytes(head[2:], "little")
    require(version > 0, "SCHEMA_VERSION")
    digest = hashlib.sha256(head)
    count = 0
    while first := stream.read(1):
        key = read_exact(stream, length(stream, first[0]))
        require(bool(key), "EMPTY_KEY")
        size = length(stream, read_exact(stream, 1)[0])
        value = read_exact(stream, size)
        # Hash length-delimited records, not a concatenation of ambiguous fields.
        for part in (key, value):
            digest.update(len(part).to_bytes(8, "little"))
            digest.update(part)
        count += 1
    return version, count, digest.hexdigest()


def bound_child():
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT, LIMIT))


def inspect_file(directory_fd, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                 dir_fd=directory_fd)
    with os.fdopen(fd, "rb", buffering=0) as source, tempfile.TemporaryFile() as decoded:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                and 0 < info.st_size <= LIMIT, "UNSAFE_EXPORT_FILE")
        require(source.read(4) == b"\x04\x22\x4d\x18", "LZ4_MAGIC")
        # subprocess inherits the kernel FD offset, not a Python buffer cursor.
        source.seek(0)
        require(os.lseek(source.fileno(), 0, os.SEEK_CUR) == 0, "INPUT_OFFSET")
        result = subprocess.run([LZ4, "-d", "-c", "-"], stdin=source,
                                stdout=decoded, stderr=subprocess.DEVNULL,
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                timeout=15, check=False, preexec_fn=bound_child)
        require(result.returncode == 0, "LZ4_DECODE_FAILED")
        after = os.fstat(source.fileno())
        require((info.st_size, info.st_mtime_ns, info.st_ctime_ns) ==
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns), "EXPORT_CHANGED")
        require(6 <= os.fstat(decoded.fileno()).st_size <= LIMIT, "DECODE_BOUND")
        decoded.seek(0)
        return records(decoded, name[-1])


def inspect_export(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "UNSAFE_EXPORT_DIRECTORY")
        require(set(os.listdir(fd)) == NAMES, "SUBSPACE_SET_MISMATCH")
        versions, counts, hashes = set(), {}, {}
        for space in sorted(SPACES):
            version, count, digest = inspect_file(fd, "subspace_" + space)
            versions.add(version)
            counts[space], hashes[space] = count, digest
        require(len(versions) == 1, "MIXED_SCHEMA_VERSION")
        require(counts["u"] > 0, "MISSING_SYSTEM_RECORD")
        require(set(os.listdir(fd)) == NAMES, "EXPORT_CHANGED")
        return {"scope": "DISPOSABLE_NATIVE_EXPORT_INTEGRITY_ONLY",
                "schema_version": versions.pop(), "subspace_count": len(counts),
                "record_counts": counts, "record_sha256": hashes,
                "import_performed": False, "storage_restore_verified": False,
                "production_ready": False}
    finally:
        os.close(fd)


def main():
    if len(sys.argv) != 4 or sys.argv[2:] != ["--confirm", "DISPOSABLE_KMJ_TEST_ACCOUNTS_ONLY"]:
        return 1
    try:
        require(os.geteuid() != 0, "ROOT_FORBIDDEN")
        require_isolated_network()
        print(json.dumps(inspect_export(Path(sys.argv[1])), sort_keys=True))
        return 0
    except InvalidExport as exc:
        print("KMJ_EXPORT_INTEGRITY=FAIL:" + str(exc), file=sys.stderr)
    except Exception:
        print("KMJ_EXPORT_INTEGRITY=FAIL:UNCLASSIFIED", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
