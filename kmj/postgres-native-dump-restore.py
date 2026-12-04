#!/usr/bin/env python3
"""PostgreSQL-native logical dump recovery of the disposable mail fixture only."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from isolated_network import require_isolated_network

spec = importlib.util.spec_from_file_location("mailbox_restore", Path(__file__).with_name("postgres-mailbox-restore.py"))
mailbox = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mailbox)
fixture, native, need = mailbox.fixture, mailbox.native, mailbox.need
MAX_DUMP = 128 * 1024 * 1024


def connection(port, role):
    need(type(port) is int and 1024 <= port <= 65535, "PG_RECOVERY_PORT")
    need(role in ("kmj_source", "kmj_target"), "PG_RECOVERY_ROLE")
    return ["--host=127.0.0.1", "--port=" + str(port),
            "--username=" + role, "--dbname=" + role, "--no-password"]


def credentials(root, password):
    fixture.provision.secret(password)
    return {"PATH": "/usr/bin:/bin", "HOME": str(root), "TMPDIR": str(root),
            "LC_ALL": "C", "PGPASSWORD": password, "PGCONNECT_TIMEOUT": "5"}


def dump_receipt(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o600 and 5 < info.st_size <= MAX_DUMP,
             "PG_DUMP_PRIVATE_SIZE")
        need(f.read(5) == b"PGDMP", "PG_DUMP_MAGIC")
        f.seek(0)
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        need(os.fstat(f.fileno()).st_size == info.st_size, "PG_DUMP_CHANGED")
        return digest


def empty_target(tools, port, env, root):
    cmd = [str(tools / "psql"), "-X", "-Atq", "-v", "ON_ERROR_STOP=1"]
    cmd += connection(port, "kmj_target")
    cmd += ["-c", "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'public'"]
    result = subprocess.run(cmd, cwd=root, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=10, check=False)
    need(result.returncode == 0 and result.stdout.strip() == b"0", "PG_TARGET_NOT_EMPTY")


def capture(common, imap_port, fd):
    return mailbox.capture(common, imap_port, fd)


def rehearse(binary, cfg, root, env, normal, pg_port, target_password,
             common, imap_port, jmap_port, fd, captured, *, source_password):
    # fixture.run has gracefully stopped the source before calling this hook.
    require_isolated_network(host_netns_fd=fd)
    expected, before = captured
    tools = native.pg_binary_dir()
    need(all((tools / n).is_file() for n in ("pg_dump", "pg_restore")), "PG_DUMP_TOOLS")
    source_env = credentials(root, source_password)
    target_env = credentials(root, target_password)
    need(source_password != target_password, "PG_RESTORE_ROLE_SEPARATION")
    empty_target(tools, pg_port, target_env, root)
    archive = root / "mailbox-native.pgdump"
    need(not archive.exists() and not archive.is_symlink(), "PG_DUMP_EXISTS")
    native.pg_command([tools / "pg_dump", *connection(pg_port, "kmj_source"),
                       "--format=custom", "--no-owner", "--no-privileges",
                       "--file=" + str(archive)], source_env, root, "PG_MAIL_DUMP")
    digest = dump_receipt(archive)
    native.pg_command([tools / "pg_restore", "--list", str(archive)],
                      target_env, root, "PG_MAIL_DUMP_LIST")
    # Never use --clean, --create, production names or a superuser for restore.
    require_isolated_network(host_netns_fd=fd)
    native.pg_command([tools / "pg_restore", *connection(pg_port, "kmj_target"),
                       "--no-owner", "--no-privileges", "--exit-on-error",
                       "--single-transaction", str(archive)],
                      target_env, root, "PG_MAIL_RESTORE")
    need(dump_receipt(archive) == digest, "PG_DUMP_CHANGED")
    print("KMJ_POSTGRES_LOGICAL_DUMP_RESTORE=PASS", flush=True)
    target = native.config(root, "target", pg_port, target_password)
    with fixture.server(binary, target, root, normal, "PG_DUMP_RESTORED_RUNTIME", common["smtp_port"]):
        actual = mailbox.inspect_mailboxes(common, imap_port, expected)
        need(actual == before, "PG_RESTORED_MAIL_BYTES_FLAGS")
        mailbox.verify_jmap(common, jmap_port, expected)
    print("KMJ_POSTGRES_NATIVE_MAILBOX_RECOVERY=PASS", flush=True)
    return {"mailbox_restore_verified": True, "mailbox_restore_scope": "TWO_SYNTHETIC_INBOX_MESSAGES",
            "postgres_native_dump_restore_verified": True, "postgres_dump_sha256": digest,
            "restored_raw_message_bytes": "PASS", "restored_attachment_bytes": "PASS",
            "restored_imap_flags": "PASS", "restored_jmap_account_isolation": "PASS",
            "native_mail_archive_parity": "NOT_RUN_IN_THIS_REHEARSAL"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--host-netns-fd", type=int, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        print(json.dumps(fixture.run(args.binary, args.host_netns_fd,
                                     restore=sys.modules[__name__]), sort_keys=True))
        return 0
    except native.SmokeError as exc:
        print("KMJ_POSTGRES_NATIVE_RECOVERY=FAIL:" + str(exc), file=sys.stderr)
    except Exception:
        print("KMJ_POSTGRES_NATIVE_RECOVERY=FAIL:UNCLASSIFIED", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
