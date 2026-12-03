#!/usr/bin/env python3
"""Actual disposable RocksDB native export/import smoke; not mailbox restore proof."""
import argparse
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from isolated_network import isolated_snapshot

spec = importlib.util.spec_from_file_location("export_witness", Path(__file__).with_name("verify-native-export.py"))
witness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(witness)


class SmokeError(Exception):
    pass


def need(value, stage):
    if not value:
        raise SmokeError(stage)


def preflight(fd):
    need(sys.platform == "linux" and os.geteuid() != 0, "NONROOT_LINUX_REQUIRED")
    need(type(fd) is int and fd == 9, "TRUSTED_LAUNCHER_FD_REQUIRED")
    try:
        own, host = os.stat("/proc/self/ns/net"), os.fstat(fd)
        need(os.readlink("/proc/self/fd/9") == f"net:[{host.st_ino}]", "NSFS_WITNESS")
        need(isolated_snapshot((own.st_dev, own.st_ino), (host.st_dev, host.st_ino),
                               Path("/proc/net/dev").read_text(),
                               Path("/proc/net/route").read_text(),
                               Path("/proc/net/ipv6_route").read_text()), "ISOLATION")
    except (OSError, UnicodeError):
        raise SmokeError("NAMESPACE_EVIDENCE") from None


def config(root, name):
    db = root / (name + "-db")
    cfg = root / (name + ".json")
    need(not db.exists() and not cfg.exists(), "FRESH_STORE_REQUIRED")
    with cfg.open("x", encoding="utf-8") as f:
        json.dump({"@type": "RocksDb", "path": str(db)}, f)
    return cfg, db


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
            raise SmokeError("SHUTDOWN_TIMEOUT")
    need(proc.returncode == 0, "GRACEFUL_STOP")


def recovery(binary, cfg, root, env, stage):
    with (root / (stage + ".log")).open("xb") as log:
        proc = subprocess.Popen([str(binary), "--config", str(cfg)], cwd=root,
                                env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                                start_new_session=True)
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                need(proc.poll() is None, stage + "_PROCESS_EXIT")
                conn = http.client.HTTPConnection("127.0.0.1", int(env["STALWART_RECOVERY_MODE_PORT"]), timeout=2)
                try:
                    conn.request("GET", "/.well-known/jmap")
                    response = conn.getresponse()
                    need(response.status == 307 and response.getheader("Location") == "/jmap/session",
                         stage + "_JMAP_DISCOVERY")
                    return
                except (OSError, http.client.HTTPException):
                    time.sleep(0.5)
                finally:
                    conn.close()
            raise SmokeError(stage + "_LISTENER_TIMEOUT")
        finally:
            stop(proc)


def cli(binary, cfg, root, env, option, dest, stage):
    with (root / (stage + ".log")).open("xb") as log:
        proc = subprocess.Popen([str(binary), "--config", str(cfg), option, str(dest)], cwd=root,
                                env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                                start_new_session=True)
        try:
            need(proc.wait(timeout=120) == 0, stage + "_CLI_FAILED")
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
            raise SmokeError(stage + "_CLI_TIMEOUT") from None


def run(binary, fd):
    preflight(fd)
    binary = binary.resolve(strict=True)
    need(binary.is_file() and os.access(binary, os.X_OK), "BINARY_REQUIRED")
    with binary.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    with tempfile.TemporaryDirectory(prefix="kmj-native-restore-") as tmp:
        root = Path(tmp)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        need(port >= 1024, "HIGH_PORT")
        env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "TMPDIR": tmp,
               "STALWART_HOSTNAME": "kmj-restore.test", "STALWART_RECOVERY_MODE": "1",
               "STALWART_RECOVERY_MODE_BIND": "127.0.0.1", "STALWART_RECOVERY_MODE_PORT": str(port),
               "STALWART_RECOVERY_ADMIN": "admin:" + secrets.token_urlsafe(32)}
        source, source_db = config(root, "source")
        recovery(binary, source, root, env, "SOURCE")
        need(source_db.is_dir(), "SOURCE_DB_NOT_CREATED")
        archive = root / "export"
        archive.mkdir(mode=0o700)
        cli(binary, source, root, env, "--export", archive, "EXPORT")
        before = witness.inspect_export(archive)
        # Recovery startup inserts actual registry defaults; an empty registry is not proof.
        need(before["record_counts"]["s"] > 0, "SOURCE_REGISTRY_EMPTY")
        target, target_db = config(root, "target")
        need(not target_db.exists(), "TARGET_NOT_FRESH")
        # IMPORTANT: import before the target is ever started.
        cli(binary, target, root, env, "--import", archive, "IMPORT")
        need(target_db.is_dir(), "TARGET_DB_NOT_CREATED")
        restored = root / "reexport"
        restored.mkdir(mode=0o700)
        cli(binary, target, root, env, "--export", restored, "REEXPORT")
        after = witness.inspect_export(restored)
        need(before["schema_version"] == after["schema_version"], "RESTORE_SCHEMA_MISMATCH")
        # Registry data and its indices, not system/node timestamps or telemetry.
        for space in ("s", "b", "g"):
            need(before["record_counts"][space] == after["record_counts"][space]
                 and before["record_sha256"][space] == after["record_sha256"][space],
                 "RESTORE_REGISTRY_MISMATCH")
        recovery(binary, target, root, env, "TARGET")
        return {"scope": "DISPOSABLE_ROCKSDB_RECOVERY_REGISTRY_ONLY",
                "binary_sha256": digest, "native_export": "PASS",
                "native_import": "PASS", "registry_equivalence": "PASS",
                "restored_recovery_listener": "PASS", "mailbox_restore_verified": False,
                "postgres_restore_verified": False, "production_ready": False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--host-netns-fd", required=True, type=int)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        print(json.dumps(run(args.binary, args.host_netns_fd), sort_keys=True))
        return 0
    except SmokeError as e:
        print("KMJ_NATIVE_RESTORE_SMOKE=FAIL:" + str(e), file=sys.stderr)
    except witness.InvalidExport as e:
        print("KMJ_NATIVE_RESTORE_SMOKE=FAIL:ARCHIVE_" + str(e), file=sys.stderr)
    except Exception:
        print("KMJ_NATIVE_RESTORE_SMOKE=FAIL:UNCLASSIFIED", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
