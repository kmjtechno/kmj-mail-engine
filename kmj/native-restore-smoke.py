#!/usr/bin/env python3
"""Actual disposable PostgreSQL native export/import smoke; not mailbox restore proof."""
import argparse
from contextlib import contextmanager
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


def pg_binary_dir():
    candidates = [p for p in Path("/usr/lib/postgresql").glob("*/bin")
                  if p.parent.name.isdecimal() and all((p / n).is_file()
                  for n in ("initdb", "postgres", "pg_ctl", "psql"))]
    need(bool(candidates), "POSTGRES_BINARIES_REQUIRED")
    return max(candidates, key=lambda p: int(p.parent.name))


def pg_command(argv, env, root, stage, data=None):
    with (root / (stage + ".log")).open("xb") as log:
        try:
            result = subprocess.run([str(x) for x in argv], cwd=root, env=env,
                                    input=data, stdout=log, stderr=log,
                                    timeout=60, check=False)
        except subprocess.TimeoutExpired:
            raise SmokeError(stage + "_TIMEOUT") from None
    need(result.returncode == 0, stage + "_FAILED")


@contextmanager
def postgres_fixture(root):
    """Fresh private cluster, distinct non-superuser roles, no system PG service."""
    tools = pg_binary_dir()
    data, sockets = root / "pgdata", root / "pgsocket"
    sockets.mkdir(mode=0o700)
    admin_password = secrets.token_urlsafe(32)
    password_file = root / "pg-init-secret"
    password_file.write_text(admin_password + "\n", encoding="ascii")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "TMPDIR": str(root),
           "LC_ALL": "C"}
    try:
        pg_command([tools / "initdb", "-D", data, "-U", "kmj_fixture_admin",
                    "--pwfile", password_file, "--auth-local=scram-sha-256",
                    "--auth-host=scram-sha-256", "--no-locale", "--encoding=UTF8"],
                   env, root, "PG_INIT")
    finally:
        password_file.unlink()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    need(port >= 1024, "PG_HIGH_PORT")
    server = None
    with (root / "postgres.log").open("xb") as log:
        try:
            server = subprocess.Popen(
                [str(tools / "postgres"), "-D", str(data),
                 "-h", "127.0.0.1", "-p", str(port), "-k", str(sockets),
                 "-c", "max_connections=32", "-c", "shared_buffers=32MB"],
                env=env, cwd=root, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                start_new_session=True)
            admin_env = dict(env, PGPASSWORD=admin_password, PGCONNECT_TIMEOUT="2")
            psql = [tools / "psql", "-X", "-w", "-h", "127.0.0.1", "-p", str(port),
                    "-U", "kmj_fixture_admin", "-d", "postgres",
                    "-v", "ON_ERROR_STOP=1", "-q"]
            deadline = time.monotonic() + 30
            while True:
                need(server.poll() is None, "PG_PROCESS_EXIT")
                probe = subprocess.run([str(x) for x in psql] + ["-c", "SELECT 1"],
                                       env=admin_env, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=5, check=False)
                if probe.returncode == 0:
                    break
                need(time.monotonic() < deadline, "PG_LISTENER_TIMEOUT")
                time.sleep(0.5)
            passwords = {name: secrets.token_urlsafe(32) for name in ("source", "target")}
            # All SQL identifiers are fixed and generated passwords are URL-safe.
            sql = []
            for name, password in passwords.items():
                role = "kmj_" + name
                sql += [f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '{password}';",
                        f"CREATE DATABASE {role} OWNER {role} TEMPLATE template0;",
                        f"REVOKE CONNECT ON DATABASE {role} FROM PUBLIC;"]
            pg_command(psql, admin_env, root, "PG_DATABASES",
                       ("\n".join(sql) + "\n").encode("ascii"))
            # Verify both real roles can authenticate to their own database,
            # neither is a superuser, and cross-database CONNECT is denied.
            for name, password in passwords.items():
                role, other = "kmj_" + name, "kmj_" + ("target" if name == "source" else "source")
                role_env = dict(env, PGPASSWORD=password, PGCONNECT_TIMEOUT="2")
                base = [str(tools / "psql"), "-X", "-w", "-h", "127.0.0.1", "-p", str(port),
                        "-U", role, "-v", "ON_ERROR_STOP=1", "-Atq"]
                own = subprocess.run(base + ["-d", role, "-c",
                    "SELECT CASE WHEN current_user = current_database() AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole THEN 'PASS' ELSE 'FAIL' END FROM pg_roles WHERE rolname = current_user"],
                    env=role_env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    timeout=5, check=False)
                need(own.returncode == 0 and own.stdout.strip() == b"PASS", "PG_ROLE_ISOLATION")
                cross = subprocess.run(base + ["-d", other, "-c", "SELECT 1"],
                    env=role_env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                    timeout=5, check=False)
                need(cross.returncode != 0 and b"permission denied for database" in cross.stderr,
                     "PG_CROSS_DATABASE_DENIAL")
            print("KMJ_POSTGRES_ROLE_ISOLATION=PASS", flush=True)
            yield port, passwords
        finally:
            if server is not None and server.poll() is None:
                server.send_signal(signal.SIGINT)
                try:
                    server.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(server.pid, signal.SIGKILL)
                    server.wait(timeout=5)
                    raise SmokeError("PG_SHUTDOWN_TIMEOUT") from None
                need(server.returncode == 0, "PG_SHUTDOWN_FAILED")


def config(root, name, port, password):
    need(name in ("source", "target"), "FIXTURE_DATABASE_REQUIRED")
    cfg = root / (name + ".json")
    role = "kmj_" + name
    with cfg.open("x", encoding="utf-8") as f:
        json.dump({"@type": "PostgreSql", "host": "127.0.0.1", "port": port,
                   "database": role, "authUsername": role,
                   "authSecret": {"@type": "Value", "secret": password},
                   "poolMaxConnections": 4, "useTls": False,
                   "allowInvalidCerts": False}, f)
    return cfg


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
        with postgres_fixture(root) as (pg_port, passwords):
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            need(port >= 1024, "HIGH_PORT")
            env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "TMPDIR": tmp,
                   "STALWART_HOSTNAME": "kmj-restore.test", "STALWART_RECOVERY_MODE": "1",
                   "STALWART_RECOVERY_MODE_BIND": "127.0.0.1", "STALWART_RECOVERY_MODE_PORT": str(port),
                   "STALWART_RECOVERY_ADMIN": "admin:" + secrets.token_urlsafe(32)}
            source = config(root, "source", pg_port, passwords["source"])
            recovery(binary, source, root, env, "SOURCE")
            archive = root / "export"
            archive.mkdir(mode=0o700)
            cli(binary, source, root, env, "--export", archive, "EXPORT")
            before = witness.inspect_export(archive)
            # Recovery startup inserts actual registry defaults; an empty registry is not proof.
            need(before["record_counts"]["s"] > 0, "SOURCE_REGISTRY_EMPTY")
            target = config(root, "target", pg_port, passwords["target"])
            # IMPORTANT: import before the target is ever started.
            cli(binary, target, root, env, "--import", archive, "IMPORT")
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
            return {"scope": "DISPOSABLE_POSTGRESQL_RECOVERY_REGISTRY_ONLY",
                    "binary_sha256": digest, "native_export": "PASS",
                    "native_import": "PASS", "registry_equivalence": "PASS",
                    "restored_recovery_listener": "PASS", "mailbox_restore_verified": False,
                    "postgres_registry_restore": "PASS", "full_postgres_mailbox_restore_verified": False, "production_ready": False}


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
