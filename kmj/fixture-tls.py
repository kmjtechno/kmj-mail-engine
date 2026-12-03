#!/usr/bin/env python3
"""Ephemeral test CA and loopback server TLS materials, never production PKI."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

from isolated_network import require_isolated_network

OPENSSL = "/usr/bin/openssl"
HOST = "mail.kmj-qualification.test"
CONFIRM = "DISPOSABLE_KMJ_TEST_ACCOUNTS_ONLY"


class FixtureTLSFailure(Exception):
    """Secret-safe fixed failure category."""


def openssl(root, *args):
    try:
        result = subprocess.run([OPENSSL, *args], cwd=root,
                                env={"PATH": "/usr/bin:/bin", "HOME": str(root),
                                     "OPENSSL_CONF": "/dev/null", "LC_ALL": "C"},
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise FixtureTLSFailure("OPENSSL_EXECUTION_FAILED") from None
    if result.returncode:
        raise FixtureTLSFailure("OPENSSL_STEP_FAILED")


def generate(root):
    """Internal filesystem-only PKI builder; caller owns an empty private directory."""
    root = Path(root)
    info = root.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_uid != os.getuid() or any(root.iterdir())):
        raise FixtureTLSFailure("UNSAFE_PRIVATE_DIRECTORY")
    old = os.umask(0o077)
    try:
        ext = root / "server.ext"
        with ext.open("x", encoding="ascii") as f:
            f.write("basicConstraints=critical,CA:FALSE\n"
                    "keyUsage=critical,digitalSignature,keyEncipherment\n"
                    "extendedKeyUsage=serverAuth\n"
                    "subjectAltName=IP:127.0.0.1,DNS:" + HOST + "\n")
        openssl(root, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
                "-sha256", "-subj", "/CN=KMJ Disposable Qualification CA",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl(root, "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-keyout", "server.key", "-out", "server.csr", "-sha256",
                "-subj", "/CN=" + HOST)
        openssl(root, "x509", "-req", "-in", "server.csr", "-CA", "ca.pem",
                "-CAkey", "ca.key", "-CAcreateserial", "-days", "1",
                "-sha256", "-extfile", "server.ext", "-out", "server.pem")
        openssl(root, "verify", "-CAfile", "ca.pem", "-purpose", "sslserver",
                "-verify_ip", "127.0.0.1", "server.pem")
        openssl(root, "verify", "-CAfile", "ca.pem", "-purpose", "sslserver",
                "-verify_hostname", HOST, "server.pem")
        # Keep only the trust anchor and server identity; never retain CA key.
        for name in ("ca.key", "ca.srl", "server.csr", "server.ext"):
            (root / name).unlink()
        for name in ("ca.pem", "server.pem", "server.key"):
            path = root / name
            s = path.lstat()
            if (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1
                    or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o600):
                raise FixtureTLSFailure("UNSAFE_MATERIAL_MODE")
        return {"scope": "DISPOSABLE_TLS_MATERIAL_ONLY",
                "ca_file": str(root / "ca.pem"),
                "server_cert_file": str(root / "server.pem"),
                "server_key_file": str(root / "server.key"),
                "ca_sha256": hashlib.sha256((root / "ca.pem").read_bytes()).hexdigest(),
                "server_certificate_sha256": hashlib.sha256((root / "server.pem").read_bytes()).hexdigest(),
                "ip_san_verification": "PASS", "hostname_verification": "PASS",
                "ca_signing_key_retained": False, "live_tls_handshake_verified": False,
                "mailbox_delivery_verified": False, "production_ready": False}
    finally:
        os.umask(old)


def create():
    # No caller-selected destination, root, host network, inherited config or secrets.
    if os.geteuid() == 0:
        raise FixtureTLSFailure("ROOT_FORBIDDEN")
    try:
        require_isolated_network()
    except (OSError, ValueError):
        raise FixtureTLSFailure("HOST_NETWORK_FORBIDDEN") from None
    root = Path(tempfile.mkdtemp(prefix="kmj-disposable-tls-", dir="/tmp"))
    try:
        return generate(root)
    except BaseException:
        shutil.rmtree(root)
        raise


def main():
    if sys.argv[1:] != ["--confirm", CONFIRM]:
        print("KMJ_TLS_FIXTURE=FAIL:CONFIRMATION_REQUIRED", file=sys.stderr)
        return 1
    try:
        print(json.dumps(create(), sort_keys=True))
        return 0
    except FixtureTLSFailure as exc:
        print("KMJ_TLS_FIXTURE=FAIL:" + str(exc), file=sys.stderr)
    except Exception:
        print("KMJ_TLS_FIXTURE=FAIL:UNCLASSIFIED", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
