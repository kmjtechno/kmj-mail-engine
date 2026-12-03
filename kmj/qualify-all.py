#!/usr/bin/env python3
"""Run both real synthetic protocol qualifiers in one isolated fixture.

Never provisions or selects a production server, never publishes credentials,
and never treats an offline or simulated response as release readiness.
"""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from isolated_network import require_isolated_network

CONFIRM = "DISPOSABLE_KMJ_TEST_ACCOUNTS_ONLY"
BASE = Path(__file__).resolve().parent
SCHEMAS = {
    "imap": {"smtp_port", "imap_port", "alpha_password", "beta_password", "ca_file"},
    "jmap": {"smtp_port", "jmap_port", "alpha_password", "beta_password", "ca_file"},
}
CHECKS = {
    "imap": {"smtp_tls", "unknown_recipient", "unauthorized_relay", "smtp_to_imap",
             "recipient_identity", "two_account_delivery", "cross_account_inbox_absence",
             "cross_account_password_rejection"},
    "jmap": {"jmap_tls", "two_account_session_isolation", "smtp_to_jmap",
             "recipient_and_message_identity", "cross_account_query_absence",
             "cross_account_get_denial"},
}


class QualificationFailure(Exception):
    """Only fixed error categories are exposed publicly."""


def strict_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise QualificationFailure("DUPLICATE_JSON_KEY")
        value[key] = item
    return value


def reject_constant(_):
    raise QualificationFailure("INVALID_JSON_NUMBER")


def private_fixture(path, kind):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            s = os.fstat(file.fileno())
            if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid()
                    or s.st_nlink != 1 or stat.S_IMODE(s.st_mode) != 0o600):
                raise QualificationFailure("UNSAFE_FIXTURE")
            raw = file.read(8193)
        if len(raw) > 8192:
            raise QualificationFailure("OVERSIZED_FIXTURE")
        obj = json.loads(raw, object_pairs_hook=strict_object,
                         parse_constant=reject_constant)
        if not isinstance(obj, dict) or set(obj) != SCHEMAS[kind]:
            raise QualificationFailure("FIXTURE_SCHEMA")
        for key in ("alpha_password", "beta_password", "ca_file"):
            if not isinstance(obj[key], str):
                raise QualificationFailure("FIXTURE_SCHEMA")
        for key in ("smtp_port", f"{kind}_port"):
            if type(obj[key]) is not int or not 1024 <= obj[key] <= 65535:
                raise QualificationFailure("FIXTURE_SCHEMA")
        if obj["smtp_port"] == obj[f"{kind}_port"]:
            raise QualificationFailure("SHARED_PORT")
        if obj["alpha_password"] == obj["beta_password"]:
            raise QualificationFailure("SHARED_CREDENTIAL")
        return obj
    except QualificationFailure:
        raise
    except (OSError, ValueError, TypeError, UnicodeError):
        raise QualificationFailure("FIXTURE_READ") from None


def parse_success(raw, kind):
    if len(raw) > 8192:
        raise QualificationFailure("OVERSIZED_RESPONSE")
    try:
        obj = json.loads(raw, object_pairs_hook=strict_object,
                         parse_constant=reject_constant)
    except QualificationFailure:
        raise
    except (ValueError, TypeError, UnicodeError):
        raise QualificationFailure("INVALID_RESPONSE") from None
    if (not isinstance(obj, dict) or set(obj) != CHECKS[kind] | {"scope", "production_ready"}
            or obj["scope"] != "ISOLATED_SYNTHETIC_ONLY"
            or obj["production_ready"] is not False
            or any(obj[key] != "PASS" for key in CHECKS[kind])):
        raise QualificationFailure("FAIL_CLOSED_RESULT")


def run_protocol(kind, fixture):
    script = BASE / ("qualify-unified.py" if kind == "imap" else "qualify-jmap.py")
    if not script.is_file() or script.is_symlink():
        raise QualificationFailure("QUALIFIER_NOT_FOUND")
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        result = subprocess.run([sys.executable, "-B", str(script), str(fixture),
                                 "--confirm", CONFIRM], cwd=BASE, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=180, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise QualificationFailure("QUALIFIER_EXECUTION") from None
    if result.returncode != 0:
        raise QualificationFailure("QUALIFIER_FAILED")
    parse_success(result.stdout, kind)


def run(imap_fixture, jmap_fixture):
    if os.geteuid() == 0:
        raise QualificationFailure("ROOT_FORBIDDEN")
    try:
        # First operation after root refusal. No fixture IO, TLS, or sockets before it.
        require_isolated_network()
    except (OSError, ValueError):
        raise QualificationFailure("HOST_NETWORK_FORBIDDEN") from None
    imap = private_fixture(imap_fixture, "imap")
    jmap = private_fixture(jmap_fixture, "jmap")
    if any(imap[key] != jmap[key] for key in
           ("smtp_port", "alpha_password", "beta_password", "ca_file")):
        raise QualificationFailure("MISMATCHED_FIXTURES")
    if imap["imap_port"] == jmap["jmap_port"]:
        raise QualificationFailure("SHARED_PROTOCOL_PORT")
    run_protocol("imap", imap_fixture)
    run_protocol("jmap", jmap_fixture)
    # These are synthetic tests only; binary provenance and restore require
    # separate independently attested proof.
    return {"scope": "ISOLATED_SYNTHETIC_ONLY", "two_account_smtp_imap": "PASS",
            "two_account_smtp_jmap": "PASS", "candidate_binary_provenance_verified": False,
            "storage_restore_verified": False, "production_ready": False}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--imap-fixture", required=True, type=Path)
    parser.add_argument("--jmap-fixture", required=True, type=Path)
    parser.add_argument("--confirm", required=True, choices=[CONFIRM])
    a = parser.parse_args()
    try:
        print(json.dumps(run(a.imap_fixture, a.jmap_fixture), sort_keys=True))
        return 0
    except QualificationFailure as e:
        # Never leak Python exception arguments, raw protocol output or passwords.
        print("KMJ_TWO_PROTOCOL_QUALIFICATION=FAIL:" + str(e), file=sys.stderr)
        return 1
    except Exception:
        print("KMJ_TWO_PROTOCOL_QUALIFICATION=FAIL:UNCLASSIFIED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
