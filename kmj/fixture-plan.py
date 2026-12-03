#!/usr/bin/env python3
"""Create review-only disposable Stalwart Community account plan.

This DOES NOT start a mail server, apply a plan, configure listeners or
establish SMTP/IMAP/JMAP delivery. Only run in a non-root loopback-only netns.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

from isolated_network import require_isolated_network

DOMAIN = "kmj-qualification.test"
HOST = "mail.kmj-qualification.test"


class FixtureError(Exception):
    """Fixed, secret-safe failure category."""


def plan(alpha, beta):
    """Build a three-record Stalwart CLI NDJSON plan, without I/O."""
    if not all(isinstance(p, str) and 32 <= len(p) <= 128 for p in (alpha, beta)):
        raise FixtureError("INVALID_SYNTHETIC_SECRETS")
    if alpha == beta:
        raise FixtureError("DUPLICATE_SYNTHETIC_SECRETS")
    domain = {
        "@type": "upsert", "object": "Domain", "matchOn": ["name"],
        "value": {"d-kmj": {"name": DOMAIN,
                           "certificateManagement": {"@type": "Manual"},
                           "dkimManagement": {"@type": "Manual"},
                           "dnsManagement": {"@type": "Manual"}}}}
    accounts = {
        "@type": "upsert", "object": "Account", "matchOn": ["name", "domainId"],
        "value": {
            name: {"@type": "User", "name": name, "domainId": "#d-kmj",
                   "credentials": {"0": {"@type": "Password", "secret": password}},
                   "roles": {"@type": "User"}}
            for name, password in (("alpha", alpha), ("beta", beta))}}
    identity = {"@type": "update", "object": "SystemSettings",
                "value": {"defaultHostname": HOST, "defaultDomainId": "#d-kmj"}}
    return (domain, accounts, identity)


def create(root_parent=None):
    """Refuse root/host network before generating private local account data."""
    if os.geteuid() == 0:
        raise FixtureError("ROOT_FORBIDDEN")
    try:
        require_isolated_network()
    except (ValueError, OSError):
        raise FixtureError("HOST_NETWORK_FORBIDDEN") from None
    old_umask = os.umask(0o077)
    try:
        # All secrets are random, never derived from real mail accounts.
        alpha = secrets.token_urlsafe(32)
        beta = secrets.token_urlsafe(32)
        records = plan(alpha, beta)
        base = Path(tempfile.mkdtemp(prefix="kmj-synthetic-mail-", dir=root_parent))
        if base.is_symlink() or (base.stat().st_mode & 0o777) != 0o700:
            raise FixtureError("UNSAFE_PRIVATE_DIRECTORY")
        private = base / "accounts-plan.ndjson"
        data = "".join(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
                       for record in records).encode("utf-8")
        with private.open("xb") as stream:
            stream.write(data)
        os.chmod(private, 0o600)
        if not private.is_file() or private.is_symlink():
            raise FixtureError("UNSAFE_PRIVATE_PLAN")
        return {"scope": "DISPOSABLE_PLAN_ONLY", "private_plan_path": str(private),
                "plan_sha256": hashlib.sha256(data).hexdigest(),
                "synthetic_accounts": 2, "acme_configured": False,
                "listeners_configured": False, "cli_apply_performed": False,
                "mailbox_delivery_verified": False, "production_ready": False}
    finally:
        os.umask(old_umask)


def main():
    try:
        print(json.dumps(create(), sort_keys=True))
        return 0
    except FixtureError as exc:
        print("KMJ_FIXTURE_PLAN=FAIL:" + str(exc), file=sys.stderr)
    except Exception:
        print("KMJ_FIXTURE_PLAN=FAIL:UNCLASSIFIED", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
