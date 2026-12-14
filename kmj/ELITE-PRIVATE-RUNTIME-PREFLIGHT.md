# Elite private runtime and bootstrap handoff (review only)

The code in `elite-private-runtime-preflight.py` is a non-root runtime contract,
not a release admission, installer, registry bootstrap, or production approval.
The currently authoritative owner Ed25519 policy remains in force. The draft
owner-SHA alternative is not enabled by this helper.

## Existing Elite state (owner receipts, 2026-12-05)

- Candidate exact merged source: 052c22c7e25eb66057a0c99593dc7804e4aadf2a;
  CI runtime/build runs 47483593533 and 47483593657 completed successfully.
- Original root-only candidate is 0700 directory / 0500 binary. Manifest and
  binary hash verified. Detached owner signature still absent.
- Dedicated non-login OS service user kmjmailstg; data/log directories 0700.
- Dedicated PostgreSQL role/database live SCRAM auth passed; 16 other
  databases rejected and Unix socket rejected. Root-only config.json 0600
  prepared and database empty. Do not recreate these resources.
- Intended private SMTP 2527, IMAP 1993, JMAP 28443 observed free, NOT reserved.
  Never use the occupied former JMAP candidate 18443.

## Root activation profile contract (not implemented or installed)

The fixed root profile must be separately reviewed, hash-attested and installed
from a trusted root-controlled path, not executed from a writable checkout.
It must independently verify the approved exact-main CI, valid owner signature,
manifest expiry, candidate hash, DB role/HBA, backup and rollback, host resource
capacity, and port availability. A root-only config must never be printed.

After valid admission, copy the exact binary to a separate immutable release
directory under /opt/kmj-mail-engine/staging/releases/<source-sha>.
Retain the original root-only candidate unchanged. All runtime ancestors must
be real root-owned directories, not group/world writable, with service traversal
limited to what is necessary. Runtime binary root:dedicated-service-group 0550,
one link, exact bytes and digest. Non-root helper installed root-owned and
hash-pinned. The systemd example is steady-state only and must not be enabled.

## Private recovery/bootstrap (separate from steady-state service)

1. First qualify a reviewed recovery profile on a disposable PostgreSQL fixture.
   Use one separate fixed loopback recovery listener selected after availability
   verification; do not enable a public recovery listener or publish credentials.
   Keep root-only generated short-lived recovery credentials out of argv,
   repository and logs. Use an isolated non-root runtime and verify systemd
   network/bind restrictions including negative tests. The recovery profile may
   allow only its own port and access to the dedicated loopback PostgreSQL DB.
2. Existing fixture demonstrates the native datastore JSON and authenticated
   recovery API in kmj/postgres-mail-smoke.py and kmj/postgres-fixture-provision.py.
   Adapt only to the dedicated Elite staging DB, not any production database.
   Start from an empty registry and use a non-production .test domain; never
   publish public DNS or automatically obtain public TLS or DKIM keys. Inspect
   actual registry and hostname/domain/account state with readback. The existing
   fixture's inbound-auth exception is for disposable tests; do not copy it into
   steady-state staging without a separate anti-relay/security review.
3. Configure a private TLS certificate, two synthetic accounts, exact SMTP,
   IMAP and JMAP listeners on 127.0.0.1 only, no default listeners, no external
   routing. Stop recovery, ensure recovery credentials and port are disabled,
   and verify registry persisted and rollback is possible. For the controlled
   bootstrap smoke, prove actual protocol readiness and rejection of cross-DB,
   alternate listener, invalid authentication and external relay attempts.
4. The root supervisor independently checks exact runtime/config digests,
   authenticated registry readback, TLS, listeners, cross-DB isolation and
   backup/restore evidence. Only then may it write a short-lived root-owned
   activation receipt, not merely synthesize successful fields from desired
   configuration. Keep the receipt at
   /opt/kmj-mail-engine/staging/releases/<source-sha>/activation.json with
   root:dedicated-service-group 0440; see FIELDS in the helper for exact schema.
   Expiration is at most one hour, bounded by valid admission. No automatic
   production or alternate-policy receipt. Invalid or missing receipt blocks.
5. Use systemd LoadCredential to supply the root-only native config to the
   dedicated uid. Confirm the actual credential directory/permissions and
   cgroup enforcement on Elite before enabling the template. Execute the
   non-root preflight only after independently reviewed root admission and
   bootstrap. No automatic restart during qualification. A preflight PASS
   proves local artifact and receipt checks only, not service health.
6. After starting the fixed private unit, prove actual PID/uid, runtime hash,
   listening addresses/ports, service health, SMTP/IMAP/JMAP sessions,
   mailbox and blob backup/restore, and unchanged Postfix/OpenDKIM. Fail
   closed on discrepancies; stop only the private unit. Never expose the
   recovery endpoint or change production MX/DNS or mail routing here.

## Test coverage and limitations

The offline test suite checks receipt pins, exact booleans, expiry, alternate
policy rejection, strict config digest/schema, missing receipt, symlink and
wrong-uid rejection. It cannot attest runtime cgroup/socket behavior, actual
signature verification, recovery or application startup. Independent security
review and exact-head CI are still required; CI success alone is not activation.
