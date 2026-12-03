# One authoritative KMJ Mail Engine

Use one authoritative SMTP submission/receiving engine and one mailbox store with a single product dashboard. This downstream Stalwart Community candidate is the intended replacement only after qualification. Do not deploy it alongside another authoritative production mail server, dual-write mail, or forward to third-party consumer accounts. Existing production delivery remains authoritative until a separately approved migration. Do not copy private integration configuration, user addresses, credentials, or operational details into this repository.

## Upstream reference choices

- Stalwart Community is the engine baseline: SMTP, IMAP, JMAP, filtering and authentication. Preserve AGPL corresponding source obligations and third-party notices; do not enable SEL-only features.
- Rspamd (Apache-2.0), Mailu (MIT for project configuration), and docker-mailserver are reference projects for filtering, administration and deployment acceptance, not additional production engines. Respect each file's license if importing anything. No third-party code is copied in this change.

## Isolated acceptance

**Mandatory runtime preflight (02122026):** The two-account SMTP/IMAP qualification now fails closed unless it runs as a non-root user in a **different Linux network namespace from `/proc/1/ns/net`**, containing only the `lo` interface and loopback routes. `127.0.0.1` and high ports alone do not establish that a test is disconnected from live mail. Run inside an independently provisioned isolated namespace (`unshare --net` with loopback brought up) and separately provision synthetic disposable accounts; never copy real mailbox credentials, TLS keys or production storage into the fixture. If the network or `/proc` proof is unavailable, the test must not start.

Provision a disposable loopback-only Community instance with no external egress, a private test CA and a TLS server certificate containing IP SAN 127.0.0.1. Bind distinct high SMTP STARTTLS and IMAP TLS ports; enable unauthenticated inbound only for the synthetic domain kmj-qualification.test and prohibit relay. Provision alpha@kmj-qualification.test and beta@kmj-qualification.test with distinct random test credentials. The unknown recipient must be absent. Run as an unprivileged test user, with a private mode-0600 JSON file containing exactly smtp_port, imap_port, alpha_password, beta_password, ca_file. No production config or credentials. The fixture instance must be isolated from all production storage.

Run python3 kmj/qualify-unified.py /path/to/private-fixture.json --confirm DISPOSABLE_KMJ_TEST_ACCOUNTS_ONLY. It sends one distinct synthetic message to each account over verified TLS, rejects unknown RCPT and external relay, verifies each mailbox's own message and body, checks absence of the other account's message in both directions, and requires cross-account password rejection before positive login. This is scoped Inbox isolation evidence, not comprehensive ACL or brute-force qualification. The disposable fixture must return tagged authentication failure for invalid passwords and allow the subsequent legitimate login. The runner refuses root execution before TLS/network access, rejects duplicate JSON fixture fields, and requires explicit IMAP authentication-failure evidence (not a generic NO or disconnect). The script does not delete or purge mail; destroy the disposable instance separately. Offline unit tests exercise input validation and negative checks, not real delivery. A successful run is synthetic protocol evidence only, not a production readiness verdict.

## Mandatory remaining gates

An isolated-network preflight is a necessary **test safety guard**, not a substitute for approved fixture provenance, firewall controls, real two-account acceptance, root-owned deployment approvals or production security verification.

Exact signed candidate and build reproducibility; license/SBOM and vulnerability review; isolated PostgreSQL, JMAP read/write and submission acceptance; MIME/attachment limits, malware/spam and phishing handling, authentication and tenant ACLs, quota and queue retry/bounce; import/export reconciliation and restore drill; private connector and one UI; test signed-link transactional mail and external delivery/TLS/SPF/DKIM/DMARC. Migration must reconcile message identity, folders, flags, sender/recipient, attachments, queue and counts; prevent dual delivery; retain rollback evidence and require separate owner-approved cutover. No production install or DNS action by this repository's CI.

Merged main pushes also execute the Community build and offline contracts on the exact merge SHA. Green PR-head results alone are not evidence for a different combined source tree. No binary is published or signed by CI.


## Unified synthetic two-account qualification runner (03122026 IST)

The optional `kmj/qualify-all.py` executes both existing live-protocol
qualifiers against **the same independently provisioned disposable Community
instance**. It is not a fixture provisioner and never authorizes live mail.

Before invoking it, an operator must separately establish a non-root Linux
network namespace that is different from the host namespace, contains only
loopback interfaces/routes, has no external egress or production storage, and
runs one disposable Community instance with its own CA certificate (including
127.0.0.1 IP SAN), high SMTP STARTTLS/IMAP TLS/JMAP HTTPS ports, and distinct
alpha/beta test accounts on kmj-qualification.test. Keep private fixture files
owned by the test UID, mode 0600, with distinct passwords; do not commit them.

The IMAP fixture contains smtp_port, imap_port, alpha_password,
beta_password and ca_file. The JMAP fixture uses jmap_port instead of
imap_port. Both must describe the same SMTP port, CA and two credentials.
The runner rejects host-network execution before reading these files,
duplicate keys, unsafe permissions, symlink fixtures, and mismatched
credentials/CA/SMTP port. It invokes only the exact local Python qualification
scripts with sanitized environment and refuses any non-PASS/ambiguous
protocol result without echoing credentials or raw server output.

Inside the **already isolated** network namespace, run:

`python3 -B kmj/qualify-all.py --imap-fixture /private/imap.json --jmap-fixture /private/jmap.json --confirm DISPOSABLE_KMJ_TEST_ACCOUNTS_ONLY`

A successful result is **only** evidence of the two synthetic protocols in
that fixture. The combined runner always reports
`candidate_binary_provenance_verified=false`,
`storage_restore_verified=false` and `production_ready=false`.
Independent exact-binary provenance, PostgreSQL/blob storage restore,
external delivery, DNS and explicit owner-authorized release remain separate
mandatory gates. Offline test: `python3 -B -m unittest discover -s kmj -p test_qualify_all.py -v`.

## Disposable Community account plan - source-only candidate (03122026 IST)

The optional kmj/fixture-plan.py creates an owner-mode private Stalwart CLI
NDJSON plan for a synthetic test domain and two random accounts. It does not
create or modify a server and does not write real credentials into Git.

It refuses root execution and requires a distinct non-root, loopback-only Linux
network namespace before writing any files. It creates a new 0700 private
temporary directory containing a 0600 account plan with freshly generated
random alpha/beta passwords. It emits only the path and digest, not passwords.
The plan contains Domain and Account upserts and a SystemSettings update, never
destroy, reconcile, DNS automation or certificate acquisition.

The plan alone is NOT a runnable mail fixture. In particular it does not
define safe loopback-only SMTP/IMAP/JMAP listeners or TLS certificates, and
it must NOT be applied to a live or reachable server. Before any use, a
separately approved fixture operator must set up a disposable datastore,
loopback-only high port listeners, private CA and correct TLS with 127.0.0.1
IP SAN, and validate a complete configuration in isolated recovery mode.
Stalwart's recovery-mode CLI apply supports a parse-only dry-run but the
runtime configuration and full two-account protocol evidence are still
unverified. Never restart an unqualified plan into the default wildcard/low
ports, import production secrets or use production storage.

Offline tests: python3 -B -m unittest discover -s kmj -p test_fixture_plan.py -v
The script always reports cli_apply_performed=false,
mailbox_delivery_verified=false and production_ready=false. Remove the private
test directory securely after the disposable acceptance exercise.
