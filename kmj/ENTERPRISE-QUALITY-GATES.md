# KMJ Mail Engine — Enterprise-quality engineering gates

**Updated 02122026 (IST)** · Owner: KMJ TECHNO · Product: KMJ Mail Engine

This document sets an engineering **target**, not a certification, product-launch
announcement, uptime commitment or claim of production readiness. The current
downstream Community engine base is GitHub `main`
`1569f29f00b50635aa435c5b9cb88d65f25b6913`. The authoritative
mail product will be **KMJ Mail Engine**. KMJ Main Platform will provide the
KMJ Mail UI, product identity, customer/owner authorization, licensing and
audit via separately verified standard APIs. The existing Postfix/OpenDKIM
production transport remains active until a **single-authority** owner-approved
migration; no dual-delivery, hidden mailbox copying or DNS/MX cutover from CI.

## Phase P0 — Safe Community release candidate (all mandatory)

| Requirement | Evidence that must exist | Current result |
| --- | --- | --- |
| Legal source boundary | AGPL corresponding-source plan, SPDX/notices, full dependency inventory, SEL feature exclusion, review of distribution | **PARTIAL**: Community feature/build guards; no completed full audit |
| Exact binary | Pinned main SHA, Cargo.lock digest, successful Community build, executable digest and version/help on same SHA | **PARTIAL**: candidate CI exists, not signed or installed |
| Runtime isolation | Boot test in private Linux netns; no production network/accounts; no root | **PARTIAL**: PR #6 real isolated bootstrap CI green on its own SHA; not merged |
| SMTP/IMAP/JMAP acceptance | Actual two synthetic accounts, TLS CA+IP SAN, anti-open-relay, unknown RCPT refusal, reciprocal mailbox ACL, cross-account login denial, JMAP account isolation | **NOT VERIFIED** on an integrated real Community instance |
| Data durability | PostgreSQL plus blob storage, real queued messages, encrypted backup digest, disposable restore and mailbox/attachment parity | **NOT VERIFIED** |
| Rollback | Pinned prior binary/config, non-destructive restore, verified rollback and SMTP/IMAP/JMAP post-rollback | **NOT VERIFIED** |
| Authentication | MFA/passkeys, password/app-token scopes, credential rotation, session revocation, admin step-up, brute force / rate limits | **NOT VERIFIED** on integrated product |
| Transport and sender identity | Real external inbound/outbound, TLS1.2+ policy, SPF/DKIM/DMARC alignment and DNS proofs, anti-spoof/relay tests | **NOT VERIFIED** |
| Review and release | Exact-head GitHub CI, independent reviewed PR, reproducibility/SBOM evaluation, Elite-only owner signing and explicit cutover authorization | **BLOCKED** pending all real gates |

A validator, a synthetic offline unittest, an empty queue, a source-only
product manifest or a green scanner are **not** independent delivery/recovery
proof. Use two *physically independent test accounts* and a separate controlled
external mailbox for delivery proof, never production accounts inside CI.

## Phase P1 — Operational reliability

1. **Inbox continuity:** SMTP queue enqueue/dequeue, retry with backoff, bounce/DSN,
   duplicate Message-ID and idempotency, interrupted transaction recovery, quotas,
   raw MIME/attachments, size limits, spam/phishing and malware scanning
2. **Recoverability:** PostgreSQL point-in-time recovery strategy including WAL
   archival, blob consistency and retention; restore messages, folder flags,
   attachment digests, ACL and mailbox counts; drill a whole-server restore with
   full documentation of actual elapsed RTO and RPO
3. **Observability:** bound redacted event logs, durable queue age and backlog
   monitoring, deliverability reasons, rejected auth and relay attempts, TLS
   errors, storage health, on-call handoff, non-secret dashboards and alerts
4. **Deployment:** immutable signed build, config/checksum lease, blue/green or
   safe stoppage sequence, rollback pin and exact current-state CAS, separate
   admission and activation, independent health and DNS readback
5. **Service levels:** *proposed* p95 99.95% monthly protocol availability,
   zero data loss in planned updates, RPO ≤ 15 minutes and RTO ≤ 60 minutes
   **only as design targets**; measurement and capacity benchmark required.
   A single Elite server cannot itself prove high availability.

## Phase P2 — Enterprise customer experience

- One KMJ Mail control surface in Main Platform: inbox, compose, folders,
  address book, calendar, settings, delegated administrator, privacy controls,
  accessibility and localization (Asia/Kolkata, DDMMYYYY on display).
- Managed identity, scoped provisioning/deprovisioning, device/app passwords,
  passkeys, audit/consent, billing through KMJ Licensing Hub; no client
  authorization based solely on presentation or a cached role.
- Real migration tooling with preview, dry-run, per-message/folder/attachment
  counts, hash validation, collision handling and **single mailbox authority**.
- Full keyboard/navigation/mobile QA, WCAG 2.2 AA goal, data export,
  error recovery and customer account deletion safeguards.
- Tenant-scoped hosting, SCIM, sharding, branded per-tenant admin and other
  Stalwart **SEL/Enterprise-only** features are not unlocked by downstream
  branding or Community compilation. Design independent KMJ-owned layers where
  permitted, or mark unavailable. Do not copy or modify restricted code.

## Phase P3 — Deliverability and global compatibility

- Verify current DMARC policy and reporting against **RFC 9989** (May 2026),
  aggregate reporting **RFC 9990** and failure reports **RFC 9991**; confirm
  SPF, DKIM and ARC alignment with real mailbox provider samples.
- Evaluate inbound/outbound MTA-STS **RFC 8461**, SMTP TLS reporting
  **RFC 8460**, DANE/TLSA DNSSEC **RFC 7672**, STARTTLS and downgrade policy.
  Publishing policies requires domain owner review and verified host readiness.
- Domain reputation, DNSBL, feedback loops, abuse and bounce handling, IPv6,
  internationalized address compatibility and real external consumer inboxes.
- Capacity and security: load/soak, fault injection, queue-pressure and storage
  outage behavior, version upgrade/rollback, red-team scope and incident drills.
- Legal/privacy: data retention, consent, transfer/export, regional storage,
  source licensing and documented security incident response. No claim of
  ISO/SOC certification without an actual independent assessment.

## Execution priority

1. Finish exact-head PR #9 KMJ TECHNO branding checks and PR #6 real
   isolated bootstrap, with independent reviews and no merge bypass.
2. **P0 isolation hardening (this work):** prevent qualification scripts from
   touching normal host localhost; require a distinct Linux netns and only
   loopback interfaces/routes before creating TLS contexts or sockets.
3. Automate **real configured two-account SMTP/IMAP/JMAP** isolated test and
   issue non-secret candidate-scoped receipts (not production credentials).
4. Qualify PostgreSQL/blob recovery, rollback and anti-relay/abuse policies.
5. Build KMJ Main Platform read-only JMAP pilot and scoped customer UI only
   after source/runtime/authority proofs; test external mail both ways.
6. Obtain independent review, owner-signed immutable artifacts, explicitly
   authorized single-authority migration and documented rollback.

**Cost/licensing policy:** Prefer verified free, existing infrastructure and
open Community interfaces. No paid SaaS, Enterprise entitlement bypass,
unapproved DNS service changes, production data export or Git reset/clean.
This file is a release *plan*, not permission to deploy.
