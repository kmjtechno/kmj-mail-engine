# Elite private runtime lifecycle (review only)

This stacked change preserves PR #27 and #28 heads. It implements candidate
materialization, private recovery unit and launcher, two-phase registry
bootstrap, ephemeral TLS generation, connected-peer validation, steady-state
activation and targeted stop/rollback helpers. No production changes are made
by creating or merging these files.

The current exact candidate is still unsigned on the last owner receipt. Do
not rotate or bypass the owner key or manufacture review/qualification receipts.
The authoritative Ed25519 policy remains in effect. The alternate PR #27
proposal needs independent acceptance; these helpers intentionally do not use it.

## Fixed operation order

1. Independently review exact-head CI, source hashes, signed candidate and
   manifest expiry. Install only fixed reviewed modules in a root-owned path.
2. Materialize the signed immutable non-root runtime with the fixed installer.
3. Install reviewed recovery unit and root-owned module/config hash policy.
   Run disposable tests of the actual systemd sandbox and negative controls.
4. Run fixed bootstrap supervisor. It generates root-only temporary recovery
   and qualification credentials and TLS; authenticates only to the expected
   connected recovery process; initializes and reads back the dedicated registry;
   stops recovery and removes its temporary credential on verified stop.
5. Qualify the actual private runtime and registry, TLS, authenticated SMTP,
   IMAP/JMAP, anti-relay, mailbox/blob restore and PostgreSQL backup/restore.
   Independent qualification must supply genuine evidence, not assumed flags.
   A dedicated qualification-start profile and receipt publisher still need
   implementation/review. The root-only steady-state policy and short-lived
   receipt cannot be self-issued by the activation helper.
6. Install reviewed steady-state unit/preflight (PR #27), activate via the fixed
   helper after admission and genuine qualification, check actual UID/exe,
   listener PIDs and TLS. On failure stop only the private service, retain data.
7. After independently verified staging acceptance, plan separate owner-approved
   production routing, real certificates, account migration, external delivery,
   monitoring and rollback. No public cutover in this branch.

All code is source-only until reviewed and installed. Offline tests are not
proof of host systemd enforcement or a working mail service. No automatic DB
deletion, signature/key rotation, DNS/MX, Postfix or Main Platform modification.
