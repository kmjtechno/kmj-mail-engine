# Proposal: simple owner-controlled SHA staging (no per-release PEM)

Status: **DRAFT FOR SECURITY REVIEW; NOT INSTALLED OR AUTHORIZED.**

## Purpose

Provide the same operator experience as the KMJ Main Platform: verify the exact
merged source SHA, CI run, Cargo.lock digest, candidate binary SHA-256, and a
**root-owned local approval record**. A Windows owner PEM or detached signature is
not needed *in this alternative model*. The existing signed-manifest admission
policy remains authoritative until an independent owner/security review
accepts this alternative and deploys a fixed, root-owned supervisor profile.

## Trust boundary

- The operator first audits exact-main GitHub Actions evidence (success is an
  external fact; a signed/unsigned manifest's CI run ID alone is not proof).
- A fixed, reviewed, hash-attested helper installed in a **root-owned** location
  on KMJ-elite verifies the exact candidate bytes against hardcoded known-good
  SHA-256 and the pinned manifest, all with restrictive file ownership/modes.
- The authorized root operator enters a fixed interactive confirmation for
  **PRIVATE_STAGING_ONLY**. This writes an exact-SHA root-only approval record
  using exclusive create (never silently overwrites).
- An independent read-only admission invocation checks that record, the
  source/lock/binary pins, expiry and host before returning a *staging-intent*
  receipt. This does NOT authorize the actual service to start.
- The CodeBridge project checkout is mutable; a project-side script is NOT a
  trusted root supervisor. Review, pin, and separately install under root,
  then bind the fixed hash into the allowlisted staging profile.

The root-owned approval record is an alternative authorization mechanism,
**not** a cryptographic owner signature. It has a different threat model:
any authorized root administrator can approve. Explicitly accept or reject
that tradeoff during security review; do not call it equivalent to Ed25519.

## Current exact-main candidate

- Git main source: `052c22c7e25eb66057a0c99593dc7804e4aadf2a`
- CI run: `47483593533` — check live green run and review the actual logs
- `Cargo.lock` SHA-256:
  `eb4daee49c75b7de8bd159dcc2804856e0d2d9ce9a51bf5927302a72ebcdf434`
- Binary SHA-256:
  `dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33`
- Binary bytes: `92545472`
- Manifest SHA-256:
  `500dcb4515a33a9e4a59bfad4285a72c67e2dda850f4e523e8530035b293a297`

The candidate has been independently hash-verified on Elite by the
owner-operated one-time handoff. Its current manifest expires after 23 hours;
an expired manifest must not be silently extended without fresh owner review.

## Preconditions before any private staging execution

1. Finish independent security review of the new approval path and its tests.
2. Install the exact verified admission helper into a root-controlled
   fixed supervisor profile. Do not run mutable CodeBridge project code as a
   systemd root execution target.
3. Provision a **separate** Mail Engine PostgreSQL database and least-privilege
   role, with independent WAL/disk IO, connection and restore checks.
   Do not reuse Main Platform's database, schema, role, password or migrations.
4. Install a separately reviewed hardened **Mail Engine-only** staging
   service with a private listener, no public MX/SMTP conflicts, and
   reliable staging health and rollback. Existing Postfix/OpenDKIM remain
   authoritative and unchanged.
5. Pass two-account protocol/TLS/anti-relay acceptance, mailbox+blob restore,
   PG logical backup/restore, performance, staff-only integration, and
   controlled real external delivery before a separate owner-authorized
   **production** cutover.

No `systemctl`, database creation, firewall, DNS, Postfix or production
operation is granted by this proposal or its verifier. The existing
`kmj/elite-staging-admission.py` remains unchanged.

## Desired eventual one-command operator flow

After independent review and installation of the root-owned profile:

1. Owner invokes a fixed `approve-exact-main-private-staging` operation,
   with exact expected current staging SHA and an explicit confirmation.
2. Supervisor checks root-owned approval, pinned release, isolated DB/service
   configuration and rollback, then activates *private staging only*.
3. A separate verified health receipt proves actual staging before any
   production proposal. **Accepted by a supervisor is not PASS until checked.**

There is no manual Windows PEM step in this workflow. All identity,
availability, rollback and independence checks remain mandatory.
