# Elite staging admission (04122026 IST)

This is a read-only admission gate, not an installer or an activation authorization. The existing authoritative mail transport and Main Platform database remain untouched.

## Owner-controlled release inputs

1. Select the exact merged source SHA with successful exact-main build and all mandatory runtime and security reviews. Build in an unprivileged isolated checkout on Elite, using the existing locked Community build helper. Independently compare the candidate binary and Cargo.lock digests with the approved CI evidence. Record the actual CI run ID.
2. Provision a dedicated root-owned Ed25519 public key at /etc/kmj-mail-engine/staging/owner-ed25519.pub using the owner's existing trusted signing process on Elite. Do not generate or export a production private key from CI or this repository.
3. In the root-owned candidate directory /var/lib/kmj-mail-engine/staging/candidates/<40-hex-source-sha>/ place only the exact executable kmj-mail-engine, manifest.json and detached raw manifest.sig. Every parent must be root-owned and not group/world-writable; files must be ordinary root-owned single-link files, not symlinks or group/world-writable. Preserve immutable candidate files after verification.
4. The manifest is UTF-8 JSON, with exactly the following fields: schema (integer 1), scope (ELITE_STAGING_ONLY), host (KMJ-elite), source_sha (40 lowercase hex), cargo_lock_sha256 and binary_sha256 (64 lowercase hex each), binary_bytes (positive exact size), ci_run_id (positive integer), issued_at and expires_at (integer Unix seconds; maximum 24-hour window). The owner signs the exact manifest bytes on Elite using Ed25519 (OpenSSL pkeyutl -sign -rawin). The detached signature is 64 bytes. No signature or key is committed.
5. Install the reviewed admission script via the authorized owner-controlled root supervisor and invoke only its fixed read-only profile with the approved exact source SHA. The script verifies host, root trust, signature, scope, expiry, candidate digest and size. The CI run ID and lock digest are signed assertions, not independent CI verification. Its receipt explicitly states installed=false and production_ready=false.

## Remaining activation prerequisites

A dedicated authorized Mail Engine project on Elite and independently reviewed root-owned staging installation/health/rollback profile are required. The admission helper does not grant privileges, install a unit, create a database, expose a listener, change DNS, replace existing mail or activate a release. Before staging, prove separate dedicated PostgreSQL database and least-privilege role, capacity/storage and private listener controls. Require staging migration/restore/rollback, staff-only platform integration, controlled external delivery and independent security review before any separate owner-authorized production cutover. No additional paid service is required by this admission helper.
