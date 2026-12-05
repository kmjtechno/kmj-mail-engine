<p align="center">
  <img src="./img/kmj-techno-official.svg" width="620" alt="KMJ TECHNO — Mail Engine">
</p>

# KMJ Mail Engine

**By KMJ TECHNO · Community edition · Downstream source project**

KMJ Mail Engine is KMJ TECHNO's independently maintained mail-server product foundation. This repository contains our downstream Community candidate, based on the open-source components of [Stalwart](https://github.com/stalwartlabs/stalwart). KMJ TECHNO is responsible for downstream product branding and engineering; Stalwart Labs is not affiliated with, sponsoring, or supporting KMJ Mail Engine.

> **Release status: SOURCE ONLY — NOT PRODUCTION DEPLOYED.** The KMJ-named Community executable and protocol qualification code are under development. GitHub source checks do not prove live SMTP, IMAP, JMAP, mailbox migration, anti-relay enforcement, backup restore or inbox delivery.

## Product architecture

KMJ Mail Engine is intended to provide a **single authoritative** SMTP/JMAP/IMAP mail engine and mailbox store. **KMJ Main Platform** provides customer and owner identity, authorization, licensing, audit, and the KMJ Mail dashboard over guarded standard APIs. The existing production Postfix/OpenDKIM path must remain authoritative until a separately approved, tested, rollback-capable cutover. Never run parallel authoritative mailbox writers, silently migrate messages, or change public MX/DNS from this repository's CI.

This is a Community-only downstream build: explicit PostgreSQL-only (`postgres`) feature selection with disabled defaults. Do not enable Enterprise/SEL-only functionality, bypass license controls, or imply that a filename or banner is a licensing clearance.

## Development and acceptance

From an isolated unprivileged checkout, with the reviewed Rust build dependencies already installed:

```bash
bash kmj/build-community.sh
python3 -B -m unittest discover -s kmj -p 'test_branding.py'
python3 -B -m unittest discover -s kmj -p 'test_qualify_unified.py'
python3 -B -m unittest discover -s kmj -p 'test_qualify_jmap.py'
```

The build helper does not install or deploy a service. The test commands are **offline contracts**, not proof of real SMTP, IMAP or JMAP sessions. Synthetic protocol acceptance needs a separate disposable, loopback-only Community instance with no production credentials.

- [Brand identity and scope](kmj/BRANDING.md)
- [Community build and release gates](kmj/BUILD-ACCEPTANCE.md)
- [Single authoritative engine and migration policy](kmj/UNIFIED-MAIL.md)
- [Isolated SMTP/IMAP qualification](kmj/UNIFIED-MAIL.md#isolated-acceptance)
- [JMAP qualification](kmj/JMAP-QUALIFICATION.md)
- [Product identity manifest](kmj/product-identity.json)

## Upstream, attribution and licensing

The mail-server foundation originated with **Stalwart Labs LLC**. Its original credits and copyright are retained in the source, original [upstream README](kmj/UPSTREAM-README.md), [notices](kmj/UPSTREAM-NOTICES.md) and the [LICENSES](LICENSES/) directory. Community AGPL-3.0 obligations apply to modified code; components under SEL remain subject to their own separate terms. Corresponding-source availability, dependency/license review and notices must be verified before distribution. The KMJ TECHNO official logo is **not** a replacement for upstream attribution.

**No production install, DNS switch, secret, account, mailbox or service change is performed by this repository landing-page branding update.**
