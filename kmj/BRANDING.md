# KMJ Mail Engine — downstream brand contract

**KMJ TECHNO** is the product vendor. The downstream Community executable is `kmj-mail-engine`; `--version`, `-V` and `--kmj-version` report `KMJ Mail Engine` with the upstream-compatible version number. The first-party documentation landing page uses `img/kmj-techno-official.svg` and a KMJ-first repository description. The structured `kmj/product-identity.json` file is the product's documented source-of-truth for branding and release status.

**Current status: repository/public documentation branding and offline CLI version identity only.** The locked visual system uses graphite/black with KMJ red accents, never unrelated palettes. The official SVG in this repository matches the Main Platform `apps/platform/public/assets/brand/kmj-logo-horizontal-readable.svg` exactly (Git blob `09fcdf19559e9e0f14daa25234fc64394cdff394`). The upstream Rust executable target, inherited server boot/logging surfaces, HTML login/UI bundle, protocol greetings, help text, service installation, mailbox workflows and production site have separate acceptance requirements. A modified source template does not automatically modify embedded/minified/gzipped runtime assets. Do not claim those surfaces are branded unless the exact built binary is inspected and tested. External applications should use guarded standard SMTP/JMAP/IMAP APIs; customer-facing webmail/control center is a KMJ Main Platform product.

## Non-negotiable boundaries

- This independently maintained downstream Community build is not endorsed, affiliated with or supported by Stalwart Labs LLC.
- Preserve the original upstream README in `kmj/UPSTREAM-README.md`, the original `LICENSES/` and source copyright headers, and `kmj/UPSTREAM-NOTICES.md` in source and distribution.
- Preserve AGPL-3.0-only corresponding-source obligations and all third-party notices. Do not enable Enterprise/SEL-only code, strip entitlement checks or imply that visual branding changes are a license upgrade.
- Keep protocol identifiers and standards, cryptographic formats, message IDs, network-facing interoperability fields, database schemas and telemetry semantics intact. Security/identity may not be weakened to satisfy a logo audit.
- CI may verify source identity but cannot sign, install or switch a live service, change MX/DNS, move mailbox data, expose credentials or send mail. The existing Postfix/OpenDKIM production path remains authoritative pending a separately approved KMJ engine migration.

## Acceptance matrix

| Surface | Current state | Required next proof |
| --- | --- | --- |
| GitHub README, documentation wordmark | **SOURCE BRANDED** | Offline tests, exact PR-head review/CI |
| `kmj/product-identity.json` | **SOURCE BRANDED** | Schema and logo-path tests |
| CLI standalone version switches | **SOURCE PATCH PRESENT** | Exact Community binary acceptance |
| Binary help, login and admin web UI | **NOT YET VERIFIED** | Community-only generated assets and real isolated browser/UI QA |
| SMTP/IMAP/JMAP greetings | **NOT YET AUDITED** | Standards-preserving isolated protocol qualification |
| Service and Linux package metadata | **NOT INSTALLED** | Signed, owner-attested packaging and rollback |
| Existing production Postfix, DNS, mailboxes | **UNCHANGED** | Single-authority migration and external delivery proof |

Offline source regression: `python3 -B -m unittest discover -s kmj -p 'test_branding.py'`. Public logo is the official existing KMJ TECHNO artwork reused from Main Platform, not a substitute for upstream attribution. Release status remains **source-only**.
