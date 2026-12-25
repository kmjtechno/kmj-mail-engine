# KMJ Mail Engine — Agent & Zero-Cost CI Guardrails

Engineering guide for AI coding agents and maintainers working on KMJ TECHNO's sovereign `kmj-mail-engine` repository (while preserving upstream `AGENTS.md`).

## Core Commands

- **Rust unit & integration checks**: `cargo test --workspace`
- **Build release binary**: `cargo build --release`
- **Production verification**: Verify `kmj-mail-engine-production-candidate.service` and `kmj-mail-public-proxy.service` (HAProxy ports 25/465/587/993) via authorized CodeBridge supervisor checks only.

## CI Cost & Reliability Guardrails (2026 Audit)

1. **Always set `timeout-minutes`**: Every workflow job (especially `macos-latest` at 10.33x and `windows-latest` at 1.67x) must define an explicit `timeout-minutes` (e.g., `20`–`45`) to prevent 6-hour hung-job stalls.
2. **Always set `concurrency:`**: Add workflow-level `concurrency: { group: ${{ github.workflow }}-${{ github.ref }}, cancel-in-progress: true }` on non-release PR/push workflows.
3. **Cache discipline**: Use `Swatinem/rust-cache` with `save-if: ${{ github.ref == 'refs/heads/main' }}` so PR builds stay within the 10 GB/repo Actions cache cap.
4. **Security baseline**: Keep `scorecard.yml` (OpenSSF Scorecard) and `trivy.yml` green on every release; never commit TLS private keys, PEM files, or credentials.
5. **Standing KMJ rules**: `ADDITIONAL_COST=ZERO`, `SECURITY_BYPASS=NO`, India `Asia/Kolkata` (IST) timestamps.
