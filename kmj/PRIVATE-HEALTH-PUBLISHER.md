# Owner-only private health publisher

Source-only installation contract for the independent health timer (not a new
mail transport, restart authorization, or a production release).

- After unified PR #44 is merged to main, independently approved on the exact head by
  nskmedia, and every exact-head check succeeds, obtain the reviewed
  elite-private-health-install.py from that exact head. Verify its SHA-256
  independently before executing; install the downloaded bytes at a new
  root-owned 0600 /run/kmj-mail-health-install-<random>.py.
- As the KMJ-elite root operator, invoke the script using isolated Python
  (python3 -I -B), the literal --install-reviewed-health-only flag, and the
  full 40-character reviewed PR head. No mutable branch or custom destination.
- The installer verifies the pinned existing independent-review helper,
  the merged PR, all required CI and the dedicated private-health check.
  It verifies its own bytes and downloads the three fixed approved artifacts.
  It never overwrites differing installed files or accepts drop-ins.
- Only the independent health service and timer are installed. The first
  observation must succeed before enabling the timer. It never starts,
  stops, or restarts the candidate, staging, database, Postfix or OpenDKIM.
- The redacted root-owned receipt is refreshed every 30 seconds after the
  previous observation completes. The Platform reader refuses future,
  malformed, incorrect-identity or more-than-120-second-old receipts.
- Actual host service sandbox compatibility and the resulting live receipt
  still need a root readback. No CI result proves live installation.
- A failure retains exact staged files for inspection and retry; do not
  remove or replace an unknown pre-existing unit, script or symlink.
  Existing runtime and public routing remain unchanged.
