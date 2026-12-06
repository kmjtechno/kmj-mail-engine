# Coordinated KMJ production release — 06122026 IST

Release request: deliver the completed work in one coordinated production
activation, not separate component deployments. The Mail Engine source lane
is unified PR #44 and the Main Platform source lane is PR #1358.

| Source lane | Exact incorporated head |
| --- | --- |
| Main Platform #1358 | 44cc72666d152a53fc3f52f21c007ca73986312e |
| Mailbox #1368 (already included in #1358) | 0700adbbafc59154b50b0387ca162b00f6bb0362 |
| Durable startup #41 | 561f71b69f631417ce38e58d00fa744f7978d9d6 |
| Runtime health #42 | d1944195d895cf5df6e095fc57d9437eda1de5d4 |
| Legacy preservation and retirement #43 | 2bdc667ebfc6c8c35834af396a582f5ffe7772e2 |

Component heads are source provenance only, not separate release authority.
Both Mail installers require independent approval of the exact unified #44
head, merged to main, pinned original review helper, complete successful
exact-head checks, and the dedicated health, migration and cutover-policy
checks. No host installer is authorized by this document alone.

## Activation gates

- Obtain exact-head CI, independent review, and immutable release artifacts
  in both repositories. Review any changed head again.
- Reconcile Main Platform staging approval to actual production predecessor
  platform-f2d4fe2be90e; independently verify the staging runner attestation.
  Existing staging and production approval pointers must not be reused.
- Preserve the original signed private binary, policy, verified backup,
  actual isolated restore and owner-signed grant. Verify actual private
  durable restart and health observer without switching public mail.
- Complete owner/staff native transport and mailbox mapping, real scan and
  migration lease, source/target reconciliation, and public frontdoor/rollback
  qualification. Neither UI tests nor offline archive tests prove live import.
- Activate the reviewed Platform and mail authority in one controlled change
  window. Ensure one authoritative mail transport, no dual dispatch or
  legacy SMTP/Brevo fallback, with retained rollback. Verify actual external
  mail in both directions and authentication/security.
- Retire legacy mail only after sustained observation and independent owner
  retirement authorization. Preserve history, quarantine and backups;
  no data purge or dependency-blind uninstall.

No production mutation is performed by this source integration. CI success
is not an installation, restart, deliverability, or cutover receipt.
