# Least-privilege role definitions

Status date: **2026-12-03**. Reproducible configuration intent, not a report of the live system. No credential values,
project identifiers or production settings are recorded here; the names below are roles, and where a role must exist in
a provider it is described by capability rather than by account.

Read with `docs/operations/credential-inventory.md` (who holds it), `docs/operations/monitoring.md` (what notices
misuse) and `docs/operations/incident-response.md` (what happens when it goes wrong).

## Principle

Every role below should be able to do exactly its job and nothing else, and the **separation between roles matters more
than the scope of any one role**. Two capabilities on the same credential defeat the purpose even if each is minimal:
an operator who can both issue and open franking reports can deanonymise a reporter without collusion. Where the audit
found roles that exist as names on one unrestricted service, that is recorded as insufficient — see
`docs/franking-operations.md`.

## Database roles (Supabase Postgres)

| Role | May | Must not |
|---|---|---|
| `anon` | call the RPCs explicitly granted to it (directory lookup, sealed-mailbox insert under its own policy) | read any table directly, read the migration ledger, execute security-definer functions not granted |
| `authenticated` | read/write rows its RLS policies allow; call RPCs granted to it | cross-account reads; `service_role`; direct writes to audit or moderation tables |
| `service_role` | server-side only, from Edge Functions | ever appear in client code, client config, or a browser bundle; be used for anything a narrower definer function could do |
| migration/DDL | the migration runner in CI only | run from a developer machine against production |
| read-only reporting | `SELECT` on allowlisted views only | see ciphertext rows, recovery material, or child-safety records |

Rules that must hold in the schema, and are worth re-verifying rather than assuming:

- Every security-definer function sets an explicit `search_path`.
- No security-definer function reads a table the caller could not read, unless that is its documented purpose and it is
  granted narrowly.
- Storage policies are per-bucket and per-owner, not a single broad policy.
- The service key is never required by a path that a user-initiated request can reach.

## Edge Function roles

Each function should run with one purpose and one key reference:

| Function group | Needs | Does not need |
|---|---|---|
| message routing / sealed mailbox | insert into mailbox, notify push queue | read message plaintext (it cannot), read recovery material |
| push delivery | read push tokens for the target, send to APNs/FCM | read message content, read conversation history |
| business administration | business roster and authorization tables | consumer message tables |
| private group gate | group membership and epoch tables | anything outside the group |
| franking report | the **issuer** key only | the **opener** key |
| franking opening | the **opener** key only | the **issuer** key |
| key transparency publish | append to the log | read client-specific views |
| witness/relay/anchor | its own operator key | any other operator's key |

## Release publication

- Publishing uses **npm trusted publishing (OIDC)** from the protected `npm-publish` environment; no long-lived npm
  token exists in the repository (`RELEASING.md`).
- The release workflow has `contents: read` at workflow level and `contents: write` only where it creates the draft
  release.
- Signing happens **offline** with the release root and is not available to CI. A CI job that could sign would be a
  signing oracle.
- Human approval is required for the publish environment, and that approval is a separate permission from the ability
  to merge.

## Monitoring, backup, key transparency, franking

| Role | Scope |
|---|---|
| monitoring reader | read metrics/alerts; no data access; cannot silence its own alerts |
| backup operator | trigger and verify restores into a disposable environment; cannot read user records during a restore check |
| backup rollback-anchor operator | verify signed checkpoints; cannot delete history |
| KT witness operator | co-sign checkpoints; cannot read directory contents |
| KT auditor | compare published heads; cannot alter the log |
| franking issuer | mint report tokens; cannot open reports |
| franking opener | open reports under audited access; cannot mint tokens |
| franking auditor | read the access log; cannot open or mint |

## Deliberate separations that are security properties, not tidiness

1. **Issuer ≠ opener** (franking). Otherwise one credential deanonymises reporters.
2. **Witness ≠ directory** (key transparency). Otherwise a split view has no independent observer.
3. **Signing ≠ publishing** (release). Otherwise a compromised CI can sign.
4. **Backup writer ≠ rollback-anchor verifier**. Otherwise a deleted backup is also an unnoticed one.
5. **Child-safety reader ≠ general admin**. Otherwise every administrator can see child-related records.

## Verification checklist (performed against configuration, never against secret values)

- [ ] `service_role` key appears in no client bundle: grep the built website and mobile bundles for the key *name*.
- [ ] Every security-definer function has a non-empty `search_path`.
- [ ] Every storage bucket policy names an owner predicate.
- [ ] Every Edge Function's secret requirements are listed in the credential inventory with an owner.
- [ ] No single credential is required by two roles in the table above.
- [ ] The publish environment requires a distinct approver from the merger.
