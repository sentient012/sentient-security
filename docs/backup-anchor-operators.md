# Backup rollback anchor — operator onboarding

Status: deployment package, prepared 2026-12-03. **No independent anchor operator is enrolled.** Today the anchor is
software Sentient runs beside its own backup service, which detects accidental and partial attacks but not a
compromised operator acting alone.

Read with `src/recovery/backup-epochs.ts`, `src/recovery/attestation.ts` and `test/backup-anchor-attestation.test.mjs`.

## 1. What the anchor is for

A backup system that can present an older, internally valid backup can roll an account back to a state before a key
compromise, an account takeover, or a safety action. Encryption does not help: the attacker replays a genuine older
ciphertext. The defence is a **monotonic, authenticated head** that a client keeps and that a party separate from the
backup service also keeps.

The software already implements the client half:

- `sealBackupHead` / `checkAgainstHead` — a sealed, MAC-authenticated head per account, with `head_rollback` when the
  log's head is older than the backup proves, and `head_suppressed` when a backup that proves an earlier head is offered
  against a log with no head at all.
- `anchoredCounter` in the manifest — the counter the client had already published. It is inside the MAC, so lowering
  it fails authentication (`manifest_auth`), and an anchor that is ahead of the backup is refused (`anchor`).
- `sealManifest` / `verifyManifest` — the manifest is authenticated and bound to the account and a minimum counter.

What is missing is an operator who is **not** Sentient keeping the head, so that Sentient's own service cannot present
two different newest-backups to two different clients.

## 2. The property the anchor provides

| Attack | Without an independent anchor | With one |
|---|---|---|
| Backup service rewinds an account to an older backup | detectable only if the client kept its own head | detectable against the anchor's head too |
| Two different "newest" backups shown to two clients (split view) | not detectable | anchor sees two heads for one account |
| Backup service claims no backups exist (suppression) | detectable only from the client's own state | anchor refuses |
| Corrupted or partially written backup | detected by the manifest MAC | same |
| Anchor itself compromised | — | it can only deny service or lie *towards* one client; it cannot forge a head, because heads are MACed under the account's backup key, which it does not hold |

That last row is the important design constraint and must be preserved: **the anchor stores and serves heads; it never
holds the account's backup key**, so a compromised anchor can refuse or withhold, but cannot manufacture a valid advance.

## 3. Deployment package

An anchor operator needs:

- A small persistent store keyed by a privacy-preserving account handle (a hash, never the account id or any user data).
- `POST /head { accountHandle, head }` — append-if-newer, refuse a lower counter for the same handle, and record a
  conflict when two different heads carry the same counter.
- `GET /head/{accountHandle}` — return the highest counter seen.
- `GET /conflicts` — every recorded conflict, for monitoring.
- No write path from Sentient, no ability for Sentient to delete a head, and no retention shorter than the account
  lifetime.

Minimal permissions: a TLS endpoint, one small database, no credential that reaches Sentient's infrastructure. It must
**not** be deployed inside Sentient's Supabase project or under a Cloudflare account Sentient controls — that would make
it an internal component again.

Resource requirement, from the actual design: one row per account per backup generation, at most a few hundred bytes
each. For an account base in the millions this is a single-digit-gigabyte database and trivial CPU; the cost is
operational (TLS, monitoring, an on-call rotation), not infrastructural.

## 4. Rotation and revocation

- **Anchor keys**: the anchor uses its own TLS identity and its own API credential for clients. Rotating means
  publishing the new endpoint in the signed client configuration and running both until clients have updated.
- **Revocation**: a client that can no longer reach its anchor must **fail closed for restore**: it may restore only up
  to the head it already holds locally, and must tell the user that rollback protection could not be checked. It must
  not silently accept whatever the backup service offers.
- **Anchor loss**: an anchor that loses its store is worse than no anchor, because it will accept a rewind as a fresh
  first contact. Persist to durable storage, and treat a lost store as an incident requiring every account it served to
  re-anchor from the newest head each client holds.

## 5. Incident response

1. Conflict recorded for an account (two heads, same counter): treat as a split view. Do not resolve it in the backup
   service's favour. Notify the affected account through a channel that does not go through the backup service.
2. Sentient asks the anchor to delete or lower a head: that request is the attack, or the symptom of one. Refuse and
   publish.
3. Anchor compromise suspected: stop accepting writes, keep serving reads, publish the last consistent state, and have
   clients re-anchor.

## 6. Android restoration policy — corrective note

The earlier campaign recorded a configuration key `allow_signal_only_android_restore=false` in its notes. That value was
**not** found as a live production setting during this work, and this document does not assert that it is one. The
substantive requirement it was standing in for is the one above: **an Android restore must not be permitted to install a
state older than the head the client or its anchor already holds.** Where that is enforced in code, it is enforced by
`checkAgainstHead` (which throws `head_rollback` and `head_suppressed`), not by a flag. Any production setting that
would bypass it must be treated as a security change and needs founder authorisation; nothing here changes it.

## 7. What remains for a real external operator

An organisation that is not Sentient, with its own storage and administrators, willing to refuse and publish when
Sentient's backup service misbehaves. Until that exists this must not be described as independent rollback protection.
