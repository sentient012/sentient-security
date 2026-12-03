# Franking operations: role separation and authority

Scope: `@sentient012/security/session/franking` (`sentient-franking-v2`), the `franking-report` Edge Function, and the
people and keys behind them. Dated 2026-12-02 (SMAX-010).

The honest summary first: **the software now enforces role separation mechanically; the organisation does not yet
enforce it.** Role names configured on one unrestricted service, by one operator, are not organisational separation.
Anything in this document that says "the issuer cannot open" means *the issuer's key cannot open*, which is a different
and weaker statement than *the issuer's team cannot*.

## 1. Roles

| Role | Holds | Can do | Cannot do |
|---|---|---|---|
| **Issuer** (`issuer`) | hybrid Ed25519 + ML-DSA-65 **signing** seeds | issue a token over a sender's ephemeral public key; seal the holder to the opener's **public** key | open any holder; stamp a delivery; verify its own tokens as trusted (clients pin the issuer public key independently) |
| **Opener** (`opener`) | X25519 private key + ML-KEM-768 seed per `kid`; the trusted issuer **public** keys; revoked op | open a holder; verify a report against issuer public keys | issue a token; stamp a delivery |
| **Stamper** (`stamper`) | the delivery-stamp HMAC key (`private.franking_stamp` computes the same bytes in SQL) | stamp a delivered commitment; **verify** a stamp presented with a report | see the sender, the message, the token holder or the content |
| **Administrative operator** | deployment/config access | deploy, configure key references, rotate | must not hold any of the three secrets above in a personal store |
| **Audit operator** | read access to the audit channel and the moderation record | review who opened what, when, and why | must not be able to open a holder or issue a token |

## 2. What is enforced in code (and by which test)

`test/franking-role-isolation.test.mjs` (every fixture synthetic) plus the pre-existing
`test/franking-separation.test.mjs` enforce:

- **A wrong-role credential cannot perform another role's operation.** The issuer's and opener's 32-byte secrets pass
  the stamper's shape check and still fail `stamp_invalid`; a stamp minted with an issuer seed is not a delivery stamp.
- **The opener cannot mint tokens.** A token signed by any key other than a pinned issuer public key is refused
  (`token_signature`), including an empty issuer list.
- **The issuer cannot open.** It holds no opening key, and a ring carrying a different opener under the same `kid`
  fails (`token_identity`); an unknown kid fails `token_kid_unknown`; a revoked kid fails `token_kid_revoked`.
- **The stamp half of the separation is now actually checked.** Before this campaign the module described the
  issuer-key-and-stamp-key requirement but had **no stamp verification function at all**, so the report path could not
  check the stamper's assertion. `verifyFrankingDeliveryStamp` exists now, and `verifySeparatedFrankingReport` requires
  it whenever the connector is configured with `ring.stampers` (`stamp_required`), pins the report's recipient
  (`stamp_recipient`) and verifies the bytes (`stamp_invalid`). Leaving `ring.stampers` unset preserves the previous
  behaviour exactly, so a deployment that has not yet split stamping is not broken — but it also cannot claim the stamp
  was verified: the result reports `stampVerified: false`.
- **A report cannot be moved to another context.** Substituted threads or bodies fail the commitment; a holder box
  bound to another token's `epk` fails.
- **Issuer revocation works.** `issuerFingerprint(publicKey)` gives a stable public identifier;
  `ring.revokedIssuers` refuses a token that only a revoked issuer signed (`issuer_revoked`), while a revoked key
  pinned beside a live key does not make a live-signed token unverifiable.
- **Role-key reuse is refused.** `assertFrankingRolesSeparated` throws `role_reuse` when the same secret appears in two
  roles, or when one of the issuer's own two seeds is duplicated, and `role_material_missing` when a role has none.

### Documented limitation

These are pure functions. They keep **no** replay state, so re-verifying an accepted report is idempotent; replay
prevention belongs to the moderation pipeline's own record keeping. Do not read the module's tests as replay protection.

## 3. Key-reference configuration per role

No secret values in this repository, ever. Each role reads its own reference, from its own store:

| Role | Reference (name only) | Where it lives |
|---|---|---|
| Issuer | `FRANKING_ISSUER_ED25519_SEED`, `FRANKING_ISSUER_MLDSA_SEED` | the issuer service's secret store |
| Opener | `FRANKING_OPENER_KID`, `FRANKING_OPENER_X25519_PRIVATE_KEY`, `FRANKING_OPENER_MLKEM_SEED` | the opener's secret store, one entry per `kid` during rotation |
| Stamper | `FRANKING_STAMP_KEY` | SQL-only (the database role), never in an application environment |
| All | pinned issuer public keys, revoked issuer fingerprints, revoked opener kids | configuration, not secrets |

An operator with deployment access to a service must not also be the person who can read that service's secret store.
That is a process control, not a code control.

## 4. Operator permissions

- Issuer service: write access to its own secret store only; no database write access to message or stamp tables.
- Opener service: read access to report submissions and its key ring; no ability to write stamps or issue tokens.
- Database (stamper): EXECUTE on the stamp function; no ability to read token holders.
- Audit operator: read-only on the audit channel and moderation record; no key material.
- Administrative operator: configuration and rotation; documented as unable to perform moderation.

## 5. Audit procedure

Record, for every opened report: the report id, the opener `kid` used, the issuer fingerprint that verified, whether
the delivery stamp verified, the operator identity that requested it, and the outcome code. Record failures too —
`token_kid_unknown`, `token_kid_revoked`, `issuer_revoked`, `stamp_invalid`, `stamp_required` and `stamp_recipient` are
the signals that a role boundary is being probed or misconfigured. Never record the sender identity, the message
content or the token holder in the audit channel.

## 6. Rotation

1. **Opener**: mint a new `kid`, publish its public key to the issuer, add it to the ring beside the old one (both
   accepted), then retire the old `kid` by adding it to `revokedKids` once no unexpired token references it. Tokens
   expire after 48 h by default, so the overlap is bounded.
2. **Issuer**: mint a new signing pair, pin both public keys at clients and at the opener (a list is accepted), then add
   the old fingerprint to `revokedIssuers`.
3. **Stamper**: add the new key to `ring.stampers` beside the old one, migrate `private.franking_stamp` to the new key,
   then remove the old key after the longest delivery window has elapsed.

## 7. Rollback drill

Run against a disposable environment with synthetic reports only:

1. Verify a synthetic report end to end; record the outcome.
2. Restore the previous config (previous opener `kid`, previous issuer public key list, previous stamp key).
3. Re-verify. A report that verified before must still verify, or fail with an explicit code — never silently pass with
   a weaker check. Record which of the two happened and why.
4. Restore current config and confirm `stampVerified: true` again.

## 8. Emergency revocation

- **Compromised issuer**: publish the fingerprint in `revokedIssuers` at every opener, remove it from the pinned list
  at clients, and mint a replacement. Tokens the compromised issuer signed stop attributing. Assume every token issued
  during the compromise window names a holder the attacker could have chosen.
- **Compromised opener**: add the `kid` to `revokedKids`, remove the key from every ring, mint a new `kid`. Holders
  sealed to the compromised key stay openable by the attacker: those tokens are compromised and must be treated as
  such.
- **Compromised stamper**: rotate `FRANKING_STAMP_KEY`. Every previously delivered stamp must be treated as
  forgeable for the compromise window, because the attacker could mint one for any commitment.

## 9. Migration and dual-read

Legacy `0.8.0` tokens sealed the holder with a single AEAD key. They are only ever **opened**, through
`ring.legacyIdentityKey`, and report `kid: "legacy"`. Keep that path for already-sent messages, keep it read-only, and
retire it when the token lifetime has long expired. Never issue a legacy-shaped holder.

## 10. What is still outstanding

- **Independent operators.** The issuer, opener and stamper are today roles in one deployment under one operator. The
  code stops one role's key from performing another role's operation; it does not stop one organisation from holding
  all three. Genuine separation requires different operators, different secret stores and different audit channels, and
  that is not done.
- **Production key installation.** No production franking key has been rotated, installed or revoked by this
  campaign. Every step in §§6-8 is prepared, not executed.
- **A production rollback drill** has not been run; only the synthetic procedure above exists.
