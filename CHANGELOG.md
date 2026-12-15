# Changelog

## Release status (2026-12-15)

`0.14.2` is the current public release (GitHub tag `v0.14.2`; npm `@sentient012/security@0.14.2`) and the first public
release after `0.12.0`. Versions `0.13.0`, `0.13.1` and `0.14.0` were development milestones and were not published
separately; their changes are included in `0.14.2` and recorded below. The npm publication carries npm provenance from
the version-driven release workflow; no hybrid-signed release manifest or root-signed tag exists for `0.14.2` (see
`docs/release-trust-transition.md`).

## 0.14.2 (public release 2026-12-15)

CRV-02-O1 (Low, defence in depth). Behaviour change in the host conformance check only: no wire-format, protocol-id,
KDF, message or host-bundle change (the isolated host bundle stays byte-identical, so every native copy of it remains
valid).

- **session/secret-ops (`checkSecretOpsHost`): a missing optional host operation no longer ends the check.** When a
  host bundle predates retention maintenance, the operation answers `op`. That answer still is not a failure — the app
  leaves sealed session rows untouched and never rewrites them in the clear — but the earlier implementation returned
  success at that point, so the plaintext-export assertion, the retired-encrypt-API assertion and the
  historical-decrypt kind check never ran for an older bundle. The absence is now recorded in the new optional
  `report` argument (`report.maintenance = "unavailable"`) and the remaining assertions always run. A host bundle
  without maintenance that also exposes a plaintext-returning operation is now refused (`export_api`).
- **Additive only.** `checkSecretOpsHost(ops)` keeps its signature and its `string | null` result; the second argument
  is optional. `HostConformanceReport` is a new exported type.

## 0.14.0 (not separately published; included in 0.14.2)

Category J remediation (post-audit CFA-02 / CAA-06). Additive only: no wire-format, protocol-id, KDF or message
change, and no change to any existing export.

- **session/ratchet-state (J2/CFA-02): `sweepRatchetStates(rows, now)`.** Returns the rewrites that expired
  skipped-message key material requires across *all* persisted session rows, not just the ones a caller happened to
  open. Each rewrite carries the exact previous row text so the consumer writes with a compare-and-swap, which is what
  makes a background sweep safe against a concurrent encrypt/decrypt that advanced the ratchet in between. The library
  decides *what* must be rewritten; the host decides *when* (the app runs it from its existing sealed-sender
  maintenance pass on launch, foreground and push wake). Export: `./session/ratchet-state` (unchanged subpath).
- **Explicit limits of the guarantee.** Expiry is logical at `SKIPPED_KEY_RETENTION_DAYS`. Bytes leave the device at
  the next maintenance pass the operating system actually allows; a powered-off, suspended or background-restricted
  device is not guaranteed to purge at exactly 30 days, and nothing here claims forensic erasure from flash storage or
  backups. Active receive chains, root keys and authenticators are never age-limited by the sweep.

## 0.13.1 (not separately published; included in 0.14.2)

Post-quantum key retention (founder decision **D-04**, closing CAA-10). **No wire-format, protocol-id, KDF or message
change**: two peers on different retention settings still interoperate on `sentient-tr-v1`; what changes is what one
device keeps on disk. This is a storage-schema and policy release.

- **session/ratchet (D-04): three receive chains instead of four.** `PQ_RECV_EPOCHS_RETAINED` is `2`, so the current
  post-quantum epoch plus two earlier ones are retained. One earlier chain remains structurally required (the responder
  sends in `epoch - 1` until key confirmation); the second is the approved tolerance for delayed delivery. A message
  from `epoch - 3` now fails `pq_epoch_expired`. The retired `session/ratchet` v0 implementation (`ratchet-v0.ts`) carries the same
  constant so a v0 session is judged by the same window.
- **session/ratchet (D-04): skipped message keys expire after 30 days.** Skipped-key records are now
  `[scope, key, created]` with an absolute creation time (`SKIPPED_KEY_RETENTION_DAYS` / `SKIPPED_KEY_RETENTION_MS`).
  A key is deleted immediately on successful decryption (as before), when its epoch leaves the window, and when it
  reaches 30 days whichever comes first. An expired key is refused with the new `skipped_key_expired` code and is
  removed at state load and at persistence. Age is measured against a persisted monotonic `clock` high-water mark, so
  moving the wall clock backwards cannot extend a key, and restoring an older row cannot reset its creation time.
  Active receive chains, roots and authenticators are **not** age-limited: only skipped keys are.
- **session/ratchet-state: storage schema 3, with a safe migration.** A row written by 0.13.0 may hold four receive
  chains, which the new structural check would reject. `parseRatchetState` now applies a retention normalization to a
  private copy **before** validation: it prunes chains and post-quantum skipped keys outside the approved window and
  expired skipped keys, then validates. Existing sessions therefore load instead of failing `state_malformed`. Rows
  also carry the `clock` watermark. Skipped keys with no creation time (all older rows) are dropped by the migration:
  no maximum-retention claim can be made about an unknown age, and the policy is a maximum. Delivery consequence: a
  message skipped before the upgrade and not yet received must be re-sent; decrypted history, identity keys and the
  session itself are unaffected. The migration is still a gate, not a repair: a state that is structurally invalid
  after the prune is refused.
- **API (additive):** `encrypt`, `encryptAsync`, `decrypt`, `decryptAsync`, `parseRatchetState`,
  `serializeRatchetState`, `readRatchetState` and `explainRatchetState` accept an optional trailing `now` (milliseconds)
  for tests and deterministic callers; production callers pass nothing and get `Date.now()`. `skippedKeyExpired`,
  `SKIPPED_KEY_RETENTION_DAYS` and `SKIPPED_KEY_RETENTION_MS` are exported. `docs/triple-ratchet-v1.md` §11.2.1 and
  `docs/ratchet-state-versioning.md` §5.1 describe the policy and the migration.
- Regression coverage: `test/ratchet-retention.test.mjs` (18 cases) plus the updated state-versioning, v1, KAT and
  adversarial suites.

## 0.13.0 (not separately published; included in 0.14.2)

Maximum-scope security campaign (SMAX) package changes. **No wire format, protocol id, serialized envelope or KDF
changed**, so this is a minor release, not a patch and not a new protocol. It is minor rather than patch because two
public behaviours changed for a caller: `detectSplitView` can now answer `"unverifiable"`, and
`verifySeparatedFrankingReport` now fails closed when the connector is configured with stamper keys.

- **session/franking (SMAX-010): the stamper role is now verifiable, and its separation is enforced.** The module
  documented an issuer-key AND stamp-key check but had no stamp verification function, so the stamp half of the
  separation was never checked. Added `StamperSecrets`, `newStamperSecrets`, `frankingDeliveryStamp`,
  `verifyFrankingDeliveryStamp` (constant-time), `issuerFingerprint`, `revokedIssuers` and
  `assertFrankingRolesSeparated` (refuses shared key material across roles). `verifySeparatedFrankingReport` gains an
  optional `stamp: DeliveryStampEvidence` and now **requires** it when `ring.stampers` is configured
  (`stamp_required` / `stamp_recipient` / `stamp_invalid`), returning `stampVerified`. Fail-closed where the role
  exists; unchanged for a deployment that has not split stamping. `OpenerKeyring` gains `stampers` and `revokedIssuers`.
  docs/franking-operations.md.
- **session/witness (SMAX-002): a head that does not verify is no longer read as consent.** `detectSplitView` could
  collapse "this head does not verify" (forged, foreign log, malformed) into `consistent_or_unknown`, which a caller
  would take as agreement. It now returns a distinct `"unverifiable"`. `verifyEquivocationEvidence` no longer accepts
  evidence whose two heads have different sizes, where the pair proves nothing; the head pair is pinned to the kind of
  evidence it is. `verifyCosignedHeadWithConfig` now reports unknown and revoked cosigners separately instead of
  folding them into "quorum short". Added `evaluateDirectoryTrust` and `TrustDecision` / `TrustFailureReason`: one
  documented fail-closed client decision with twelve explicit reasons that distinguishes `first_contact` from
  `verified_continuation` and refuses a changed identity key pending explicit re-verification. Quorum, split-view,
  rotation, revocation and expiry were already implemented and are unchanged. docs/witness-operator-onboarding.md.
- **hybrid-v1 + session/hybrid-v1 (SMAX-011): retained-ciphertext inventory.** Added `inventoryLegacyCiphertext`,
  `countClassifiedLegacyRows` and their types. Decrypt/classify only: counts stored ciphertext by protocol format, row
  age, key availability and envelope-count bucket, and returns no content, no identifiers and no key material. The
  protocol remains strictly decrypt-only; no export can produce a hybrid-v1 ciphertext for a recipient.
  docs/legacy-hybrid-v1-retirement.md.
- **Tooling (SMAX-007): the packed-package gate can no longer race the unit suite.** `tools/test-packed.mjs` matched
  Node's default discovery pattern `**/test-*.mjs`, so a bare `node --test` ran it, it rebuilt `dist/`, and tests
  importing `dist/` failed with transient `ERR_MODULE_NOT_FOUND`. It is now `tools/packed-consumer.mjs`, which matches
  no discovery pattern, builds and packs in a temporary copy so the checkout's `dist/` is never touched, and writes its
  success receipt only after the packed suite passes. `npm run test:all` is the documented serial order and CI uses it.
  test/test-discovery-safety.test.mjs enforces the property.
- Documentation: THREAT_MODEL.md reconciled with the current source (including the ratchet statement process and
  hybrid-v1 status) with dated supersession notes; docs/key-vault.md updated for the versioned authenticated native
  record; new docs/operations/** (least privilege, credential inventory, monitoring, incident response),
  docs/release-trust-transition.md, docs/release-custody-policy.md, docs/witness-operator-onboarding.md,
  docs/backup-anchor-operators.md, docs/ratchet-specialist-review-brief.md and the extended docs/triple-ratchet-v1.md
  specification (properties, cross-implementation strategy, resource bounds).
- Tests: 382 pass / 0 fail / 0 skip on `node --test test/*.test.mjs`, plus the isolated packed-consumer gate.
- **Not in this package:** the native key-vault record change (SMAX-005) is application code under
  `sentient-app/modules/sentient-key-vault`; the package has no native vault. Nothing here activates anonymous
  private-group membership, a new ratchet, or independent witness operation.

## 0.12.0

- **BREAKING (experimental, never activated): the anonymous-membership presentation no longer carries any revocation
  material.** 0.11.0 encrypted the per-member tag element AND transmitted it in plaintext beside the ciphertext, and
  also sent a per-(audience, epoch) handle E1 = a1*H(aud, epoch). The server stores a keyed digest of the tag element
  per member, so a plaintext element let it resolve ANY presenting member - not only a removed one - and E1 made one
  member's presentations inside an epoch mutually linkable. Both are gone: MembershipPresentation has no revocation
  field, presentMembership has no revoke option, and verifyMembership has no revoked / requireRevocation parameters,
  so the API can no longer express a tag comparison. A presentation that carries revocation material anyway is
  REFUSED (code presentation) rather than ignored. The Fiat-Shamir challenge changed with it, so 0.12.0 presentations
  do not verify under 0.11.0 and vice versa.
- **Removal is enforced at issuance, not per request.** A presentation-time revocation lookup and unlinkability are
  mutually exclusive without a zero-knowledge set-NON-membership proof against the registry (one inequality of
  discrete logarithms per revoked member). That construction is NOT implemented and NOT reviewed, so this release does
  not claim it. What enforces removal: (i) a tag element ever registered as revoked for the group cannot obtain a
  credential again at ANY epoch, checked inside the issuance transaction; (ii) the membership epoch is a MAC-d
  attribute and the verifier requires the current one, with the F-18 post gate behind it; (iii) the sealed record is
  purged when removal commits.
- **The sealed membership record is now an argument of the issuance request.** sealTagRecord needs only the PUBLIC
  issuer parameters, so a client seals before it holds a credential. A credential cannot exist without its validated
  record, which is what lets an authorised removal name the tag element it must refuse permanently.
- session/secret-ops: pgmV2Present no longer forwards a revoke flag.
- tools/release-manifest.mjs: the signed manifest can now bind deployment evidence (--deployment <receipt.json>: live
  Edge Function versions, remote migration ledger, activation-gate secret NAMES, franking role readiness, hashed). The
  verify path is now exercised by tools/check-release-signing.mjs (sign, verify, tamper, wrong-root): it had never been
  run end to end before, and a correct signature previously failed validation.
- Tests: 267 pass / 0 fail. The presentation-privacy tests assert that two presentations of one member share exactly
  the values an unrelated member's presentation shares, that multi-epoch presentations stay unlinkable, and that
  revocation material in a presentation is refused.

## 0.11.0

- Call media isolation: `session/secret-ops` gains `callMediaCreate/Step/Install/Rekey/End`, and `session/call/hosted`
  (`HostedCallPqcHandshake`) lets an app drive the hybrid call handshake that runs INSIDE the isolated host. The media
  base key, the ephemeral X25519/ML-KEM private keys and every rekey key stay in the host; the app receives wire
  messages, a security state and an opaque handshake id. `session/key-vault` adds `frameInstallKey(providerId,
  keyIndex, key)` and the host installs media keys directly into the native WebRTC frame-key provider, so no new
  bridge call carries key material. `@livekit/react-native-webrtc` is patched (Android `RTCCryptoManager`,
  iOS `WebRTCModule+RTCFrameCryptor`) to expose a native-only install entry point. Fail-closed: without the native
  hand-off the call does not enable media. Interoperates with peers that run the handshake directly (Business
  Terminal, pre-0.11 builds). docs/secret-host.md, test/call-media-host.test.mjs.
- `session/anon-membership` (new, experimental, NOT activated): Sentient's independent implementation of the
  keyed-verification anonymous credential of Chase-Perrin-Zaverucha (eprint 2019/1416 §3) over Ristretto255 —
  algebraic MAC over group and scalar attributes, blinded presentation with a keyed `Z` recomputation, hidden holder
  secret, disclosed group/role/epoch/expiry, per-scope pseudonyms, request binding, epoch-based revocation. Issuance
  takes a public holder commitment, so the server never holds anything that can present. Host ops `pgmNewHolder`,
  `pgmCommitment`, `pgmAccept`, `pgmPresent`, `pgmWipe` keep the holder secret and credentials sealed. No Signal code,
  no AGPL dependency. This module is frozen at v1 for wire compatibility; `session/anon-membership-v2` (below)
  supersedes it with verifiable encryption and per-member revocation. Neither module has been independently reviewed.
  docs/anon-membership.md, test/anon-membership.test.mjs, test/pgm-host.test.mjs.
- `session/anon-membership-v2` (new, experimental, NOT activated): `sentient-pgm-v2`, a second hidden attribute (a
  per-member tag key `a1`, element `M_tag = a1*G_tag`) and Camenisch-Stadler encryption of a group element
  (Camenisch-Stadler 2003 §5, as invoked by Chase-Perrin-Zaverucha, eprint 2019/1416) over Ristretto255: `c1 = k*G_ve`,
  `c2 = T + k*Q` for the registered tag element `T`, plus a four-equation Schnorr proof folded on one challenge
  (knowledge of the tag scalar, `Q = q*G`, correct `c1`, and `c2 - q*c1 = T`) and a disclosed tag element
  `E1 = a1*H(aud,group,epoch)`. The registry matches on the disclosed element and stores no element of its own; the
  sealed membership record stores no element at rest. `groupSeed(groupId)` is public so clients derive the same
  generators. Host ops `pgmV2NewHolder/Commitment/Accept/Present/SealRecord/Wipe`. Revocation = issuance refusal for a
  registered tag (`requireRevocation`) plus an epoch bump with the F-18 rekey; no permanent public identifier is
  introduced. docs/anon-membership.md §4.1 (why the keyed `Z` check already fixes the attribute relation, so no
  separate `t` proof is needed), §5 (verifiable-encryption mapping), §6 (individual revocation).
  test/anon-membership-v2.test.mjs, test/pgm-verifiable-encryption.test.mjs, test/pgm-v2-host.test.mjs.
- `session/pgm/primitives`, `session/pgm/verifiable-encryption` (new): shared Ristretto255/hash-to-group primitives and
  the `sentient-pgm-ve-v1` encryption-of-a-group-element scheme with the folded proof, used by v2 and by the backend
  when it verifies a sealed membership record.

## 0.10.0

- `session/secret-ops` (new): one SecretOps interface for every secret-bearing session step, a direct implementation,
  an isolated host (`createIsolatedHost`, bundle `dist/host/sentient-secret-host.js` for a native-owned JavaScript realm)
  and its client (`hostSecretOps`). Identities, prekey stores (incl. the signed X25519 prekey), 1:1 and hand-off ratchet
  sessions (root/chain/message/skipped keys, rolling ML-KEM state), sender chains, sealed-sender opening, franking
  ephemerals, SAC/BBS holder secrets and proofs, and backup keys become sealed envelopes with authenticated
  scope/generation and native rollback counters. `compositeKeyVault` splits classical (native) and PQ (host software)
  keys for platforms without native ML-KEM/ML-DSA. Constructions unchanged. docs/secret-host.md.
- `session/oblivious-directory` (new): RFC 9458 framing over RFC 9180 HPKE base mode (X25519/HKDF-SHA256/
  ChaCha20-Poly1305), signed versioned gateway key configurations with relay policy, an in-memory rate-limited relay,
  tools/directory-operator.mjs, tools/oblivious-relay-worker.mjs, docs/directory-operators.md. HPKE interoperability is
  tested against @hpke/core (dev only).
- F-18: rekey-window tests (decline/revoke/leave, upkeeper race, departed key).
- sentient-tr-v1 frozen: verification tests (real wire overhead, crash-before-commit, persistence round trips,
  multi-device independence, pinned vector hash). No construction change.
- Witness lifecycle exercise (bootstrap quorum 1 -> independent operators -> quorum 2 -> outages -> split view).

## 0.9.0

- `session/ratchet` is now **sentient-tr-v1**: Double Ratchet + a ROLLING KEM-based SCKA over ML-KEM-768 (epochs
  alternate continuously, encapsulation keys and ciphertexts travel in fixed 160-byte erasure-coded chunks, one per
  message, transitions authenticated by the previous post-quantum epoch). Modelled on SPQR's ML-KEM Braid, NOT
  wire-compatible, no incremental ML-KEM. sentient-tr-v0 states are decrypt-only (`isRetired`; encrypt refuses them).
  Spec: docs/triple-ratchet-v1.md; vectors test/vectors/triple-ratchet-v1.json. Not formally analysed or independently
  reviewed.
- `session/key-vault` (new): opaque private-key handles; PQXDH (identity, signed/one-time ML-KEM, one-time X25519),
  Sealed Sender (`openSealedMessageAsync`), device lists (`signDeviceListAsync`) and call handshakes
  (`signTranscriptHybridAsync`) accept handles on their async paths; sync paths refuse them; `migrateIdentityToVault`;
  `checkKeyVault` conformance. docs/key-vault.md.
- `session/franking`: issuer/opener key separation (holder sealed with X25519 + ML-KEM-768 to the opener), key rings
  with kids and revocation, pinned issuer key lists.
- `session/private-group`: mailbox items (`sealMailboxItem`/`openMailboxItem`), membership epochs, member-run rekey
  while a rekey is due.
- `session/witness`: signed, hash-chained witness trust configurations (root threshold, no silent weakening, rotation,
  permanent revocation, operator diversity); tools/witness-config.mjs.
- `session/anon-credential`: root-signed issuer key sets (replace trust on first use); tools/sac-keyset.mjs.
- `recovery/backup-epochs`: authenticated `anchoredCounter` (head-suppression refusal). `recovery/attestation` (new):
  key-release policy for attested key services; no verifier bundled (fails closed).
- Sealed envelopes and group mailbox items are padded to size buckets.
- tools/release-manifest.mjs: content-clean detection, website/native hashes, offline hybrid sign/verify.

## 0.8.0

- `session/anon-credential` (new, "sentient-sac-v1"): holder-bound anonymous credentials. BBS signatures
  (draft-irtf-cfrg-bbs-signatures-06, BLS12-381-SHA-256) with Blind BBS issuance (draft-kalos-bbs-blind-signatures-03)
  and per-verifier pseudonyms (draft-kalos-bbs-per-verifier-linkability-00), using @digitalbazaar/bbs-signatures 3.1.0
  (BSD-3-Clause, vendored unmodified except the RNG shim). The issuer signs attributes it determined (purpose,
  policy class, context, expiry); the only hidden value is the holder secret, so the VOPRF subject-substitution
  attack is gone, and a copied credential is useless without the holder secret. Presentations bind one request
  (audience, scope, digest, nonce, time) and are spent once; pseudonyms are stable per holder within a scope and
  unlinkable across scopes. NOT provided: prevention of a cooperating eligible holder presenting for someone else
  (bounded by quotas), post-quantum unforgeability.
- `session/anon-token`: export removed (bearer tokens retired for policy purposes; source kept for review history).
- `session/private-group`: `rekeyDue` (committed in the state hash) after leave, decline or revoke; while due, no
  record, attribute, invitation or admission may be written until an administrator rekeys.
- `recovery/backup-epochs`: backup heads ("sentient-backup-head-v1"): MAC-authenticated, hash-chained commitments
  (opaque index, counter, epoch, manifest hash) logged in key transparency; `checkAgainstHead` refuses rollback
  and substitution and accepts an authentic backup newer than the log (interrupted publication).
- Tools: `release-manifest.mjs` (CycloneDX SBOM, release manifest, release-consistency check),
  `kt-witness-node.mjs` (independent witness and monitor, shipped in the package), manual-only signed release
  workflow (provenance, attestation, reviewed-tarball integrity gate).

## 0.7.0

Wire-format changes (no compatibility with 0.6.0 for these protocols; history stays readable where noted).

- `session/franking` v2 ("sentient-franking-v2"): Hecate-style franking. A moderator-signed token binds an
  ephemeral hybrid key to the sender (encrypted to the moderator); messages are signed with the ephemeral key,
  never the identity key. Recipients verify against the pinned moderator key; the moderator opens the holder
  only when a message is reported. Boundaries: deniable towards ordinary third parties; NOT deniable towards the
  moderator or anyone colluding with it; a moderator key compromise allows forged reports; a sender that hands
  over its ephemeral secret lets others write as it. v1 (identity-signed, transferable) is removed.
- `session/anon-token` (new): RFC 9497 VOPRF (ristretto255-SHA512) Privacy-Pass-style tokens with public
  metadata binding and per-(purpose, epoch) derived issuer keys pinned by clients. Bearer tokens: an eligible
  holder can deliberately pass them on (stated in the module); not post-quantum unforgeable.
- `session/private-group` v2: pseudonymous per-join member keys (Ed25519 + ML-DSA-65), administrator-signed state
  chain validated identically by server and clients, administrator-vouched invitations, guardian sponsorship
  with expiry for under-13 members, signed session-less requests, and STATE-KEY ROTATION: a removal must carry a
  `rekey` that re-encrypts every record and attribute under a fresh random key distributed only to remaining
  members. Not zkgroup: the server can link one member key's actions within one group.
- `session/group-sender-keys` v1 ("sentient-group-sk-v1"): per-chain ephemeral signing keys instead of identity
  signatures (deniable towards third parties; members still cannot forge each other). v0 is decrypt-only.
- `session/ratchet`: `encryptAsync` / `decryptAsync` / `initInitiatorAsync` run X25519, ML-KEM key generation,
  encapsulation and seed-based decapsulation on the registered provider; proposals store only the 64-byte seed;
  transient secrets are wiped. `session/pqxdh` async setup uses provider X25519.
- `session/crypto-provider`: X25519 and ML-KEM generation in the provider contract with conformance checks
  (including low-order rejection), opaque HMAC-salted cache handles (no seed-derived identifiers), and
  `pqProviderStatus()`.
- `call/rekey` v2 ("sentient-call-rekey-v2"): fresh X25519 + ML-KEM-768 contributions per epoch, transcript
  binding, key confirmation both ways, switch-over step, bounded key retention. Post-compromise security against a
  passive adversary only. v1's hash chain is removed.
- `call/frame-web`: frames are WITHHELD (never passed through) before a key is installed.

## 0.4.1

- Documentation: README, THREAT_MODEL, PROTOCOLS, RESEARCHERS, SECURITY and ROADMAP describe how Sentient 4.2.0 uses each module (one-to-one messaging, multi-device, groups, Business Terminal, calls with call keys bound to device identities, key transparency, two-key recovery and encrypted backups) and what lives in the app, Terminal and backend instead. The session protocol specification moved to `docs/session-protocols.md` and now ships in the package, with the call key binding format.
- No code or wire format changes; all tests and legacy parity vectors are unchanged.

## 0.4.0

- `session/transparency` (new): key transparency log ("sentient-kt-v0-experimental"). A Merkle tree over directory entries with RFC 9162 hashing (leaf 0x00, node 0x01); `MerkleTree` builds roots, inclusion proofs and consistency proofs for the log operator; `verifyInclusion` and `verifyConsistency` implement the RFC 9162 verification algorithms. Tree heads are signed with Ed25519 + ML-DSA-65 (`signTreeHead`, `verifyTreeHead`); `evaluateTreeHead` rejects a bad signature, rollback, equivocation, an inconsistent history, and stale or future heads. Split views are not detected without gossip or an auditor.
- No deployed wire format changes; all legacy parity vectors are unchanged.

## 0.3.0

- `session/business-roster` (new): signed, versioned organization roster for the Business Terminal ("sentient-business-roster-v0-experimental"). It lists the authorized Terminal devices and organization access keys. A change must be signed by a device listed in the previous version; rollback, equivocation, gaps, expiry and freezing are detected; an unsigned change is an identity reset. `rosterFilterState` applies the roster to a business v1 key state, so a Terminal device or organization key the server adds by itself receives no conversation key and a Terminal signing key it makes up never verifies.
- `recovery/keys` (new): Sentient recovery v2 (two 20-digit recovery keys, HKDF-derived server token and backup wrap key, account-bound backup sealing), moved unchanged from the Sentient app so there is one implementation. Byte-identical to the app and the website's WebCrypto derivation (tested).
- No deployed wire format changes; all legacy parity vectors are unchanged.

## 0.2.0

- Publishes the session protocols as `session/pqxdh`, `session/ratchet`, `session/negotiation`, `session/device-list`, `session/group-sender-keys` and `session/identity-verification`. Sentient releases at the time kept them switched off; Sentient 4.2.0 is the first to use them. No deployed wire format changes: all legacy parity vectors are unchanged.

- `hybrid-v1`: `decryptEnvelope(payload, envelope, keys, expected)` and `bindingMismatch` refuse a payload whose authenticated thread, sender, receiver or envelope account differs from the stored message (audit 2026-11-25, P-1). `notification-preview` `openDirectMessage(payload, keys, expected)` does the same for push routing. Optional parameter: existing callers and parity vectors are unchanged.
- fixes from Sentient's internal review of 2026-11-25:
  - E-1 negotiation: default bundles sign both suite ids; either id selects the session suite.
  - E-2 downgrade: `selectProtocol({ pin })` returns `"blocked"`, never legacy, for an upgraded account; pins are per account; `clearUpgrade` after a user-visible reset.
  - E-3 prekeys: `rotateSignedPrekeys` with a grace period for retired signed prekeys, `addOneTimePrekeys`, `publicSignedPrekeys`, `buildBundle`, `signCapabilities`.
  - E-4 device lists: signed `expiresAt`, `stale` verdict, `refreshDeviceList` / `needsRefresh`, fork detection with `deviceListDigest` / `compareGossip`.
  - E-5 group sender keys: `acceptDistribution(d, from, group)` requires the authenticated session peer.
  - E-6 ratchet: 4 post-quantum receiving epochs kept (`PQ_RECV_EPOCHS_RETAINED`).
  - E-8 PQXDH: last-resort replay records bound to, and pruned with, their signed prekey.
  - Regression tests: `test/experimental-defects.test.mjs`.

## Earlier unreleased (experimental, not in the package)

- src/experimental: sentient-pqxdh-v0, sentient-tr-v0 (Double Ratchet + sparse ML-KEM epoch ratchet), signed device lists, group sender keys, protocol negotiation, QR-bound identity verification; 22 tests; docs/experimental/PROTOCOLS-EXPERIMENTAL.md.

## 0.1.0 (unreleased)

First extraction of Sentient's deployed protocol code. Wire formats unchanged and verified byte for byte against vectors captured from the deployed source.

- `hybrid-v1`: strict-TypeScript port; `classifyPayload` distinguishes absent, malformed and unknown-version payloads.
- `business`, `group`: moved unchanged; the duplicated hybrid seal now lives once in `kem`.
- Revocation checks for business and group wraps and key links prefer the server-recorded time over the signer-claimed time when the server provides it (stricter only).
- `call`: handshake with storage and network removed (seeds and key lookups injected); one canonical encoding module.
- `notification-preview`: uses `hybrid-v1` instead of a second copy of its decryption.
- `hybrid-v1`: consumer attachment format (`attachmentAad`, `sealAttachment`, `openAttachment`) with an optional AEAD hook for native fast paths.
- `call`: optional `expectPeer` binding check (from the Business Terminal), injectable `random` and `now`, assignable `onSecurityState`; the phone and terminal handshakes were shown byte-identical and are now one class.
- `random`: CSPRNG, unbiased PINs, tokens and ids.
- `testing`: deterministic stream for vectors (test only).
