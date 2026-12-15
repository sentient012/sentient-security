# Opaque private-key handles (session/key-vault) — design, limits, device test plan

Status: library API present since 0.9.0 and in public release 0.14.2 (`src/experimental/key-vault.ts`, vault paths in
`pqxdh.ts`, `sealed-sender.ts`, `device-list.ts`, `call/handshake.ts`); app native module
`modules/sentient-key-vault` (Kotlin + Swift) and `lib/key-vault.ts` live in the app repository.
Native code is written and integrated there but is **NOT compiled or device-tested in this repository**, and device
test results are not published here.

> Platform note from the app audit: on iOS < 26 the native module reports only X25519/Ed25519, so flows requiring all
> four native kinds (app-level vault registration and protected calls) fail closed rather than falling back; device
> confirmation is pending. See `docs/secret-host.md` for how this relates to the isolated host.

> 0.10.0: the remaining classes listed under "Still in JavaScript" (except call media/rekey keys and legacy
> hybrid-v1 keys) are now handled by the isolated secret host; see docs/secret-host.md. The iOS < 26 row below is
> superseded there (split classical/PQ capability).

## What moves out of JavaScript

| Key | Before (0.8.0) | 0.9.0 with a registered vault |
|---|---|---|
| Identity X25519 (`ikPriv`) — PQXDH DH1/DH2, Sealed Sender opening | base64 in the encrypted session KV | vault handle; `x25519()` in native code |
| Identity Ed25519 + ML-DSA-65 seeds — identity binding, prekeys, capabilities, device lists, call key binding | base64 in KV | vault handles; `sign()` in native code |
| Signed ML-KEM-768 prekey, one-time ML-KEM-768 prekeys | seeds + expanded keys in KV | vault handles; `mlKemDecapsulate()` in native code |
| One-time X25519 prekeys | base64 in KV | vault handles |
| Call-signing Ed25519 + ML-DSA-65 (calls, Business Terminal device trust) | SecureStore values loaded into JS | vault handles (`signTranscriptHybridAsync`) |

Still in JavaScript (stated exactly): the signed X25519 prekey (it is also the first Double Ratchet key pair, rotated
weekly, deleted after its grace period); ratchet chain/message keys and ephemeral handshake/rekey secrets (short-lived,
wiped best-effort — JavaScript cannot guarantee erasure of copies); franking ephemeral keys; SAC holder secrets (BBS over
BLS12-381 runs in JavaScript; no native BBS implementation exists in this stack); legacy hybrid-v1 device KEM keys used
for decrypt-only history; derived session keys after each DH/KEM step.

## Storage vs execution (no overclaiming)

| Platform | Storage | Execution | Hardware claim allowed |
|---|---|---|---|
| Android | AES-256-GCM wrapped by a non-exportable Android Keystore key (StrongBox when present, else TEE/software keystore), app-private prefs | BouncyCastle (X25519, Ed25519, ML-KEM-768, ML-DSA-65) in the app process | "keys at rest wrapped by a hardware-backed key where the device provides one". NOT hardware execution. |
| iOS 26+ | Keychain ThisDeviceOnly records sealed under a Secure Enclave P-256 key agreement | CryptoKit (Curve25519, MLKEM768, MLDSA65) in the app process | same wording. The Secure Enclave executes none of these algorithms. |
| iOS < 26 | — | — | vault NOT registered (no native ML-KEM/ML-DSA); identities stay JavaScript-held; `keyVaultStatus()` reports `platform_lacks_mldsa65_mlkem768`. |
| Browser / Business Terminal | n/a (Terminal keys are separate) | `memoryKeyVault()` only for tests | none. A browser realm cannot isolate keys from same-origin script. |

## Lifecycle and safety rules

* Registration only after `checkKeyVault()` (interop with Noble, low-order X25519 refusal, destroyed handles refused, no
  export API). Missing module / failed check → not registered, reported.
* Migration (`migrateIdentityToVault`): import → compare public keys with the JS identity → only then rewrite the stored
  identity; on mismatch the imported keys are destroyed. Interruption before the rewrite leaves the old identity valid
  and the import repeats (labels replace earlier imports). Call-signing keys: import, then delete SecureStore copies.
* A vault-held identity with no vault later → `vault_unavailable` (fail closed, never a JavaScript fallback).
* Consumed or expired prekeys are destroyed by `releaseVaultKeys(old, new)` only AFTER the new store is persisted.
* Account wipe: `destroyAll()` deletes every record and the wrapping key.
* Per-handle serialization in native code (lock per handle / module lock).

## Tests

Automated (no device): `test/key-vault.test.mjs` — conformance, invalid/destroyed handles, PQXDH initiator and responder
with vault identity against a raw identity, ratchet after vault PQXDH, Sealed Sender opening by handle, sync paths
refuse handles, migration with identical public keys, interrupted/idempotent migration, lying vault detected, concurrent
signing, destroy racing use, missing vault fails closed.

Requires founder-controlled mobile builds and devices (not done):
1. Android API 26, 31, 34+ (one StrongBox device): `info()`, `checkKeyVault()` passes at startup; new account →
   identity record contains only `vault:` refs; existing account → migration log, same safety number before/after.
2. iOS 26 device: same; iOS 17/18 device: vault not registered, status reason reported, messaging unchanged.
3. Kill the app during migration (before/after the identity rewrite) → restart → same identity, messaging works.
4. Receive initial messages consuming one-time prekeys → vault record count decreases after persistence.
5. Account wipe → vault empty (`find` of every label null), Keystore alias / Keychain items gone.
6. Calls (consumer and Business Terminal) with vault call-signing keys: handshake signatures verify on the peer.
7. Extraction check: app data backup / `run-as` copy of prefs or Keychain dump does not yield usable keys off-device.

## Native record format (v2) — added 2026-12-03 (SMAX-005)

A stored key record used to be `{kind, sealed, pub}` on iOS and `kind:blob:pub` on Android, with the
secret sealed under the associated data `handle|kind`. The secret was authenticated; the public key
stored beside it was not. An attacker able to rewrite the record without unwrapping anything could make
the vault publish a public key its private key does not derive, or re-label a record as another kind.

Both platforms now write and accept one versioned format:

    {"v":2,"kind":"<kind>","alg":"<canonical alg>","pub":"<base64>","label":"<base64 or empty>","sealed":"<base64>"}

- **Canonical and unambiguous.** One fixed-order JSON object with no whitespace. Every field a caller can
  influence is base64 (`label` included, so no escaping exists and no escaping bug can exist), so both
  platforms produce identical metadata for the same key.
- **Everything that changes the meaning is authenticated.** The AEAD associated data is
  `snt-key-vault-record-v2|2|<handle>|<kind>|<alg>|<pub>|<label>`. Version, handle, kind, canonical
  algorithm name, the stored public key and the label binding are all covered, so a public-key swap, a
  kind or algorithm substitution, a cross-handle transplant, a label redirection or a version downgrade
  all fail the AEAD.
- **The stored public key is a claim, not a trust anchor.** On every load the public key is re-derived
  from the authenticated secret and compared with the stored one in constant time. A disagreement is
  `vault_record_mismatch`.
- **The public key is never returned unproven.** `publicKey` — in the React Native API and the host RPC —
  goes through an authenticated read, so no path answers with a stored key the secret has not proved.
- **Validation happens before use.** Exact key set only (a missing or extra field changes interpretation
  and is refused), duplicate fields refused (the platform JSON parsers silently keep the last), version
  must be exactly 2 with no fallback to the older format, the public key must have the exact encoding
  length for its kind (32 / 1184 / 1952 bytes), and the sealed blob must be non-empty.

### Migration

Legacy records (iOS JSON and the Android `kind:blob:pub` form) are migrated on first load: the secret is
opened under the old AAD, the public key is recomputed from it and compared with the legacy stored value,
and only then is the v2 record written in **one atomic store operation**. A disagreement fails closed —
the record is kept, the identity is kept, and the failure is reported; a key is never silently regenerated
and history is never deleted.

The migration marker is written **last**, so a crash between the two writes leaves a valid v2 record that
loads normally (migration is idempotent and retryable) and never a v1 record plus a marker. A v1 record for
a handle that carries a marker is `vault_record_rollback`: that is a rollback to the weaker format, not
history. The marker is deleted with the record.

### Nonextractable hardware keys

This vault always holds a wrapped secret it can open, so re-derivation is the binding. A future key kind
whose private material is genuinely nonextractable must not be bound by exporting it to rebuild metadata;
it must seal its public key and hardware attestation identity under this same associated data and fail
closed on any mismatch.

### Conformance

`tests/helpers/vault-record.cjs` (application repository) is the normative reference for this format, and
`tests/vault-record-format.test.cjs` executes the full mutation matrix — modified public key, modified
ciphertext, modified version, kind and algorithm substitution, handle transplant, label redirection,
malformed encoding, unknown fields, rollback, interrupted migration, concurrency and transfer — with real
AES-256-GCM, Ed25519, X25519, ML-KEM-768 and ML-DSA-65 operations. **Native execution remains unverified
until the device matrix is run**; this documentation and those tests describe and check source
behaviour, not device behaviour.
