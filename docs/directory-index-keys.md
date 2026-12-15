# Directory index (VOPRF lookup) key lifecycle — `sentient-kt-index-keys-v1`

Status: implemented in package 0.13.0+ and present in public release 0.14.2. A production key ceremony, deployment
and verification are **not** established by this repository; the operator's signed documents and secret keys are
operational assets and are never shipped here. The directory is currently operated by Sentient, which also holds the
VOPRF key and account-to-index mapping (see `docs/directory-privacy.md`).

The private directory indexes every key-transparency entry by a VOPRF of the account id
(`sentient-kt-index-voprf-ristretto255-sha512-v1`, RFC 9497 ristretto255-SHA512, `session/witness`). The key was a
single static secret (`KT_DIRECTORY_OPRF_KEY`) with no rotation path: a compromise had no supported answer, nothing
told a client which key or index generation an evaluation belonged to, and nothing bounded how long the directory
operator could compute any account's index.

`session/directory-index-keys` adds the lifecycle. The OPRF construction is unchanged; what is new is the
**authenticated key set** and the rules that tie a key to a directory index generation.

## Trust anchor: the existing offline directory root

Configurations are signed by the same hybrid (Ed25519 + ML-DSA-65) offline root that signs the gateway configuration
(`tools/directory-operator.mjs root`) and are verified against the client's compile-time pin
(`DIRECTORY_CONFIG_ROOT` in the app). No new root, ceremony or server-held signing key is introduced.

```
DirectoryIndexKeyConfig = {
  v: "sentient-kt-index-keys-v1", directoryId, version, prevHash,      // hash chain: no fork, no rollback
  rotation: "planned" | "emergency", compromisedKeyId,
  activeKeyId, legacyKeyId,
  keys: [{ keyId, indexVersion, publicKey, state: active|overlap|revoked,
           notBefore, notAfter, revokedAt, revokedReason }],
  issuedAt, expiresAt                                                  // freshness
}
signatures: [{ rootId, signature }]                                    // >= threshold pinned roots (Ed25519 AND ML-DSA)
```

`version`/`prevHash` give rollback and fork resistance exactly as the gateway configuration does: a successor must be
`version + 1` with `prevHash = hash(pinned)`; an older version is refused. `expiresAt` bounds staleness, so a
withdrawn configuration stops working without any revocation list.

## Key and index version are one identity

`VOPRF_k(account)` changes with `k`, so every rotation changes every account's index. The rules make an inconsistent
key/index pair impossible:

* `indexVersion` is immutable per `keyId` (a key id is never re-used for a different key or generation);
* the active key must carry a strictly higher `indexVersion` than every key still in `overlap`;
* a lookup names the key **and** its index version; a mismatched pair is refused (`index_version_mismatch`) rather
  than answered with an index outside the migrated set;
* the signed configuration and the directory database must agree before a new generation is served
  (`verifyIndexRotationState`).

## Planned rotation (no outage)

1. `key <newKeyId> <N+1> <dir>` — new index key material (offline).
2. `rotate <previous.signed.json> <next-key.SECRET.json> planned <dir>` — new key `active` at index version `N+1`;
   the previous key becomes `overlap` with a **finite** `notAfter` (retirement deadline, default 14 days, maximum 90;
   `MAX_INDEX_KEY_OVERLAP_MS`). `legacyKeyId` names it, so clients that do not name a key keep working.
3. `sign` with the offline root, deploy the signed document as `KT_DIRECTORY_INDEX_CONFIG` and add the new secret to
   `KT_DIRECTORY_INDEX_KEYS` (old secret kept until retirement).
4. The directory re-indexes every account under the new key (`kt_service_set_index_v2`), republishes current entries
   with the new index (`kt_service_publish_reindexed`, append-only, marked `reindexedFrom`), and only then activates
   the generation (`kt_service_activate_index_version`). Until that finishes, lookups under the new generation refuse
   `index_rotation_incomplete` and the previous generation keeps answering — an interrupted rotation is a pause, not
   a mixed state.
5. Clients move on their next configuration fetch: the active key and index version are used, cached per
   (account, key id, index version). Old entries remain readable through the overlap key until the deadline.
6. `retire` — the previous key becomes `revoked` with reason `retirement`; `legacyKeyId` becomes `null`; the old index
   mapping rows are deleted and the entry texts that carry old indexes are redacted
   (`kt_service_retire_index_version`). The Merkle positions and leaf hashes are untouched, so every proof stays valid.

A later configuration may not extend an overlap deadline (`overlap_extension`), so availability never decays into an
indefinite fallback.

## Emergency rotation (immediate withdrawal)

A compromised key must stop working, even at the cost of availability.

1. `rotate <previous.signed.json> <next-key.SECRET.json> emergency <dir> <compromisedKeyId>` — the compromised key is
   `revoked` with reason `compromise` **in the same configuration** that introduces the replacement;
   `compromisedKeyId` must name it and must have been `active` or `overlap`; it may not be `overlap` in the new
   document and it may not be the `legacyKeyId`; `legacyKeyId` is `null`, so unnamed requests are refused
   immediately.
2. Every evaluation with that key fails closed (`key_revoked`) and the directory retires its index generation.
3. Clients that had cached that generation refuse their next lookup (`index_proof` / `key_revoked`) instead of
   silently using a different key; they recover by fetching the new signed configuration.

| | planned | emergency |
|---|---|---|
| previous key | `overlap`, finite deadline | `revoked` (compromise) |
| `legacyKeyId` | previous key | `null` |
| availability of old clients | preserved until the deadline | refused immediately |
| index generation | migrated, then old one retired | old one retired immediately |
| reversible | no (deadline cannot be extended) | no (revocation is permanent) |

## Fail-closed list

Refused with a code, never defaulted: unsigned/forged configuration (`config_signature`), wrong root set, expired or
future configuration (`config_expired`, `config_not_yet_valid`), rollback (`config_rollback`), fork/chain break
(`config_chain`), key-id substitution (`key_substituted`), index-version change under a key id (`key_version_changed`),
re-activated revoked key (`key_unrevoked`), dropped revocation history (`key_history_dropped`), overlap extension
(`overlap_extension`), missing planned retirement (`key_planned_retirement`), emergency without the required revocation
(`key_emergency_revocation`, `key_emergency_scope`, `key_emergency_fallback`), unbounded lifetime or overlap
(`key_lifetime`, `key_overlap_too_long`), retired generation (`index_version_retired`), database older than the signed
configuration (`index_state_rollback`), incomplete migration (`index_rotation_incomplete`), unknown/revoked/expired key
(`key_unknown`, `key_revoked`, `key_expired`, `key_not_yet_valid`), and a key/index-version mismatch
(`index_version_mismatch`).

## Client configuration transition

```js
import { adoptDirectoryIndexKeyConfig, finalizeIndexForKey } from "@sentient012/security/session/directory-index-keys";

// pinned = the configuration persisted last time (null on first contact); roots = the pinned offline root.
const { config, key, changed } = adoptDirectoryIndexKeyConfig({ signed: fetched, roots, pinned, now });
// Send key.keyId AND key.indexVersion with the blinded request. Then:
const { index } = finalizeIndexForKey({ key, accountId, blind, blinded, evaluated, proof, config, now });
```

A client keeps only a strictly newer version (`changed` decides whether to persist), so a configuration replay is
refused. A version may not be skipped: `prevHash` must equal the pinned document's digest, because a client that
jumped over a version could miss a revocation it never saw. A deployment therefore serves the signed documents before
the current one (`chain`, oldest first) alongside the current configuration, and a client pinned at an older version
walks them: verify the first against its pinned copy, each later one against the one before it, then persist the last.
Until a signed configuration has ever been seen, the legacy single-key pin
(`KT_DIRECTORY_OPRF_PUBLIC_KEY`, key id 1, index version 1) is the only accepted key; it is the same pin the
deployment already ships, so no re-ceremony is required to start using this lifecycle.

## Limits (unchanged and stated)

The directory operator holds every index key that has not been retired and the account→index mapping, so it can
compute the index of any account it knows and recognise an index it is asked for. Rotation bounds that capability in
time, makes each key attributable through the signed configuration and refuses withdrawn keys; it does not remove the
capability. Operator-private lookups still need a second, independently operated OPRF key holder or PIR
(`docs/directory-privacy.md`).
