# Session-state versioning for `sentient-tr-v1`

Status: implemented in `@sentient012/security` 0.13.1 (`src/experimental/ratchet-state.ts`, exported as
`@sentient012/security/session/ratchet-state`). Not independently reviewed. This document describes a **storage**
format; it does not describe, and must never be confused with, the wire protocol (`docs/triple-ratchet-v1.md`).

## 1. The problem this solves

Before this module a persisted session was "whatever `JSON.stringify(state)` produced", and reading it was
`JSON.parse` of a store row. Three failures followed from that:

1. **Nothing identified the format.** A row written by a build with a different state shape was handed to the ratchet
   and failed with a message-level error code (`header_shape`, `undefined` property access) that says nothing about
   the real cause.
2. **Nothing validated the shape.** A truncated or partially written row became a half-built object. The ratchet is
   pure and refuses what it can, but "can" is not "must": a row with a plausible-looking but wrong field type was
   reachable.
3. **Nothing made an unsupported version a refusal.** A newer build's row could only fail by accident, not by policy.

## 2. Two versions that are not the same thing

| | Wire protocol version | Storage schema version |
|---|---|---|
| Identifies | the bytes two peers exchange | the shape of one device's stored row |
| Where | `RatchetHeader.v`, `RatchetMessage` | `schema` in the persisted envelope |
| Changes when | a KDF input, header field, framing or payload layout changes | a field is added, removed or re-typed in the stored state |
| Effect of a change | peers must both upgrade; old peers cannot read new messages | only the writer and reader of that row are involved |
| Current value | `"sentient-tr-v1"` (unchanged by this work) | `2` |

A storage-schema bump cannot change a message. The test `state: the storage schema is distinct from the wire protocol
version` proves it directly: the same state read back from a schema-1 row and from a schema-2 row encrypts identical
bytes under identical randomness.

## 3. Schema history

### schema 1 — legacy, read-only in this build

The bare state object, exactly as every release before 0.13.1 persisted it:

```json
{ "v": 1, "protocol": "sentient-tr-v1", "role": "initiator", "ad": "…", "dhs": { "pub": "…", "priv": "…" },
  "dhr": "…", "rk": "…", "cks": "…", "ckr": null, "ns": 4, "nr": 4, "pn": 0,
  "skipped": [["ec|<dh>|7", "…"]], "pq": { "…": "…" }, "gen": 8 }
```

It has no version marker, so **its shape is its version**. It is recognized by the presence of `protocol` at the top
level and the absence of `schema`. It is validated exactly like schema 2 and re-written as schema 2 on the next
commit (dual read, single write).

### schema 2 — current, written by this build

```json
{ "schema": 2, "protocol": "sentient-tr-v1", "state": { …the schema-1 object, unchanged… } }
```

The envelope adds exactly one thing: an explicit version. `state` is byte-for-byte the object schema 1 stored, so the
ratchet is handed the same state either way.

## 4. Validation

`parseRatchetState` is a gate, not a repair. It throws `RatchetStateError` with one of:

| Code | Meaning |
|---|---|
| `state_malformed` | not JSON, not an object, a field of the wrong type, a key of the wrong length, a counter out of range, an over-long skipped table, a chunk size outside 16–2048 |
| `state_version_unsupported` | `schema` newer than this build writes, an `schema` below the readable floor, or an **unknown field** in the state or in `pq` (an unknown field means a format this build does not know) |
| `state_protocol_unsupported` | `protocol` is neither `sentient-tr-v1` nor the retired `sentient-tr-v0-experimental` |
| `state_inconsistent` | the fields are individually valid but cannot all be true of one state: `sendEpoch` ahead of `epoch`, no receiving chain for the current epoch, a chain ahead of the epoch, `pendingSend` for another epoch, a null sending chain with a non-zero sending counter |

Every key-bearing field must decode to its exact length (32 bytes for keys and MACs, 64 for the ML-KEM seed). This is
what stops a wrong-length or mistyped secret from reaching the ratchet.

Repair was deliberately rejected. Rewriting an unauthenticated row into a valid-looking one would turn a storage
fault into a silent key-state change, which is worse than a refusal: a refusal keeps the conversation recoverable
(the peer's messages can be re-sent) while a repair silently changes what the ratchet believes.

## 5. Migration: dual read, single write

`readRatchetState(row)` returns `{ state, verdict, write }`:

* `verdict.schema` — the schema the row was written with (1 for a bare legacy row);
* `verdict.migrated` — true when the row is older than the current schema, in which case `write` holds the schema-2
  text and the caller persists it **once**;
* `write === null` — the row is already current, so nothing is written.

Migration is a container change only. It never alters a key, a counter, a chunk size or an epoch, so an interrupted
migration is harmless: the schema-1 row is still valid and is migrated again on the next read. There is no journal
and no rollback floor, and none is needed, because both forms parse to the same state — the test
`state: a legacy bare state (schema 1) is read, validated and migrated without changing it` asserts exactly that.

### Retired `sentient-tr-v0-experimental` rows

A v0 row is **frozen**: it is validated with `validateV0`, marked `retired: true`, and `serializeRatchetState`
returns it unchanged. Upgrading the container of a decrypt-only state buys nothing, and rewriting it would make a
build that still holds a v0 conversation unable to read its own history. `isRetired()` and `encrypt()`'s `retired`
refusal remain the authority on what may be done with it: decrypt, never encrypt.

## 6. What the caller still owns

This module is not a substitute for any of the following, and its presence must not be read as one:

* **Persist before acting.** The returned state must be committed before the plaintext is shown or the ciphertext
  sent. `src/experimental/ratchet.ts` is pure; the ordering is the caller's (`SessionMutex` in the app engine).
* **Serialize per session.** Two concurrent operations on one session must not both read the pre-state.
* **Storage rollback.** `gen` makes a restored snapshot *detectable*; it does not prevent restoration. Whole-device
  backup restoration is a non-rollbackable-counter problem. See `docs/triple-ratchet-v1.md` §4 ("Rollback") and §11.

## 7. Severity assessment

This module fixes a robustness and diagnosability defect, not a cryptographic one. **No known attack followed from
the absence of session-state versioning**, because the ratchet already refused malformed input where it could. The
improvement is that an unsupported or corrupt row is now refused *by policy, with a code*, before any cryptographic
operation runs — which is the property an independent reviewer will ask for when the persisted format changes.

## 8. Verification

`test/ratchet-state-versioning.test.mjs` (9 cases):

| Case | What it establishes |
|---|---|
| current schema round-trips | a schema-2 row is identified and reads back identically |
| every reachable state validates | the invariants hold for every state a 40-message conversation produces, both roles (this is what makes the gate safe to insert) |
| legacy schema 1 migrates | read → validate → write once, state unchanged, second read asks for no write |
| a newer schema is refused | `schema: 3` and unknown fields are refused as `state_version_unsupported` |
| a retired v0 row | accepted, marked retired, container never rewritten, `encrypt()` refuses it |
| structural corruption | 14 distinct corruptions each refused with a `RatchetStateError` |
| a refused row never reaches the ratchet | parse throws before any encrypt/decrypt; the live state is byte-identical afterwards |
| serialization is deterministic | the same state always produces the same text |
| storage ≠ wire | the same state from a schema-1 and a schema-2 row encrypts identical bytes |
