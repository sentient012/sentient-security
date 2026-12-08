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
| Current value | `"sentient-tr-v1"` (unchanged by this work) | `3` |

A storage-schema bump cannot change a message. The test `state: the storage schema is distinct from the wire protocol
version` proves it directly: the same state read back from a schema-1 row and from a schema-3 row encrypts identical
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
level and the absence of `schema`. It is validated the same way and re-written as the current schema on the next
commit (dual read, single write).

### schema 2 — the envelope, written through 0.13.0

```json
{ "schema": 2, "protocol": "sentient-tr-v1", "state": { …the schema-1 object, unchanged… } }
```

The envelope adds exactly one thing: an explicit version. `state` is byte-for-byte the object schema 1 stored, so the
ratchet is handed the same state either way.

### schema 3 — current (D-04 retention metadata)

```json
{ "schema": 3, "protocol": "sentient-tr-v1", "state": {
  "…": "…",
  "skipped": [["ec|<dh>|7", "…", 1765065600000]],
  "clock": 1765065600000
} }
```

Two additions, both required by the approved retention policy (founder decision D-04 / CAA-10):

* every skipped message key carries an **absolute creation time** (milliseconds), so it can expire 30 days after it
  was stored and so a restore cannot reset that time;
* the state carries a **monotonic `clock`** high-water mark. Age is measured against `max(clock, now)`, so moving the
  wall clock backwards cannot extend a key's life.

The receive-chain bound also moved from four chains to three (`PQ_RECV_EPOCHS_RETAINED` 3 → 2). A schema-2 row may
hold four chains; the migration in §5.1 prunes it before validation.

## 4. Validation

`parseRatchetState` is a gate, not a repair. It throws `RatchetStateError` with one of:

| Code | Meaning |
|---|---|
| `state_malformed` | not JSON, not an object, a field of the wrong type, a key of the wrong length, a counter out of range, an over-long skipped table, a skipped entry that is not `[scope, key, created]`, a chunk size outside 16–2048 |
| `state_version_unsupported` | `schema` newer than this build writes, a `schema` below the readable floor, or an **unknown field** in the state or in `pq` (an unknown field means a format this build does not know) |
| `state_protocol_unsupported` | `protocol` is neither `sentient-tr-v1` nor the retired `sentient-tr-v0-experimental` |
| `state_inconsistent` | the fields are individually valid but cannot all be true of one state: `sendEpoch` ahead of `epoch`, no receiving chain for the current epoch, a chain ahead of the epoch, `pendingSend` for another epoch, a null sending chain with a non-zero sending counter, a skipped key created after the recorded `clock` |

Every key-bearing field must decode to its exact length (32 bytes for keys and MACs, 64 for the ML-KEM seed). This is
what stops a wrong-length or mistyped secret from reaching the ratchet.

Repair was deliberately rejected. Rewriting an unauthenticated row into a valid-looking one would turn a storage
fault into a silent key-state change, which is worse than a refusal: a refusal keeps the conversation recoverable
(the peer's messages can be re-sent) while a repair silently changes what the ratchet believes.

## 5. Migration: dual read, single write

`readRatchetState(row)` returns `{ state, verdict, write }`:

* `verdict.schema` — the schema the row was written with (1 for a bare legacy row);
* `verdict.migrated` — true when the row is older than the current schema **or** retention normalization changed it,
  in which case `write` holds the schema-3 text and the caller persists it **once**;
* `write === null` — the row is already current and needed no retention prune, so nothing is written.

Migration is a container and retention change only. It never alters a session key, a counter, a chunk size or an
epoch, so an interrupted migration is harmless: the original row is still valid and is migrated again on the next
read. There is no journal and no rollback floor, and none is needed — the test
`state: a legacy bare state (schema 1) is read, validated and migrated without changing it` asserts that no key
changes, and `test/ratchet-retention.test.mjs` asserts that a failed operation commits nothing.

### 5.1 The D-04 retention migration (schema 2 → schema 3)

`parseRatchetState` applies a retention normalization to a **private copy** *before* structural validation. This is
what makes the reduction from four receive chains to three safe: without it, every established session persisted by
0.13.0 would fail `state_malformed` on load and the user would lose a working session on upgrade.

The normalization removes only retention surplus:

1. **Receive chains** older than `pq.epoch − PQ_RECV_EPOCHS_RETAINED` (now two) are deleted. A four-chain row keeps
   the current epoch and the two most recent earlier epochs. Messages from the removed epoch become permanently
   undecryptable (`pq_epoch_expired`), which is the approved narrowing; nothing already decrypted is affected.
2. **Post-quantum skipped keys** older than that window are deleted with their epoch.
3. **Skipped keys past 30 days** are deleted.
4. **Skipped keys with no creation time** (all schema-1 and schema-2 rows) are deleted. No maximum-retention claim can
   be made about a key whose age is unknown, and the approved policy is a maximum, so the conservative reading is
   "already expired". The security consequence is that no key outlives the approved period by an unknown amount; the
   delivery consequence is that a message skipped before the upgrade and not yet received must be re-sent. Previously
   decrypted history, identity keys and the session itself are unaffected.
5. A missing `clock` is established from the supplied time, and age is measured against `max(clock, now)`. The
   timestamp attached to a surviving key is never rewritten, so a restore cannot renew it.

A row that is structurally invalid after the prune is still refused, not repaired (the test
`migration: retention migration does not repair a structurally invalid state`).

### 5.2 Retention for sessions that are never read (`sweepRatchetStates`)

Normalization happens on read, so before 0.14.0 a session nobody opened kept its expired skipped keys at rest for as
long as the device lived (CFA-02). `sweepRatchetStates(rows, now)` closes that gap on the library side: it takes every
persisted row, applies the same normalization, and returns `{ scanned, rewrites, unchanged, refusals }`.

* `rewrites[i].previous` is the exact text that was read. A consumer writes conditionally on it (compare-and-swap), so
a sweep can never overwrite a state that encrypt/decrypt advanced in between.
* Rows this build cannot read are reported in `refusals` with their schema error code and are **not** touched.
* The sweep is idempotent and only ever removes retention surplus: active chains, the root key, unexpired skipped keys
and the `clock` high-water mark survive unchanged, which `sameState` can assert.
* It performs no I/O and never deletes a row.

The consumer (`sentient-app/lib/e2ee-session/ratchet-state-sweep.ts`) runs it from the existing maintenance pass at
launch, on every foreground return and when the push task wakes the app, bounded per pass.

**What is enforceable, stated exactly.** Expiry is *logical* at 30 days, and the bytes leave the store at the next
maintenance run the operating system actually executes. A device that is powered off, suspended, or denied background
execution keeps the bytes until it next runs; the library and the consumer cannot promise otherwise. Nothing here is
forensic erasure from flash storage, nor deletion from device backups.

The retired v0 format gets the same age and window rules at load (`normalizeRetentionV0`) but keeps its frozen
container: `serializeRatchetState` still writes a v0 row bare. A v0 state written by this build carries creation
times on new skipped keys; its historical untimestamped entries are treated as expired for the same conservative
reason.

### Retired `sentient-tr-v0-experimental` rows

A v0 row is **frozen**: it is validated with `validateV0`, marked `retired: true`, and `serializeRatchetState`
returns it without the schema envelope. Upgrading the container of a decrypt-only state buys nothing, and rewriting it
would make a build that still holds a v0 conversation unable to read its own history. The D-04 retention rules still
apply to its skipped keys at load and at persistence (§5.1); only the container stays frozen. `isRetired()` and
`encrypt()`'s `retired` refusal remain the authority on what may be done with it: decrypt, never encrypt.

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

`test/ratchet-state-versioning.test.mjs` (9 cases) and `test/ratchet-retention.test.mjs` (18 cases):

| Case | What it establishes |
|---|---|
| current schema round-trips | a schema-3 row is identified and reads back identically |
| every reachable state validates | the invariants hold for every state a 40-message conversation produces, both roles (this is what makes the gate safe to insert) |
| legacy schema 1 migrates | read → validate → write once, state unchanged, second read asks for no write |
| a newer schema is refused | `schema: 4` and unknown fields are refused as `state_version_unsupported` |
| a retired v0 row | accepted, marked retired, container never rewritten, `encrypt()` refuses it |
| structural corruption | 14 distinct corruptions each refused with a `RatchetStateError` |
| a refused row never reaches the ratchet | parse throws before any encrypt/decrypt; the live state is byte-identical afterwards |
| serialization is deterministic | the same state always produces the same text |
| storage ≠ wire | the same state from a schema-1 and a schema-3 row encrypts identical bytes |
| four-chain migration | a schema-2 row with four receive chains is pruned to three before validation, then still works |
| historical skipped keys | untimestamped entries are dropped conservatively, the clock is established, and the session continues |
| 30-day expiry | the boundary is exact (29 d 23:59:59.999 usable, 30 d refused), expired keys are removed at load and never written back |
| clock rollback | a backwards clock cannot renew a key; the recorded clock never decreases; an older row keeps its absolute expiry |
| active keys are not age-limited | a session that is silent for 400 days continues; only skipped keys age |
| interrupted operations | a failed AEAD or an expired-key refusal leaves state byte-identical |
