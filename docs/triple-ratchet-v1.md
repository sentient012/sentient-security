# sentient-tr-v1 — Triple Ratchet with a rolling ML-KEM SCKA (specification, version 1)

Status: implemented in `@sentient012/security` 0.9.0 and present in the current public release 0.14.2
(`src/experimental/ratchet.ts`, `src/experimental/erasure.ts`), used for every NEW direct session (PQXDH
capabilities announce `sentient-tr-v1`). Not proven (no computational or unabstracted whole-protocol proof).
Not independently reviewed. Not wire-compatible with Signal.

## 1. Construction and sources

* Double Ratchet: Signal, *The Double Ratchet Algorithm*, revision 4 (2025-11-04), sections 2–3 (X25519, HKDF-SHA-256,
  HMAC-SHA-256 chains, header-in-AD).
* Triple Ratchet composition: same document, section 6; message keys by KDF_HYBRID (7.2):
  `mk = HKDF-SHA-256(salt = pq_mk, ikm = ec_mk, info = "sentient-tr-v1:hybrid-message-key", L = 32)`.
* Post-quantum part: a KEM-based sparse continuous key agreement (SCKA) in the structure of SPQR's ML-KEM Braid
  (section 5): epochs alternate between the parties, the encapsulation key and the ciphertext travel in fixed-size
  erasure-coded chunks, one chunk per message, and every transition is authenticated with a key from the previous
  post-quantum epoch.
* Primitives: X25519 (RFC 7748), ML-KEM-768 (FIPS 203), HKDF/HMAC-SHA-256, XChaCha20-Poly1305 — all from
  `@noble/*` (MIT) or the registered native provider; Reed–Solomon erasure code over GF(2^8) in evaluation form
  (standard). No new primitive.

### Differences from Signal SPQR (exact)
1. No incremental ML-KEM: the responder encapsulates after the whole `ek` arrives (the Braid can begin from the
   key's header and send `ct1` early). Effect: longer epochs, same security goal.
2. Different erasure code (systematic GF(2^8) Lagrange, chunk 160 bytes) and framing; not interoperable.
3. The authenticator is HMAC-SHA-256 keyed by `auth_{e-1} = HKDF(root_{e-1}, "Epoch Auth")`, applied to `ek` and to
   `ct || SHA-256(ek)`.
4. Responder key confirmation is implicit: it switches its sending chain to epoch e on the first authenticated
   message of epoch e.

## 2. Wire format

```
RatchetMessage = { header: RatchetHeader, nonce: b64(24), ciphertext: b64 }
RatchetHeader  = { v: "sentient-tr-v1", dh: b64(32), pn: uint, n: uint, pqEpoch: uint, pqN: uint, pq?: PqChunk }
PqChunk        = { e: uint >= 1, k: "ek" | "ct", i: 0..254, d: b64(160) }
```
No other header field is accepted (`header_shape`). AEAD associated data = `ad || canonicalJSON(header)`, so every
header field, including the chunk, is authenticated by the hybrid message key. AEAD key and nonce =
`HKDF(mk, salt 0^32, "sentient-tr-v1:aead", 56)` split 32/24; the nonce is also sent and must match.

Payloads (before chunking):
```
P_ek(e) = ek (1184) || HMAC(auth_{e-1}, canon({v, kind:"ek", epoch:e}) || ek)                    (1216 bytes, K = 8)
P_ct(e) = ct (1088) || HMAC(auth_{e-1}, canon({v, kind:"ct", epoch:e}) || ct || SHA-256(ek))     (1120 bytes, K = 7)
```
Chunk i of a payload = evaluations at x = i + 1 of the per-byte-position polynomials through the K data chunks
(x = 1..K). Any K distinct indices reconstruct the payload. Indices cycle 0..254.

## 3. State machine

Per party: Double Ratchet state (dhs, dhr, rk, cks, ckr, ns, nr, pn, skipped) and SCKA state
`{epoch, sendEpoch, root, auth, send, pendingSend, recv[≤4 epochs], out, inc, chunk}`. Initial:
`root_0 = HKDF(skPq, salt 0^32, "Chain Start")`; per-direction chains and `auth_0` from `root_0`.
Epoch keys: `root_e = HKDF(ikm = ss_e, salt = root_{e-1}, "Chain Add Epoch")`; chains =
`HKDF(root_e, 0^32, "Epoch Chains", 64)` (initiator→responder, responder→initiator); `auth_e = HKDF(root_e, "Epoch Auth")`.

Proposer of epoch e: initiator if e odd, responder if e even.

| State (party P) | Event | Action |
|---|---|---|
| idle, P proposes e = epoch+1, sendEpoch = epoch | encrypt | draw ML-KEM key pair (64-byte seed kept), out = P_ek(e); attach next chunk |
| out = ek(e) | encrypt | attach next chunk of P_ek(e) |
| responder of e, idle | authenticated message with ek chunk of e | collect; at K chunks: verify MAC with auth_{e-1} (else `pq_auth`), encapsulate, derive epoch e (recv chain now, send chain + auth_e PENDING), out = P_ct(e) |
| out = ct(e) | encrypt | attach next ct chunk; keep sending in epoch e−1 |
| proposer, out = ek(e) | authenticated message with ct chunk of e | collect; at K: verify MAC, decapsulate, derive epoch e, delete seed, send in epoch e, out = null |
| responder, pending e | authenticated message with pqEpoch ≥ e | adopt send chain and auth_e (key confirmation), out = null; now proposer of e+1 |

Ordering rule: a message's own chunk is processed only AFTER its AEAD verified (the message key never depends on
its own chunk). Every function is pure (input cloned); a failed check commits nothing. Messages for epochs older
than `epoch − 2` are refused (`pq_epoch_expired`); newer than `epoch` are refused (`pq_epoch_ahead`).

Classical part: unchanged Double Ratchet: DH step on a new `dh`, skipped keys bounded (`MAX_SKIP` = 1000 per chain,
`MAX_STORED_SKIPPED` = 2000 total, oldest evicted), replays refused (`ec_key_used`, `pq_key_used`).

## 4. Threat model and properties (intended, not proven)

Adversary: controls the network (drop, delay, reorder, replay, inject), may later obtain a party's full state
(compromise), may be classical or quantum (a quantum adversary breaks X25519, not ML-KEM/HMAC/HKDF/XChaCha20).

* Confidentiality / FS: a message key needs both the classical and the post-quantum chain key; chain keys are
  deleted after use; old post-quantum receiving chains beyond 2 earlier epochs are deleted with their skipped keys,
  and skipped message keys are deleted on use, or swept once they are 30 days past creation (D-04). Retirement is
  logical at 30 days; the bytes leave the store at the next maintenance run the device actually executes
  (`sweepRatchetStates`).
* PCS against a quantum adversary: after a compromise, once one SCKA epoch completes with fresh randomness the
  adversary loses the post-quantum chain — if it was passive during that epoch. An ACTIVE adversary holding the
  compromised state can substitute the next `ek`/`ct` (it knows `auth_{e-1}`), so PCS requires one epoch without
  active interference, as in every ratchet.
* Authentication of transitions: forging `ek`/`ct` requires `auth_{e-1}` (post-quantum secret) in addition to a
  valid AEAD message.
* Vulnerable-message bound: with loss-free alternation and default chunks, an epoch completes after at most
  8 proposer messages + 7 responder messages + 1 confirming message, plus turn-taking delay; with message loss
  rate p, the expected count scales by 1/(1−p). A compromise therefore exposes at most the messages until the
  second epoch after it completes (the first may be under adversarial influence if it is active).
* KCI: session authentication comes from PQXDH (identity keys, signed prekeys, KT); the ratchet adds no identity
  authentication. A stolen identity key lets an attacker impersonate others TO the victim only in new sessions
  (standard PQXDH KCI exposure); existing sessions are unaffected.
* UKS: the session `ad` binds both identities (PQXDH `sessionAd`), and every message key and AEAD AD include it, so
  a message cannot be re-labelled to another session or identity pair.
* Downgrade: a v1 state accepts only v1 headers; v0 states only decrypt (`isRetired`); capabilities announce only
  `sentient-tr-v1`; the negotiation never selects a weaker suite once a peer is upgraded.
* Rollback: states carry a monotonic `gen`; restoring an older state re-exposes only keys it already held and is
  detected as replay (`*_key_used`) by the peer for re-sent counters. Persistent rollback protection is the
  caller's storage responsibility.
* Multi-device: one independent session per device pair (as before).

## 5. Verification

`test/triple-ratchet-v1.test.mjs` (erasure code, continuous epochs, 40 % loss/reorder/duplicates, passive
compromise recovery, epoch FS, replay/tamper/downgrade/shape, 400-case header fuzzing, forged transitions, PQXDH
end to end, fixed vectors `test/vectors/triple-ratchet-v1.json` from `tools/capture-tr-v1-vectors.mjs`),
`test/ratchet-async.test.mjs` (native-provider interop, v0 decrypt-only), `test/experimental-ratchet.test.mjs`
(randomized schedules, persistence, resource limits).

## 6. Assurance

No computational proof, no unabstracted whole-protocol proof and no independent review exist. Both an independent
review and stronger formal/computational evidence are required before any claim of equivalence with Signal's Triple
Ratchet/SPQR. The review brief with the exact questions, the licensing analysis and the activation gates is
[ratchet-specialist-review-brief.md](ratchet-specialist-review-brief.md).

Symbolic models are included in the GitHub repository under `formal/triple-ratchet/` (Tamarin `*.spthy` and ProVerif
`*.pv` models, plus sensitivity mutants; formal artefacts are not in the npm tarball). Development results recorded
for these models were symbolic results for classical,
post-quantum and hybrid forward secrecy/post-compromise security under explicit abstractions, with conditional
composition; there is no unabstracted whole-protocol proof and no computational proof. See `formal/README.md` in the
repository.
The PQXDH establishment feeding this ratchet has its own symbolic results in `formal/pqxdh/RESULTS.md`, including
the refuted last-resort-prekey initial forward-secrecy property (P8-lr).

**Standards position, added 2026-12-03.** The published sources are now more complete than when this protocol was
designed, and the record should say so:

* *The Double Ratchet Algorithm*, **revision 4 (2025-11-04)**, contains section 5 (Sparse Post-Quantum Ratchet, including
  5.1 SCKA, 5.2 external functions, 5.5/5.6 key schedules and 5.7 clearing past epochs) and section 6 (Triple Ratchet),
  with recommended KDF instantiations in 7.2.
* *The ML-KEM Braid Protocol* has its own Signal specification (revision 1, 2025-02-21, updated 2025-09-26) whose
  section 4 places the document **in the public domain**.
* Signal's reference implementation `signalapp/SparsePostQuantumRatchet` is **AGPL-3.0** and is not reusable by a
  proprietary application. There is no permissively licensed implementation of either protocol.

So the specification is implementable and the code is not reusable. This protocol follows the published construction in
structure and in `KDF_HYBRID`/`KDF_SCKA_RK`/`KDF_SCKA_INIT`, but **does not implement the ML-KEM Braid** and is not
wire-compatible. The element-by-element comparison is in `docs/ratchet-specialist-review-brief.md` §3; the consequence
is that post-compromise recovery takes more messages here than in the Braid, because encapsulation cannot begin until the
whole encapsulation key has arrived.

## 7. Security-property definitions and their current status

Each property is stated precisely enough to be falsified, then marked with what actually supports it. Four levels, and
they are not interchangeable:

* **T** — tested: an executable test fails if the property regresses (`test/triple-ratchet-v1.test.mjs`,
  `test/experimental-ratchet.test.mjs`, `test/triple-ratchet-adversarial.test.mjs`).
* **A** — argued: a reduction or argument exists in prose here, not machine-checked.
* **U** — unasserted: no argument and no test; the property is intended but nothing establishes it.
* **P** — proven: a machine-checked computational proof exists. **Nothing in this table is P.**

Symbolic model results (under explicit abstractions) are reported separately in §14. They do not upgrade any row
below to **P** and do not prove the unabstracted protocol.

| # | Property | Definition | Status | Where |
|---|---|---|---|---|
| 1 | Initial authenticated key establishment | Both parties agree on `skEc` and `skPq` through PQXDH, and `ad` binds both identities, so a session is not confusable with another pair. | A+T | `pqxdh.ts`, `test/experimental-ratchet.test.mjs` ("pqxdh: …") |
| 2 | Classical forward secrecy | A state captured at time *t* cannot derive message keys for messages before *t*: chain keys are erased after each step and skipped keys are bounded. | A+T | "forward secrecy: a full copy of the CURRENT state…" |
| 3 | Classical post-compromise security | After a DH ratchet step with fresh randomness, an adversary holding the previous DH private key cannot read new messages. | A+T | "post-compromise security: a stolen state stops working…" |
| 4 | Post-quantum forward secrecy (epoch granularity) | A state captured at epoch *e* cannot derive keys for epochs `< e`: `root`, `auth`, chains and the decapsulation seed are overwritten on advance, and chains older than `PQ_RECV_EPOCHS_RETAINED` are deleted with their skipped keys. | A+T | "v1 SCKA: forward secrecy for epochs…"; adversarial model "epoch key erasure is observable in the PERSISTED state" |
| 5 | Post-quantum post-compromise security | After a compromise, once one epoch completes **without active interference**, the adversary loses the post-quantum chain. An *active* adversary holding the state knows `auth_{e-1}` and can substitute the next transition, so PCS requires one clean epoch. | A+T | "post-compromise security — a stolen state stops decrypting after the next completed epochs" |
| 6 | Continuous post-quantum key evolution | Epochs follow continuously with no message-count interval; the proposer alternates strictly by parity, so two parties never open the same epoch. | T | adversarial model "transition turns strictly alternate" |
| 7 | Recovery following state compromise | Bounded by the vulnerable-message set in §4: every message until the second epoch after the compromise completes. | U | **quantification is exactly what specialist question §5.3 must settle** |
| 8 | Key erasure | Secrets are overwritten in memory after use; the persisted state retains one `root`, one `auth`, the current chains and bounded skipped keys. JavaScript cannot guarantee memory zeroization. | T+A (with a stated limitation) | adversarial model "epoch key erasure…"; `wipe()` in `crypto-provider.ts` |
| 9 | Replay resistance | Neither chain will derive a key index twice; a duplicate is refused with `ec_key_used` or `pq_key_used` and commits nothing. | T | "v1: replay, tampering…"; adversarial model rollback test |
| 10 | Out-of-order, delayed and dropped messages | Skipped keys are stored per chain and per epoch up to `MAX_SKIP`, and expire after 30 days (D-04); the erasure-coded transition tolerates loss and reordering of its chunks. | T | "tolerates 40% loss, reordering and duplicates"; `ratchet-retention.test.mjs` |
| 11 | Simultaneous transitions | Unreachable by construction: `proposerOf(e)` is fixed by parity, so only one party may transmit an `ek` for a given epoch. | T | adversarial model "transition turns strictly alternate" |
| 12 | Malicious transitions | A forged `ek`/`ct` needs `auth_{e-1}` *and* a valid AEAD message; a valid AEAD message with a substituted transition fails `pq_auth`, and nothing commits. | T | "a forged post-quantum transition is refused even inside a valid AEAD message" |
| 13 | Session state rollback | Detected by the peer as key reuse; the stale state is strictly behind and `gen` makes a restore visible to the caller. Persistent rollback protection remains the caller's storage problem. | T (detection) / U (prevention) | adversarial model rollback test |
| 14 | Device restoration | A restored device re-exposes only keys its state already held, and cannot rewind its peer. Multi-device = one independent session per device pair. | A+T | as 13 |
| 15 | Device-transfer interactions | A transferred session state continues; a transferred *identity* is a new session and must not be presented as the old one. | U | not tested end to end; relies on caller behaviour |
| 16 | Domain separation | Epoch, session (`ad`), protocol label and every header field are inside the AEAD associated data, and the hybrid key is `HKDF(salt=pq_mk, ikm=ec_mk)`, so EC and PQ contributions are not interchangeable. | T | adversarial model "domain separation" |
| 17 | Hybrid security composition | Breaking the session requires breaking both X25519 and ML-KEM-768 (plus HKDF/HMAC/XChaCha20). The composition argument is prose, not a proof. | A | §4 above; specialist question §5.4 |

## 8. Cross-implementation verification strategy

A second implementation is the only way to show the specification is complete enough to be implemented by someone who
did not write the first one.

**What must be reproduced exactly**, byte for byte, from `test/vectors/triple-ratchet-v1.json` (produced by
`tools/capture-tr-v1-vectors.mjs` with fixed randomness and a fixed clock):

1. The `KDF_HYBRID` output for a given `(ec_mk, pq_mk)` and the derived AEAD key/nonce split.
2. The epoch key schedule: `root_e`, both per-direction chain keys, and `auth_e` from a given `(root_{e-1}, ss_e)`.
3. The transition payload layout: `P_ek = ek ‖ MAC` and `P_ct = ct ‖ MAC`, and the exact MAC input
   `canon({v, kind, epoch}) ‖ body ‖ bind`.
4. The chunk framing: the erasure-code evaluation points, the 160-byte default chunk, and the index cycle `0..254`.
5. The canonical header encoding, which is AEAD associated data, including field order.
6. The rejection codes, since a different code for the same condition usually means a different check order.

**What interoperability would prove:** that the specification is unambiguous for the bytes above, that two independent
teams read the state machine the same way, and that a wire-format change is detectable rather than silent.

**What it would NOT prove:** nothing about security. Two implementations agreeing on a flawed protocol agree on a flaw.
It also would not prove that Sentient's implementation is the *correct* reading, only that both are the same reading.
Interoperability is a specification-quality result, not a security result, and must never be reported as the latter.

## 9. Resource and denial-of-service bounds

What an unauthenticated peer can force the receiver to do, and what bounds it. Every bound below is exercised in
`test/triple-ratchet-adversarial.test.mjs` ("resource bounds an unauthenticated peer can reach are all enforced").

| Bound | Value | What it stops | Enforced at |
|---|---|---|---|
| `MAX_SKIP` (per chain) | 1000 | a header claiming a huge gap, making the receiver derive unbounded message keys | `skipEc`, `pqRecvKey` |
| `MAX_STORED_SKIPPED` (total) | 2000 | memory growth from many partly-advanced chains; oldest evicted | `storeSkipped` |
| `MAX_CHUNKS` (chunk index space) | 255 | an unbounded chunk table for one transition | `validateHeader`, `processPq` |
| Chunk size | 16–2048, fixed per session | a peer switching framing to waste decode work | `initPq`, and every message is checked against the session's own chunk size |
| Chunk field length in the header | ≤ 4096 bytes | a single oversized header | `validateHeader` |
| `MAX_PLAINTEXT_BYTES` | 64 KiB | an oversized plaintext | `encryptWith` |
| Retained receiving epochs | current + 2 | unbounded per-epoch chain retention | `advance` |
| Skipped message key age | 30 days (D-04) | indefinite retention of a decryption capability | `storeSkipped`, `advance`, `ratchet-state` |
| Epoch value | `Number.isSafeInteger`, ≥ 0 | epoch wraparound and non-integer epochs | `validateHeader` |

Ordering rule that makes these bounds meaningful: **the AEAD is verified before any transition state is consumed**
(`processPq` runs after `decrypt`). An attacker who cannot forge a message cannot advance an epoch, allocate a chunk
table entry, or commit skipped keys.

One honest limit, stated rather than hidden: the classical chain requires up to `MAX_SKIP` HMAC steps for a message
that claims a large gap, once per accepted message. That is bounded but repeatable, so a peer that is willing to be
refused can still spend a receiver's CPU at a rate of ~1000 HMAC-SHA-256 per message. It is a small, deliberate cost of
tolerating loss; it is not a vulnerability, and it is recorded here so it is not rediscovered as one.

No unbounded path was found in this review. If one is found, it is a finding and a protocol change, not a silent
tightening.

## 10. Verification surfaces

| Suite | What it covers |
|---|---|
| `test/triple-ratchet-v1.test.mjs` | erasure code, continuous epochs, 40 % loss/reorder/duplicates, passive-compromise recovery, epoch FS, replay/tamper/downgrade/shape, 400-case header fuzzing, forged transitions, PQXDH end to end, frozen vectors |
| `test/experimental-ratchet.test.mjs` | randomized schedules, persistence across restarts, crash-before-persist, SessionMutex concurrency, KeySchedule cross-check against `node:crypto`, resource limits, device lists |
| `test/triple-ratchet-adversarial.test.mjs` | **the adversarial state-machine model**: strict alternation, persisted-state rollback, domain separation across epoch/session/protocol/header, stalled-epoch liveness, serialized-state erasure, reachable resource bounds, v0 downgrade refusal |
| `test/ratchet-retention.test.mjs` | **the D-04 retention policy**: three receive chains, the epoch-window boundary, delayed/out-of-order delivery, immediate deletion on use, the 30-day expiry and its boundary, clock rollback, the four-chain and historical-key migrations, serialization/restoration and interrupted operations |

Passing all three is evidence about the implementation. It is not evidence about the protocol, and the distinction is
the whole point of `docs/ratchet-specialist-review-brief.md` §6.

## 11. Persistence: what is stored, and under which version

The wire protocol and the stored format are separate contracts, and this section is the second one. Changing it
cannot change a message: `docs/ratchet-state-versioning.md` proves, and `test/ratchet-state-versioning.test.mjs`
asserts, that the same state read from a schema-1 row and from a schema-2 row encrypts identical bytes.

The stored row is the state machine of §3 serialised, plus an explicit schema version:

```
PersistedState(schema 3) = { schema: 3, protocol: "sentient-tr-v1", state: <the object below> }
PersistedState(schema 2) = { schema: 2, protocol: "sentient-tr-v1", state: <same object, no clock, 2-tuple skipped keys> }
PersistedState(schema 1) = <the object below, with no marker>          // legacy, read-only input
state = { v, protocol, role, ad, dhs{pub,priv}, dhr, rk, cks, ckr, ns, nr, pn,
          skipped[[scope, mk, created]], pq{epoch, sendEpoch, root, auth, send{ck,n}, pendingSend, recv, out, inc, chunk},
          gen, clock }
```

### 11.1 What a persisted state must contain

| Field | Purpose | Retained secret |
|---|---|---|
| `dhs` | this party's current ratchet key pair | private key |
| `dhr` | the peer's current ratchet public key (null before the first received message) | no |
| `rk`, `cks`, `ckr` | root key and the two chain keys | yes |
| `ns`, `nr`, `pn` | counters of §3 | no |
| `skipped` | message keys for gaps, each with an absolute creation time; oldest evicted at `MAX_STORED_SKIPPED`, and deleted 30 days after `created` — on load, or by the maintenance sweep for sessions that are never loaded | yes (bounded by count and age) |
| `pq.root`, `pq.auth` | current epoch root and authenticator | yes |
| `pq.send`, `pq.recv[≤3]` | current sending chain and up to three receiving chains (current + two earlier) | yes (bounded) |
| `pq.pendingSend` | responder's waiting sending chain and authenticator for the current epoch | yes |
| `pq.out`, `pq.inc` | the transition being transmitted / collected, and chunk cursor | yes (an `ek` proposal carries the ML-KEM decapsulation seed) |
| `gen` | monotonic operation counter, for caller-side rollback detection | no |
| `clock` | highest wall-clock time (ms) any operation has observed on this state; never decreases. Retention age is measured against `max(clock, now)`, so moving the clock backwards cannot extend a skipped key | no |

### 11.2 Bounds on what may be retained

`MAX_SKIP` = 1000 per chain; `MAX_STORED_SKIPPED` = 2000 total, oldest evicted; receiving chains = current epoch plus
`PQ_RECV_EPOCHS_RETAINED` = 2 earlier; skipped message keys expire 30 days after their creation time; `MAX_CHUNKS` = 255
chunk indices; chunk size 16–2048, fixed per session; plaintext ≤ 64 KiB. A persisted state that violates any of these
is refused at load (`docs/ratchet-state-versioning.md` §4), not repaired.

### 11.2.1 Skipped message keys versus session keys (D-04)

Founder decision D-04 retains **two historical post-quantum receive epochs plus the current one** and bounds
**skipped message keys at 30 days**. The two limits are deliberately different kinds of thing:

* **Receive chains are not age-limited.** A device that has been offline for a year still continues its session from
  the three most recent chains. The retention is structural: one earlier chain is required while the responder waits
  for key confirmation, and the second is tolerance for delayed delivery.
* **Skipped message keys are age-limited.** A skipped key is a stored decryption capability for one message the device
  has not received. It is deleted immediately on successful decryption (`takeSkipped`), deleted when its epoch leaves
  the receive window (`advance`), deleted when it reaches 30 days on load, and removed from sessions that are never
  loaded by the maintenance sweep (`sweepRatchetStates`), whichever comes first. The 30-day period is a maximum, never
  a target.
* **When the bytes actually go.** Expiry is logical at 30 days. Physical removal happens at the next maintenance run
  the device executes (launch, foreground, or a push wake-up); a powered-off or OS-suspended device keeps them until
  it next runs. There is no forensic erasure claim for flash storage or backups, and the sweep never deletes a row.
* **Clock changes.** Age is absolute (`now − created`), and the persisted `clock` is a high-water mark: a backwards
  clock change is clamped to the highest time already observed, so it cannot renew a key. Restoring an older row does
  not reset a creation time, because the timestamp is stored with the key, not derived from the restore.
* **History is unaffected.** Skipped keys are not the decrypted archive: deleting them removes the ability to open a
  message that was not yet opened, never a message already read.

* **Stated residual.** A software clock has no trusted time source. A device whose system clock is persistently set
  back, and whose state was never observed at a later time, can delay an expiry; the same actor already holds the
  stored state and can delete it outright. Within what the state can know, the high-water mark closes the rollback
  path, and the absolute creation time closes the restore path.

Migration to this policy is described in `docs/ratchet-state-versioning.md` §5.1. Briefly: sessions persisted under
the previous four-chain policy are pruned to three chains before validation (so they load instead of failing), and
historical skipped keys with no creation timestamp are treated as already expired, because no maximum-retention claim
can be made about them. The delivery consequence is that a message skipped before the upgrade but not yet received
must be re-sent; the security consequence of the alternative (inventing a fresh 30-day window at upgrade time) would
be a retention period longer than the one approved.

### 11.3 Consistency the implementation provides

Every ratchet function is pure: it clones the input, and a failed check commits nothing. Therefore "state was
partially advanced by a rejected message" is unrepresentable, and a caller that persists only *after* a successful
return can never persist a half-transition.

### 11.4 Consistency the caller must provide

The implementation does not and cannot provide atomicity of the caller's storage, ordering between concurrent calls,
or protection against restoring an older copy of the whole store. Those are:

* **Persist before acting** — the returned state is committed before the plaintext is shown or the ciphertext is
  sent. A crash between derivation and commit loses the ability to decrypt one message; it cannot cause key reuse,
  because the *replayed* operation re-derives from the same committed state and the peer refuses the duplicate index.
* **One writer per session** — operations on one session must be serialised (`SessionMutex`), or two callers can both
  start from the same committed state.
* **Crash after the peer has the ciphertext, before commit** — the sender's state is old, so the next send repeats
  message indices (not keys). The receiver refuses the duplicate (`ec_key_used` / `pq_key_used`); recovery is for the
  sender to re-establish the session. Nonce reuse requires the same *message key* with different plaintext, which
  this sequence does not produce.
* **Rollback of the whole store** — see §4 ("Rollback"). `gen` makes a restore detectable; only a non-rollbackable
  counter outside the same storage would prevent it. No such mechanism exists in this system, and none is claimed.

## 12. Epoch skew: the two parties' `epoch` may differ by one

This was under-specified before and is now normative. The proposer of epoch *e* advances its `epoch` to *e* on
**decapsulation**; the responder advances on **encapsulation**, when it also holds the sending chain only as
`pendingSend` until the proposer's first message of *e* arrives. So at any instant:

* `|initiator.pq.epoch − responder.pq.epoch| ≤ 1` — and it is exactly 1 while a transition is in flight;
* the *leading* party always has `pq.out` non-null with `out.epoch` equal to its own `epoch`;
* the *trailing* party is either collecting (`pq.inc` for the leader's epoch) or awaiting confirmation
  (`pq.pendingSend` for the leader's epoch).

A message is judged against the receiver's own `epoch`: newer than `epoch` → `pq_epoch_ahead`; older than
`epoch − PQ_RECV_EPOCHS_RETAINED` → `pq_epoch_expired`. Independence evidence: both directions of the
cross-implementation exchange in `tools/reference-verifier/verify-interop.mjs` reach this exact skew pattern, and the
state-machine model asserts it as invariant `ALT` on every reachable state
(`tools/reference-verifier/scka_model.py`).

## 13. Failure behaviour, stated as a contract

| Condition | Code | State after |
|---|---|---|
| `header.v` is not `sentient-tr-v1` | `version` | unchanged |
| unknown header field, bad counter, `dh` not 32 bytes | `header_shape` / `header_dh` | unchanged |
| `pq` chunk index ≥ 255 or chunk length ≠ session chunk size | `header_pq` | unchanged |
| `pqEpoch > epoch` | `pq_epoch_ahead` | unchanged |
| `pqEpoch + 2 < epoch` | `pq_epoch_expired` | unchanged |
| a stored skipped key is at or past 30 days | `skipped_key_expired` | unchanged |
| classical index already used | `ec_key_used` | unchanged |
| post-quantum index already used | `pq_key_used` | unchanged |
| epoch has no receiving chain | `pq_epoch_unknown` | unchanged |
| AEAD tag, nonce mismatch, or modified header/chunk | `authentication` / `nonce_mismatch` | unchanged |
| forged or substituted `ek`/`ct` inside a valid AEAD message | `pq_auth` | unchanged |
| gap larger than `MAX_SKIP` | `too_many_skipped` | unchanged |
| plaintext not UTF-8 | `utf8` | unchanged |
| stored row corrupt, unsupported or inconsistent | `RatchetStateError` (`state_*`) | the row is never handed to the ratchet |

## 14. Assurance status, stated precisely

| Level | Meaning | Applies to |
|---|---|---|
| T | an executable test fails if the property regresses | the properties in §7 marked T; §11.3; §12; §13 |
| A | an argument in prose, not machine-checked | the composition argument in §4; the recovery bound in §7 row 7 |
| M | an exhaustive finite-state exploration of the state machine abstraction under fault schedules | invariants MONO, BOUND, ERASE, ALT, DELIVER, DUPLICATE, TAMPER, REORDER (`tools/reference-verifier/scka_model.py`, 625/625 schedules, zero violations) |
| R | project reference implementation agreement on the specified bytes | frozen vectors in `test/vectors/triple-ratchet-v1.json` and the reference verifier in `tools/reference-verifier/`; project-internal, not an independent external review |
| S | symbolic verification under explicit abstractions (Tamarin/ProVerif) | models in `formal/triple-ratchet/`; development results were symbolic and conditional for classical, post-quantum and hybrid FS/PCS under those abstractions; no whole-protocol/unabstracted proof |
| P | a machine-checked computational cryptographic proof | **nothing** |

`M`, `R` and `S` are not `P`. The symbolic models are included in `formal/triple-ratchet/` with their sensitivity
mutants. They abstract the primitives and state machine and were run during development; no public end-to-end re-run
log or independent review is shipped with them. Their results do not establish post-quantum forward secrecy or
post-compromise security as theorems about the unabstracted protocol, and they do not make any property in §7 "P".
The PQXDH handshake has separate symbolic results in `formal/pqxdh/RESULTS.md`, including the refuted
last-resort-prekey initial forward-secrecy property (P8-lr). The properties in §7 and the specialist questions in
`docs/ratchet-specialist-review-brief.md` remain the open assurance work.
