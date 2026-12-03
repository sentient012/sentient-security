# sentient-tr-v1 — Triple Ratchet with a rolling ML-KEM SCKA (specification, version 1)

Status: implemented in `@sentient012/security` 0.9.0 (`src/experimental/ratchet.ts`, `src/experimental/erasure.ts`),
used for every NEW direct session (PQXDH capabilities announce `sentient-tr-v1`). Not proven. Not independently
reviewed. Not wire-compatible with Signal.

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
than `epoch − 3` are refused (`pq_epoch_expired`); newer than `epoch` are refused (`pq_epoch_ahead`).

Classical part: unchanged Double Ratchet: DH step on a new `dh`, skipped keys bounded (`MAX_SKIP` = 1000 per chain,
`MAX_STORED_SKIPPED` = 2000 total, oldest evicted), replays refused (`ec_key_used`, `pq_key_used`).

## 4. Threat model and properties (intended, not proven)

Adversary: controls the network (drop, delay, reorder, replay, inject), may later obtain a party's full state
(compromise), may be classical or quantum (a quantum adversary breaks X25519, not ML-KEM/HMAC/HKDF/XChaCha20).

* Confidentiality / FS: a message key needs both the classical and the post-quantum chain key; chain keys are
  deleted after use; old post-quantum receiving chains beyond 3 earlier epochs are deleted with their skipped keys.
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

No formal model (e.g. ProVerif/Tamarin/CryptoVerif) and no independent review exist. Both are required before any
claim of equivalence with Signal's Triple Ratchet/SPQR. The review brief with the exact questions, the licensing
analysis and the activation gates is `docs/ratchet-specialist-review-brief.md`.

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
* **P** — proven: a machine-checked proof exists. **Nothing in this table is P.**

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
| 10 | Out-of-order, delayed and dropped messages | Skipped keys are stored per chain and per epoch up to `MAX_SKIP`; the erasure-coded transition tolerates loss and reordering of its chunks. | T | "tolerates 40% loss, reordering and duplicates" |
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
| Retained receiving epochs | current + 3 | unbounded per-epoch chain retention | `advance` |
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

Passing all three is evidence about the implementation. It is not evidence about the protocol, and the distinction is
the whole point of `docs/ratchet-specialist-review-brief.md` §6.
