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
claim of equivalence with Signal's Triple Ratchet/SPQR.
