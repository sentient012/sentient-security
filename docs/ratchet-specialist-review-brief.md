# `sentient-tr-v1` — independent cryptographic specialist review brief

Status: draft brief, prepared 2026-12-03. No specialist has reviewed the protocol. Nothing here is an assurance claim.

This document exists so an independent cryptographer can start work without reading the whole repository, and so the
licensing and standards-alignment questions are settled before anyone proposes "just use Signal's code".

## 1. What is being reviewed

| Item | Where |
|---|---|
| Protocol specification | `docs/triple-ratchet-v1.md` |
| Implementation | `src/experimental/ratchet.ts`, `src/experimental/erasure.ts` |
| Retired predecessor (decrypt-only) | `src/experimental/ratchet-v0.ts` |
| Session establishment feeding the ratchet | `src/experimental/pqxdh.ts` (out of scope here) |
| Unit / state-machine tests | `test/triple-ratchet-v1.test.mjs`, `test/experimental-ratchet.test.mjs` |
| Adversarial model (added 2026-12-03) | `test/triple-ratchet-adversarial.test.mjs` |
| Frozen cross-implementation vectors | `test/vectors/triple-ratchet-v1.json` (produced by `tools/capture-tr-v1-vectors.mjs`) |
| Threat model as published | `THREAT_MODEL.md` |

The protocol is `sentient-tr-v1`: a Double Ratchet (X25519) run in parallel with a rolling, KEM-based sparse continuous
key agreement (SCKA) over ML-KEM-768, combined exactly as the Triple Ratchet combines its two ratchets. Every message
key is `HKDF-SHA-256(salt = pq_mk, ikm = ec_mk, info = "sentient-tr-v1:hybrid-message-key", L = 32)`.

## 2. Standards position — what we established, and it changed

The audit that commissioned this work recorded the ratchet as a custom protocol with no relationship to a reviewed
specification. That is no longer the whole picture, and the review must start from the current sources:

1. **The Double Ratchet Algorithm, Revision 4, 2025-11-04** (`https://signal.org/docs/specifications/doubleratchet/`)
   now contains, in the same document, section 5 *The Sparse Post-Quantum Ratchet* (including 5.1 SCKA, 5.2 external
   functions, 5.3 state variables, 5.5/5.6 the send and receive key schedules, 5.7 clearing past epochs) and section 6
   *The Triple Ratchet: combining Secure Messaging protocols for hybrid security*. Section 7.2 gives recommended
   instantiations for `KDF_SCKA_INIT`, `KDF_SCKA_RK`, `KDF_SCKA_CK` and `KDF_HYBRID`.
2. **The ML-KEM Braid Protocol** — the concrete SCKA that section 5.1 defers to — has its own Signal specification:
   `https://signal.org/docs/specifications/mlkembraid/`, Revision 1, 2025-02-21, last updated 2025-09-26, Rolfe
   Schmidt. Its section 4 states: *"This document is hereby placed in the public domain."*
3. **A reference implementation exists and is `AGPL-3.0`**: `https://github.com/signalapp/SparsePostQuantumRatchet`
   (Rust; machine-verified with hax/F\*; the licence file is the GNU Affero General Public License v3). Signal's
   `libsignal` is likewise AGPL-3.0.

Consequences, stated plainly:

- The **specification** is reusable. SPQR and the Triple Ratchet composition are published in full algorithmic detail,
  and the ML-KEM Braid specification is explicitly public domain. There is no legal obstacle to implementing either.
- The **reference implementation is not reusable** by Sentient. AGPL-3.0 §13 obliges anyone who lets users interact
  with a modified version over a network to offer those users the corresponding source. Sentient ships a proprietary
  mobile application; vendoring AGPL code would either force Sentient's own source into AGPL or be a licence
  violation. There is no permissively licensed SPQR/Braid implementation we could find.
- Therefore **option A (adopt a reviewed, legally reusable implementation) is unavailable**, for a licensing reason,
  not a technical one. Options B and C remain.

## 3. How much of the published specification `sentient-tr-v1` already follows

This matters for the review scope, so it was checked line by line against the published text:

| Published element | `sentient-tr-v1` | Verdict |
|---|---|---|
| Triple Ratchet composition (§6.1: run both ratchets, combine only message keys) | separate EC and PQ chains, message keys combined | **follows** |
| `KDF_HYBRID` (§7.2: HKDF, salt = pq_mk, ikm = ec_mk, info = protocol constant) | identical construction, `info = "sentient-tr-v1:hybrid-message-key"` | **follows** |
| `KDF_SCKA_INIT` (§7.2: HKDF, salt = 0³², ikm = sk, info = protocol constant + "Chain Start", L = 96) | `hkdf(sha256, skPq, 0³², "sentient-tr-v1:Chain Start", 32)` then per-direction chains | **follows in form**, L = 32 for the root then 64 for chains rather than 96 at once |
| `KDF_SCKA_RK` (§7.2: HKDF, salt = rk, ikm = scka_output, info = … + "Chain Add Epoch", L = 96) | `hkdf(sha256, ss, root_{e-1}, "sentient-tr-v1:Chain Add Epoch", 32)` | **follows** |
| SPQR state: root, epoch, per-epoch KDF chains, MKSKIPPED per epoch, direction | `root`, `epoch`, `sendEpoch`, `recv[epoch]`, `skipped` scoped `pq|epoch|n` | **follows in structure** |
| §5.7 clearing past epoch state (keep ~2 epochs) | `PQ_RECV_EPOCHS_RETAINED = 2` earlier chains + current (D-04) | **follows** |
| `SCKA_HEADER(msg, pn)` with previous chain length | `pq: {e, k, i, d}` chunk + `pqEpoch`, `pqN` | **differs in framing** |
| `KDF_SCKA_CK(ck, ctr)` (§7.2 recommends HKDF) | HMAC-SHA-256 chain as in Double Ratchet §2.2 | **differs** |
| SCKA = **ML-KEM Braid**, with incremental ML-KEM (encapsulation may begin from the key header) | full encapsulation key shipped first, then encapsulation; no incremental KEM | **differs materially** |
| Erasure-coded chunking of the transition payload (Braid §1.3) | yes, but a different code (systematic GF(2⁸) Lagrange) and chunk size (160 B) | **differs in construction, same goal** |
| Transition authenticator keyed by the previous PQ epoch secret | yes, `auth_{e-1}` over `ek` and over `ct ‖ SHA-256(ek)` | **follows in intent** |

**The single most consequential deviation is the last-but-one row.** Sentient does not implement the ML-KEM Braid: it
implements a KEM-SCKA of its own that reaches the same goal by a slower route. The published Braid is faster to a new
epoch because it can start encapsulation from the key's header and send the ciphertext in parallel with the rest of the
encapsulation key. Sentient must first ship the whole 1184-byte key, so an epoch needs more messages and its
post-compromise recovery takes longer. That is a **latency** difference, and it is exactly the property the reviews in
§5 must quantify — not a structural claim that the composition is unsound.

Because the SPQR framing, the chunk indices, the authenticator construction and the erasure code all differ, the
protocol is **not wire-compatible** with Signal and cannot claim interoperability.

## 4. Decision recorded

**Option C, with a named migration target.**

- Retain `sentient-tr-v1` for now. Do not change the live wire protocol during this campaign; existing sessions must
  keep working and no user is moved onto an unreviewed protocol change.
- **Migration target is now concrete rather than hypothetical**: `sentient-tr-v2` = SPQR §5 framing + KDFs per §7.2 +
  **ML-KEM Braid** per the public-domain specification + Triple Ratchet §6. Every part of that is implementable from
  public documents with no AGPL exposure.
- Option A is rejected for licensing (see §2). Option B in full (implement the Braid now) is deferred, not rejected:
  it is a wire-format change requiring session migration, which this campaign is not authorised to activate.

## 5. Questions the specialist must answer

For each, the answer must be argued, not asserted, and any reduction must name its assumptions.

1. **Initial key establishment.** Does PQXDH plus the ratchet initialisation give a session key that is
   indistinguishable from random under a classical-and-quantum adversary, and is the ratchet's first message
   authenticated by it? (`src/experimental/pqxdh.ts`, `initInitiator`/`initResponder`.)
2. **Post-quantum forward secrecy.** Is epoch FS actually obtained? Chain keys and the decapsulation seed are deleted
   on advance; verify that nothing in the persisted state (`RatchetState` JSON) retains an old epoch's root, `auth`,
   or chain key, and that the retention window (`PQ_RECV_EPOCHS_RETAINED = 2`) is the only exception and is bounded.
3. **Post-quantum post-compromise security — the central question.** With the current non-incremental SCKA, how many
   messages and how many round trips must complete before an adversary who held the full state at time *T* loses the
   ability to read? Quantify the **vulnerable message set** as the published specification defines it (§8.8), for
   (a) a passive adversary and (b) an adversary that was active during the recovery epoch. Then state the same numbers
   for the ML-KEM Braid, so the true cost of the deviation is on the record.
4. **Hybrid composition.** Does `HKDF(salt = pq_mk, ikm = ec_mk)` preserve both ratchets' guarantees, i.e. must an
   adversary break both X25519 and ML-KEM-768 to break the session, and does mixing in this order avoid the known
   composition pitfalls? Compare against §6 and §8.8.
5. **Transition authentication.** Is keying the transition MAC with the previous epoch's post-quantum secret
   (`auth_{e-1}`) sufficient to prevent a substitution attack by an adversary holding the *classical* state only, and
   what does it fail to prevent for an adversary that also holds `auth_{e-1}` (which the code assumes: PCS requires one
   clean epoch)?
6. **The erasure code as an attack surface.** Any `K` distinct chunks reconstruct the transition payload. Does the
   chunking let an adversary force the receiver to accept a payload assembled from chunks that were authenticated in a
   *different* message (replay splicing), given that each message's header is AEAD associated data and the payload MAC
   is verified after reconstruction?
7. **Downgrade and rollback.** Is `sentient-tr-v0` genuinely unreachable for sending (`isRetired`, `requireV1`
   throwing `retired`), and is the header shape check (`header_shape`, exact key set) sufficient to stop a peer
   steering the session into a weaker parser?
8. **Epoch wrap.** The epoch is a JS `number`, bounded by `Number.isSafeInteger` in header validation but not in state.
   At what point does epoch reuse become reachable, and is that bound acceptable or must it be capped?
9. **Denial of service.** `MAX_SKIP = 1000` per chain, `MAX_STORED_SKIPPED = 2000`, `MAX_CHUNKS = 255`, chunk size
   16–2048, `MAX_PLAINTEXT_BYTES = 65536`. Confirm each bound is actually enforced on every path an unauthenticated
   peer can reach (`decrypt`), and identify any path where work is done before authentication.
10. **State machine totality.** Is every reachable `(role, epoch, sendEpoch, out, inc, pendingSend)` combination either
    handled or explicitly refused, or can a crafted message sequence drive the state into a configuration the code
    never considered? `test/triple-ratchet-adversarial.test.mjs` is the executable starting point.
11. **Multi-device and restoration.** One independent session per device pair. Does restoring a device from backup
    (state rollback) ever let an adversary re-read or re-inject, beyond the replay detection the peer performs?
12. **What would formal verification add.** The published SPQR has been machine-verified (hax/F\*) and independently
    analysed. What is the smallest formal artefact — ProVerif/Tamarin model of the epoch transition, or a CryptoVerif
    game for hybrid composition — that would materially raise assurance here, and what would it *not* prove?

## 6. What this review does and does not establish

Distinguish these four, because they are routinely conflated:

| Claim | Status today |
|---|---|
| The implementation matches its own specification | **tested** (`test/triple-ratchet-v1.test.mjs`, frozen vectors) |
| The implementation resists the enumerated adversarial behaviours | **tested** (`test/triple-ratchet-adversarial.test.mjs`) |
| The protocol is secure under stated assumptions | **not established** — this review is what would establish it |
| The protocol is equivalent to Signal's Triple Ratchet | **not established**, and not claimable: the SCKA differs |

Passing tests are evidence about code, never about a protocol. Symbolic models of `sentient-tr-v1` and its
components are included in `formal/triple-ratchet/` (Tamarin and ProVerif, with sensitivity mutants); development
results were symbolic and conditional under explicit abstractions, there is no unabstracted whole-protocol proof
and no independent review. See `docs/triple-ratchet-v1.md` §14 and `formal/README.md`. The questions in §5 remain
the scope of an independent specialist review.

## 7. Activation gates

Nothing in this document authorises a protocol change. A `sentient-tr-v2` migration may be activated only when all of
the following hold:

1. This review returns a written assessment with no unresolved high-severity finding.
2. A migration plan exists that (a) keeps `sentient-tr-v1` decrypt-capable for existing sessions, (b) negotiates v2
   explicitly and never by fallback, and (c) has been exercised against a restored session state.
3. Frozen v2 vectors exist and a second, independent implementation reproduces them (see
   `docs/triple-ratchet-v1.md` §"Cross-implementation verification").
4. The DoS bounds in §5.9 are re-verified on the v2 code path.
5. Product copy continues to say, precisely, that Sentient's ratchet is not Signal's, and why.

## 8. Provisioning a reviewer

Give the reviewer: this brief, `docs/triple-ratchet-v1.md`, the two source files, the three test files, the vector
file, and a checkout at the reviewed commit. Do not give them a summary written by us instead of the code; the point of
the exercise is that they reach their own conclusion. Budget for the review to find something: a protocol of this shape
implemented without prior specialist input should be assumed to have at least one issue.
