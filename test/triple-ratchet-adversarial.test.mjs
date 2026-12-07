// SMAX-001 — adversarial state-machine model for sentient-tr-v1, as executable tests.
//
// This is the model the specification talks about, written as code so it can fail. It deliberately does NOT re-test what
// test/triple-ratchet-v1.test.mjs and test/experimental-ratchet.test.mjs already cover (erasure code, loss/reorder,
// duplicates, passive-compromise recovery, epoch FS, replay/tampering/downgrade, header fuzzing, forged transitions,
// PQXDH end to end, frozen vectors). The cases below are the ones that were missing: rollback of a persisted state,
// domain separation across epoch/session/protocol, the strict alternation of transitions, and the liveness cost of a
// stalled post-quantum ratchet.
//
// What this proves: the implementation refuses the enumerated behaviours. What it does NOT prove: that the protocol is
// secure. Passing here is evidence about code, never about a protocol (docs/ratchet-specialist-review-brief.md §6).
import test from "node:test";
import assert from "node:assert/strict";
import { x25519 } from "@noble/curves/ed25519.js";
import * as R from "../dist/experimental/ratchet.js";

/** Deterministic randomness, so every failure below is reproducible. */
function detRand(seed0) {
  let seed = seed0;
  return (n) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      out[i] = seed >>> 24;
    }
    return out;
  };
}

function pair(seed = 3) {
  const skEc = new Uint8Array(32).fill(7);
  const skPq = new Uint8Array(32).fill(8);
  const ad = new Uint8Array([1, 2, 3]);
  const spkPriv = new Uint8Array(32).fill(9);
  const spkPub = x25519.getPublicKey(spkPriv);
  const rand = detRand(seed);
  return {
    a: R.initInitiator({ skEc, skPq, ad, responderRatchetPub: spkPub, rand: detRand(seed) }),
    b: R.initResponder({ skEc, skPq, ad, ratchetKeyPair: { pub: spkPub, priv: spkPriv } }),
    rand,
  };
}

/** Alternating conversation. `deliver` may drop, reorder or duplicate; returns the advanced states. */
function talk(a, b, turns, per, deliver = (l) => l) {
  const rand = detRand(101);
  for (let t = 0; t < turns; t++) {
    const fromA = t % 2 === 0;
    const sent = [];
    for (let i = 0; i < per; i++) {
      const r = R.encrypt(fromA ? a : b, `t${t}m${i}`, rand);
      if (fromA) a = r.state;
      else b = r.state;
      sent.push(r.message);
    }
    for (const m of deliver(sent)) {
      try {
        const r = R.decrypt(fromA ? b : a, m, rand);
        if (fromA) b = r.state;
        else a = r.state;
      } catch (e) {
        // A duplicate is refused; nothing else may fail in the baseline conversation.
        if (!/key_used/.test(e.code ?? "")) throw e;
      }
    }
  }
  return { a, b };
}

test("model: transition turns strictly alternate — only the designated proposer transmits an epoch", () => {
  // The published SPQR lets either party propose; sentient-tr-v1 pins proposer(epoch) by parity so that two parties can
  // never open the SAME epoch simultaneously. This asserts the invariant holds for the whole conversation, which is the
  // "simultaneous transition" case: it is unreachable by construction rather than resolved by a tie-break.
  const { a: a0, b: b0, rand } = pair(11);
  let a = a0;
  let b = b0;
  for (let t = 0; t < 160; t++) {
    const fromA = t % 2 === 0;
    const me = fromA ? a : b;
    const mine = fromA ? "initiator" : "responder";
    if (me.pq.out?.kind === "ek") {
      // An encapsulation key IS a proposal, so only the epoch's designated proposer may transmit one.
      assert.equal(R.proposerOf(me.pq.out.epoch), mine,
        `t=${t}: ${mine} is proposing epoch ${me.pq.out.epoch} it may not propose`);
    } else if (me.pq.out?.kind === "ct") {
      // A ciphertext is the ANSWER to a proposal, so only the party that did NOT propose that epoch may send one.
      assert.notEqual(R.proposerOf(me.pq.out.epoch), mine,
        `t=${t}: ${mine} answered epoch ${me.pq.out.epoch} with a ciphertext, but it proposed it`);
    }
    const r = R.encrypt(me, `t${t}`, rand);
    if (fromA) a = r.state;
    else b = r.state;
    const d = R.decrypt(fromA ? b : a, r.message, rand);
    if (fromA) b = d.state;
    else a = d.state;
    assert.equal(d.plaintext, `t${t}`);
  }
  // An epoch needs the proposer's chunks, the responder's ciphertext chunks and then a confirming message, so with one
  // message per alternating turn a 160-turn conversation reaches roughly 160/30 epochs. The exact count is not the
  // property; that it advances steadily under STRICT alternation is.
  assert.ok(a.pq.epoch >= 5, `epochs advanced under strict alternation: ${a.pq.epoch}`);
  // Neither party may ever hold a proposal for an epoch it does not propose.
  for (const [name, s, role] of [["initiator", a, "initiator"], ["responder", b, "responder"]]) {
    if (s.pq.out?.kind === "ek") assert.equal(R.proposerOf(s.pq.out.epoch), role, `${name} proposes only its own epochs`);
    if (s.pq.out?.kind === "ct") assert.notEqual(R.proposerOf(s.pq.out.epoch), role, `${name} answers only the other party's epochs`);
  }
});

test("model: a persisted state restored after the fact is detected as replay, and rollback buys no recovery", () => {
  let { a, b } = pair(21);
  ({ a, b } = talk(a, b, 8, 2));
  const staleA = JSON.parse(JSON.stringify(a));
  const staleB = JSON.parse(JSON.stringify(b));
  ({ a, b } = talk(a, b, 8, 2));

  // (1) The rolled-back sender re-uses message counters its peer has already consumed. Either chain catches it
  // ("ec_key_used" for the classical chain, "pq_key_used" for the post-quantum one); both are refusals.
  const REPLAY = ["ec_key_used", "pq_key_used"];
  const replay = R.encrypt(staleA, "rolled back");
  assert.throws(() => R.decrypt(b, replay.message, detRand(5)), (e) => REPLAY.includes(e.code),
    "a restored older state cannot re-inject a counter the peer consumed");

  // (2) The peer's state is untouched by the refusal: no partial advance, no epoch change.
  const before = JSON.stringify(b);
  assert.throws(() => R.decrypt(b, replay.message, detRand(5)), (e) => REPLAY.includes(e.code));
  assert.equal(JSON.stringify(b), before, "a refused message commits nothing");

  // (3) A rollback cannot rewind the peer. The stale snapshot is strictly behind the live states, so restoring it
  // loses progress it cannot get back: it can never be "ahead" of what the session already established.
  assert.ok(staleB.pq.epoch <= b.pq.epoch, "the snapshot is not ahead of the live peer");
  assert.ok(staleA.gen < a.gen, "and the snapshot's own generation is behind");

  // (4) The generation counter is monotonic per party, so a caller CAN detect a restored state.
  assert.ok(a.gen > staleA.gen, "gen advances; restoring an older state lowers it and is detectable");

  // (5) Re-running the SAME transition from the stale state cannot re-establish an epoch the peer already passed:
  // every key it would reuse was already consumed, so the refusal is final rather than a delay.
  const again = R.encrypt(staleA, "rolled back again");
  assert.throws(() => R.decrypt(b, again.message, detRand(5)), (e) => REPLAY.includes(e.code));
});

test("model: domain separation — a valid message cannot be moved to another epoch, session, protocol or role", () => {
  let { a, b } = pair(31);
  const rand = detRand(77);
  const m = R.encrypt(a, "one", rand);
  a = m.state;
  const d = R.decrypt(b, m.message, rand);
  b = d.state;

  // (a) Another epoch: the header is AEAD associated data, so relabelling must fail even by one.
  for (const delta of [1, -1, 2]) {
    const relocated = { ...m.message, header: { ...m.message.header, pqEpoch: m.message.header.pqEpoch + delta } };
    assert.throws(() => R.decrypt(b, relocated, rand),
      (e) => ["authentication", "pq_epoch_ahead", "pq_epoch_expired", "pq_epoch_unknown", "header_shape"].includes(e.code),
      `epoch ${delta} relocation must fail`);
  }
  // (b) Another protocol label.
  for (const v of ["sentient-tr-v0-experimental", "sentient-tr-v1 ", "SENTIENT-TR-V1"]) {
    assert.throws(() => R.decrypt(b, { ...m.message, header: { ...m.message.header, v } }, rand), (e) => e.code === "version");
  }
  // (c) Another session context: the same long-term material but a different session binding (`ad`) is a different
  // session, and a ciphertext must not carry across. `ad` from PQXDH binds both identities, so a message re-labelled to
  // another identity pair is refused here rather than accepted as if it were the same conversation.
  const otherB = R.initResponder({
    skEc: new Uint8Array(32).fill(17),
    skPq: new Uint8Array(32).fill(18),
    ad: new Uint8Array([9, 9, 9]),
    ratchetKeyPair: { pub: x25519.getPublicKey(new Uint8Array(32).fill(9)), priv: new Uint8Array(32).fill(9) },
  });
  // Different session material gives a different hybrid message key, so even the derived nonce disagrees before the
  // AEAD is reached ("nonce_mismatch"); with the same material but a different `ad` it is the AEAD that refuses. Both
  // are refusals, and neither may be treated as success.
  assert.throws(() => R.decrypt(otherB, m.message, rand), (e) => ["authentication", "nonce_mismatch", "not_ready"].includes(e.code),
    "a ciphertext is bound to the session context it was produced in");
  // (d) The label is part of the authenticated header, so neither a charm-and-be-invisible rewrite nor a missing
  // chunk can be reintroduced: every header field is covered by the AEAD associated data.
  for (const rewrite of [{ n: m.message.header.n + 1 }, { pn: m.message.header.pn + 1 }, { pqN: m.message.header.pqN + 1 }]) {
    assert.throws(() => R.decrypt(b, { ...m.message, header: { ...m.message.header, ...rewrite } }, rand),
      (e) => ["authentication", "ec_key_used", "pq_key_used"].includes(e.code),
      `header rewrite ${JSON.stringify(rewrite)} must fail`);
  }
});

test("model: dropping every transition chunk stalls the post-quantum ratchet without breaking messaging", () => {
  // The documented cost of a non-incremental SCKA: an epoch needs the whole encapsulation key, so total loss of the
  // transition messages delays post-compromise recovery indefinitely while the session keeps working. This is a
  // LIVENESS property with a security consequence, and it is the number the specialist review must quantify
  // (docs/ratchet-specialist-review-brief.md §5.3). It is recorded here so it cannot silently become "we forgot".
  let { a, b } = pair(41);
  const rand = detRand(9);
  // The first message bootstraps the classical chain for the responder and carries chunk 0 of the epoch-1 proposal.
  let r = R.encrypt(a, "bootstrap", rand);
  a = r.state;
  let d = R.decrypt(b, r.message, rand);
  b = d.state;
  assert.equal(a.pq.out?.kind, "ek", "the initiator opened epoch 1");
  assert.equal(r.message.header.pq?.e, 1, "and the bootstrap message carried the first chunk of it");

  // From here, every message that carries a further epoch-1 chunk is lost in transit.
  for (let t = 0; t < 40; t++) {
    const fromA = t % 2 === 0;
    const step = R.encrypt(fromA ? a : b, `x${t}`, rand);
    if (fromA) a = step.state;
    else b = step.state;
    if (step.message.header.pq?.e === 1) continue;
    const got = R.decrypt(fromA ? b : a, step.message, rand);
    if (fromA) b = got.state;
    else a = got.state;
  }

  assert.equal(b.pq.epoch, 0, "the responder cannot advance past an epoch whose encapsulation key never arrived");
  assert.equal(a.pq.epoch, 0, "and the proposer cannot advance without the ciphertext");
  assert.equal(a.pq.out?.kind, "ek", "the proposal stays open indefinitely: PCS is stalled, not silently lost");
  assert.ok(R.pqStatus(a).transmitting, "the stalled proposal is observable through introspection");

  // Messaging itself is unaffected: the session still works in the established epoch.
  const later = R.encrypt(a, "still talking", rand);
  const back = R.decrypt(b, later.message, rand);
  assert.equal(back.plaintext, "still talking");
  assert.equal(back.state.pq.epoch, 0);
});

test("model: epoch key erasure is observable in the PERSISTED state, not just in memory", () => {
  let { a, b } = pair(51);
  ({ a, b } = talk(a, b, 60, 3));
  for (const [name, s] of [["initiator", a], ["responder", b]]) {
    const json = JSON.stringify(s);
    // Exactly one root: the current epoch's. History is not retained anywhere in the serialized state.
    const roots = [...json.matchAll(/"root":"([^"]+)"/g)].map((m) => m[1]);
    assert.equal(roots.length, 1, `${name}: exactly one root key in state, found ${roots.length}`);
    // No per-epoch authenticator history: `auth` is a single current value, plus at most the one held in a pending
    // sending chain while a responder waits for key confirmation. Nothing accumulates with the epoch count.
    assert.equal(typeof s.pq.auth, "string", `${name}: current authenticator is one key`);
    const auths = [...json.matchAll(/"auth":"/g)].length;
    assert.ok(auths <= 2, `${name}: at most 2 authenticators (current + pending), found ${auths}`);
    if (s.pq.pendingSend) assert.equal(typeof s.pq.pendingSend.auth, "string");
    // Receiving chains are bounded to the documented retention window.
    const kept = Object.keys(s.pq.recv).map(Number);
    assert.ok(kept.length <= R.PQ_RECV_EPOCHS_RETAINED + 1, `${name}: ${kept.length} recv chains retained`);
    assert.ok(kept.every((e) => Number.isSafeInteger(e) && e >= 0));
    // Skipped post-quantum keys outside the window are gone with their epochs.
    for (const [scope] of s.skipped) {
      if (!scope.startsWith("pq|")) continue;
      const epoch = Number(scope.split("|")[1]);
      assert.ok(epoch >= s.pq.epoch - R.PQ_RECV_EPOCHS_RETAINED, `${name}: skipped key for expired epoch ${epoch}`);
    }
    // A decapsulation seed exists only while a proposal is open.
    if (s.pq.out?.kind !== "ek") assert.equal(s.pq.out?.seed, undefined, `${name}: no seed outside a proposal`);
  }
});

test("model: resource bounds an unauthenticated peer can reach are all enforced", () => {
  const { a, b, rand } = pair(61);
  const m = R.encrypt(a, "probe", rand);
  const header = m.message.header;

  // Header shape: unknown fields, non-integers, absurd epoch and chunk values are refused before any key use.
  for (const bad of [
    { ...header, extra: 1 },
    { ...header, n: -1 },
    { ...header, pqN: 1.5 },
    { ...header, pqEpoch: -1 },
    { ...header, pq: { e: 0, k: "ek", i: 0, d: "AA==" } },
    { ...header, pq: { e: 1, k: "xx", i: 0, d: "AA==" } },
    { ...header, pq: { e: 1, k: "ek", i: 255, d: "AA==" } },
    { ...header, pq: { e: 1, k: "ek", i: 0, d: "A".repeat(5000) } },
    { ...header, dh: "AAAA" },
  ]) {
    assert.throws(() => R.decrypt(b, { ...m.message, header: bad }, rand), (e) => ["header_shape", "header_dh", "header_pq"].includes(e.code),
      `refused: ${JSON.stringify(bad).slice(0, 80)}`);
  }
  // A huge gap in the classical chain is refused rather than computed.
  const far = { ...m.message, header: { ...header, n: R.MAX_SKIP + 5 } };
  assert.throws(() => R.decrypt(b, far, rand), (e) => ["too_many_skipped", "authentication"].includes(e.code));
  // Chunk size is validated against the session's own chunk size, so a foreign framing is refused.
  assert.throws(() => R.decrypt(b, { ...m.message, header: { ...header, pq: { e: 1, k: "ek", i: 0, d: "AAAA" } } }, rand),
    (e) => ["header_pq", "authentication"].includes(e.code));
  // The published bounds are the ones the code enforces; if these drift the model above is no longer the bound model.
  assert.equal(R.MAX_SKIP, 1000);
  assert.equal(R.MAX_STORED_SKIPPED, 2000);
  assert.equal(R.MAX_PLAINTEXT_BYTES, 64 * 1024);
  assert.equal(R.PQ_RECV_EPOCHS_RETAINED, 2);
});

test("model: a retired v0 state can never send, so a downgrade cannot be completed by the local side", () => {
  // The v1 entry points refuse a v0 state outright; there is no fallback that would let a peer drag a session back.
  const ret = { v: 0, protocol: R.LEGACY_RATCHET_PROTOCOL };
  assert.equal(R.isRetired(ret), true);
  assert.throws(() => R.encrypt(ret, "nope"), (e) => e.code === "retired");
  // …and an unknown/absent protocol is not treated as v1 either.
  assert.throws(() => R.encrypt({ v: 1, protocol: "something-else" }, "nope"), (e) => e.code === "version");
  assert.throws(() => R.encrypt({ v: 2, protocol: R.RATCHET_PROTOCOL }, "nope"), (e) => e.code === "version");
});
