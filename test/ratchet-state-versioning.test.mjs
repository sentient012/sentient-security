// SMAX-001 / B1 — explicit session-state versioning, validation and migration (docs/ratchet-state-versioning.md).
//
// What this proves: a stored session row is either (a) a state this build fully validated and can hand to the
// ratchet, or (b) refused with a code that says why. What it does NOT prove: anything about protocol security.
// A storage format is a robustness property; it is not a cryptographic one.
import test from "node:test";
import assert from "node:assert/strict";
import { x25519 } from "@noble/curves/ed25519.js";
import * as R from "../dist/experimental/ratchet.js";
import * as S from "../dist/experimental/ratchet-state.js";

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

function pair(seed = 11) {
  const skEc = new Uint8Array(32).fill(7);
  const skPq = new Uint8Array(32).fill(8);
  const ad = new Uint8Array([1, 2, 3]);
  const spkPriv = new Uint8Array(32).fill(9);
  const spkPub = x25519.getPublicKey(spkPriv);
  return {
    a: R.initInitiator({ skEc, skPq, ad, responderRatchetPub: spkPub, rand: detRand(seed) }),
    b: R.initResponder({ skEc, skPq, ad, ratchetKeyPair: { pub: spkPub, priv: spkPriv } }),
    rand: detRand(seed + 1),
  };
}

/** Runs a real conversation to completion, keeping both live states. */
function converse(turns = 24) {
  const { a: a0, b: b0, rand } = pair();
  let a = a0;
  let b = b0;
  for (let t = 0; t < turns; t++) {
    const fromA = t % 2 === 0;
    const r = R.encrypt(fromA ? a : b, `m${t}`, rand);
    if (fromA) a = r.state;
    else b = r.state;
    const d = R.decrypt(fromA ? b : a, r.message, rand);
    assert.equal(d.plaintext, `m${t}`);
    if (fromA) b = d.state;
    else a = d.state;
  }
  return { a, b };
}

test("state: the current schema round-trips, and a schema-2 row is identified", () => {
  const { a } = converse(6);
  const text = S.serializeRatchetState(a);
  const parsed = JSON.parse(text);
  assert.equal(parsed.schema, S.RATCHET_STATE_SCHEMA);
  assert.equal(parsed.protocol, "sentient-tr-v1");
  assert.equal(parsed.state.protocol, "sentient-tr-v1");
  const read = S.parseRatchetState(text);
  assert.equal(read.verdict.retired, false);
  assert.equal(read.verdict.migrated, false);
  assert.deepEqual(read.state, JSON.parse(JSON.stringify(a)));
});

test("state: every reachable state of a long conversation validates, both roles", () => {
  // The invariants in validateV1 must hold for every state the protocol actually produces, or the module would
  // refuse live sessions. This walks a real conversation and checks the two live states after every message.
  const { a: a0, b: b0, rand } = pair(21);
  let a = a0;
  let b = b0;
  for (let t = 0; t < 40; t++) {
    const fromA = t % 2 === 0;
    const r = R.encrypt(fromA ? a : b, `x${t}`, rand);
    if (fromA) a = r.state;
    else b = r.state;
    assert.doesNotThrow(() => S.parseRatchetState(S.serializeRatchetState(a)), `initiator state after message ${t}`);
    assert.doesNotThrow(() => S.parseRatchetState(S.serializeRatchetState(b)), `responder state after message ${t}`);
    const d = R.decrypt(fromA ? b : a, r.message, rand);
    if (fromA) b = d.state;
    else a = d.state;
    assert.doesNotThrow(() => S.parseRatchetState(S.serializeRatchetState(a)), `initiator state after decrypt ${t}`);
    assert.doesNotThrow(() => S.parseRatchetState(S.serializeRatchetState(b)), `responder state after decrypt ${t}`);
  }
  // Both roles are present.
  assert.equal(S.parseRatchetState(a).state.role, "initiator");
  assert.equal(S.parseRatchetState(b).state.role, "responder");
});

test("state: a legacy bare state (schema 1) is read, validated and migrated without changing it", () => {
  const { a } = converse(8);
  const legacy = JSON.stringify(a); // exactly what every pre-0.13.1 build persisted
  assert.equal("schema" in JSON.parse(legacy), false);
  const read = S.readRatchetState(legacy);
  assert.equal(read.verdict.schema, 1);
  assert.equal(read.verdict.migrated, true);
  assert.deepEqual(read.state, JSON.parse(JSON.stringify(a)), "migration does not change the state");
  // Single write: the migrated text is schema 2 and reads back to the same state.
  const again = S.parseRatchetState(read.write);
  assert.equal(again.verdict.schema, S.RATCHET_STATE_SCHEMA);
  assert.ok(S.sameState(again.state, a), "the migrated row is the same state, canonically");
  // A current row asks for no write.
  assert.equal(S.readRatchetState(read.write).write, null);
});

test("state: a newer storage schema is refused, not guessed at", () => {
  const { a } = converse(2);
  const future = JSON.stringify({ schema: S.RATCHET_STATE_SCHEMA + 1, protocol: "sentient-tr-v1", state: a });
  assert.throws(() => S.parseRatchetState(future), (e) => e.code === "state_version_unsupported");
  // An unknown field inside a current-schema state is treated as a different format, not ignored.
  const extra = JSON.parse(JSON.stringify(a));
  extra.futureField = 1;
  assert.throws(() => S.parseRatchetState(extra), (e) => e.code === "state_version_unsupported");
  const extraPq = JSON.parse(JSON.stringify(a));
  extraPq.pq.futureField = 1;
  assert.throws(() => S.parseRatchetState(extraPq), (e) => e.code === "state_version_unsupported");
});

test("state: a retired v0 row is decrypt-only and its container is never rewritten", () => {
  // A frozen sentient-tr-v0 row (shape as ratchet-v0.ts writes it). The v0 decrypt path itself is covered by
  // test/ratchet-async.test.mjs; what is tested here is the schema policy applied to it.
  const key = Buffer.alloc(32, 1).toString("base64");
  const v0 = {
    v: 1, protocol: "sentient-tr-v0-experimental", role: "initiator", ad: "AQID",
    dhs: { pub: key, priv: key }, dhr: null, rk: key, cks: key, ckr: null,
    ns: 3, nr: 0, pn: 0, skipped: [], pq: { epoch: 1 },
  };
  const read = S.parseRatchetState(v0);
  assert.equal(read.verdict.retired, true, "a v0 row is recognized as retired");
  assert.equal(read.verdict.migrated, false, "a frozen container is not upgraded");
  assert.equal(S.serializeRatchetState(v0), JSON.stringify(v0), "a retired row keeps its frozen container");
  // The ratchet refuses to send with it (decrypt-only), and the app can ask that question without parsing.
  assert.equal(R.isRetired(v0), true);
  assert.throws(() => R.encrypt(v0, "nope"), (e) => e.code === "retired");
  // A v0 row whose keys are the wrong length is still refused rather than half-accepted.
  assert.throws(() => S.parseRatchetState({ ...v0, rk: "AAAA" }), (e) => e.code === "state_malformed");
});

test("state: structural corruption is refused with a specific code", () => {
  const { a } = converse(4);
  const cases = [
    ["not json", () => "{"],
    ["json scalar", () => "5"],
    ["no schema and no protocol", () => JSON.stringify({ v: 1 })],
    ["unknown protocol", () => JSON.stringify({ v: 1, protocol: "sentient-tr-v9" })],
    ["wrong v", () => { const x = JSON.parse(JSON.stringify(a)); x.v = 2; return JSON.stringify(x); }],
    ["bad role", () => { const x = JSON.parse(JSON.stringify(a)); x.role = "server"; return JSON.stringify(x); }],
    ["short root key", () => { const x = JSON.parse(JSON.stringify(a)); x.pq.root = "AAAA"; return JSON.stringify(x); }],
    ["negative counter", () => { const x = JSON.parse(JSON.stringify(a)); x.ns = -1; return JSON.stringify(x); }],
    ["missing current epoch chain", () => { const x = JSON.parse(JSON.stringify(a)); delete x.pq.recv[String(x.pq.epoch)]; return JSON.stringify(x); }],
    ["more skipped entries than the cap", () => { const x = JSON.parse(JSON.stringify(a)); assert.ok(x.skipped.length <= 2000); x.skipped = Array.from({ length: 2001 }, () => ["ec|x|0", "A".repeat(43) + "=", x.clock]); return JSON.stringify(x); }],
    ["chunk size out of range", () => { const x = JSON.parse(JSON.stringify(a)); x.pq.chunk = 1; return JSON.stringify(x); }],
    ["ek proposal without a seed", () => { const x = JSON.parse(JSON.stringify(a)); x.pq.out = { epoch: x.pq.epoch + 1, kind: "ek", payload: "AA", next: 0 }; return JSON.stringify(x); }],
    ["null sending chain with a used counter", () => { const x = JSON.parse(JSON.stringify(a)); x.cks = null; x.ns = 5; return JSON.stringify(x); }],
    ["sendEpoch ahead of epoch", () => { const x = JSON.parse(JSON.stringify(a)); x.pq.sendEpoch = x.pq.epoch + 5; return JSON.stringify(x); }],
  ];
  for (const [label, build] of cases) {
    assert.throws(() => S.parseRatchetState(build()), (e) => e instanceof S.RatchetStateError, label);
  }
  // The refusal names the reason.
  const verdict = S.explainRatchetState("{");
  assert.equal(verdict.ok, false);
  assert.equal(verdict.code, "state_malformed");
  assert.equal(S.explainRatchetState(JSON.stringify(a)).ok, true);
});

test("state: a refused row never reaches the ratchet, so it cannot advance a session", () => {
  // The property that matters operationally: parse is a gate, not a repair. A refused row throws before any
  // encrypt/decrypt call, and the live state is untouched.
  const { a, b } = converse(6);
  const before = JSON.stringify(a);
  const corrupt = JSON.parse(JSON.stringify(a));
  corrupt.pq.root = "AAAA";
  assert.throws(() => S.parseRatchetState(corrupt), (e) => e.code === "state_malformed");
  assert.equal(JSON.stringify(a), before, "the caller's state is unmodified");
  // And the live session still works after the refusal.
  const r = R.encrypt(a, "still fine");
  assert.equal(R.decrypt(b, r.message).plaintext, "still fine");
});

test("state: serialization is deterministic for the same state", () => {
  const { a } = converse(5);
  assert.equal(S.serializeRatchetState(a), S.serializeRatchetState(JSON.parse(JSON.stringify(a))));
});

test("state: the storage schema is distinct from the wire protocol version", () => {
  // A schema bump must not be able to change a message. The header a state produces is unchanged by where it was
  // stored: a state read back from schema 1 and from schema 2 encrypts the same bytes with the same randomness.
  const { a } = converse(7);
  const migrated = S.parseRatchetState(JSON.stringify(a));
  assert.deepEqual(migrated.state, JSON.parse(JSON.stringify(a)));
  const m1 = R.encrypt(a, "same", detRand(99));
  const m2 = R.encrypt(migrated.state, "same", detRand(99));
  assert.deepEqual(m2.message, m1.message, "the wire format does not depend on the storage schema");
});
