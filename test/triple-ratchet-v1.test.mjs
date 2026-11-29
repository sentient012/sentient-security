// sentient-tr-v1 (0.9.0): rolling post-quantum SCKA with chunked, erasure-coded, authenticated transitions.
// State machine, loss/reordering/duplicates, compromise recovery, downgrade, fuzzing and fixed vectors.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { x25519 } from "@noble/curves/ed25519.js";
import * as R from "../dist/experimental/ratchet.js";
import * as E from "../dist/experimental/erasure.js";
import * as X from "../dist/experimental/pqxdh.js";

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
function pair(rand = undefined) {
  const skEc = new Uint8Array(32).fill(7), skPq = new Uint8Array(32).fill(8), ad = new Uint8Array([1, 2, 3]);
  const spkPriv = new Uint8Array(32).fill(9);
  const spkPub = x25519.getPublicKey(spkPriv);
  return { a: R.initInitiator({ skEc, skPq, ad, responderRatchetPub: spkPub, rand }), b: R.initResponder({ skEc, skPq, ad, ratchetKeyPair: { pub: spkPub, priv: spkPriv } }) };
}
/** Alternating conversation; `deliver(list)` may drop / reorder / duplicate. Returns states and stats. */
function talk(a, b, turns, per, deliver = (l) => l, rand) {
  let epochs = 0;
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
        const r = R.decrypt(fromA ? b : a, m);
        if (fromA) b = r.state;
        else a = r.state;
      } catch (e) {
        if (!/key_used/.test(e.code)) throw e; // duplicates are refused, nothing else may fail
      }
    }
    epochs = Math.max(epochs, a.pq.epoch, b.pq.epoch);
  }
  return { a, b, epochs };
}

test("erasure code: any K distinct chunks recover the payload, in any order", () => {
  const rand = detRand(42);
  for (const [len, c] of [[1216, 96], [1120, 96], [1216, 64], [5, 16], [300, 300]]) {
    const payload = rand(len);
    const k = E.dataChunks(len, c);
    for (let trial = 0; trial < 5; trial++) {
      const idx = [...Array(Math.min(254, k + 20)).keys()].sort(() => rand(1)[0] - 128).slice(0, k);
      const m = new Map(idx.map((i) => [i, E.encodeChunk(payload, c, i)]));
      assert.deepEqual(E.decodeChunks(m, len, c), payload);
      m.delete(idx[0]);
      assert.equal(E.decodeChunks(m, len, c), null, "fewer than K chunks decode nothing");
    }
  }
});

test("v1 SCKA: epochs roll continuously and alternate proposers; per-message PQ overhead is constant", () => {
  let { a, b } = pair();
  const r = talk(a, b, 60, 3);
  assert.ok(r.epochs >= 4, `epochs advanced: ${r.epochs}`);
  const m = R.encrypt(r.a, "x").message;
  assert.ok(R.pqOverheadBytes(m) <= R.DEFAULT_CHUNK_BYTES, "one chunk at most");
  assert.equal(m.header.v, "sentient-tr-v1");
  // Proposers alternate: odd epochs from the initiator, even from the responder.
  assert.equal(R.proposerOf(1), "initiator");
  assert.equal(R.proposerOf(2), "responder");
});

test("v1 SCKA: tolerates 40% loss, reordering and duplicates (epochs still advance, no failure)", () => {
  const rand = detRand(7);
  let { a, b } = pair();
  const lossy = (list) => {
    const kept = list.filter(() => rand(1)[0] > 102);
    const dup = kept.length ? [kept[0]] : [];
    return [...kept, ...dup].sort(() => rand(1)[0] - 128);
  };
  const r = talk(a, b, 120, 3, lossy);
  assert.ok(r.epochs >= 4, `epochs advanced under loss: ${r.epochs}`);
});

test("v1 SCKA: post-compromise security — a stolen state stops decrypting after the next completed epochs", () => {
  let { a, b } = pair();
  ({ a, b } = talk(a, b, 10, 3));
  const stolenB = JSON.parse(JSON.stringify(b)); // attacker copies Bob's full state, then stays PASSIVE
  ({ a, b } = talk(a, b, 90, 3));
  assert.ok(b.pq.epoch >= stolenB.pq.epoch + 3);
  const fresh = R.encrypt(a, "after healing");
  assert.throws(() => R.decrypt(stolenB, fresh.message), (e) => ["pq_epoch_ahead", "authentication", "pq_epoch_unknown"].includes(e.code));
  assert.equal(R.decrypt(b, fresh.message).plaintext, "after healing");
});

test("v1 SCKA: forward secrecy for epochs — old receiving chains and seeds are deleted", () => {
  let { a, b } = pair();
  ({ a, b } = talk(a, b, 60, 3));
  for (const s of [a, b]) {
    const kept = Object.keys(s.pq.recv).map(Number);
    assert.ok(kept.every((e) => e >= s.pq.epoch - R.PQ_RECV_EPOCHS_RETAINED), `only recent chains: ${kept}`);
    if (s.pq.out?.kind !== "ek") assert.equal(s.pq.out?.seed, undefined, "no decapsulation seed outside a proposal");
  }
});

test("v1: replay, tampering, downgrade and wrong versions are refused without changing state", () => {
  let { a, b } = pair();
  const m = R.encrypt(a, "hello");
  a = m.state;
  const once = R.decrypt(b, m.message);
  assert.throws(() => R.decrypt(once.state, m.message), (e) => e.code === "ec_key_used");
  const tampered = { ...m.message, header: { ...m.message.header, pq: { ...m.message.header.pq, i: (m.message.header.pq.i + 1) % 255 } } };
  assert.throws(() => R.decrypt(b, tampered), (e) => e.code === "authentication", "PQ chunks are authenticated as AD");
  assert.throws(() => R.decrypt(b, { ...m.message, header: { ...m.message.header, v: "sentient-tr-v0-experimental" } }), (e) => e.code === "version");
  assert.throws(() => R.decrypt(b, { ...m.message, header: { ...m.message.header, extra: 1 } }), (e) => e.code === "header_shape");
  assert.throws(() => R.decrypt(b, { ...m.message, header: { ...m.message.header, pqEpoch: 5 } }), (e) => e.code === "pq_epoch_ahead");
});

test("v1: parser / state-transition fuzzing never corrupts state and only throws RatchetError", () => {
  const rand = detRand(99);
  let { a, b } = pair();
  ({ a, b } = talk(a, b, 6, 3));
  const before = JSON.stringify(b);
  const base = R.encrypt(a, "fuzz").message;
  const mutate = (o, depth = 0) => {
    const c = JSON.parse(JSON.stringify(o));
    const keys = [["header", "dh"], ["header", "n"], ["header", "pn"], ["header", "pqN"], ["header", "pq"], ["nonce"], ["ciphertext"], ["header", "pqEpoch"]];
    const [k1, k2] = keys[rand(1)[0] % keys.length];
    const vals = [null, -1, 1e20, "", "AAAA", {}, [], 3.5, "x".repeat(5000), { e: 1, k: "ek", i: 300, d: "AA" }];
    const v = vals[rand(1)[0] % vals.length];
    if (k2) c[k1][k2] = v;
    else c[k1] = v;
    return depth < 2 && rand(1)[0] > 200 ? mutate(c, depth + 1) : c;
  };
  for (let i = 0; i < 400; i++) {
    try {
      R.decrypt(b, mutate(base));
    } catch (e) {
      assert.ok(e instanceof R.RatchetError || e?.name === "RatchetError", `RatchetError only, got ${e?.name}: ${e?.message}`);
    }
  }
  assert.equal(JSON.stringify(b), before, "inputs are never modified");
  assert.equal(R.decrypt(b, base).plaintext, "fuzz");
});

test("v1: a forged post-quantum transition (wrong authenticator) is refused even inside a valid AEAD message", () => {
  let { a, b } = pair();
  // A corrupted proposer state models an active attacker who can produce authentic AEAD messages (classical keys
  // compromised) but lacks the previous post-quantum epoch secret: its ek authenticator is wrong.
  a = JSON.parse(JSON.stringify(a));
  a.pq.auth = Buffer.alloc(32, 1).toString("base64");
  let failed = null;
  for (let i = 0; i < 30 && !failed; i++) {
    const r = R.encrypt(a, `m${i}`);
    a = r.state;
    try {
      b = R.decrypt(b, r.message).state;
    } catch (e) {
      failed = e.code;
    }
  }
  assert.equal(failed, "pq_auth");
  assert.equal(b.pq.epoch, 0, "no epoch from a forged transition");
});

test("v1 via PQXDH: new sessions are v1 end to end; capabilities announce sentient-tr-v1", () => {
  const alice = X.newDeviceIdentity("alice", "a1");
  const bob = X.newDeviceIdentity("bob", "b1");
  const pre = X.generatePrekeys(bob, { oneTimeCount: 1 });
  const init = X.initiate({ self: alice, bundle: pre.bundle(0), expectedResponder: X.publicIdentity(bob), plaintext: "hi" });
  const resp = X.respond({ self: bob, store: pre.store, message: init.message, expectedInitiator: X.publicIdentity(alice) });
  assert.equal(init.state.protocol, "sentient-tr-v1");
  assert.equal(resp.state.protocol, "sentient-tr-v1");
  assert.ok(X.DEFAULT_PROTOCOLS.includes("sentient-tr-v1") && !X.DEFAULT_PROTOCOLS.includes("sentient-tr-v0-experimental"));
  const r = talk(init.state, resp.state, 30, 2);
  assert.ok(r.epochs >= 1, `epochs: ${r.epochs}`);
});

test("v1 vectors: fixed randomness gives fixed transcripts (cross-platform conformance)", () => {
  const vectors = JSON.parse(readFileSync(new URL("./vectors/triple-ratchet-v1.json", import.meta.url), "utf8"));
  const rand = detRand(vectors.seed);
  let { a, b } = pair(rand);
  const digests = [];
  for (let t = 0; t < vectors.turns; t++) {
    const fromA = t % 2 === 0;
    const r = R.encrypt(fromA ? a : b, `vector ${t}`, rand);
    if (fromA) a = r.state;
    else b = r.state;
    digests.push(createHash("sha256").update(JSON.stringify(r.message)).digest("hex"));
    const d = R.decrypt(fromA ? b : a, r.message, rand);
    if (fromA) b = d.state;
    else a = d.state;
  }
  assert.deepEqual({ epochA: a.pq.epoch, epochB: b.pq.epoch, digests }, vectors.expected);
});
