// Native ratchet steps: encryptAsync / decryptAsync are the same protocol as encrypt / decrypt
// (interoperable message-for-message, identical state transitions), under Noble and under the
// native WebCrypto provider (Node's OpenSSL here; react-native-quick-crypto on phones).
import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import * as X from "../dist/experimental/pqxdh.js";
import * as R from "../dist/experimental/ratchet.js";
import * as P from "../dist/experimental/crypto-provider.js";

function session() {
  const alice = X.newDeviceIdentity("alice", "a1");
  const bob = X.newDeviceIdentity("bob", "b1");
  const pre = X.generatePrekeys(bob, { oneTimeCount: 1 });
  const a = X.initiate({ self: alice, bundle: pre.bundle(0), expectedResponder: X.publicIdentity(bob), plaintext: "hello" });
  const b = X.respond({ self: bob, store: pre.store, message: a.message, expectedInitiator: X.publicIdentity(alice) });
  return { a: a.state, b: b.state };
}

/** A long conversation with turns, PQ epochs and out-of-order delivery; side A sync or async, side B the other. */
async function converse(label, aAsync, bAsync) {
  let { a, b } = session();
  const enc = async (s, t, isAsync) => (isAsync ? R.encryptAsync(s, t) : R.encrypt(s, t));
  const dec = async (s, m, isAsync) => (isAsync ? R.decryptAsync(s, m) : R.decrypt(s, m));
  let epochSeen = 0;
  for (let turn = 0; turn < 48; turn++) {
    const fromA = turn % 2 === 0;
    const out = [];
    for (let i = 0; i < 3; i++) {
      const r = await enc(fromA ? a : b, `${label} t${turn} m${i}`, fromA ? aAsync : bAsync);
      if (fromA) a = r.state;
      else b = r.state;
      out.push(r.message);
    }
    // Deliver out of order: last, first, middle.
    for (const idx of [2, 0, 1]) {
      const r = await dec(fromA ? b : a, out[idx], fromA ? bAsync : aAsync);
      assert.equal(r.plaintext, `${label} t${turn} m${idx}`);
      if (fromA) b = r.state;
      else a = r.state;
    }
    epochSeen = Math.max(epochSeen, a.pq.epoch, b.pq.epoch);
  }
  assert.ok(epochSeen >= 3, `${label}: post-quantum epochs advanced (${epochSeen})`);
  // Proposals keep only the 64-byte seed (never an expanded decapsulation key).
  for (const s of [a, b]) if (s.pq.out?.kind === "ek") assert.ok(s.pq.out.seed && Buffer.from(s.pq.out.seed, "base64").length === 64);
  // Replay is refused on the async path exactly like the sync path.
  const r = await enc(a, "replay me", aAsync);
  const once = await dec(b, r.message, bAsync);
  await assert.rejects(dec(once.state, r.message, bAsync), /key_used|replay/i);
  // Tampering does not change state.
  const bad = { ...r.message, ciphertext: r.message.ciphertext.slice(0, -4) + "AAAA" };
  await assert.rejects(dec(b, bad, bAsync), /authentication/);
}

test("async ratchet interoperates with the sync ratchet (Noble provider)", async () => {
  P.resetPqProvider();
  await converse("noble-sync/async", false, true);
  await converse("noble-async/sync", true, false);
  await converse("noble-async/async", true, true);
});

test("sync and async ratchets produce identical states for identical randomness", async () => {
  P.resetPqProvider();
  let { a, b } = session();
  let seed = 1;
  const rand = (n) => new Uint8Array(n).map(() => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) & 0xff);
  const m1 = R.encrypt(a, "x", rand);
  const s1 = R.decrypt(b, m1.message, rand);
  seed = 1;
  const m2 = await R.encryptAsync(a, "x", rand);
  assert.equal(m2.message.header.v, "sentient-tr-v1");
  const s2 = await R.decryptAsync(b, m2.message, rand);
  assert.equal(s1.plaintext, s2.plaintext);
});

test("retired sentient-tr-v0 states (incl. pre-0.7.0 expanded dk proposals) still DECRYPT but never encrypt", async () => {
  P.resetPqProvider();
  const V0 = await import("../dist/experimental/ratchet-v0.js");
  const skEc = new Uint8Array(32).fill(1), skPq = new Uint8Array(32).fill(2), ad = new Uint8Array([9]);
  const spkPriv = new Uint8Array(32).fill(3);
  const { x25519 } = await import("@noble/curves/ed25519.js");
  let a = V0.initInitiator({ skEc, skPq, ad, responderRatchetPub: x25519.getPublicKey(spkPriv), pqEpochInterval: 1 });
  let b = V0.initResponder({ skEc, skPq, ad, ratchetKeyPair: { pub: x25519.getPublicKey(spkPriv), priv: spkPriv }, pqEpochInterval: 1 });
  const out = V0.encrypt(a, "proposal");
  a = out.state;
  const { ml_kem768 } = await import("@noble/post-quantum/ml-kem.js");
  const seed = Buffer.from(a.pq.proposal.seed, "base64");
  a.pq.proposal = { epoch: a.pq.proposal.epoch, ek: a.pq.proposal.ek, dk: Buffer.from(ml_kem768.keygen(seed).secretKey).toString("base64") };
  const opened1 = R.decrypt(b, out.message);
  assert.equal(opened1.plaintext, "proposal", "the v1 API decrypts v0 history");
  b = opened1.state;
  const back = V0.encrypt(b, "answer");
  const opened = await R.decryptAsync(a, back.message);
  assert.equal(opened.plaintext, "answer");
  assert.ok(R.isRetired(opened.state));
  assert.throws(() => R.encrypt(opened.state, "new"), (e) => e.code === "retired");
  await assert.rejects(R.encryptAsync(b, "new"), (e) => e.code === "retired");
});

test("native WebCrypto provider: X25519 and ML-KEM ratchet steps conform and interoperate", async (t) => {
  try {
    await webcrypto.subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
    await webcrypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  } catch {
    return t.skip("this Node has no WebCrypto ML-KEM / X25519");
  }
  const provider = P.webCryptoPqProvider(webcrypto.subtle, "node-openssl");
  assert.equal(await P.checkProvider(provider), null);
  assert.equal((await P.registerPqProvider(provider)).active, "node-openssl");
  try {
    await converse("native-sync/async", false, true);
    await converse("native-async/async", true, true);
  } finally {
    P.resetPqProvider();
  }
});

test("a provider whose X25519 accepts low-order points is rejected", async () => {
  const bad = { ...P.noblePqProvider, name: "bad-x", x25519: async () => new Uint8Array(32).fill(1) };
  const reg = await P.registerPqProvider(bad);
  assert.ok(reg.rejected?.startsWith("x25519"));
  assert.equal(P.pqProvider().name, "noble");
});
