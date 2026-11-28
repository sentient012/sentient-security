// Native-provider session setup: initiateAsync / respondAsync are the same protocol as the sync
// functions (interoperable both ways), under Noble and under a native WebCrypto provider (Node's
// OpenSSL here; react-native-quick-crypto on phones). ML-KEM conformance is checked at registration.
import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import * as X from "../dist/experimental/pqxdh.js";
import * as P from "../dist/experimental/crypto-provider.js";

const pair = () => {
  const alice = X.newDeviceIdentity("alice", "a1");
  const bob = X.newDeviceIdentity("bob", "b1");
  const pre = X.generatePrekeys(bob, { oneTimeCount: 2 });
  return { alice, bob, pre };
};

async function roundTrips(label) {
  const { alice, bob, pre } = pair();
  const bundle = pre.bundle(0);
  const a = await X.initiateAsync({ self: alice, bundle, expectedResponder: X.publicIdentity(bob), plaintext: "hi async" });
  const sync = X.respond({ self: bob, store: pre.store, message: a.message, expectedInitiator: X.publicIdentity(alice) });
  assert.equal(sync.plaintext, "hi async", `${label}: async initiator, sync responder`);
  assert.equal(sync.store.pqSeeds?.[bundle.pqopk.id], undefined, "consumed one-time seed removed");

  const b = X.initiate({ self: alice, bundle: pre.bundle(1), expectedResponder: X.publicIdentity(bob), plaintext: "hi sync" });
  const r = await X.respondAsync({ self: bob, store: pre.store, message: b.message, expectedInitiator: X.publicIdentity(alice) });
  assert.equal(r.plaintext, "hi sync", `${label}: sync initiator, async responder`);

  const last = await X.initiateAsync({ self: alice, bundle: pre.bundle(), expectedResponder: X.publicIdentity(bob), plaintext: "last resort" });
  const r2 = await X.respondAsync({ self: bob, store: pre.store, message: last.message, expectedInitiator: X.publicIdentity(alice) });
  assert.equal(r2.plaintext, "last resort", `${label}: signed ML-KEM prekey (seed-based decapsulation)`);
  await assert.rejects(X.respondAsync({ self: bob, store: r2.store, message: last.message, expectedInitiator: X.publicIdentity(alice) }), /replay/i);

  // Substitution and tampering are refused exactly like the sync path.
  const mallory = X.newDeviceIdentity("bob", "b1");
  await assert.rejects(X.initiateAsync({ self: alice, bundle, expectedResponder: X.publicIdentity(mallory), plaintext: "x" }), /identity_mismatch|expected/);
  const forged = { ...bundle, spk: { ...bundle.spk, pub: bundle.pqspk.pub.slice(0, 44) } };
  await assert.rejects(X.initiateAsync({ self: alice, bundle: forged, expectedResponder: X.publicIdentity(bob), plaintext: "x" }));
  const tampered = { ...a.message, ek: last.message.ek };
  await assert.rejects(X.respondAsync({ self: bob, store: pre.store, message: tampered, expectedInitiator: X.publicIdentity(alice) }), /initiator_signature|signature/);
}

test("async session setup interoperates with the sync protocol (Noble provider)", async () => {
  P.resetPqProvider();
  await roundTrips("noble");
});

test("native WebCrypto provider: ML-KEM encapsulation/decapsulation conform and interoperate", async (t) => {
  let alg;
  try {
    alg = await webcrypto.subtle.importKey("raw-seed", new Uint8Array(64), { name: "ML-KEM-768" }, false, ["decapsulateBits"]);
  } catch {
    return t.skip("this Node has no WebCrypto ML-KEM");
  }
  assert.ok(alg);
  const provider = P.webCryptoPqProvider(webcrypto.subtle, "node-openssl");
  assert.equal(await P.checkProvider(provider), null);
  const reg = await P.registerPqProvider(provider);
  assert.equal(reg.active, "node-openssl");
  try {
    await roundTrips("native");
  } finally {
    P.resetPqProvider();
  }
});

test("a non-conforming ML-KEM provider is rejected at registration", async () => {
  const bad = { ...P.noblePqProvider, name: "bad", mlKem768Encapsulate: async () => ({ cipherText: new Uint8Array(1088), sharedSecret: new Uint8Array(32) }) };
  const reg = await P.registerPqProvider(bad);
  assert.equal(reg.rejected, "ml_kem_encapsulation_mismatch");
  assert.equal(P.pqProvider().name, "noble");
});
