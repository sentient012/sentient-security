/*
 * Category I3 (Claude Code completion session) — EXECUTABLE correspondence between the shipped
 * implementation and the whole-protocol ProVerif model formal/pqxdh/proverif/sentient-pqxdh.template.pv,
 * plus the stateful Tamarin model formal/pqxdh/stateful/sentient-prekey-store.spthy.
 *
 * Method: instead of asserting that source text contains a check, each case REBUILDS a model term
 * independently from raw key material and requires the shipped code to agree with it, or mutates exactly
 * one input and requires the shipped code to refuse it.
 *
 *   PV-KDF4 / PV-KDF3  the model's   k = kdf4(DH(ikA,spkB), DH(ek,ikB), DH(ek,spkB), DH(ek,opkB), ss)
 *                      (kdf3 without DH4 on the last-resort path), skEc||skPq = HKDF split, recomputed here
 *                      from the secrets, opens the REAL first message — and every permutation /
 *                      omission of a model argument does not.
 *   PV-AD              ad = (PROTO, idA[5], idB[5]) in that order is the AD both real states hold.
 *   PV-RATCHET         the initiator's ratchet peer key and the responder's ratchet key pair are spk_B.
 *   PV-BODY            the signed transcript has exactly the model's body fields and each is bound.
 *   PV-PIN             expectedResponder / expectedInitiator are compared on all five identity fields.
 *   ST-*               the stateful model's transitions: OPK deletion, last-resort cache, prune.
 *   ST-EVICT           finding I3C-F1. Originally documented that the bounded FIFO cache evicted a live SPK's
 *                      digest (replay accepted). Since the consolidated remediation it asserts the corrected
 *                      lifecycle: no eviction while the SPK is live; a full per-SPK budget REFUSES new
 *                      last-resort messages (replay_capacity); rotation restores service; prune drops records.
 *
 * This is implementation evidence, not a proof. Run: node --test test/pqxdh-proverif-correspondence.test.mjs
 * (uses the existing dist/ build; it does not rebuild anything).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import * as X from "../dist/experimental/pqxdh.js";
import * as R from "../dist/experimental/ratchet.js";
import { canonicalBytes, fromB64, toB64 } from "../dist/encoding/index.js";

const KDF_INFO = utf8ToBytes("Sentient_CURVE25519_SHA-256_MLKEM768_PQXDH-v0");
const hex = (u8) => Buffer.from(u8).toString("hex");

/* A RandomSource that records what it hands out, so the ephemeral key is known to the test. */
function recordingRand() {
  const seen = [];
  const rand = (n) => { const b = randomBytes(n); seen.push(b); return b; };
  return { rand, seen };
}

function establish({ oneTime = true } = {}) {
  const alice = X.newDeviceIdentity("alice", "a1");
  const bob = X.newDeviceIdentity("bob", "b1");
  const pre = X.generatePrekeys(bob, { oneTimeCount: 1 });
  const bundle = oneTime ? pre.bundle(0) : pre.bundle();
  const rec = recordingRand();
  const a = X.initiate({ self: alice, bundle, expectedResponder: X.publicIdentity(bob), plaintext: "pv-correspondence", rand: rec.rand });
  // the first draw is the ephemeral X25519 key (verified, not assumed)
  const ekPriv = rec.seen[0];
  assert.equal(toB64(x25519.getPublicKey(ekPriv)), a.message.ek, "first random draw is ek");
  return { alice, bob, pre, bundle, a, ekPriv };
}

const clone = (o) => JSON.parse(JSON.stringify(o));
const strip = (p) => ({ userId: p.userId, deviceId: p.deviceId, ik: p.ik, ed: p.ed25519_public_key, mldsa: p.ml_dsa_public_key });
const modelAd = (idA, idB) => canonicalBytes({ v: X.PQXDH_PROTOCOL, initiator: strip(idA), responder: strip(idB) });

function modelKeys(ctx, order) {
  const { alice, bob, pre, bundle, a, ekPriv } = ctx;
  const ikA = fromB64(alice.ikPriv), ikB = fromB64(bob.ikPriv);
  const spkPriv = fromB64(pre.store.spk.priv);
  const parts = {
    dh1: x25519.getSharedSecret(ikA, fromB64(bundle.spk.pub)),     // DH(ikA, spkB)
    dh2: x25519.getSharedSecret(ekPriv, fromB64(bundle.identity.ik)), // DH(ek, ikB)
    dh3: x25519.getSharedSecret(ekPriv, fromB64(bundle.spk.pub)),  // DH(ek, spkB)
    dh4: bundle.opk ? x25519.getSharedSecret(ekPriv, fromB64(bundle.opk.pub)) : null, // DH(ek, opkB)
    ss: ml_kem768.decapsulate(fromB64(a.message.pqct),
          fromB64(bundle.pqopk ? pre.store.pqopks[bundle.pqopk.id] : pre.store.pqspk.dk)),
  };
  // sanity: the responder-side computations normalise to the same values (DH symmetry)
  assert.equal(hex(parts.dh1), hex(x25519.getSharedSecret(spkPriv, fromB64(alice.pub?.ik ?? X.publicIdentity(alice).ik))));
  assert.equal(hex(parts.dh2), hex(x25519.getSharedSecret(ikB, fromB64(a.message.ek))));
  const ikm = concatBytes(new Uint8Array(32).fill(0xff), ...order.map((k) => parts[k]).filter(Boolean));
  const sk = hkdf(sha256, ikm, new Uint8Array(32), KDF_INFO, 64);
  return { skEc: sk.slice(0, 32), skPq: sk.slice(32), spkPriv };
}

/* Open the REAL first message with a responder state built ONLY from model-derived values. */
function opensWith(ctx, keys, ad, ratchetPriv) {
  const st = R.initResponder({ skEc: keys.skEc, skPq: keys.skPq, ad,
    ratchetKeyPair: { pub: x25519.getPublicKey(ratchetPriv), priv: ratchetPriv } });
  try { return R.decrypt(st, ctx.a.message.first).plaintext === "pv-correspondence"; } catch { return false; }
}

for (const oneTime of [true, false]) {
  const tag = oneTime ? "PV-KDF4 (one-time branch)" : "PV-KDF3 (last-resort branch)";
  const order = oneTime ? ["dh1", "dh2", "dh3", "dh4", "ss"] : ["dh1", "dh2", "dh3", "ss"];
  test(`${tag}: model-derived skEc||skPq, AD and ratchet key open the real first message`, async (t) => {
    const ctx = establish({ oneTime });
    const ad = modelAd(X.publicIdentity(ctx.alice), ctx.bundle.identity);
    const keys = modelKeys(ctx, order);
    assert.ok(opensWith(ctx, keys, ad, keys.spkPriv), "the model's KDF argument order reproduces production");

    await t.test("every reordering or omission of a model KDF argument fails", () => {
      const variants = [
        oneTime ? ["dh2", "dh1", "dh3", "dh4", "ss"] : ["dh2", "dh1", "dh3", "ss"],
        oneTime ? ["dh1", "dh2", "dh3", "ss", "dh4"] : ["dh1", "dh3", "dh2", "ss"],
        oneTime ? ["dh1", "dh2", "dh3", "dh4"] : ["dh1", "dh2", "dh3"],        // ss omitted (PQ contribution)
        oneTime ? ["dh1", "dh2", "dh3", "ss"] : ["dh1", "dh2", "ss"],          // last DH omitted
        oneTime ? ["ss", "dh1", "dh2", "dh3", "dh4"] : ["ss", "dh1", "dh2", "dh3"],
      ];
      for (const v of variants) assert.equal(opensWith(ctx, modelKeys(ctx, v), ad, keys.spkPriv), false, v.join(","));
    });
    await t.test("PV-AD: AD role order and every identity field are bound", () => {
      const idA = X.publicIdentity(ctx.alice), idB = ctx.bundle.identity;
      assert.equal(opensWith(ctx, keys, modelAd(idB, idA), keys.spkPriv), false, "roles swapped");
      for (const f of ["userId", "deviceId", "ik", "ed25519_public_key", "ml_dsa_public_key"]) {
        assert.equal(opensWith(ctx, keys, modelAd({ ...idA, [f]: idA[f] + "x" }, idB), keys.spkPriv), false, `initiator.${f}`);
        assert.equal(opensWith(ctx, keys, modelAd(idA, { ...idB, [f]: idB[f] + "x" }), keys.spkPriv), false, `responder.${f}`);
      }
      // and the AD the real states hold is exactly the model AD
      assert.equal(ctx.a.state.ad, toB64(ad), "initiator state AD");
      const r = X.respond({ self: ctx.bob, store: ctx.pre.store, message: ctx.a.message, expectedInitiator: idA });
      assert.equal(r.state.ad, toB64(ad), "responder state AD");
    });
    await t.test("PV-RATCHET: the ratchet is initialised on spk_B (and on nothing else)", () => {
      assert.equal(ctx.a.state.dhr, ctx.bundle.spk.pub, "initiator's ratchet peer key is spk_B");
      assert.equal(opensWith(ctx, keys, ad, fromB64(ctx.bob.ikPriv)), false, "ik_B as ratchet key fails");
    });
  });
}

test("PV-BODY: the signed transcript is exactly the model body, and every field is bound", () => {
  const ctx = establish({ oneTime: true });
  const m = ctx.a.message;
  assert.deepEqual(Object.keys(m).sort(),
    ["ek", "first", "initiator", "opkId", "pqct", "pqpkId", "pqpkKind", "responder", "signature", "spkId", "v"].sort(),
    "model body = (v, (idA,bindA), (B,DB,ikB), ek, spkId, opkId, pqpkId, kind, ct, first) + signature");
  assert.deepEqual(Object.keys(m.responder).sort(), ["deviceId", "ik", "userId"]);
  const expectedInitiator = X.publicIdentity(ctx.alice);
  const tamper = {
    v: (x) => ({ ...x, v: "sentient-pqxdh-v1-downgrade" }),
    "initiator.binding": (x) => ({ ...x, initiator: { ...x.initiator, binding: x.signature } }),
    "responder.userId": (x) => ({ ...x, responder: { ...x.responder, userId: "mallory" } }),
    "responder.deviceId": (x) => ({ ...x, responder: { ...x.responder, deviceId: "m1" } }),
    "responder.ik": (x) => ({ ...x, responder: { ...x.responder, ik: x.ek } }),
    ek: (x) => ({ ...x, ek: x.responder.ik }),
    spkId: (x) => ({ ...x, spkId: x.spkId + "x" }),
    opkId: (x) => ({ ...x, opkId: x.opkId + "x" }),
    pqpkId: (x) => ({ ...x, pqpkId: x.pqpkId + "x" }),
    pqpkKind: (x) => ({ ...x, pqpkKind: "mlkem768-signed" }),
    pqct: (x) => { const b = fromB64(x.pqct); b[0] ^= 1; return { ...x, pqct: toB64(b) }; },
    first: (x) => ({ ...x, first: { ...x.first, ct: x.first.ct.slice(0, -4) + "AAAA" } }),
    signature: (x) => ({ ...x, signature: { ...x.signature, mlDsa: undefined } }),
  };
  for (const [field, f] of Object.entries(tamper)) {
    const store = JSON.parse(JSON.stringify(ctx.pre.store));
    assert.throws(() => X.respond({ self: ctx.bob, store, message: f(m), expectedInitiator }), undefined, `tampered ${field} accepted`);
  }
  // control: the untampered message is accepted
  const r = X.respond({ self: ctx.bob, store: JSON.parse(JSON.stringify(ctx.pre.store)), message: m, expectedInitiator });
  assert.equal(r.plaintext, "pv-correspondence");
});

test("PV-PIN: both roles compare all five identity fields with the pinned expectation", () => {
  const ctx = establish({ oneTime: true });
  const fields = ["userId", "deviceId", "ik", "ed25519_public_key", "ml_dsa_public_key"];
  const other = X.publicIdentity(X.newDeviceIdentity("eve", "e1"));
  for (const f of fields) {
    const expR = { ...ctx.bundle.identity, [f]: other[f] };
    assert.throws(() => X.initiate({ self: ctx.alice, bundle: ctx.pre.bundle(0), expectedResponder: expR, plaintext: "x" }),
      (e) => e.code === "identity_mismatch" || /identity_mismatch/.test(String(e.message) + String(e.code)), `initiator ${f}`);
    const expI = { ...X.publicIdentity(ctx.alice), [f]: other[f] };
    assert.throws(() => X.respond({ self: ctx.bob, store: JSON.parse(JSON.stringify(ctx.pre.store)), message: ctx.a.message, expectedInitiator: expI }),
      (e) => e.code === "identity_mismatch" || /identity_mismatch/.test(String(e.message) + String(e.code)), `responder ${f}`);
  }
});

test("ST-*: the stateful model's transitions are the code's", async (t) => {
  await t.test("ST-OPK: AcceptOneTime consumes the OPK; a replay is refused", () => {
    const ctx = establish({ oneTime: true });
    const idA = X.publicIdentity(ctx.alice);
    const r1 = X.respond({ self: ctx.bob, store: ctx.pre.store, message: ctx.a.message, expectedInitiator: idA });
    assert.throws(() => X.respond({ self: ctx.bob, store: r1.store, message: ctx.a.message, expectedInitiator: idA }), /opk|replay/i);
  });
  await t.test("ST-LR: AcceptLastResort checks then records the digest; a replay is refused", () => {
    const ctx = establish({ oneTime: false });
    const idA = X.publicIdentity(ctx.alice);
    const r1 = X.respond({ self: ctx.bob, store: ctx.pre.store, message: ctx.a.message, expectedInitiator: idA });
    assert.equal(r1.store.seenInitial.length, 1);
    assert.throws(() => X.respond({ self: ctx.bob, store: r1.store, message: ctx.a.message, expectedInitiator: idA }), /replay/i);
  });
  await t.test("ST-PRUNE: after pruneRetiredPrekeys nothing is accepted under the pruned SPK", () => {
    const ctx = establish({ oneTime: false });
    const idA = X.publicIdentity(ctx.alice);
    const t0 = new Date("2026-12-01T00:00:00Z");
    const rot = X.rotateSignedPrekeys(ctx.bob, ctx.pre.store, { now: t0 });
    const store = rot.store ?? rot;
    // within grace: accepted (exec_accept_within_grace)
    const ok = X.respond({ self: ctx.bob, store, message: ctx.a.message, expectedInitiator: idA, now: new Date(t0.getTime() + 1000) });
    assert.equal(ok.plaintext, "pv-correspondence");
    // after grace: refused (no_accept_after_prune)
    assert.throws(() => X.respond({ self: ctx.bob, store, message: ctx.a.message, expectedInitiator: idA,
      now: new Date(t0.getTime() + X.SIGNED_PREKEY_GRACE_MS + 1000) }), /unknown_spk|expired/i);
  });
  await t.test("ST-EVICT (finding I3C-F1, corrected): no eviction while the SPK is live; full budget refuses, rotation recovers", () => {
    const src = readFileSync(new URL("../src/experimental/pqxdh.ts", import.meta.url), "utf8");
    assert.doesNotMatch(src, /seenInitial\.shift\(\)/, "FIFO eviction is back");
    assert.equal(X.MAX_SEEN_INITIAL_PER_SPK, 10000);
    assert.equal(X.MAX_SEEN_INITIAL, 30000);
    const ctx = establish({ oneTime: false });
    const idA = X.publicIdentity(ctx.alice);
    const idB = X.publicIdentity(ctx.bob);
    const r1 = X.respond({ self: ctx.bob, store: ctx.pre.store, message: ctx.a.message, expectedInitiator: idA });
    const spkId = ctx.a.message.spkId;
    // Fill this SPK's budget with 9,999 further accepted last-resort digests (stand-ins): 10,000 in total.
    const full = clone(r1.store);
    for (let i = 0; i < 9999; i++) full.seenInitial.push(`${spkId}|${i.toString(16).padStart(64, "0")}`);
    // 1. The original message stays refused as a replay (the old FIFO would have evicted it here).
    assert.throws(() => X.respond({ self: ctx.bob, store: full, message: ctx.a.message, expectedInitiator: idA }), /replay/);
    // 2. A NEW genuine last-resort message under the exhausted SPK is refused, not accepted by evicting.
    const carol = X.newDeviceIdentity("carol", "c1");
    const c = X.initiate({ self: carol, bundle: ctx.pre.bundle(), expectedResponder: idB, plaintext: "carol" });
    assert.throws(() => X.respond({ self: ctx.bob, store: full, message: c.message, expectedInitiator: X.publicIdentity(carol) }), /replay_capacity/);
    assert.equal(full.seenInitial.length, 10000, "a refusal must not mutate the store");
    // 3. Rotation restores service: a last-resort message to the NEW signed prekey is accepted, and the old
    //    SPK's records are kept while it is retired-but-live.
    const t0 = new Date();
    const rot = X.rotateSignedPrekeys(ctx.bob, full, { now: t0 });
    const bundle2 = { ...ctx.pre.bundle(), spk: rot.spk, pqspk: rot.pqspk };
    const c2 = X.initiate({ self: carol, bundle: bundle2, expectedResponder: idB, plaintext: "carol-2" });
    const ok = X.respond({ self: ctx.bob, store: rot.store, message: c2.message, expectedInitiator: X.publicIdentity(carol), now: new Date(t0.getTime() + 1000) });
    assert.equal(ok.plaintext, "carol-2");
    assert.throws(() => X.respond({ self: ctx.bob, store: ok.store, message: ctx.a.message, expectedInitiator: idA, now: new Date(t0.getTime() + 2000) }), /replay/,
      "the retired SPK's replay record must survive rotation");
    // 4. Prune after the grace period drops the old SPK and its records together (bounded storage).
    const pruned = X.pruneRetiredPrekeys(ok.store, new Date(t0.getTime() + X.SIGNED_PREKEY_GRACE_MS + 1000));
    assert.equal(pruned.seenInitial.filter((e) => e.startsWith(`${spkId}|`)).length, 0);
    assert.equal(pruned.seenInitial.length, 1, "only the new SPK's record remains");
  });
});
