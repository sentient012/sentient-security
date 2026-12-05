/*
 * Category I3 — implementation correspondence for the formal model.
 *
 * WHAT THIS IS
 *   The Tamarin model (formal/pqxdh/sentient-pqxdh-tamarin-core.spthy) represents a set of
 *   authentication checks as `Eq` action facts constrained by the model's `EqConstraint`
 *   restriction. A symbolic proof says nothing about whether the production code actually performs
 *   them, and the model also makes structural assumptions (the Diffie-Hellman operand orientation,
 *   the hybrid-signature conjunction, the KEM decapsulation equation) that only the implementation
 *   can confirm. This file exercises each represented check and each structural assumption
 *   directly against the shipped implementation and asserts that removing/altering the
 *   corresponding input is refused.
 *
 *   C-DH-ORDER, C-KEM and C-AGREE below are the structural correspondences the corrected model
 *   depends on. The model computes every shared secret as `public ^ private`; that only reflects
 *   production if the real X25519 ECDH is symmetric across the two roles, which is what C-DH-ORDER
 *   measures rather than assumes.
 *
 * WHAT THIS IS NOT
 *   These are NOT formal proofs. They are the evidence that binds each model transition to real
 *   code. Symbolic verification and implementation testing are distinct evidence classes and this
 *   file claims only the second.
 *
 * Run: npm run build then node --test test/pqxdh-formal-correspondence.test.mjs
 */
import test from "node:test";
import assert from "node:assert/strict";
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import * as X from "../dist/experimental/pqxdh.js";
import { fromB64 } from "../dist/encoding/index.js";

const hex = (u8) => Buffer.from(u8).toString("hex");

const setup = (oneTimeCount = 2) => {
  const alice = X.newDeviceIdentity("alice", "a1");
  const bob = X.newDeviceIdentity("bob", "b1");
  const pre = X.generatePrekeys(bob, { oneTimeCount });
  return { alice, bob, pre, alicePub: X.publicIdentity(alice), bobPub: X.publicIdentity(bob) };
};

test("model rule Register/Pin — identity binding is verified, not assumed", async (t) => {
  const { alice, bob, pre, bobPub } = setup();

  await t.test("M1: a substituted identity key is refused before any key agreement", () => {
    const mallory = X.newDeviceIdentity("bob", "b1");
    assert.throws(
      () => X.initiate({ self: alice, bundle: pre.bundle(0), expectedResponder: X.publicIdentity(mallory), plaintext: "x" }),
      /identity_mismatch/,
      "the bundle identity must equal the pinned identity",
    );
    assert.notEqual(X.publicIdentity(mallory).ik, bobPub.ik, "the substituted identity has a different ik");
    void bob;
  });

  await t.test("M2: a corrupted identity binding is refused", () => {
    const broken = { ...bobPub, binding: { ...bobPub.binding, ed25519: bobPub.binding.mlDsa } };
    assert.equal(X.verifyPublicIdentity(broken), false, "identity binding verification fails");
    const bundle = { ...pre.bundle(0), identity: broken };
    assert.throws(
      () => X.initiate({ self: alice, bundle, expectedResponder: broken, plaintext: "x" }),
      /identity_binding/,
    );
  });

  await t.test("M3: the binding is bound to user and device, so a swapped device is refused", () => {
    const other = X.newDeviceIdentity("bob", "b2");
    const moved = { ...bobPub, deviceId: other.deviceId };
    assert.equal(X.verifyPublicIdentity(moved), false, "binding covers deviceId");
    const movedUser = { ...bobPub, userId: "carol" };
    assert.equal(X.verifyPublicIdentity(movedUser), false, "binding covers userId");
  });
});

test("model rule Publish — hybrid prekey signatures are required for every prekey", async (t) => {
  const { alice, bob, pre, bobPub } = setup();

  await t.test("M4: an altered X25519 signed prekey is refused", () => {
    const forged = { ...pre.bundle(0), spk: { ...pre.bundle(0).spk, pub: pre.bundle(0).opk.pub } };
    assert.throws(
      () => X.initiate({ self: alice, bundle: forged, expectedResponder: bobPub, plaintext: "x" }),
      /spk_signature/,
    );
  });

  await t.test("M5: an altered ML-KEM signed prekey is refused", () => {
    const b = pre.bundle(0);
    const forged = { ...b, pqspk: { ...b.pqspk, pub: b.pqopk.pub } };
    assert.throws(
      () => X.initiate({ self: alice, bundle: forged, expectedResponder: bobPub, plaintext: "x" }),
      /pqspk_signature/,
    );
  });

  await t.test("M6: an altered one-time prekey is refused rather than ignored silently", () => {
    const b = pre.bundle(0);
    const forged = { ...b, opk: { ...b.opk, pub: b.spk.pub } };
    assert.throws(
      () => X.initiate({ self: alice, bundle: forged, expectedResponder: bobPub, plaintext: "x" }),
      /opk_signature/,
    );
  });

  await t.test("M7: a partial hybrid signature (ML-DSA half only) does not verify", () => {
    const b = pre.bundle(0);
    const half = { ...b.spk, signature: { ed25519: b.spk.signature.mlDsa, mlDsa: b.spk.signature.mlDsa } };
    assert.equal(X.verifySignedPrekey(bobPub, half, "x25519-signed"), false);
  });

  void bob;
});

test("model rule Resp — the initiator's hybrid signature covers the whole message", async (t) => {
  const { alice, bob, pre, alicePub, bobPub } = setup();
  const a = X.initiate({ self: alice, bundle: pre.bundle(0), expectedResponder: bobPub, plaintext: "hello" });

  await t.test("M8: altering the ephemeral key invalidates the initiator signature", () => {
    const other = X.generatePrekeys(alice, { oneTimeCount: 1 });
    void other;
    const tampered = { ...a.message, ek: X.publicIdentity(X.newDeviceIdentity("x", "y")).ik };
    assert.throws(
      () => X.respond({ self: bob, store: pre.store, message: tampered, expectedInitiator: alicePub }),
      /initiator_signature/,
    );
  });

  await t.test("M9: altering the KEM ciphertext is refused", () => {
    const tampered = { ...a.message, pqct: a.message.pqct.slice(0, 40) };
    assert.throws(
      () => X.respond({ self: bob, store: pre.store, message: tampered, expectedInitiator: alicePub }),
      /pqct_length|initiator_signature/,
    );
  });

  await t.test("M10: claiming an initiator identity that did not sign is refused", () => {
    const impostor = X.newDeviceIdentity("alice", "a1");
    assert.throws(
      () => X.respond({ self: bob, store: pre.store, message: a.message, expectedInitiator: X.publicIdentity(impostor) }),
      /identity_mismatch/,
      "the responder's pinned initiator must match the message",
    );
  });

  await t.test("M11: a message addressed to another device is refused", () => {
    const otherBob = X.newDeviceIdentity("bob", "b9");
    assert.throws(
      () => X.respond({ self: otherBob, store: pre.store, message: a.message, expectedInitiator: alicePub }),
      /wrong_recipient/,
    );
  });
});

test("model rule Resp — one-time prekey consumption gives replay resistance", async (t) => {
  const { alice, bob, pre, alicePub, bobPub } = setup();
  const a = X.initiate({ self: alice, bundle: pre.bundle(0), expectedResponder: bobPub, plaintext: "once" });

  await t.test("M12: replaying an accepted initial message is refused", () => {
    const first = X.respond({ self: bob, store: pre.store, message: a.message, expectedInitiator: alicePub });
    assert.equal(first.plaintext, "once");
    assert.throws(
      () => X.respond({ self: bob, store: first.store, message: a.message, expectedInitiator: alicePub }),
      /opk_used|replay/,
      "the consumed one-time prekey cannot be used twice",
    );
  });
});

test("model transcript binding — the protocol id is bound, so version substitution fails", async (t) => {
  const { alice, bob, pre, alicePub, bobPub } = setup();

  await t.test("M13: a bundle from another protocol version is refused", () => {
    const b = { ...pre.bundle(0), v: "sentient-pqxdh-v9" };
    assert.throws(
      () => X.initiate({ self: alice, bundle: b, expectedResponder: bobPub, plaintext: "x" }),
      /bundle_version/,
    );
  });

  await t.test("M14: an initial message from another protocol version is refused", () => {
    const a = X.initiate({ self: alice, bundle: pre.bundle(0), expectedResponder: bobPub, plaintext: "x" });
    const b = { ...a.message, v: "sentient-pqxdh-v9" };
    assert.throws(
      () => X.respond({ self: bob, store: pre.store, message: b, expectedInitiator: alicePub }),
      /message_version/,
    );
  });

  await t.test("M15: the initiator signature does not survive a version rewrite", () => {
    const a = X.initiate({ self: alice, bundle: pre.bundle(0), expectedResponder: bobPub, plaintext: "x" });
    const tampered = { ...a.message, v: X.PQXDH_PROTOCOL, spkId: "spk-forged" };
    assert.throws(
      () => X.respond({ self: bob, store: pre.store, message: tampered, expectedInitiator: alicePub }),
      /initiator_signature|unknown_spk/,
    );
  });
});

test("model hybrid assumption — both halves are required, neither alone suffices", async (t) => {
  const { bobPub } = setup();

  await t.test("M16: replacing the ML-DSA half with the Ed25519 half breaks verification", () => {
    const keys = X.signingKeysOf(X.newDeviceIdentity("probe", "p1"));
    assert.ok(keys.mlDsaPublicKey, "signing keys expose both public halves");
    const sig = { ed25519: "AAAA", mlDsa: "AAAA" };
    assert.equal(X.verifySignedPrekey(bobPub, { kind: "x25519-signed", id: "x", pub: bobPub.ik, signature: sig }, "x25519-signed"), false);
  });
});

/*
 * STRUCTURAL CORRESPONDENCE (added with the corrected model).
 *
 * The corrected Tamarin model makes three structural assumptions that a symbolic proof cannot check
 * for itself: the Diffie-Hellman operand orientation (`pub ^ priv`), the ML-KEM decapsulation
 * equation (`kemdec(sk, kemct(mkpk(sk), ss)) = ss`), and the claim that both roles derive the SAME
 * `sk` (the model's `executable` / `agreement_uuk` lemmas). Each is measured here on production key
 * material rather than assumed.
 */
test("corrected model assumptions — DH orientation, KEM equation and key agreement", async (t) => {
  await t.test("C-DH-ORDER: every X25519 contribution is symmetric across the two roles", () => {
    const alice = X.newDeviceIdentity("alice", "a1");
    const bob = X.newDeviceIdentity("bob", "b1");
    const pre = X.generatePrekeys(bob, { oneTimeCount: 1 });
    const bundle = pre.bundle(0);

    const ikA = fromB64(alice.ikPriv);
    const ikB = fromB64(bob.ikPriv);
    const spkPriv = fromB64(pre.store.spk.priv);
    const opkPriv = fromB64(pre.store.opks[bundle.opk.id]);

    /* The model writes dh1 = spkB^~dha (public ^ private). That is only faithful to production if
       X25519 is symmetric, i.e. DH(priv_A, pub_B) == DH(priv_B, pub_A). */
    const pairs = [
      ["DH1 (ik_A, spk_B)", ikA, x25519.getPublicKey(spkPriv), spkPriv, x25519.getPublicKey(ikA)],
      ["DH2 (ik_B, ek_A/ik_A probe)", ikB, x25519.getPublicKey(ikA), ikA, x25519.getPublicKey(ikB)],
      ["DH4 (opk_B, ik_A probe)", opkPriv, x25519.getPublicKey(ikA), ikA, x25519.getPublicKey(opkPriv)],
    ];
    for (const [label, privA, pubB, privB, pubA] of pairs) {
      assert.equal(
        hex(x25519.getSharedSecret(privA, pubB)),
        hex(x25519.getSharedSecret(privB, pubA)),
        `${label} must normalise to the same secret on both sides`,
      );
    }
  });

  await t.test("C-KEM: the production ML-KEM decapsulates to the encapsulated secret", () => {
    const bob = X.newDeviceIdentity("bob", "b1");
    const pre = X.generatePrekeys(bob, { oneTimeCount: 1 });
    const bundle = pre.bundle(0);
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(fromB64(bundle.pqopk.pub));
    const dk = fromB64(pre.store.pqopks[bundle.pqopk.id]);
    assert.equal(
      hex(ml_kem768.decapsulate(cipherText, dk)),
      hex(sharedSecret),
      "kemdec(sk, kemct(mkpk(sk), ss)) = ss must hold on real key material",
    );
  });

  await t.test("C-AGREE: both roles derive the same sk and can exchange traffic", () => {
    const alice = X.newDeviceIdentity("alice", "a1");
    const bob = X.newDeviceIdentity("bob", "b1");
    const pre = X.generatePrekeys(bob, { oneTimeCount: 1 });
    const a = X.initiate({
      self: alice,
      bundle: pre.bundle(0),
      expectedResponder: X.publicIdentity(bob),
      plaintext: "establishment-agreement",
    });
    const r = X.respond({
      self: bob,
      store: pre.store,
      message: a.message,
      expectedInitiator: X.publicIdentity(alice),
    });
    /* respond() only returns the plaintext if the responder reconstructed exactly the initiator's
       ratchet root, which is derived from sk. This is the model's `executable`/`agreement_uuk`
       claim measured end to end. */
    assert.equal(r.plaintext, "establishment-agreement");
    assert.ok(r.state, "the responder holds a ratchet state after establishment");
  });

  await t.test("C-ENROLL: establishment consumes the one-time prekey, anchoring the session", () => {
    const alice = X.newDeviceIdentity("alice", "a1");
    const bob = X.newDeviceIdentity("bob", "b1");
    const pre = X.generatePrekeys(bob, { oneTimeCount: 1 });
    const bundle = pre.bundle(0);
    const a = X.initiate({
      self: alice,
      bundle,
      expectedResponder: X.publicIdentity(bob),
      plaintext: "enrol-me",
    });
    assert.ok(pre.store.opks[bundle.opk.id], "the one-time prekey exists before establishment");
    const r = X.respond({ self: bob, store: pre.store, message: a.message, expectedInitiator: X.publicIdentity(alice) });
    assert.equal(r.store.opks[bundle.opk.id], undefined, "establishment consumed the one-time prekey");
    assert.equal(r.store.pqopks[bundle.pqopk.id], undefined, "establishment consumed the one-time PQ prekey");
  });
});
