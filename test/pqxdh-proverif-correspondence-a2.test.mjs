/*
 * Category I3, amendment 2 (Claude Code, 2026-12-06) — EXECUTABLE correspondence for the properties added
 * by the focused ProVerif models (formal/pqxdh/proverif/focused/authcore.template.pv,
 * formal/pqxdh/proverif/sentient-pqxdh.template.pv flags `focus`, `resp_nokdf`, `no_responder`).
 * The amendment-1 file test/pqxdh-proverif-correspondence.test.mjs is not edited.
 *
 *   PV-P6-STMT    the model's signed prekey statement (CTX_PK, (PROTO, kind, id, key, user, device)) is exactly
 *                 what the shipped code signs and verifies; every field is bound.
 *   PV-P6-KIND    the kind is bound: a genuine prekey of one kind never verifies as another kind.
 *   PV-P6-CTX     domain separation (the authcore SIGNING-ORACLE assumption): the device's signature on the same
 *                 fields under any other context (initial-message, identity-binding, an arbitrary one) is not a
 *                 prekey signature; the same fields under the prekey context are.
 *   PV-P6-DEVICE  device association: a genuine prekey of (bob, b1) does not verify for (bob, b2) or another user.
 *   PV-P6-INIT    initiate() refuses a bundle whose SPK / OPK / PQOPK is not signed by the pinned device.
 *   PV-P4-INJ     one-time path: one accepted session per initial message; the replay is refused on the
 *                 post-acceptance store (the model's single responder instance per OPK).
 *   PV-MIXED      documents the two MIXED one-time combinations the code admits (OPK with the signed ML-KEM
 *                 prekey; PQOPK without an OPK). Neither ProVerif model covers them (stated gap, Deliverable 1).
 *
 * Implementation evidence, not a proof. Run: node --test test/pqxdh-proverif-correspondence-a2.test.mjs
 * (uses the existing dist/ build; nothing is rebuilt).
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as X from "../dist/experimental/pqxdh.js";
import { signHybrid as rawSignHybrid } from "../dist/business/core.js";

/*
 * Consolidated remediation (I3C-F2): the generic API signHybridWithIdentityAsync no longer signs under arbitrary
 * contexts, so it can no longer serve as these tests' signing oracle. The oracle is now the raw primitive with the
 * device's own signing keys — exactly the capability the authcore model grants its adversary — and PV-P6-CTX
 * additionally asserts that the generic API REFUSES every PQXDH-reserved or unlisted context.
 */
const oracleSign = async (context, fields, device) => rawSignHybrid(context, fields, X.signingKeysOf(device));

const PROTO = "sentient-pqxdh-v0-experimental";
const KINDS = ["x25519-signed", "mlkem768-signed", "x25519-one-time", "mlkem768-one-time"];
const clone = (o) => JSON.parse(JSON.stringify(o));

function setup() {
  const alice = X.newDeviceIdentity("alice", "a1");
  const bob = X.newDeviceIdentity("bob", "b1");
  const pre = X.generatePrekeys(bob, { oneTimeCount: 2 });
  return { alice, bob, pre, bundle: pre.bundle(0) };
}
const prekeysOf = (b) => ({ "x25519-signed": b.spk, "mlkem768-signed": b.pqspk, "x25519-one-time": b.opk, "mlkem768-one-time": b.pqopk });

test("PV-P6-STMT: the signed prekey statement is (PROTO, kind, id, key, user, device) and every field is bound", async () => {
  const { bob, bundle } = setup();
  const idB = X.publicIdentity(bob);
  for (const [kind, pk] of Object.entries(prekeysOf(bundle))) {
    assert.ok(pk, `bundle carries ${kind}`);
    assert.equal(X.verifySignedPrekey(idB, pk, kind), true, `genuine ${kind}`);
    // rebuild the model statement independently and sign it under the prekey context: the code accepts it
    const fields = { v: PROTO, kind, id: pk.id, pub: pk.pub, userId: "bob", deviceId: "b1" };
    const sig = await oracleSign(`${PROTO}/prekey`, fields, bob);
    assert.equal(X.verifySignedPrekey(idB, { ...pk, signature: sig }, kind), true, `model statement for ${kind}`);
    // every field of the statement is bound: re-sign with ONE field changed; the code must refuse it
    for (const f of ["v", "kind", "id", "pub", "userId", "deviceId"]) {
      const bad = { ...fields, [f]: f === "pub" ? bundle.spk.pub === pk.pub ? bundle.pqspk.pub : bundle.spk.pub : fields[f] + "x" };
      const s2 = await oracleSign(`${PROTO}/prekey`, bad, bob);
      assert.equal(X.verifySignedPrekey(idB, { ...pk, signature: s2 }, kind), false, `${kind}: field ${f} not bound`);
    }
    // both halves are required (hybrid AND)
    assert.equal(X.verifySignedPrekey(idB, { ...pk, signature: { ...pk.signature, mlDsa: undefined } }, kind), false, `${kind} without ML-DSA`);
    assert.equal(X.verifySignedPrekey(idB, { ...pk, signature: { ...pk.signature, ed25519: undefined } }, kind), false, `${kind} without Ed25519`);
  }
});

test("PV-P6-KIND: a genuine prekey of one kind never verifies as another kind", () => {
  const { bob, bundle } = setup();
  const idB = X.publicIdentity(bob);
  const pks = prekeysOf(bundle);
  for (const k1 of KINDS) for (const k2 of KINDS) {
    if (k1 === k2) continue;
    assert.equal(X.verifySignedPrekey(idB, pks[k1], k2), false, `${k1} as ${k2} (label kept)`);
    assert.equal(X.verifySignedPrekey(idB, { ...pks[k1], kind: k2 }, k2), false, `${k1} relabelled ${k2}`);
  }
});

test("PV-P6-CTX: the device's signature on the same fields under any other context is not a prekey signature", async () => {
  const { bob, bundle } = setup();
  const idB = X.publicIdentity(bob);
  const pk = bundle.spk;
  const fields = { v: PROTO, kind: pk.kind, id: pk.id, pub: pk.pub, userId: "bob", deviceId: "b1" };
  for (const ctx of [`${PROTO}/initial-message`, `${PROTO}/identity-binding`, `${PROTO}/capabilities`, "some-other-protocol/v1", ""]) {
    const sig = await oracleSign(ctx, fields, bob);
    assert.equal(X.verifySignedPrekey(idB, { ...pk, signature: sig }, pk.kind), false, `context ${JSON.stringify(ctx)} accepted as prekey`);
  }
  const ok = await oracleSign(`${PROTO}/prekey`, fields, bob);
  assert.equal(X.verifySignedPrekey(idB, { ...pk, signature: ok }, pk.kind), true, "control: prekey context");
  // I3C-F2: the generic signing API enforces the separation itself — reserved and unlisted contexts are refused.
  for (const ctx of [`${PROTO}/prekey`, `${PROTO}/initial-message`, `${PROTO}/identity-binding`, `${PROTO}/capabilities`, PROTO]) {
    await assert.rejects(X.signHybridWithIdentityAsync(ctx, fields, bob), /signing_context_reserved/, `generic API signed under ${ctx}`);
  }
  for (const ctx of ["some-other-protocol/v1", "", "sentient-witness-v0-experimental/cosignature"]) {
    await assert.rejects(X.signHybridWithIdentityAsync(ctx, fields, bob), /signing_context_not_permitted|signing_context_reserved/, `generic API signed under ${JSON.stringify(ctx)}`);
  }
});

test("PV-P6-DEVICE: a genuine prekey of (bob,b1) does not verify for another device of bob or another user", () => {
  const { bob, bundle } = setup();
  const b2 = X.newDeviceIdentity("bob", "b2");
  const eve = X.newDeviceIdentity("eve", "b1");
  for (const [kind, pk] of Object.entries(prekeysOf(bundle))) {
    assert.equal(X.verifySignedPrekey(X.publicIdentity(b2), pk, kind), false, `${kind} for bob/b2`);
    assert.equal(X.verifySignedPrekey(X.publicIdentity(eve), pk, kind), false, `${kind} for eve/b1`);
    // same signing keys but the identity claims another device: the statement names the device
    assert.equal(X.verifySignedPrekey({ ...X.publicIdentity(bob), deviceId: "b2" }, pk, kind), false, `${kind} with deviceId b2`);
  }
});

test("PV-P6-INIT: initiate() refuses a prekey not signed by the pinned device", () => {
  const { alice, bob, pre, bundle } = setup();
  const other = X.generatePrekeys(X.newDeviceIdentity("bob", "b2"), { oneTimeCount: 1 }).bundle(0);
  const exp = X.publicIdentity(bob);
  const cases = { spk: "spk_signature", pqspk: "pqspk_signature", opk: "opk_signature", pqopk: "pqopk_signature" };
  for (const [slot, code] of Object.entries(cases)) {
    const b = { ...clone(bundle), [slot]: clone(other[slot]) };
    assert.throws(() => X.initiate({ self: alice, bundle: b, expectedResponder: exp, plaintext: "x" }),
      (e) => e.code === code || String(e.message).includes(code), `${slot} from another device accepted`);
  }
  const r = X.initiate({ self: alice, bundle: pre.bundle(1), expectedResponder: exp, plaintext: "x" });
  assert.ok(r.message.opkId && r.message.pqpkKind === "mlkem768-one-time", "control: genuine one-time bundle");
});

test("PV-P4-INJ: one accepted session per one-time initial message; the replay is refused", () => {
  const { alice, bob, pre, bundle } = setup();
  const a = X.initiate({ self: alice, bundle, expectedResponder: X.publicIdentity(bob), plaintext: "inj" });
  const expI = X.publicIdentity(alice);
  const r1 = X.respond({ self: bob, store: clone(pre.store), message: a.message, expectedInitiator: expI });
  assert.equal(r1.plaintext, "inj");
  assert.equal(r1.store.opks[a.message.opkId], undefined, "OPK deleted on acceptance");
  assert.equal(r1.store.pqopks[a.message.pqpkId], undefined, "PQOPK deleted on acceptance");
  assert.throws(() => X.respond({ self: bob, store: r1.store, message: a.message, expectedInitiator: expI }), /opk|replay/i);
  // a second, distinct initiator session on the other OPK is accepted (acceptance is per session, not per peer)
  const a2 = X.initiate({ self: alice, bundle: pre.bundle(1), expectedResponder: X.publicIdentity(bob), plaintext: "inj2" });
  assert.notEqual(a2.message.ek, a.message.ek);
  assert.equal(X.respond({ self: bob, store: r1.store, message: a2.message, expectedInitiator: expI }).plaintext, "inj2");
});

test("PV-MIXED: the code admits two mixed one-time combinations that the ProVerif models do not cover", () => {
  const { alice, bob, pre } = setup();
  const exp = X.publicIdentity(bob);
  const full = pre.bundle(0);
  const { pqopk, ...opkOnly } = clone(full);
  const m1 = X.initiate({ self: alice, bundle: opkOnly, expectedResponder: exp, plaintext: "x" }).message;
  assert.ok(m1.opkId && m1.pqpkKind === "mlkem768-signed", "OPK + signed ML-KEM prekey");
  const { opk, ...pqopkOnly } = clone(full);
  const m2 = X.initiate({ self: alice, bundle: pqopkOnly, expectedResponder: exp, plaintext: "x" }).message;
  assert.ok(!m2.opkId && m2.pqpkKind === "mlkem768-one-time", "PQOPK without OPK");
  // both are accepted, and neither is treated as last-resort (no seenInitial record)
  for (const m of [m1, m2]) {
    const r = X.respond({ self: bob, store: clone(pre.store), message: m, expectedInitiator: X.publicIdentity(alice) });
    assert.equal(r.plaintext, "x");
    assert.equal(r.store.seenInitial.length, 0, "mixed message is not recorded as last-resort");
  }
});
