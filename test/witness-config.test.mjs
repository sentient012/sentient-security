// F-04 / PMA-06 (0.9.0): dynamic witness trust. Several separately keyed test witnesses (three operators), a signed
// configuration chain with root threshold, quorum/operator rules, rotation, revocation, outage, rollback, invalid
// updates and a compromised witness.
import test from "node:test";
import assert from "node:assert/strict";
import * as W from "../dist/experimental/witness.js";
import * as T from "../dist/experimental/transparency.js";
import { newDeviceSeeds, signingKeysFromSeeds, toB64 } from "../dist/business/core.js";

const keys = () => signingKeysFromSeeds(newDeviceSeeds());
const pub = (id, k, field = "witnessId") => ({ [field]: id, ed25519_public_key: toB64(k.ed25519PublicKey), ml_dsa_public_key: toB64(k.mlDsaPublicKey) });
const logKeys = keys();
const logKey = { logId: "log-1", ed25519_public_key: toB64(logKeys.ed25519PublicKey), ml_dsa_public_key: toB64(logKeys.mlDsaPublicKey) };
const witnesses = { a: keys(), b: keys(), c: keys(), a2: keys() };
const roots = { r1: keys(), r2: keys(), r3: keys() };
const now = new Date();
const later = (d) => new Date(now.getTime() + d * 86400e3).toISOString();
const sth = (size, root) => T.signTreeHead({ logId: "log-1", size, root, timestamp: now.toISOString() }, logKeys);
const cosign = (id, head) => W.witnessCosign({ witnessId: id, witnessKeys: witnesses[id], logKey, last: null, next: head, consistency: [] }).cosignature;

function body(version, prev, over = {}) {
  return {
    v: W.WITNESS_CONFIG_PROTOCOL, logId: "log-1", version, prevHash: prev ? W.configHash(prev) : null, issuedAt: now.toISOString(), expiresAt: later(90),
    quorum: 2, minOperators: 2,
    witnesses: [
      { ...pub("a", witnesses.a), operator: "sentient", independent: false, validFrom: later(-1) },
      { ...pub("b", witnesses.b), operator: "org-b", independent: true, validFrom: later(-1) },
      { ...pub("c", witnesses.c), operator: "org-c", independent: true, validFrom: later(-1) },
    ],
    roots: { keys: [pub("r1", roots.r1, "rootId"), pub("r2", roots.r2, "rootId"), pub("r3", roots.r3, "rootId")], threshold: 2 },
    ...over,
  };
}
const sign = (b, ids) => W.signWitnessConfig(b, ids.map((id) => ({ rootId: id, keys: roots[id] })));
const v1 = sign(body(1, null), ["r1", "r2"]);
const head = sth(10, "aa".repeat(32));

test("bootstrap: pinned hash and root threshold", () => {
  assert.deepEqual(W.verifyBootstrapConfig(v1, W.configHash(v1)), { ok: true });
  assert.equal(W.verifyBootstrapConfig(v1, "00".repeat(32)).reason, "pinned_hash");
  assert.equal(W.verifyBootstrapConfig(sign(body(1, null), ["r1"]), W.configHash(v1)).reason, "signatures");
});

test("valid quorum from two operators; insufficient quorum; one operator twice does not count as two", () => {
  assert.ok(W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("a", head), cosign("b", head)], config: v1 }).ok);
  assert.equal(W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("b", head)], config: v1 }).reason, "quorum");
  // Witness outage: two of three suffice; with only one available the head is NOT accepted (no silent fallback).
  assert.ok(W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("b", head), cosign("c", head)], config: v1 }).ok);
  const sameOp = sign(body(1, null, { witnesses: [...body(1, null).witnesses, { ...pub("a2", witnesses.a2), operator: "sentient", independent: false, validFrom: later(-1) }] }), ["r1", "r2"]);
  const r = W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("a", head), cosign("a2", head)], config: sameOp });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "operators", "Sentient-operated witnesses are never counted as independent of each other");
});

test("conflicting checkpoints: cosignatures for another root do not count; a split view is evidence", () => {
  const other = sth(10, "bb".repeat(32));
  assert.equal(W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("a", other), cosign("b", other)], config: v1 }).ok, false);
  const decision = W.witnessCosign({ witnessId: "b", witnessKeys: witnesses.b, logKey, last: head, next: other, consistency: [] });
  assert.equal(decision.status, "evidence");
  assert.ok(W.verifyEquivocationEvidence(decision.evidence, logKey, pub("b", witnesses.b)));
});

test("updates: chain, threshold, rollback, expiry, weakening and key substitution rules", () => {
  const v2 = sign(body(2, v1, { quorum: 3, minOperators: 3 }), ["r1", "r3"]);
  assert.ok(W.verifyWitnessConfigUpdate(v1, v2).ok, "stronger config with 2 of 3 roots");
  assert.equal(W.verifyWitnessConfigUpdate(v2, v1).reason, "rollback");
  assert.equal(W.verifyWitnessConfigUpdate(v1, sign(body(3, v1), ["r1", "r2"])).reason, "chain", "no version skipping");
  assert.equal(W.verifyWitnessConfigUpdate(v1, sign(body(2, null), ["r1", "r2"])).reason, "chain", "wrong prevHash");
  assert.equal(W.verifyWitnessConfigUpdate(v1, sign(body(2, v1), ["r1"])).reason, "signatures", "below root threshold");
  assert.equal(W.verifyWitnessConfigUpdate(v1, sign(body(2, v1, { issuedAt: later(-10), expiresAt: later(-1) }), ["r1", "r2"])).reason, "expired");
  // A compromised root pair tries to weaken trust: quorum 1 / drop an independent witness.
  assert.equal(W.verifyWitnessConfigUpdate(v1, sign(body(2, v1, { quorum: 1, minOperators: 1 }), ["r1", "r2"])).reason, "weakening_needs_all_roots");
  const dropB = body(2, v1, { witnesses: body(1, null).witnesses.filter((w) => w.witnessId !== "b") });
  assert.equal(W.verifyWitnessConfigUpdate(v1, sign(dropB, ["r1", "r2"])).reason, "weakening_needs_all_roots");
  assert.ok(W.verifyWitnessConfigUpdate(v1, sign(dropB, ["r1", "r2", "r3"])).ok, "all roots may deliberately weaken");
  // Key substitution under an existing id is refused (rotation must use a new id).
  const swapped = body(2, v1, { witnesses: body(1, null).witnesses.map((w) => (w.witnessId === "b" ? { ...w, ...pub("b", witnesses.a2) } : w)) });
  assert.equal(W.verifyWitnessConfigUpdate(v1, sign(swapped, ["r1", "r2"])).reason, "witness_key_changed");
  // Garbage
  assert.equal(W.verifyWitnessConfigUpdate(v1, { v: "x" }).reason, "shape");
});

test("rotation and revocation: a revoked (compromised) witness stops counting; revocation is permanent; roots rotate", () => {
  const rotated = body(2, v1, {
    witnesses: [
      ...body(1, null).witnesses.map((w) => (w.witnessId === "a" ? { ...w, revokedAt: now.toISOString() } : w)),
      { ...pub("a2", witnesses.a2), operator: "sentient", independent: false, validFrom: later(-1) },
    ],
  });
  const v2 = sign(rotated, ["r1", "r2"]);
  assert.ok(W.verifyWitnessConfigUpdate(v1, v2).ok);
  const t = new Date(now.getTime() + 1000);
  assert.equal(W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("a", head), cosign("b", head)], config: v2, now: t }).ok, false, "revoked witness ignored");
  assert.ok(W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("a2", head), cosign("b", head)], config: v2, now: t }).ok, "rotated key counts");
  const unrevoke = sign(body(3, v2, { witnesses: [...body(1, null).witnesses, { ...pub("a2", witnesses.a2), operator: "sentient", independent: false, validFrom: later(-1) }] }), ["r1", "r2"]);
  assert.equal(W.verifyWitnessConfigUpdate(v2, unrevoke).reason, "unrevoke");
  // Root rotation: v3 names new roots (signed by the old threshold); v4 must then be signed by the NEW roots.
  const newRoot = keys();
  const v3 = sign(body(3, v2, { witnesses: v2.witnesses, roots: { keys: [pub("n1", newRoot, "rootId")], threshold: 1 } }), ["r1", "r2"]);
  assert.ok(W.verifyWitnessConfigUpdate(v2, v3).ok);
  const v4old = sign(body(4, v3, { witnesses: v2.witnesses, roots: v3.roots }), ["r1", "r2"]);
  assert.equal(W.verifyWitnessConfigUpdate(v3, v4old).reason, "signatures", "retired roots can no longer sign");
  const v4 = W.signWitnessConfig(body(4, v3, { witnesses: v2.witnesses, roots: v3.roots }), [{ rootId: "n1", keys: newRoot }]);
  assert.ok(W.verifyWitnessConfigUpdate(v3, v4).ok);
});

test("an expired configuration accepts no head (clients must fetch the successor)", () => {
  const short = sign(body(1, null, { issuedAt: later(-2), expiresAt: later(-1) }), ["r1", "r2"]);
  assert.equal(W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("a", head), cosign("b", head)], config: short }).reason, "config_expired");
});

test("exercise: bootstrap (one Sentient witness, quorum 1) -> onboard two independent test operators -> quorum 2 -> outages -> split view", () => {
  const boot = sign({ ...body(1, null), quorum: 1, minOperators: 1, witnesses: [body(1, null).witnesses[0]] }, ["r1", "r2"]);
  assert.ok(W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("a", head)], config: boot }).ok, "bootstrap: the deployed same-operator state");
  // Onboarding independent operators keeps quorum 1 first (strengthening: more witnesses), then raises it.
  const onboard = sign({ ...body(2, boot), quorum: 1, minOperators: 1 }, ["r1", "r2"]);
  const u1 = W.verifyWitnessConfigUpdate(boot, onboard);
  assert.ok(u1.ok, "adding independently keyed witnesses is a strengthening update (root threshold)");
  const raised = sign(body(3, onboard), ["r2", "r3"]);
  const u2 = W.verifyWitnessConfigUpdate(onboard, raised);
  assert.ok(u2.ok, "quorum 2 / two operators");
  // Healthy: Sentient + one independent operator.
  assert.ok(W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("a", head), cosign("b", head)], config: raised }).ok);
  // Outage of one independent operator: the other independent one still makes quorum.
  assert.ok(W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("a", head), cosign("c", head)], config: raised }).ok);
  // Outage of both independent operators: fail closed (Sentient alone is no longer enough).
  assert.equal(W.verifyCosignedHeadWithConfig({ head, cosignatures: [cosign("a", head)], config: raised }).ok, false);
  // Going back to the bootstrap config is a rollback; lowering quorum needs every root.
  assert.equal(W.verifyWitnessConfigUpdate(raised, boot).reason, "rollback");
  assert.equal(W.verifyWitnessConfigUpdate(raised, sign({ ...body(4, raised), quorum: 1, minOperators: 1 }, ["r1", "r2"])).reason, "weakening_needs_all_roots");
  // Split view: two signed heads of the same size with different roots are evidence against the log.
  assert.equal(W.detectSplitView(sth(10, "aa".repeat(32)), sth(10, "bb".repeat(32)), logKey), "split_view");
});
