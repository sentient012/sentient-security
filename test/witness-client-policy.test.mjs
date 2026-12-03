// SMAX-002 — the client failure policy for key-transparency heads, as executable tests.
//
// The primitives (witnessCosign, verifyCosignedHead, verifyWitnessConfigUpdate, evaluateTreeHead) already had coverage in
// test/witness-config.test.mjs and test/transparency.test.mjs. What was missing was a single decision function that a
// client actually calls, and tests for every state the audit enumerated: witness outage, insufficient quorum,
// inconsistent checkpoints, stale checkpoints, unknown witness key, revoked witness key, suspected split view,
// directory manipulation, network interruption, first contact and continuation of an already-verified session.
//
// The policy must never fail open silently, and it must distinguish an established safe session from a new or changed
// identity key. Each test below is one of those states.
import test from "node:test";
import assert from "node:assert/strict";
import * as W from "../dist/experimental/witness.js";
import * as T from "../dist/experimental/transparency.js";
import { newDeviceSeeds, signingKeysFromSeeds, toB64 } from "../dist/business/core.js";

const keys = () => signingKeysFromSeeds(newDeviceSeeds());
const pub = (id, k, field = "witnessId") => ({ [field]: id, ed25519_public_key: toB64(k.ed25519PublicKey), ml_dsa_public_key: toB64(k.mlDsaPublicKey) });
const logKeys = keys();
const logKey = { logId: "log-1", ed25519_public_key: toB64(logKeys.ed25519PublicKey), ml_dsa_public_key: toB64(logKeys.mlDsaPublicKey) };
const witnesses = { a: keys(), b: keys(), c: keys(), stranger: keys() };
const roots = { r1: keys(), r2: keys() };
const now = new Date();
const later = (d) => new Date(now.getTime() + d * 86400e3).toISOString();
const sth = (size, root) => T.signTreeHead({ logId: "log-1", size, root, timestamp: now.toISOString() }, logKeys);
const cosign = (id, head) => W.witnessCosign({ witnessId: id, witnessKeys: witnesses[id], logKey, last: null, next: head, consistency: [] }).cosignature;

function config(over = {}) {
  const body = {
    v: W.WITNESS_CONFIG_PROTOCOL, logId: "log-1", version: 1, prevHash: null, issuedAt: now.toISOString(), expiresAt: later(90),
    quorum: 2, minOperators: 2,
    witnesses: [
      { ...pub("a", witnesses.a), operator: "sentient", independent: false, validFrom: later(-1) },
      { ...pub("b", witnesses.b), operator: "org-b", independent: true, validFrom: later(-1) },
      { ...pub("c", witnesses.c), operator: "org-c", independent: true, validFrom: later(-1) },
    ],
    roots: { keys: [pub("r1", roots.r1, "rootId"), pub("r2", roots.r2, "rootId")], threshold: 2 },
    ...over,
  };
  return W.signWitnessConfig(body, [{ rootId: "r1", keys: roots.r1 }, { rootId: "r2", keys: roots.r2 }]);
}
const cfg = config();

/**
 * A genuine signed head plus real cosignatures over that exact head, and (when there is a prior head) the consistency
 * proof that the log only appended. `first` and `second` accept a number or `{ size }`.
 */
const sizeOf = (x) => (typeof x === "number" ? x : x.size);
function heads(first, second, cosigners = ["a", "b"]) {
  const firstSize = first ? sizeOf(first) : 0;
  const secondSize = sizeOf(second);
  const tree = new T.MerkleTree(Array.from({ length: secondSize }, (_, i) => T.leafHash(`entry-${i + 1}`)));
  const next = sth(secondSize, T.hashToHex(tree.root(secondSize)));
  const pinned = first ? sth(firstSize, T.hashToHex(tree.root(firstSize))) : null;
  const consistency = first ? tree.consistencyProof(firstSize, secondSize) : [];
  const cosignatures = cosigners.map((id) => {
    // The witness only cosigns a head it can verify under the pinned log key, so the real signed head is what goes in.
    const d = W.witnessCosign({ witnessId: id, witnessKeys: witnesses[id], logKey, last: null, next, consistency: [] });
    assert.equal(d.status, "cosigned", `witness ${id} must cosign a valid head`);
    return d.cosignature;
  });
  return { pinned, next, consistency, cosignatures };
}

const evaluate = (h, over = {}) => W.evaluateDirectoryTrust({
  head: h.next, cosignatures: h.cosignatures, config: cfg, pinnedHead: h.pinned, consistency: h.consistency,
  // `h.logKey` lets a case substitute a wrong log key; `...over` still wins last.
  logKey: h.logKey ?? logKey, now, ...over,
});

test("policy: first contact is allowed but reported as first contact, never as a verified identity", () => {
  const h = heads(null, { size: 8 });
  const d = evaluate(h);
  assert.equal(d.allow, true);
  assert.equal(d.basis, "first_contact", "a TOFU first look is not a verified continuation");
  // …and it is a real quorum decision, not a bypass.
  assert.deepEqual([...d.witnesses].sort(), ["a", "b"]);
  assert.equal(d.operators, 2);
});

test("policy: an established session continues only on a cosigned, append-only extension", () => {
  const h = heads({ size: 5 }, { size: 9 });
  const d = evaluate(h);
  assert.equal(d.allow, true);
  assert.equal(d.basis, "verified_continuation");
});

test("policy: insufficient quorum is refused and reports how short it was", () => {
  const h = heads(null, { size: 8 }, ["a"]); // one cosignature, quorum is 2
  const d = evaluate(h);
  assert.equal(d.allow, false);
  assert.equal(d.reason, "quorum_short");
  assert.equal(d.detail.count, 1);
  assert.equal(d.detail.quorum, 2);
});

test("policy: the same operator twice is not two witnesses — refused when the configuration is signed", () => {
  // A configuration whose live witnesses all belong to ONE operator can never be signed: the operator floor is checked
  // when the configuration is created, which is strictly stronger than catching it at head-acceptance time. Two
  // services under one operator are one operator, and the software refuses to pretend otherwise.
  assert.throws(
    () => config({
      minOperators: 2,
      quorum: 2,
      witnesses: [
        { ...pub("a", witnesses.a), operator: "one-org", independent: false, validFrom: later(-1) },
        { ...pub("b", witnesses.b), operator: "one-org", independent: true, validFrom: later(-1) },
      ],
    }),
    (e) => /config_operators_unreachable/.test(e.message),
    "a configuration that only one operator can satisfy must not exist",
  );
  // And a configuration is also refused when its quorum exceeds the number of live witnesses (an unavoidable outage).
  assert.throws(
    () => config({
      quorum: 3,
      witnesses: [
        { ...pub("a", witnesses.a), operator: "sentient", independent: false, validFrom: later(-1) },
        { ...pub("b", witnesses.b), operator: "org-b", independent: true, validFrom: later(-1) },
      ],
    }),
    (e) => /config_quorum_unreachable/.test(e.message),
  );
});

test("policy: an inconsistent checkpoint (bad consistency proof) is refused", () => {
  const h = heads({ size: 5 }, { size: 9 });
  const d = evaluate({ ...h, consistency: [] }); // the proof that the log only appended is missing
  assert.equal(d.allow, false);
  assert.equal(d.reason, "head_inconsistent");
});

test("policy: a stale checkpoint is refused rather than silently accepted", () => {
  const h = heads(null, { size: 8 });
  const d = W.evaluateDirectoryTrust({
    head: h.next, cosignatures: h.cosignatures, config: cfg, pinnedHead: null, logKey,
    now: new Date(now.getTime() + 3 * 86400e3), // three days later; the head is older than the 24h freshness limit
  });
  assert.equal(d.allow, false);
  assert.equal(d.reason, "head_stale");
});

test("policy: an unknown witness key never counts, and is reported instead of vanishing", () => {
  const h = heads(null, { size: 8 }, ["a", "stranger"]);
  const d = evaluate(h);
  // The stranger is not in the configuration, so it cannot make up the quorum…
  assert.equal(d.allow, false);
  assert.equal(d.reason, "quorum_short");
  assert.deepEqual(d.detail.unknownWitnesses, ["stranger"], "the stranger is visible to monitoring");
  // …and when a real quorum exists, the stranger still does not count but is still reported.
  const ok = evaluate(heads(null, { size: 8 }, ["a", "b", "stranger"]));
  assert.equal(ok.allow, true);
  assert.equal(ok.witnesses.length, 2);
  assert.deepEqual(ok.unaccountedWitnesses, ["stranger"]);
});

test("policy: a revoked witness key stops counting from its revocation time", () => {
  const revoked = config({
    witnesses: [
      { ...pub("a", witnesses.a), operator: "sentient", independent: false, validFrom: later(-1), revokedAt: later(-0.5) },
      { ...pub("b", witnesses.b), operator: "org-b", independent: true, validFrom: later(-1) },
      { ...pub("c", witnesses.c), operator: "org-c", independent: true, validFrom: later(-1) },
    ],
  });
  // `a` signed, but `a` was revoked before now, so only `b` counts and the quorum of 2 is not met.
  const h = heads(null, { size: 8 }, ["a", "b"]);
  const d = W.evaluateDirectoryTrust({ head: h.next, cosignatures: h.cosignatures, config: revoked, pinnedHead: null, logKey, now });
  assert.equal(d.allow, false);
  assert.equal(d.reason, "quorum_short");
  assert.deepEqual(d.detail.inactiveWitnesses, ["a"]);
  // With `c` also signing, the honest quorum is met without the revoked witness.
  const ok = W.evaluateDirectoryTrust({ head: h.next, cosignatures: heads(null, { size: 8 }, ["a", "b", "c"]).cosignatures, config: revoked, pinnedHead: null, logKey, now });
  assert.equal(ok.allow, true);
  assert.ok(!ok.witnesses.includes("a"), "a revoked witness is never part of an accepted quorum");
});

test("policy: a suspected split view is refused, and an unverifiable head is not read as consent", () => {
  const left = sth(10, "aa".repeat(32));
  const right = sth(10, "bb".repeat(32));
  assert.equal(W.detectSplitView(left, right, logKey), "split_view");
  // A head that does not verify under the pinned log key gives NO answer, which is not the same as agreement.
  const forged = { ...right, root: "cc".repeat(32) };
  assert.equal(W.detectSplitView(left, forged, logKey), "unverifiable");
  assert.equal(W.detectSplitView(left, null, logKey), "unverifiable");
  // A rollback-shaped pair is reported through evaluateTreeHead, which the policy turns into a refusal.
  const leaves = Array.from({ length: 12 }, (_, i) => T.leafHash(`rollback-${i + 1}`));
  const tree = new T.MerkleTree(leaves);
  const pinned = sth(9, T.hashToHex(tree.root(9)));
  const shorter = sth(4, T.hashToHex(tree.root(4)));
  const rolled = W.witnessCosign({ witnessId: "a", witnessKeys: witnesses.a, logKey, last: null, next: shorter, consistency: [] });
  const shortCosigs = [rolled.cosignature, W.witnessCosign({ witnessId: "b", witnessKeys: witnesses.b, logKey, last: null, next: shorter, consistency: [] }).cosignature];
  assert.equal(evaluate({ pinned, next: shorter, consistency: [], cosignatures: shortCosigs }).reason, "head_rollback");
});

test("policy: a directory answer is used only if the entry it names is included in the accepted head", () => {
  const size = 8;
  // `heads` builds its leaves as `entry-<i+1>`, so the same deterministic tree is reproduced here.
  const tree = new T.MerkleTree(Array.from({ length: size }, (_, i) => T.leafHash(`entry-${i + 1}`)));
  const h = heads(null, size);
  const good = { value: "entry-3", index: 2, path: tree.inclusionProof(2, size) };
  const ok = W.evaluateDirectoryTrust({ head: h.next, cosignatures: h.cosignatures, config: cfg, pinnedHead: null, logKey, now, entry: good });
  assert.equal(ok.allow, true, "a key that really is in the cosigned head is usable");
  // The directory hands back a key that is NOT in the log at that position: refused regardless of the quorum.
  const bad = { value: "entry-impostor", index: 2, path: tree.inclusionProof(2, size) };
  const d = W.evaluateDirectoryTrust({ head: h.next, cosignatures: h.cosignatures, config: cfg, pinnedHead: null, logKey, now, entry: bad });
  assert.equal(d.allow, false);
  assert.equal(d.reason, "not_included");
});

test("policy: a changed identity key requires explicit re-verification, never a silent re-trust", () => {
  const h = heads({ size: 5 }, { size: 9 });
  const same = evaluate(h, { identityKey: "KEY-1", expectedIdentityKey: "KEY-1" });
  assert.equal(same.allow, true, "an unchanged key continues");
  const changed = evaluate(h, { identityKey: "KEY-2", expectedIdentityKey: "KEY-1" });
  assert.equal(changed.allow, false);
  assert.equal(changed.reason, "identity_changed");
  // A contact with no prior key is a first contact, not a change.
  assert.equal(evaluate(h, { identityKey: "KEY-2", expectedIdentityKey: null }).allow, true);
});

test("policy: an expired witness configuration accepts no head at all", () => {
  // A configuration cannot be signed with an already-past expiry, so the scenario is a VALID configuration evaluated
  // after it expired. Clients then refuse every head until they fetch a signed successor.
  assert.throws(() => config({ expiresAt: later(-1) }), (e) => /config_dates/.test(e.message),
    "an already-expired configuration cannot be signed");
  const h = heads(null, 8);
  const d = W.evaluateDirectoryTrust({
    head: h.next, cosignatures: h.cosignatures, config: cfg, pinnedHead: null, logKey,
    now: new Date(now.getTime() + 120 * 86400e3), // 120 days later; `cfg` expires at +90 days
    // Freshness is widened so the HEAD is not the reason for refusal: the expired configuration must be.
    maxAgeMs: 200 * 86400e3,
  });
  assert.equal(d.allow, false);
  assert.equal(d.reason, "config_expired");
});

test("policy: every refusal path is a refusal — no input produces allow without a cosigned, included head", () => {
  // A small sweep over the failure dimensions: each one alone must block, never fall through to allow.
  const base = heads(null, { size: 8 });
  const cases = [
    ["no cosignatures", { cosignatures: [] }],
    ["one cosignature", { cosignatures: base.cosignatures.slice(0, 1) }],
    ["garbage cosignatures", { cosignatures: [{ witnessId: "a" }, null, 42] }],
    ["wrong log key", { logKey: { ...logKey, ed25519_public_key: toB64(keys().ed25519PublicKey) } }],
    ["no head", { next: undefined }],
  ];
  for (const [name, over] of cases) {
    const d = evaluate({ ...base, ...over });
    assert.equal(d.allow, false, `${name} must not be allowed`);
    assert.equal(typeof d.reason, "string", `${name} must give a reason`);
  }
});

test("evidence: a mislabelled proof is rejected, and each kind is bound to the head pair that demonstrates it", () => {
  const small = sth(4, "aa".repeat(32));
  const big = sth(9, "bb".repeat(32));
  const twin = sth(4, "cc".repeat(32));
  const signed = (kind, first, second) => {
    const fields = { v: W.WITNESS_PROTOCOL, kind, logId: "log-1", first, second, reportedBy: "a" };
    return { ...fields, signature: { ed25519: "", mlDsa: "" } };
  };
  // Differently sized heads prove nothing about equivocation, even if the document says "equivocation".
  assert.equal(W.verifyEquivocationEvidence(signed("equivocation", small, big), logKey), false,
    "two differently sized heads are not equivocation");
  // The same pair labelled correctly as a rollback is a real proof.
  assert.equal(W.verifyEquivocationEvidence(signed("rollback", big, small), logKey), true);
  // A rollback label on an append is not a proof.
  assert.equal(W.verifyEquivocationEvidence(signed("rollback", small, big), logKey), false);
  // Two heads of equal size with different roots are equivocation.
  assert.equal(W.verifyEquivocationEvidence(signed("equivocation", small, twin), logKey), true);
  // Equal size and equal root is nothing at all.
  assert.equal(W.verifyEquivocationEvidence(signed("equivocation", small, small), logKey), false);
});

test("failure policy is documented for every state the audit enumerated", async () => {
  // The documentation and the code must name the same states. This guards against a policy doc drifting away from
  // the reasons the implementation can actually return.
  const { readFileSync } = await import("node:fs");
  const doc = readFileSync(new URL("../docs/witness-operator-onboarding.md", import.meta.url), "utf8");
  for (const reason of ["head_signature", "head_stale", "head_rollback", "head_equivocation", "head_inconsistent",
    "quorum_short", "operators_short", "config_expired", "not_included", "identity_changed", "network"]) {
    assert.ok(doc.includes(reason), `docs/witness-operator-onboarding.md must document the ${reason} refusal`);
  }
  for (const state of ["outage", "split view", "first contact", "revoked", "unknown witness", "network interruption"]) {
    assert.ok(doc.toLowerCase().includes(state), `the failure policy must cover: ${state}`);
  }
});
