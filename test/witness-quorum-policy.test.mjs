// B4 / SMAX-002 — the quorum security model, as executable analysis.
//
// The audit's finding (O-5, SMAX-002) was that the implementation counted witnesses and quorum but
// never stated, or checked, whether the chosen quorum actually PREVENTS two conflicting checkpoints.
// These tests pin the argument:
//
//   1. two quorums of q out of n intersect in 2q - n witnesses, and prevention requires one of them
//      to be honest;
//   2. 2-of-3 does NOT prevent a split view with one malicious witness (it only permits detection) —
//      the audit explicitly warned against assuming otherwise;
//   3. 3-of-4 and stronger do prevent it under one malicious witness;
//   4. a corruption assumption that already covers the quorum, or a quorum larger than the witness
//      set, is refused;
//   5. the activation floor requires prevention, not detection, and a configuration whose quorum
//      reuses one operator's witnesses cannot report it.
import test from "node:test";
import assert from "node:assert/strict";
import * as W from "../dist/experimental/witness.js";
import { newDeviceSeeds, signingKeysFromSeeds, toB64 } from "../dist/business/core.js";

const keys = () => signingKeysFromSeeds(newDeviceSeeds());
const pub = (id, k) => ({ witnessId: id, ed25519_public_key: toB64(k.ed25519PublicKey), ml_dsa_public_key: toB64(k.mlDsaPublicKey) });
const now = new Date("2026-12-03T00:00:00Z");
const later = (days) => new Date(now.getTime() + days * 86400e3).toISOString();
const witnesses = { a: keys(), b: keys(), c: keys(), d: keys() };
const roots = { r1: keys(), r2: keys() };

function config({ quorum, minOperators = 1, operators }) {
  const body = {
    v: W.WITNESS_CONFIG_PROTOCOL, logId: "log-1", version: 1, prevHash: null,
    issuedAt: now.toISOString(), expiresAt: later(90), quorum, minOperators,
    witnesses: [
      { ...pub("a", witnesses.a), operator: "sentient", independent: false, validFrom: later(-1) },
      { ...pub("b", witnesses.b), operator: operators?.[0] ?? "org-b", independent: true, validFrom: later(-1) },
      { ...pub("c", witnesses.c), operator: operators?.[1] ?? "org-c", independent: true, validFrom: later(-1) },
      ...(operators && operators.length > 2 ? [{ ...pub("d", witnesses.d), operator: operators[2], independent: true, validFrom: later(-1) }] : []),
    ],
    roots: {
      keys: [
        { rootId: "r1", ed25519_public_key: toB64(roots.r1.ed25519PublicKey), ml_dsa_public_key: toB64(roots.r1.mlDsaPublicKey) },
        { rootId: "r2", ed25519_public_key: toB64(roots.r2.ed25519PublicKey), ml_dsa_public_key: toB64(roots.r2.mlDsaPublicKey) },
      ],
      threshold: 2,
    },
  };
  return W.signWitnessConfig(body, [{ rootId: "r1", keys: roots.r1 }, { rootId: "r2", keys: roots.r2 }]);
}

test("quorum: two quorums of q out of n intersect in 2q - n, and prevention needs an honest one", () => {
  const twoOfThree = W.analyzeQuorumPolicy({ witnesses: 3, quorum: 2, malicious: 1, operators: 3 });
  assert.equal(twoOfThree.intersection, 1);
  assert.equal(twoOfThree.toleratedMalicious, 0);
  assert.equal(twoOfThree.preventsEquivocation, false, "2-of-3 with one malicious witness still permits a split view");
  assert.equal(twoOfThree.detectsEquivocation, true, "it permits detection, not prevention");
  assert.equal(twoOfThree.reason, "split_view_possible");

  const honestTwoOfThree = W.analyzeQuorumPolicy({ witnesses: 3, quorum: 2, malicious: 0, operators: 3 });
  assert.equal(honestTwoOfThree.preventsEquivocation, true);
  assert.equal(honestTwoOfThree.ok, true);

  const threeOfFour = W.analyzeQuorumPolicy({ witnesses: 4, quorum: 3, malicious: 1, operators: 4 });
  assert.equal(threeOfFour.intersection, 2);
  assert.equal(threeOfFour.toleratedMalicious, 1);
  assert.equal(threeOfFour.preventsEquivocation, true);

  const twoOfFour = W.analyzeQuorumPolicy({ witnesses: 4, quorum: 2, malicious: 1, operators: 4 });
  assert.equal(twoOfFour.intersection, 0);
  assert.equal(twoOfFour.preventsEquivocation, false);
});

test("quorum: impossible policies are refused, not silently accepted", () => {
  assert.equal(W.analyzeQuorumPolicy({ witnesses: 3, quorum: 4, malicious: 0, operators: 3 }).reason, "quorum_exceeds_witnesses");
  assert.equal(W.analyzeQuorumPolicy({ witnesses: 3, quorum: 2, malicious: 2, operators: 3 }).reason, "quorum_inside_corruption");
  assert.equal(W.analyzeQuorumPolicy({ witnesses: 0, quorum: 1, malicious: 0, operators: 1 }).reason, "shape");
  assert.equal(W.analyzeQuorumPolicy({ witnesses: 1, quorum: 1, malicious: 0, operators: 1 }).reason, "not_a_quorum");
  for (const bad of [undefined, null, {}]) assert.equal(W.analyzeQuorumPolicy(bad).ok, false);
});

test("quorum: the activation floor requires prevention, three witnesses and three operators", () => {
  const threeOfFour = { witnesses: 4, quorum: 3, malicious: 1, operators: 3 };
  assert.deepEqual(W.meetsWitnessedActivationFloor(threeOfFour), { ok: true, structure: true, preventsEquivocation: true });

  const twoOfThree = { witnesses: 3, quorum: 2, malicious: 1, operators: 3 };
  const floor = W.meetsWitnessedActivationFloor(twoOfThree);
  assert.equal(floor.ok, false);
  assert.equal(floor.structure, true);
  assert.equal(floor.preventsEquivocation, false);
  assert.equal(floor.reason, "split_view_possible");

  assert.equal(W.meetsWitnessedActivationFloor({ witnesses: 2, quorum: 1, malicious: 0, operators: 2 }).reason, "structure");
  assert.equal(W.meetsWitnessedActivationFloor({ witnesses: 4, quorum: 3, malicious: 1, operators: 2 }).reason, "structure");
  assert.equal(W.MIN_WITNESSED_WITNESSES, 3);
  assert.equal(W.MIN_WITNESSED_OPERATORS, 3);
});

test("quorum: a configuration that reuses one operator's witnesses cannot report prevention", () => {
  const ok = config({ quorum: 3, operators: ["org-b", "org-c", "org-d"] });
  const analysis = W.analyzeWitnessConfig(ok, now);
  assert.equal(analysis.activeWitnesses, 4);
  assert.equal(analysis.operators, 4);
  assert.equal(analysis.independentOperators, 3);
  assert.equal(analysis.malicious, 1, "the non-independent witness is treated as exposure");
  assert.equal(analysis.preventsEquivocation, true);
  assert.equal(analysis.ok, true);

  // Every witness is spelled with one operator string: one operator, so a quorum of two is already
  // inside the corruption exposure and the configuration cannot claim prevention.
  const colluding = config({ quorum: 2, operators: ["sentient", "sentient"] });
  const weak = W.analyzeWitnessConfig(colluding, now);
  assert.equal(weak.activeWitnesses, 3);
  assert.equal(weak.operators, 1, "one operator however many witnesses it is spelled with");
  assert.equal(weak.independentOperators, 1);
  assert.equal(weak.malicious, 2, "three witnesses less one independent operator");
  assert.equal(weak.ok, false);
  assert.equal(weak.reason, "quorum_inside_corruption");
});
