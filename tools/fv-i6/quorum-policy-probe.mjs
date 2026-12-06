#!/usr/bin/env node
// Category I6 - quorum policy correspondence probe.
//
// `analyzeQuorumPolicy` and `analyzeWitnessConfig` in src/experimental/witness.ts
// claim a specific arithmetic: two quorums of q out of n share at least
// max(0, 2q - n) witnesses, so a split view is prevented iff 2q - n > f.
//
// This probe checks the SHIPPED FUNCTION against that formula over the whole
// small domain, and checks the documented activation floor separately. It is a
// correspondence check, not a proof: the proof is the Tamarin model in
// formal/key-transparency/. The point is that model and code cannot drift
// silently - a change to the threshold logic fails here.
//
//   node tools/fv-i6/quorum-policy-probe.mjs
import {
  analyzeQuorumPolicy,
  analyzeWitnessConfig,
  meetsWitnessedActivationFloor,
} from "../../dist/experimental/witness.js";

let checked = 0;
let failures = 0;
const fail = (msg) => { failures++; console.log(`FAIL: ${msg}`); };

// 1. analyzeQuorumPolicy agrees with the closed form over n = 1..8.
for (let n = 1; n <= 8; n++) {
  for (let q = 1; q <= n; q++) {
    for (let f = 0; f <= n; f++) {
      const a = analyzeQuorumPolicy({ witnesses: n, quorum: q, malicious: f, operators: n });
      const intersection = Math.max(0, 2 * q - n);
      const expectedPrevents = n >= 2 && q <= n && f < q && intersection > f;
      checked++;
      // The refusal shape (f >= q) does not populate `intersection`; only
      // policies that survive the shape checks are compared field by field.
      if (n >= 2 && f < q && a.intersection !== intersection) fail(`n=${n} q=${q}: intersection ${a.intersection} != ${intersection}`);
      if (a.preventsEquivocation !== expectedPrevents) {
        fail(`n=${n} q=${q} f=${f}: preventsEquivocation ${a.preventsEquivocation} != ${expectedPrevents}`);
      }
      if (a.ok !== expectedPrevents) fail(`n=${n} q=${q} f=${f}: ok ${a.ok} != ${expectedPrevents}`);
      if (f < q && a.toleratedMalicious !== Math.max(0, intersection - 1)) {
        fail(`n=${n} q=${q}: toleratedMalicious ${a.toleratedMalicious} != ${Math.max(0, intersection - 1)}`);
      }
    }
  }
}

// 2. The selected topology: four witnesses, 3-of-4, one malicious.
const topo = analyzeQuorumPolicy({ witnesses: 4, quorum: 3, malicious: 1, operators: 4 });
checked++;
if (!topo.ok || topo.intersection !== 2 || topo.toleratedMalicious !== 1) {
  fail(`3-of-4 with one malicious: ${JSON.stringify(topo)}`);
}

// 3. 2-of-3 with one malicious does NOT prevent a split view (the B4 correction).
const weak = analyzeQuorumPolicy({ witnesses: 3, quorum: 2, malicious: 1, operators: 3 });
checked++;
if (weak.preventsEquivocation || weak.intersection !== 1) fail(`2-of-3 f=1 unexpectedly prevents: ${JSON.stringify(weak)}`);

// 4. The witnessed activation floor: 3 witnesses / quorum 2 / 3 operators is
//    truthfully reported as NOT meeting it for one malicious witness.
const floor23 = meetsWitnessedActivationFloor({ witnesses: 3, quorum: 2, malicious: 1, operators: 3 });
checked++;
if (floor23.ok) fail("2-of-3 passes the witnessed activation floor");
const floor34 = meetsWitnessedActivationFloor({ witnesses: 4, quorum: 3, malicious: 1, operators: 4 });
checked++;
if (!floor34.ok) fail("3-of-4 fails the witnessed activation floor");

// 5. analyzeWitnessConfig treats non-independent witnesses as corruption
//    exposure: a 4-witness 3-of-4 config where only 3 operators are
//    independent has exposure 1 and still prevents; marking only 2 independent
//    gives exposure 2 and must stop preventing.
const base = {
  v: "sentient-kt-witness-config-v1", logId: "log-1", version: 1, prevHash: null,
  issuedAt: "2026-01-01T00:00:00Z", expiresAt: "2027-01-01T00:00:00Z",
  quorum: 3, minOperators: 3,
  witnesses: [1, 2, 3, 4].map((i) => ({
    witnessId: `w${i}`, ed25519_public_key: `e${i}`, ml_dsa_public_key: `m${i}`,
    operator: `op${i}`, independent: true, validFrom: "2026-01-01T00:00:00Z",
  })),
  roots: { keys: [{ rootId: "r1", ed25519_public_key: "re", ml_dsa_public_key: "rm" }], threshold: 1 },
};
const now = new Date("2026-06-01T00:00:00Z");
const all4 = analyzeWitnessConfig(base, now);
checked++;
if (!all4.preventsEquivocation || all4.independentOperators !== 4) fail(`all-4-independent: ${JSON.stringify(all4)}`);
const three = analyzeWitnessConfig(
  { ...base, witnesses: base.witnesses.map((w, i) => (i === 3 ? { ...w, independent: false } : w)) }, now);
checked++;
if (!three.preventsEquivocation) fail(`3-of-4 with 3 independent operators should still prevent: ${JSON.stringify(three)}`);
const two = analyzeWitnessConfig(
  { ...base, witnesses: base.witnesses.map((w, i) => (i >= 2 ? { ...w, independent: false } : w)) }, now);
checked++;
if (two.preventsEquivocation) fail(`3-of-4 with 2 independent operators must NOT claim prevention: ${JSON.stringify(two)}`);

console.log(`\nchecked=${checked} failures=${failures}`);
console.log(`RESULT: ${failures === 0 ? "PASS" : "FAIL"}`);
process.exit(failures === 0 ? 0 : 1);
