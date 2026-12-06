#!/usr/bin/env node
// Category I6 - COMPLETE STATE-SPACE VERIFICATION of the witness quorum model.
//
// Why this file exists. The same property was written twice for symbolic
// provers and neither produced a verdict in this environment:
//   * formal/key-transparency/kt-witness-quorum.spthy (Tamarin 1.12.0): the WSL
//     VM died during source saturation on every attempt;
//   * formal/key-transparency/pv-i6-witness-quorum.pv (ProVerif 2.05): the model
//     parses and runs, but the monitor's equality/inequality tests make the
//     query undecidable ("cannot be proved"), which is NOT a pass and is not
//     recorded as one.
// Neither is a security result. This file establishes the property by a
// different, complete method for the ABSTRACT MODEL the architecture relies on.
//
// THE MODEL, stated exactly.
//   * A malicious log offers each witness ONE root at ONE size. Witness w is
//     shown view v(w) in {A, B}; A and B are different roots at the same size.
//   * An HONEST witness cosigns exactly the root it was shown (append-only: it
//     never cosigns two roots at one size, which is what `witnessCosign`
//     enforces by returning evidence instead).
//   * A CORRUPT witness cosigns both roots.
//   * A CLIENT is a q-subset of the n configured witnesses and accepts root A
//     when all q of its witnesses cosigned A (root B likewise). Every q-subset
//     is a policy the configuration can name, and the configuration does not
//     choose which clients exist: the attacker does.
//   * At most f witnesses are corrupt.
//
// THE ENUMERATION IS COMPLETE: over all view assignments (2^n), all corruption
// sets of size <= f, and all pairs of q-subset clients (C(n,q)^2), so a negative
// answer is a proof for this model, not a sample. The claim proved is exactly
//      no split view  <=>  2q - n > f
// which is the arithmetic in `analyzeQuorumPolicy`/`analyzeWitnessConfig`.
//
// Usage: node tools/fv-i6/quorum-exhaustive.mjs
import { analyzeQuorumPolicy, meetsWitnessedActivationFloor } from "../../dist/experimental/witness.js";

const subsets = (n, k) => {
  const out = [];
  const pick = (start, acc) => {
    if (acc.length === k) { out.push([...acc]); return; }
    for (let i = start; i < n; i++) { acc.push(i); pick(i + 1, acc); acc.pop(); }
  };
  pick(0, []);
  return out;
};

// Complete search: does ANY view assignment plus corruption set of size <= f
// let two clients accept DIFFERENT roots at the same size?
function splitViewPossible(n, q, f) {
  const quorums = subsets(n, q);
  const corruptSets = [];
  for (let k = 0; k <= f; k++) corruptSets.push(...subsets(n, k));
  for (const corrupt of corruptSets) {
    const isCorrupt = new Set(corrupt);
    for (let views = 0; views < (1 << n); views++) {
      const shown = (w) => ((views >> w) & 1 ? "B" : "A");
      const cosigned = (w, root) => isCorrupt.has(w) || shown(w) === root;
      let acceptsA = false;
      let acceptsB = false;
      for (const Q of quorums) {
        if (Q.every((w) => cosigned(w, "A"))) acceptsA = true;
        if (Q.every((w) => cosigned(w, "B"))) acceptsB = true;
      }
      if (acceptsA && acceptsB) return { possible: true, corrupt, views, quorums };
    }
  }
  return { possible: false };
}

let checked = 0;
let mismatches = 0;
const report = [];

for (let n = 2; n <= 6; n++) {
  for (let q = 1; q <= n; q++) {
    for (let f = 0; f <= n; f++) {
      const { possible } = splitViewPossible(n, q, f);
      const intersection = Math.max(0, 2 * q - n);
      const expected = !(intersection > f); // possible iff the intersection is covered by corrupt witnesses
      const shipping = analyzeQuorumPolicy({ witnesses: n, quorum: q, malicious: f, operators: n });
      checked++;
      if (possible !== expected) {
        mismatches++;
        console.log(`MISMATCH model: n=${n} q=${q} f=${f}: enumeration says possible=${possible}, formula says ${expected}`);
      }
      if (shipping.preventsEquivocation !== !expected) {
        mismatches++;
        console.log(`MISMATCH shipping: n=${n} q=${q} f=${f}: analyzeQuorumPolicy prevents=${shipping.preventsEquivocation}, enumeration says prevents=${!expected}`);
      }
      // `analyzeQuorumPolicy` returns its refusal shape (intersection 0) when the
      // corruption assumption already covers the quorum (f >= q). The enumeration
      // agrees a split is possible there; the intersection field is not populated.
      if (f < q && shipping.intersection !== intersection) {
        mismatches++;
        console.log(`MISMATCH intersection: n=${n} q=${q}: ${shipping.intersection} != ${intersection}`);
      }
      if (n === 4) report.push(`n=4 q=${q} f=${f}: split ${possible ? "POSSIBLE" : "IMPOSSIBLE"} (intersection ${intersection})`);
    }
  }
}

// The selected topology, stated explicitly.
const topo = splitViewPossible(4, 3, 1);
const topoOk = topo.possible === false;
const floor = meetsWitnessedActivationFloor({ witnesses: 4, quorum: 3, malicious: 1, operators: 4 });
const topoControl1 = splitViewPossible(4, 2, 0); // disjoint quorums, no corruption needed
const topoControl2 = splitViewPossible(4, 3, 2); // 3-of-4 with two corrupt witnesses
const controlsOk = topoControl1.possible === true && topoControl2.possible === true;

console.log("n=4 rows:");
for (const r of report) console.log("  " + r);
console.log(`\n3-of-4 with one corrupt witness: split view ${topo.possible ? "POSSIBLE" : "IMPOSSIBLE"}`);
console.log(`control A (2-of-4, zero corrupt): split view ${topoControl1.possible ? "POSSIBLE (as required)" : "IMPOSSIBLE (control did not move)"}`);
console.log(`control B (3-of-4, two corrupt): split view ${topoControl2.possible ? "POSSIBLE (as required)" : "IMPOSSIBLE (control did not move)"}`);
console.log(`activation floor 3-of-4: ${floor.ok ? "ok" : "refused"}`);
console.log(`\nchecked=${checked} mismatches=${mismatches}`);
const pass = mismatches === 0 && topoOk && controlsOk && floor.ok;
console.log(`RESULT: ${pass ? "VERIFIED (exhaustive over the stated model, with both controls moving)" : "FAILED"}`);
process.exit(pass ? 0 : 1);
