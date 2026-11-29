// Captures test/vectors/triple-ratchet-v1.json (fixed-randomness transcript digests for sentient-tr-v1).
// Re-run ONLY for an intentional wire-format change (and bump the protocol id).
import { writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { x25519 } from "@noble/curves/ed25519.js";
import * as R from "../dist/experimental/ratchet.js";
function detRand(seed0) { let seed = seed0; return (n) => { const o = new Uint8Array(n); for (let i = 0; i < n; i++) { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; o[i] = seed >>> 24; } return o; }; }
const seed = 20261129, turns = 64;
const rand = detRand(seed);
const skEc = new Uint8Array(32).fill(7), skPq = new Uint8Array(32).fill(8), ad = new Uint8Array([1, 2, 3]), spkPriv = new Uint8Array(32).fill(9);
const spkPub = x25519.getPublicKey(spkPriv);
let a = R.initInitiator({ skEc, skPq, ad, responderRatchetPub: spkPub, rand });
let b = R.initResponder({ skEc, skPq, ad, ratchetKeyPair: { pub: spkPub, priv: spkPriv } });
const digests = [];
for (let t = 0; t < turns; t++) {
  const fromA = t % 2 === 0;
  const r = R.encrypt(fromA ? a : b, `vector ${t}`, rand);
  if (fromA) a = r.state; else b = r.state;
  digests.push(createHash("sha256").update(JSON.stringify(r.message)).digest("hex"));
  const d = R.decrypt(fromA ? b : a, r.message, rand);
  if (fromA) b = d.state; else a = d.state;
}
writeFileSync(new URL("../test/vectors/triple-ratchet-v1.json", import.meta.url), JSON.stringify({ protocol: R.RATCHET_PROTOCOL, seed, turns, expected: { epochA: a.pq.epoch, epochB: b.pq.epoch, digests } }, null, 1) + "\n");
console.log("epochs", a.pq.epoch, b.pq.epoch);
