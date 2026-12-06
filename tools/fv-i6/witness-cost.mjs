#!/usr/bin/env node
// Category I6 - measured cost of one witness cosignature and one client-side
// verification, on this host, against the SHIPPED implementation.
//
// Why: the I13-AUD-03 infrastructure assessment has to say whether the intended
// three-of-four topology can run on free-tier infrastructure. That question is
// decided by real numbers, not by intuition, so this measures the two
// operations a witness performs per head (one ML-DSA-65 sign after verifying
// the log's head) and the operation a client performs per quorum evaluation
// (three to four hybrid verifications).
//
// It measures CPU only. Network, cold start and storage latency are not part of
// this number and are not claimed.
//
//   node tools/fv-i6/witness-cost.mjs [iterations]

import {
  signTreeHead,
} from "../../dist/experimental/transparency.js";
import {
  witnessCosign,
  verifyCosignedHead,
} from "../../dist/experimental/witness.js";
import { signingKeysFromSeeds, newDeviceSeeds, toB64 } from "../../dist/business/core.js";

const N = Number(process.argv[2] || 30);

const logKeys = signingKeysFromSeeds(newDeviceSeeds());
const logKey = {
  logId: "log-1",
  ed25519_public_key: toB64(logKeys.ed25519PublicKey),
  ml_dsa_public_key: toB64(logKeys.mlDsaPublicKey),
};

const witnesses = [0, 1, 2, 3].map((i) => {
  const keys = signingKeysFromSeeds(newDeviceSeeds());
  return {
    id: `w${i + 1}`,
    keys,
    pub: {
      witnessId: `w${i + 1}`,
      ed25519_public_key: toB64(keys.ed25519PublicKey),
      ml_dsa_public_key: toB64(keys.mlDsaPublicKey),
    },
  };
});

const head = signTreeHead(
  { logId: "log-1", size: 42, root: "00".repeat(32), timestamp: new Date().toISOString() },
  logKeys,
);

// Warm up so the measurement is not dominated by first-call initialisation.
let last = null;
for (let i = 0; i < 3; i++) {
  last = witnessCosign({
    witnessId: witnesses[0].id,
    witnessKeys: witnesses[0].keys,
    logKey,
    last: null,
    next: head,
    consistency: [],
  });
}
if (last.status !== "cosigned") {
  console.error("SETUP FAILED", last);
  process.exit(1);
}

const cosignMs = [];
const cosignatures = [];
let state = null;
for (let i = 0; i < N; i++) {
  const t0 = process.hrtime.bigint();
  const d = witnessCosign({
    witnessId: witnesses[i % 4].id,
    witnessKeys: witnesses[i % 4].keys,
    logKey,
    last: null,
    next: head,
    consistency: [],
  });
  const t1 = process.hrtime.bigint();
  if (d.status !== "cosigned") {
    console.error("COSIGN REFUSED", d);
    process.exit(1);
  }
  state = d.checkpoint;
  cosignatures.push({ witness: witnesses[i % 4].pub, cosignature: d.cosignature });
  cosignMs.push(Number(t1 - t0) / 1e6);
}

// One quorum evaluation: three distinct witnesses out of four.
const quorum = [
  cosignatures.find((c) => c.witness.witnessId === "w1"),
  cosignatures.find((c) => c.witness.witnessId === "w2"),
  cosignatures.find((c) => c.witness.witnessId === "w3"),
];
const verifyMs = [];
let ok = false;
for (let i = 0; i < N; i++) {
  const t0 = process.hrtime.bigint();
  const d = verifyCosignedHead({ head, cosignatures: quorum.map((q) => q.cosignature), witnesses: quorum.map((q) => q.witness), quorum: 3 });
  const t1 = process.hrtime.bigint();
  ok = Boolean(d && d.ok === true && d.count === 3);
  verifyMs.push(Number(t1 - t0) / 1e6);
}

const stat = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
  return { n: xs.length, mean: +mean.toFixed(3), median: +s[Math.floor(s.length / 2)].toFixed(3), min: +s[0].toFixed(3), max: +s[s.length - 1].toFixed(3) };
};

console.log(JSON.stringify({
  what: "measured local CPU cost, shipped implementation, this host",
  iterations: N,
  witnessCosignMs: stat(cosignMs),
  verifyThreeOfFourMs: stat(verifyMs),
  verificationReturned: ok,
  notMeasured: "network, cold start, durable storage latency, key installation",
}, null, 2));
