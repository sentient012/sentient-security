// sentient-tr-v1 performance characterisation (SMAX-001 / B1).
//
// Measures the operations a message actually costs, plus the expensive post-quantum operations an epoch costs, so the
// overhead of the Triple Ratchet can be stated rather than guessed. Repeatable: every number is a median over
// --samples runs of --iterations operations, with the machine identity recorded.
//
// Usage: node tools/bench-ratchet.mjs [--iterations 200] [--samples 5] [--json out.json]
//
// Envelope: this is a DESKTOP (Windows, V8/JIT) measurement. Hermes on Android/iOS is slower and jitless; the
// published mobile figures must come from physical devices and are NOT what this reports.
import { performance } from "node:perf_hooks";
import { writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import os from "node:os";
import process from "node:process";
import { x25519 } from "@noble/curves/ed25519.js";
import * as R from "../dist/experimental/ratchet.js";
import * as S from "../dist/experimental/ratchet-state.js";

const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? Number(process.argv[i + 1]) : fallback;
};
const ITERATIONS = arg("iterations", 200);
const SAMPLES = arg("samples", 5);
const outPath = process.argv.includes("--json") ? process.argv[process.argv.indexOf("--json") + 1] : null;

function detRand(seed0) {
  let seed = seed0;
  return (n) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      out[i] = seed >>> 24;
    }
    return out;
  };
}

const median = (values) => {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
};

/** Runs `fn` ITERATIONS times per sample, SAMPLES times; returns the median of the per-sample medians, in µs/op. */
function bench(fn) {
  const perSample = [];
  for (let s = 0; s < SAMPLES; s++) {
    const times = [];
    for (let i = 0; i < ITERATIONS; i++) {
      const t0 = performance.now();
      fn(i);
      times.push(performance.now() - t0);
    }
    perSample.push(median(times) * 1000);
  }
  return { usPerOp: median(perSample), samples: perSample.length, iterations: ITERATIONS };
}

function pair() {
  const skEc = new Uint8Array(32).fill(7);
  const skPq = new Uint8Array(32).fill(8);
  const ad = new Uint8Array([1, 2, 3]);
  const spkPriv = new Uint8Array(32).fill(9);
  const spkPub = x25519.getPublicKey(spkPriv);
  return {
    skEc, skPq, ad,
    a: R.initInitiator({ skEc, skPq, ad, responderRatchetPub: spkPub, rand: detRand(5) }),
    b: R.initResponder({ skEc, skPq, ad, ratchetKeyPair: { pub: spkPub, priv: spkPriv } }),
    rand: detRand(77),
  };
}

const results = {};
const notes = [];

// --- session establishment ------------------------------------------------------------------
{
  const { skEc, skPq, ad } = pair();
  const spkPriv = new Uint8Array(32).fill(9);
  const spkPub = x25519.getPublicKey(spkPriv);
  results.initInitiator = bench((i) => R.initInitiator({ skEc, skPq, ad, responderRatchetPub: spkPub, rand: detRand(1000 + i) }));
  results.initResponder = bench(() => R.initResponder({ skEc, skPq, ad, ratchetKeyPair: { pub: spkPub, priv: spkPriv } }));
}

// --- steady-state message cost (both chains advancing, no transition in flight) --------------
{
  const { a, b, rand } = pair();
  // Warm both parties into epoch 1 so the measurement is the steady state, not the first, proposing message.
  let sa = a;
  let sb = b;
  for (let round = 0; round < 4; round++) {
    for (let i = 0; i < 10; i++) {
      const out = R.encrypt(round % 2 === 0 ? sa : sb, `warm ${i}`, rand);
      if (round % 2 === 0) sa = out.state;
      else sb = out.state;
      const got = R.decrypt(round % 2 === 0 ? sb : sa, out.message, rand);
      if (round % 2 === 0) sb = got.state;
      else sa = got.state;
    }
  }
  // Report two conditions, because they are different code paths and only one of them is the common case:
  //   settled  -- both parties idle, no post-quantum transition in flight (no chunk on the wire)
  //   in-flight -- a transition is being carried, so every received message also runs the erasure decode
  const settle = (x, y) => {
    let sx = x;
    let sy = y;
    for (let i = 0; i < 400; i++) {
      const px = R.pqStatus(sx);
      const py = R.pqStatus(sy);
      if (!px.transmitting && !px.awaitingConfirmation && !py.transmitting && !py.awaitingConfirmation) break;
      const fromX = i % 2 === 0;
      const out = R.encrypt(fromX ? sx : sy, `settle ${i}`, rand);
      if (fromX) sx = out.state;
      else sy = out.state;
      const got = R.decrypt(fromX ? sy : sx, out.message, rand);
      if (fromX) sy = got.state;
      else sx = got.state;
    }
    return [sx, sy];
  };
  {
    const [sx, sy] = settle(sa, sb);
    let settledSender = sx;
    let settledReceiver = sy;
    // Order matters: the receiver must be in lockstep with the queue, or the measurement includes deriving (and then
    // retaining) one skipped key per message of the gap -- a different, bounded code path.
    const queue = [];
    for (let i = 0; i < ITERATIONS * SAMPLES; i++) {
      const out = R.encrypt(settledSender, `settled queued ${i}`, rand);
      settledSender = out.state;
      queue.push(out.message);
    }
    let qi = 0;
    results.decryptSettled = bench(() => {
      const got = R.decrypt(settledReceiver, queue[qi++], rand);
      settledReceiver = got.state;
    });
    // Encrypt is timed on its own copy so it cannot perturb the decrypt queue's positions.
    let encryptSender = settledSender;
    results.encryptSettled = bench((i) => {
      const out = R.encrypt(encryptSender, `settled ${i}`, rand);
      encryptSender = out.state;
    });
    const sample = R.encrypt(settledSender, "x".repeat(256), rand);
    results.wireSettledBytes = Buffer.byteLength(JSON.stringify(sample.message));
    results.settledSkippedKeys = settledReceiver.skipped.length;
  }

  // A long-lived pair used only for encrypt (no transition possible after warm-up settles).
  let sender = sa;
  results.encrypt = bench((i) => {
    const out = R.encrypt(sender, `message number ${i}`, rand);
    sender = out.state;
  });
  // One distinct message per decrypt across every sample (a duplicate would be correctly refused, which is not what
  // this measures), and the receiver is first brought into lockstep by consuming a prefix untimed: a receiver that is
  // 150 messages behind would otherwise be measured deriving 150 skipped keys and carrying 150 retained keys, which
  // is a different (also bounded) code path, not the steady state.
  let receiver = sb;
  const queued = [];
  for (let i = 0; i < ITERATIONS * SAMPLES + 300; i++) {
    const out = R.encrypt(sender, `queued ${i}`, rand);
    sender = out.state;
    queued.push(out.message);
  }
  let index = 0;
  for (let i = 0; i < 300; i++) {
    const got = R.decrypt(receiver, queued[index++], rand);
    receiver = got.state;
  }
  results.decrypt = bench(() => {
    const got = R.decrypt(receiver, queued[index++], rand);
    receiver = got.state;
  });
  // This figure is a deliberate worst case, not the steady state: the receiver is 750 messages behind, so it retains
  // ~1500 skipped keys and the state it clones for every message is an order of magnitude larger. It is reported
  // because the bound (MAX_STORED_SKIPPED = 2000) is what caps it, and that cost should be visible rather than
  // discovered. The steady-state number is `decrypt (settled)`.
  results.skippedTableCost = {
    retainedSkippedKeys: receiver.skipped.length,
    stateJsonBytes: JSON.stringify(receiver).length,
    settledStateJsonBytes: JSON.stringify(sb).length,
    note: "a message arriving 750 positions late; bounded by MAX_STORED_SKIPPED",
  };
  notes.push(`[F] worst-case retained skipped keys: ${receiver.skipped.length}, state JSON ${JSON.stringify(receiver).length} B (settled ${JSON.stringify(sb).length} B)`);

  // Wire overhead: the JSON a message occupies, and the post-quantum part of it.
  const sample = R.encrypt(sender, "x".repeat(256), rand);
  const json = JSON.stringify(sample.message);
  results.wire = {
    plaintextBytes: 256,
    messageJsonBytes: Buffer.byteLength(json),
    headerJsonBytes: Buffer.byteLength(JSON.stringify(sample.message.header)),
    ciphertextB64Bytes: sample.message.ciphertext.length,
    pqChunkBytes: R.pqOverheadBytes(sample.message),
    pqChunkB64Bytes: sample.message.header.pq ? sample.message.header.pq.d.length : 0,
    note: "one fixed 160-byte chunk per message while a transition is in flight",
  };
  results.state = {
    serializedBytes: Buffer.byteLength(S.serializeRatchetState(sender)),
    skippedKeys: sender.skipped.length,
    note: "retained receiving chains: current + 2 earlier epochs (D-04)",
  };
}

// --- post-quantum operations (once per epoch, not per message) ------------------------------
{
  const { ml_kem768 } = await import("@noble/post-quantum/ml-kem.js");
  const seed = new Uint8Array(64).fill(3);
  const kp = ml_kem768.keygen(seed);
  results.pq = {
    kemKeyPair: bench(() => ml_kem768.keygen(seed)),
    encapsulate: bench(() => ml_kem768.encapsulate(kp.publicKey, new Uint8Array(32).fill(4))),
    decapsulate: (() => {
      const { cipherText } = ml_kem768.encapsulate(kp.publicKey, new Uint8Array(32).fill(4));
      return bench(() => ml_kem768.decapsulate(cipherText, kp.secretKey));
    })(),
    kemPublicKeyBytes: kp.publicKey.length,
    kemCiphertextBytes: 1088,
  };
}

// --- what an epoch costs end to end (the recovery latency a compromise has to wait out) -----
{
  const { a, b, rand } = pair();
  let sa = a;
  let sb = b;
  const t0 = performance.now();
  let messages = 0;
  let completed = 0;
  let lastEpoch = 0;
  for (let t = 0; t < 200 && completed < 2; t++) {
    const fromA = t % 2 === 0;
    const out = R.encrypt(fromA ? sa : sb, `epoch ${t}`, rand);
    if (fromA) sa = out.state;
    else sb = out.state;
    messages += 1;
    const got = R.decrypt(fromA ? sb : sa, out.message, rand);
    if (fromA) sb = got.state;
    else sa = got.state;
    const epoch = Math.min(sa.pq.epoch, sb.pq.epoch);
    if (epoch > lastEpoch) {
      // Count complete turns from the start to the first time BOTH sides hold epoch N.
      lastEpoch = epoch;
      if (epoch >= 2 && !completed) completed = messages;
    }
  }
  results.epoch = {
    messagesToFirstTwoEpochs: completed,
    elapsedMs: Number((performance.now() - t0).toFixed(3)),
    note: "loss-free alternation, one message per party per turn; each message carries one 160-byte chunk",
  };
}

// --- session-state serialization and validation ---------------------------------------------
{
  const { a } = pair();
  results.ratchetState = {
    serialize: bench(() => S.serializeRatchetState(a)),
    parse: bench(() => S.parseRatchetState(S.serializeRatchetState(a))),
    note: "validation is the cost of refusing a corrupt row before it reaches the ratchet",
  };
}

// --- memory --------------------------------------------------------------------------------
{
  if (global.gc) global.gc();
  const before = process.memoryUsage();
  const session = pair();
  let sa = session.a;
  let sb = session.b;
  for (let i = 0; i < 200; i++) {
    const fromA = i % 2 === 0;
    const out = R.encrypt(fromA ? sa : sb, `mem ${i}`, session.rand);
    if (fromA) sa = out.state;
    else sb = out.state;
    const got = R.decrypt(fromA ? sb : sa, out.message, session.rand);
    if (fromA) sb = got.state;
    else sa = got.state;
  }
  if (global.gc) global.gc();
  const after = process.memoryUsage();
  results.memory = {
    heapUsedDeltaBytes: after.heapUsed - before.heapUsed,
    rssBytes: after.rss,
    note: global.gc ? "with --expose-gc" : "no --expose-gc: the delta includes uncollected garbage",
  };
  notes.push(`[E] epoch after 200 messages: ${Math.min(sa.pq.epoch, sb.pq.epoch)}`);
}

const environment = {
  host: os.hostname().replace(/[A-Za-z0-9]{6,}/g, "redacted"),
  platform: `${process.platform} ${process.arch}`,
  cpu: os.cpus()[0].model.trim(),
  cores: os.cpus().length,
  totalMemBytes: os.totalmem(),
  node: process.version,
  v8: process.versions.v8,
  iterations: ITERATIONS,
  samples: SAMPLES,
  timestamp: new Date().toISOString(),
};

const report = { protocol: R.RATCHET_PROTOCOL, package: "0.13.0", environment, results, notes };
const digest = createHash("sha256").update(JSON.stringify(report)).digest("hex");
report.digest = digest;
if (outPath) writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n");

const row = (label, value) => console.log(`${label.padEnd(30)} ${value}`);
console.log(`\nsentient-tr-v1 benchmarks — ${environment.platform}, ${environment.cpu}, node ${environment.node}`);
console.log(`median of ${SAMPLES} samples x ${ITERATIONS} iterations\n`);
row("init (initiator)", `${results.initInitiator.usPerOp.toFixed(1)} µs`);
row("init (responder)", `${results.initResponder.usPerOp.toFixed(1)} µs`);
row("encrypt (settled)", `${results.encryptSettled.usPerOp.toFixed(1)} µs`);
row("decrypt (settled)", `${results.decryptSettled.usPerOp.toFixed(1)} µs`);
row("encrypt (transition in flight)", `${results.encrypt.usPerOp.toFixed(1)} µs`);
row("decrypt (750-msg gap)", `${results.decrypt.usPerOp.toFixed(1)} µs  [worst case, see note]`);
row("wire settled (256 B)", `${results.wireSettledBytes} B JSON`);
row("ML-KEM keypair", `${results.pq.kemKeyPair.usPerOp.toFixed(1)} µs`);
row("ML-KEM encapsulate", `${results.pq.encapsulate.usPerOp.toFixed(1)} µs`);
row("ML-KEM decapsulate", `${results.pq.decapsulate.usPerOp.toFixed(1)} µs`);
row("state serialize", `${results.ratchetState.serialize.usPerOp.toFixed(1)} µs`);
row("state parse+validate", `${results.ratchetState.parse.usPerOp.toFixed(1)} µs`);
row("wire (256 B plaintext)", `${results.wire.messageJsonBytes} B JSON, ${results.wire.pqChunkBytes} B PQ chunk`);
row("serialized state", `${results.state.serializedBytes} B`);
row("messages to 2 epochs", `${results.epoch.messagesToFirstTwoEpochs}`);
console.log(`\nreport digest: ${digest}`);
