// D-04 / CAA-10 — post-quantum key retention (docs/triple-ratchet-v1.md §11, docs/ratchet-state-versioning.md).
//
// What this proves: the shipped ratchet keeps at most the current epoch plus two earlier receive chains, stores
// skipped message keys with an absolute creation time, deletes them on use, refuses and removes them once 30 days
// have passed, and migrates state written under the previous (4-chain, untimestamped) policy.
//
// What it does NOT prove: anything about the cryptographic strength of the construction. Retention is a key-erasure
// and delivery policy; the tests below check that policy and the storage migration, not the protocol's security.
import test from "node:test";
import assert from "node:assert/strict";
import { x25519 } from "@noble/curves/ed25519.js";
import * as R from "../dist/experimental/ratchet.js";
import * as V0 from "../dist/experimental/ratchet-v0.js";
import * as S from "../dist/experimental/ratchet-state.js";

const DAY = 24 * 60 * 60 * 1000;
const RETENTION = R.SKIPPED_KEY_RETENTION_MS;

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

function pair(seed = 11) {
  const skEc = new Uint8Array(32).fill(7);
  const skPq = new Uint8Array(32).fill(8);
  const ad = new Uint8Array([1, 2, 3]);
  const spkPriv = new Uint8Array(32).fill(9);
  const spkPub = x25519.getPublicKey(spkPriv);
  return {
    a: R.initInitiator({ skEc, skPq, ad, responderRatchetPub: spkPub, rand: detRand(seed) }),
    b: R.initResponder({ skEc, skPq, ad, ratchetKeyPair: { pub: spkPub, priv: spkPriv } }),
    rand: detRand(seed + 1),
  };
}

/** A real conversation, keeping both live states. */
function converse(turns = 60, seed = 21) {
  const { a: a0, b: b0, rand } = pair(seed);
  let a = a0;
  let b = b0;
  for (let t = 0; t < turns; t++) {
    const fromA = t % 2 === 0;
    const r = R.encrypt(fromA ? a : b, `m${t}`, rand);
    if (fromA) a = r.state;
    else b = r.state;
    const d = R.decrypt(fromA ? b : a, r.message, rand);
    assert.equal(d.plaintext, `m${t}`);
    if (fromA) b = d.state;
    else a = d.state;
  }
  return { a, b, rand };
}

/** Ping-pong until both parties have reached `target` (a transition needs several chunk-carrying messages). */
function reach(a0, b0, rand, target) {
  let a = a0;
  let b = b0;
  for (let i = 0; i < 2000 && Math.max(a.pq.epoch, b.pq.epoch) < target; i++) {
    const m1 = R.encrypt(a, `a${i}`, rand);
    a = m1.state;
    b = R.decrypt(b, m1.message, rand).state;
    if (Math.max(a.pq.epoch, b.pq.epoch) >= target) break;
    const m2 = R.encrypt(b, `b${i}`, rand);
    b = m2.state;
    a = R.decrypt(a, m2.message, rand).state;
  }
  return { a, b };
}

/** Two messages from A; B consumes only the second, so both skipped-key kinds exist for the first. */
function skippedState(seed) {
  const { a: a0, b: b0, rand } = pair(seed);
  const first = R.encrypt(a0, "zero", rand);
  const second = R.encrypt(first.state, "one", rand);
  const opened = R.decrypt(b0, second.message, rand);
  assert.equal(opened.plaintext, "one");
  return { a: second.state, b: opened.state, m0: first.message, rand };
}

function minCreated(state) {
  const created = state.skipped.map(([, , c]) => c).filter((c) => typeof c === "number");
  assert.ok(created.length > 0, "the fixture must hold a skipped key");
  return Math.min(...created);
}

// --- 1. The approved constant and the chain bound ----------------------------------------

test("retention: the approved policy is three receive chains (current + two earlier), both implementations", () => {
  assert.equal(R.PQ_RECV_EPOCHS_RETAINED, 2, "founder decision D-04: two historical epochs + the current one");
  assert.equal(V0.PQ_RECV_EPOCHS_RETAINED, 2, "the retired decrypt-only implementation must agree");
  assert.equal(R.SKIPPED_KEY_RETENTION_DAYS, 30);
  assert.equal(R.SKIPPED_KEY_RETENTION_MS, 30 * DAY);
});

test("retention: a long conversation never retains more than three receive chains, on either role", () => {
  const start = pair(31);
  const { a, b } = reach(start.a, start.b, start.rand, 6);
  assert.ok(Math.max(a.pq.epoch, b.pq.epoch) >= 4, `epochs advanced: ${a.pq.epoch}/${b.pq.epoch}`);
  for (const [name, s] of [["initiator", a], ["responder", b]]) {
    const chains = Object.keys(s.pq.recv).map(Number).sort((x, y) => x - y);
    assert.ok(chains.length <= R.PQ_RECV_EPOCHS_RETAINED + 1, `${name}: ${chains.length} chains retained (${chains})`);
    assert.ok(chains.every((e) => e >= s.pq.epoch - R.PQ_RECV_EPOCHS_RETAINED), `${name}: an expired chain survived (${chains})`);
    assert.ok(Object.prototype.hasOwnProperty.call(s.pq.recv, String(s.pq.epoch)), `${name}: the current epoch chain is retained`);
    for (const [scope] of s.skipped) {
      if (!scope.startsWith("pq|")) continue;
      assert.ok(Number(scope.split("|")[1]) >= s.pq.epoch - R.PQ_RECV_EPOCHS_RETAINED, `${name}: pq skipped key for a pruned epoch`);
    }
  }
});

test("retention: the epoch window boundary is inclusive at epoch - 2 and refuses epoch - 3", () => {
  const start = pair(41);
  const { a, b, rand } = { ...reach(start.a, start.b, start.rand, 4), rand: start.rand };
  const r = R.encrypt(a, "probe", rand);
  const header = r.message.header;
  const epoch = b.pq.epoch;
  assert.ok(epoch >= 3, `the receiver is at epoch ${epoch}`);

  // One epoch beyond the approved window: refused before any key is derived.
  const tooOld = { ...r.message, header: { ...header, pqEpoch: epoch - 3 } };
  assert.throws(() => R.decrypt(b, tooOld, rand), (e) => e.code === "pq_epoch_expired", "epoch - 3 is outside the window");

  // The oldest retained epoch passes the window check (it then fails later, for a message-shape reason).
  const atWindow = { ...r.message, header: { ...header, pqEpoch: epoch - 2 } };
  assert.throws(
    () => R.decrypt(b, atWindow, rand),
    (e) => ["pq_epoch_unknown", "pq_key_used", "authentication"].includes(e.code),
    "epoch - 2 is inside the approved window",
  );
});

// --- 2. Delivery behaviour ---------------------------------------------------------------

test("delivery: out-of-order and delayed messages inside the window still decrypt", () => {
  const { a: a0, b: b0, rand } = pair(51);
  let a = a0;
  const messages = [];
  for (let i = 0; i < 5; i++) {
    const r = R.encrypt(a, `m${i}`, rand);
    a = r.state;
    messages.push(r.message);
  }
  let b = b0;
  for (const i of [4, 2, 0, 1, 3]) {
    const d = R.decrypt(b, messages[i], rand);
    assert.equal(d.plaintext, `m${i}`);
    b = d.state;
  }
  assert.equal(b.skipped.length, 0, "every skipped key was consumed or pruned");
});

test("delivery: a message delayed across one epoch transition still decrypts inside the window", () => {
  const { a: a0, b: b0, rand } = pair(52);
  let a = a0;
  const delayed = R.encrypt(a, "delayed", rand);
  a = delayed.state;
  let b = b0;
  b = R.decrypt(b, delayed.message, rand).state; // establish the session
  // Advance an epoch without sending anything older.
  for (let i = 0; i < 8 && b.pq.epoch < 1; i++) {
    const m1 = R.encrypt(a, `a${i}`, rand);
    a = m1.state;
    b = R.decrypt(b, m1.message, rand).state;
    if (b.pq.epoch >= 1) break;
    const m2 = R.encrypt(b, `b${i}`, rand);
    b = m2.state;
    a = R.decrypt(a, m2.message, rand).state;
  }
  assert.ok(b.pq.epoch >= 1, `epoch advanced to ${b.pq.epoch}`);
  const old = R.encrypt(a, "still inside", rand);
  assert.equal(R.decrypt(b, old.message, rand).plaintext, "still inside");
});

// --- 3. Immediate deletion on use ---------------------------------------------------------

test("skipped keys: a successfully decrypted message deletes its key immediately", () => {
  const { b, m0, rand } = skippedState(61);
  const before = b.skipped.map(([scope]) => scope);
  assert.ok(before.some((s) => s.startsWith("ec|")), "an EC skipped key exists");
  assert.ok(before.some((s) => s.startsWith("pq|")), "a PQ skipped key exists");
  const d = R.decrypt(b, m0, rand);
  assert.equal(d.plaintext, "zero");
  const after = d.state.skipped.map(([scope]) => scope);
  for (const scope of before) assert.ok(!after.includes(scope), `key ${scope} survived its decryption`);
  assert.ok(d.state.skipped.length < b.skipped.length, "the table shrank");
  // A repeat is refused: the key is gone and the index has advanced.
  assert.throws(() => R.decrypt(d.state, m0, rand), (e) => ["ec_key_used", "skipped_key_expired"].includes(e.code));
});

// --- 4. The 30-day expiry ----------------------------------------------------------------

test("expiry: a skipped key is usable one millisecond before 30 days and refused at exactly 30 days", () => {
  const inside = skippedState(71);
  const createdInside = minCreated(inside.b);
  const ok = R.decrypt(inside.b, inside.m0, inside.rand, createdInside + RETENTION - 1);
  assert.equal(ok.plaintext, "zero", "29 days 23:59:59.999 is inside the maximum");

  const boundary = skippedState(72);
  const created = minCreated(boundary.b);
  const before = JSON.stringify(boundary.b);
  assert.throws(
    () => R.decrypt(boundary.b, boundary.m0, boundary.rand, created + RETENTION),
    (e) => e.code === "skipped_key_expired",
    "exactly 30 days is expired",
  );
  assert.equal(JSON.stringify(boundary.b), before, "a refused expired key commits nothing");

  const past = skippedState(73);
  assert.throws(
    () => R.decrypt(past.b, past.m0, past.rand, minCreated(past.b) + RETENTION + 60_000),
    (e) => e.code === "skipped_key_expired",
  );
});

test("expiry: expired skipped keys are removed at load and are never written back to storage", () => {
  const { b } = skippedState(81);
  const clock = b.clock;
  const aged = JSON.parse(JSON.stringify(b));
  for (const entry of aged.skipped) entry[2] = clock - 31 * DAY;

  const loaded = S.parseRatchetState({ schema: 3, protocol: "sentient-tr-v1", state: aged }, clock);
  assert.equal(loaded.state.skipped.length, 0, "loading removed the expired keys");
  assert.equal(loaded.verdict.migrated, true, "and asked for one write-back");

  const written = JSON.parse(S.serializeRatchetState(aged, clock));
  assert.equal(written.schema, 3);
  assert.equal(written.state.skipped.length, 0, "persistence removed the expired keys");

  const fresh = JSON.parse(JSON.stringify(b));
  for (const entry of fresh.skipped) entry[2] = clock - 29 * DAY;
  const kept = S.parseRatchetState({ schema: 3, protocol: "sentient-tr-v1", state: fresh }, clock);
  assert.ok(kept.state.skipped.length > 0, "keys inside the window are retained");
  assert.equal(kept.verdict.migrated, false, "a current row inside the window needs no write");
});

test("expiry: active receive-chain and root material is not subject to the 30-day deletion", () => {
  // The policy distinguishes skipped message keys from session keys. A device that is silent for over a year must
  // still be able to continue the session; only skipped keys age.
  const { a, b, rand } = converse(6, 91);
  const r = R.encrypt(a, "after a long silence", rand);
  const later = b.clock + 400 * DAY;
  const d = R.decrypt(b, r.message, rand, later);
  assert.equal(d.plaintext, "after a long silence");
  assert.ok(Object.prototype.hasOwnProperty.call(d.state.pq.recv, String(d.state.pq.epoch)), "the current chain is intact");
  assert.ok(d.state.pq.recv[d.state.pq.epoch].ck.length > 0);
});

// --- 5. Clock handling -------------------------------------------------------------------

test("clock: a backwards wall clock cannot renew a skipped key, and the recorded clock never decreases", () => {
  const { b, m0, rand } = skippedState(101);
  const created = minCreated(b);
  const clock = b.clock;
  // The wall clock jumps 200 days back: age is measured against the recorded high-water mark.
  const rolled = R.decrypt(b, m0, rand, created - 200 * DAY);
  assert.equal(rolled.plaintext, "zero", "the key is not treated as younger than it is");
  assert.ok(rolled.state.clock >= clock, "the recorded clock did not move backwards");

  // The key keeps its original creation time, so it expires on schedule regardless of the rollback.
  const freshAgain = skippedState(102);
  const created2 = minCreated(freshAgain.b);
  assert.throws(
    () => R.decrypt(freshAgain.b, freshAgain.m0, freshAgain.rand, created2 + RETENTION),
    (e) => e.code === "skipped_key_expired",
  );
});

test("clock: restoring an older row does not reset an established expiration time", () => {
  const { b } = skippedState(111);
  const row = JSON.stringify({ schema: 3, protocol: "sentient-tr-v1", state: b });
  const created = minCreated(b);
  // The row is old; real time is now 40 days past the key's creation.
  const loaded = S.parseRatchetState(row, created + 40 * DAY);
  assert.equal(loaded.state.skipped.length, 0, "the absolute creation time still expires the key");
  // And reading it at a rolled-back time first does not change that.
  const rolledRead = S.parseRatchetState(row, created - 10 * DAY);
  assert.ok(rolledRead.state.skipped.length > 0);
  assert.equal(S.parseRatchetState(row, created + 40 * DAY).state.skipped.length, 0);
});

// --- 6. Migration ------------------------------------------------------------------------

test("migration: a persisted four-chain session loads, is pruned to three chains and still works", () => {
  const { a, b, rand } = converse(70, 121);
  const state = JSON.parse(JSON.stringify(a));
  const chains = Object.keys(state.pq.recv).map(Number).sort((x, y) => x - y);
  assert.equal(chains.length, 3, "the fixture holds the approved three chains");
  const gone = chains[0] - 1;
  // Exactly what 0.13.0 (constant 3) could have persisted: the current epoch plus three earlier chains.
  state.pq.recv[String(gone)] = { ck: state.pq.send.ck, n: 0 };
  state.skipped.push([`pq|${gone}|0`, state.pq.send.ck, state.clock]);
  const row = JSON.stringify({ schema: 2, protocol: "sentient-tr-v1", state });

  const read = S.readRatchetState(row, state.clock);
  assert.equal(read.verdict.schema, 2);
  assert.equal(read.verdict.migrated, true, "the row is migrated");
  const after = Object.keys(read.state.pq.recv).map(Number).sort((x, y) => x - y);
  assert.equal(after.length, 3, `migrated to ${after.length} chains`);
  assert.ok(!after.includes(gone), "the oldest chain was pruned");
  assert.ok(!read.state.skipped.some(([scope]) => scope === `pq|${gone}|0`), "its skipped key was pruned with it");
  assert.equal(JSON.parse(read.write).schema, 3, "the write is the current schema");

  const again = S.parseRatchetState(read.write, state.clock);
  assert.equal(again.verdict.migrated, false, "the migrated row needs no further write");
  // The session itself is intact: the migrated initiator state still encrypts for the peer.
  const next = R.encrypt(read.state, "after migration", rand);
  assert.equal(R.decrypt(b, next.message, rand).plaintext, "after migration");
});

test("migration: historical skipped keys without a creation time are dropped conservatively", () => {
  const { a, b, rand } = skippedState(131);
  const legacy = JSON.parse(JSON.stringify(b));
  delete legacy.clock; // 0.13.0 wrote no clock
  legacy.skipped = legacy.skipped.map(([scope, key]) => [scope, key]); // and no creation time
  const row = JSON.stringify({ schema: 2, protocol: "sentient-tr-v1", state: legacy });

  const read = S.readRatchetState(row, Date.now());
  assert.equal(read.state.skipped.length, 0, "no creation time can be established, so the maximum policy expires them");
  assert.equal(read.verdict.migrated, true);
  assert.equal(typeof read.state.clock, "number", "the migration establishes the clock watermark");
  const written = JSON.parse(read.write);
  assert.equal(written.schema, 3);
  assert.equal(written.state.clock, read.state.clock);

  // Delivery of the message those keys belonged to is permanently lost (there is no key), but the session lives on:
  // a message the peer sends from its current position still decrypts.
  const next = R.encrypt(a, "history is not a skipped key", rand);
  assert.equal(R.decrypt(read.state, next.message, rand).plaintext, "history is not a skipped key");
  void b;
});

test("migration: a schema-1 bare row with retention metadata round-trips without changing the state", () => {
  const { a } = converse(10, 141);
  const bare = JSON.stringify(a);
  const read = S.readRatchetState(bare, a.clock);
  assert.equal(read.verdict.schema, 1);
  assert.equal(read.verdict.migrated, true);
  assert.deepEqual(read.state, JSON.parse(JSON.stringify(a)), "no key, counter or timestamp changed");
  const again = S.parseRatchetState(read.write, a.clock);
  assert.equal(again.verdict.schema, 3);
  assert.equal(again.verdict.migrated, false);
});

test("migration: retention migration does not repair a structurally invalid state", () => {
  const { a } = converse(8, 151);
  const corrupt = JSON.parse(JSON.stringify(a));
  delete corrupt.pq.recv[String(corrupt.pq.epoch)];
  assert.throws(() => S.parseRatchetState(corrupt, a.clock), (e) => e.code === "state_inconsistent", "still refused");
  const future = JSON.parse(JSON.stringify(a));
  future.skipped = future.skipped.length ? future.skipped : [["ec|x|0", future.pq.send.ck, future.clock]];
  future.skipped[0][2] = future.clock + 1000;
  assert.throws(() => S.parseRatchetState(future, a.clock), (e) => e.code === "state_inconsistent", "a future creation time is refused");
});

// --- 7. Serialization, interruption and continued operation ------------------------------

test("state: timestamps, clock and skipped keys survive serialization and restoration", () => {
  const { b, m0, rand } = skippedState(161);
  const text = S.serializeRatchetState(b);
  const restored = S.parseRatchetState(text);
  assert.equal(restored.state.clock, b.clock);
  assert.deepEqual(restored.state.skipped, JSON.parse(JSON.stringify(b.skipped)));
  assert.equal(R.decrypt(restored.state, m0, rand).plaintext, "zero");
});

test("interrupted operations: a failed or refused decryption leaves keys and clock untouched", () => {
  const { b, m0, rand } = skippedState(171);
  const before = JSON.stringify(b);
  const bytes = Buffer.from(m0.ciphertext, "base64");
  bytes[0] ^= 0xff;
  const tampered = { ...m0, ciphertext: bytes.toString("base64") };
  assert.throws(() => R.decrypt(b, tampered, rand), (e) => e.code === "authentication");
  assert.equal(JSON.stringify(b), before, "a failed AEAD commits nothing");
  assert.throws(() => R.decrypt(b, m0, rand, minCreated(b) + RETENTION), (e) => e.code === "skipped_key_expired");
  assert.equal(JSON.stringify(b), before, "an expired key is refused without consuming anything");
  assert.equal(R.decrypt(b, m0, rand).plaintext, "zero", "the valid message still decrypts afterwards");
});

test("preservation: conversation continues in both directions after a pruned and migrated state", () => {
  const { a, b, rand } = converse(40, 181);
  const migratedA = S.parseRatchetState(S.serializeRatchetState(a));
  let a2 = migratedA.state;
  let b2 = b;
  for (let i = 0; i < 6; i++) {
    const fromA = i % 2 === 0;
    const r = R.encrypt(fromA ? a2 : b2, `after-${i}`, rand);
    if (fromA) a2 = r.state;
    else b2 = r.state;
    const d = R.decrypt(fromA ? b2 : a2, r.message, rand);
    assert.equal(d.plaintext, `after-${i}`);
    if (fromA) b2 = d.state;
    else a2 = d.state;
  }
});
