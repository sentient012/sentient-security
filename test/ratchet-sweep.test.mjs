// Category J2 / CFA-02 — the dormant-session skipped-key sweep.
//
// What this proves: a session that is never reopened has its expired skipped message keys removed by
// sweepRatchetStates without any encrypt/decrypt, that the sweep is idempotent, that it refuses (never rewrites)
// a row it cannot read, that it never touches an unexpired key, an active receive chain, the root key or the clock
// high-water mark, that it cannot be defeated by a restored older row, and that it hands the caller the exact text
// it read so a conditional write cannot clobber newer ratchet state.
//
// What it does NOT prove: physical deletion from flash storage or backups, or deletion on a device the OS never
// runs. The sweep decides what must be rewritten; the consumer writes it.
import test from "node:test";
import assert from "node:assert/strict";
import { x25519 } from "@noble/curves/ed25519.js";
import * as R from "../dist/experimental/ratchet.js";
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

/** Two messages from A; B consumes only the second, so skipped keys for the first are left behind. */
function skippedState(seed) {
  const { a: a0, b: b0, rand } = pair(seed);
  const first = R.encrypt(a0, "zero", rand);
  const second = R.encrypt(first.state, "one", rand);
  const opened = R.decrypt(b0, second.message, rand);
  assert.equal(opened.plaintext, "one");
  return { a: second.state, b: opened.state, m0: first.message, rand };
}

/** The creation time of the oldest skipped key in a state. */
function oldestSkipped(state) {
  const created = state.skipped.map(([, , c]) => c).filter((c) => typeof c === "number");
  assert.ok(created.length > 0, "the fixture must hold a skipped key");
  return Math.min(...created);
}

/** A schema-3 row for a state holding skipped keys, written at `now`. */
function rowFor(seed, now = Date.now()) {
  const { b, rand, m0 } = skippedState(seed);
  return { state: b, rand, m0, row: S.serializeRatchetState(b, now) };
}

// --- 1. Dormant cleanup ---------------------------------------------------------------------

test("sweep: a dormant session past 30 days loses its skipped keys with no encrypt or decrypt", () => {
  const now = Date.now();
  const { row, state } = rowFor(71, now);
  const keptSkipped = JSON.parse(row).state.skipped.length;
  assert.ok(keptSkipped > 0, "the fixture stored skipped keys");

  const swept = S.sweepRatchetStates([{ id: "session:peer:device", row }], now + 31 * DAY);
  assert.equal(swept.scanned, 1);
  assert.equal(swept.rewrites.length, 1, "the dormant row is rewritten");
  assert.equal(swept.refusals.length, 0);
  assert.equal(swept.unchanged, 0);

  const rewritten = JSON.parse(swept.rewrites[0].row);
  assert.equal(rewritten.schema, 3);
  assert.equal(rewritten.state.skipped.length, 0, "no expired skipped key survives the sweep");
  // The rewrite is the same session, not a new one.
  assert.equal(rewritten.state.pq.epoch, state.pq.epoch);
  assert.equal(rewritten.state.pq.root, state.pq.root);
  assert.equal(rewritten.state.rk, state.rk);
});

test("sweep: an unexpired skipped key is preserved and nothing is written", () => {
  const now = Date.now();
  const { row, state } = rowFor(72, now);
  const before = JSON.parse(row).state.skipped.length;
  assert.ok(before > 0);

  const swept = S.sweepRatchetStates([{ id: "session:peer:device", row }], now + 1 * DAY);
  assert.equal(swept.rewrites.length, 0, "nothing expired: no rewrite");
  assert.equal(swept.unchanged, 1);
  const stillThere = S.readRatchetState(row, now + DAY).state;
  assert.equal(stillThere.skipped.length, before);
  assert.equal(stillThere.pq.recv[String(state.pq.epoch)].n, state.pq.recv[String(state.pq.epoch)].n,
    "the active receive chain counter is unchanged");
});

test("sweep: the 30-day boundary is inclusive, and one millisecond earlier is retained", () => {
  const now = Date.now();
  const { row, state } = rowFor(73, now);
  const created = oldestSkipped(state);

  const justBefore = S.sweepRatchetStates([{ id: "r", row }], created + RETENTION - 1);
  assert.equal(justBefore.rewrites.length, 0, "one millisecond before the boundary the key is kept");

  const atBoundary = S.sweepRatchetStates([{ id: "r", row }], created + RETENTION);
  assert.equal(atBoundary.rewrites.length, 1, "exactly 30 days is expired");
});

// --- 2. Idempotence and concurrency -----------------------------------------------------------

test("sweep: running the sweep twice rewrites nothing the second time", () => {
  const now = Date.now();
  const { row } = rowFor(74, now);
  const first = S.sweepRatchetStates([{ id: "r", row }], now + 31 * DAY);
  assert.equal(first.rewrites.length, 1);

  const second = S.sweepRatchetStates([{ id: "r", row: first.rewrites[0].row }], now + 31 * DAY);
  assert.equal(second.rewrites.length, 0);
  assert.equal(second.unchanged, 1);
});

test("sweep: every rewrite carries the exact previous text, so a conditional write cannot clobber a newer state", () => {
  const now = Date.now();
  const { row } = rowFor(75, now);
  // Simulate a concurrent operation that advanced the ratchet after the sweep read the row.
  const { a, rand } = skippedState(75);
  const advanced = S.serializeRatchetState(R.encrypt(a, "concurrent", rand).state, now + 31 * DAY);
  const swept = S.sweepRatchetStates([{ id: "session:peer:device", row }], now + 31 * DAY);
  assert.equal(swept.rewrites[0].previous, row, "the rewrite names the text it read");
  assert.notEqual(advanced, swept.rewrites[0].previous, "the newer state does not match, so a CAS write is skipped");
});

// --- 3. Refusals, restoration and rollback ----------------------------------------------------

test("sweep: a row this build cannot read is refused and never rewritten", () => {
  const swept = S.sweepRatchetStates([
    { id: "truncated", row: "{\"schema\":3,\"protocol\":\"sentient-tr-v1\",\"state\":{\"v\":1}" },
    { id: "empty", row: null },
    { id: "garbage", row: "not json" },
  ]);
  assert.equal(swept.rewrites.length, 0, "nothing unreadable is rewritten");
  assert.equal(swept.refusals.length, 3);
  for (const refusal of swept.refusals) {
    assert.equal(typeof refusal.code, "string");
    assert.ok(refusal.code.length > 0);
  }
});

test("sweep: a restored legacy row cannot resurrect an expired key", () => {
  const now = Date.now();
  const { state } = rowFor(76, now);
  // A schema-1 bare row (as an old build wrote it) whose skipped entries carry no creation time.
  const legacy = JSON.parse(JSON.stringify({ ...state, skipped: state.skipped.map(([scope, key]) => [scope, key]) }));
  const row = JSON.stringify(legacy);
  const swept = S.sweepRatchetStates([{ id: "legacy", row }], now + 31 * DAY);
  assert.equal(swept.rewrites.length, 1, "the legacy row is migrated");
  const migrated = JSON.parse(swept.rewrites[0].row);
  assert.equal(migrated.schema, 3);
  assert.equal(migrated.state.skipped.length, 0, "an untimed key cannot outlive the maximum retention");
});

test("sweep: a backwards clock cannot extend a key's life (the state clock is a high-water mark)", () => {
  const now = Date.now();
  const { row } = rowFor(77, now);
  // The row's own clock is at `now`; sweeping with a clock set far back must still measure against the state clock.
  const swept = S.sweepRatchetStates([{ id: "r", row }], now - 365 * DAY);
  assert.equal(swept.rewrites.length, 0, "a backwards clock does not make a fresh key expire");
  const expiredLater = S.sweepRatchetStates([{ id: "r", row }], now + 31 * DAY);
  assert.equal(expiredLater.rewrites.length, 1, "and the forward clock still expires it");
});

// --- 4. What must NOT change ------------------------------------------------------------------

test("sweep: active chains, root keys and the clock high-water mark survive a rewrite", () => {
  const now = Date.now();
  const { row, state } = rowFor(78, now);
  const swept = S.sweepRatchetStates([{ id: "r", row }], now + 31 * DAY);
  const after = JSON.parse(swept.rewrites[0].row).state;

  assert.equal(after.clock, state.clock, "the clock high-water mark is not lowered");
  assert.equal(after.pq.epoch, state.pq.epoch);
  assert.equal(after.pq.sendEpoch, state.pq.sendEpoch);
  assert.equal(after.pq.root, state.pq.root);
  assert.equal(after.pq.auth, state.pq.auth);
  assert.deepEqual(after.pq.recv, state.pq.recv, "every retained receive chain is byte-identical");
  assert.deepEqual(after.pq.send, state.pq.send);
  assert.equal(after.ckr, state.ckr);
  assert.equal(after.cks, state.cks);
  assert.equal(after.gen, state.gen, "the generation counter is untouched, so freshness floors stay valid");
  // Only skipped-key material changed.
  const differing = Object.keys(after).filter((k) => JSON.stringify(after[k]) !== JSON.stringify(state[k]));
  assert.deepEqual(differing, ["skipped"], `only 'skipped' may change, changed: ${differing.join(",")}`);
});

test("sweep: a session with no skipped keys is never rewritten", () => {
  const { a: a0, b: b0, rand } = pair(79);
  const m = R.encrypt(a0, "hello", rand);
  const b = R.decrypt(b0, m.message, rand).state;
  const row = S.serializeRatchetState(b, Date.now());
  const swept = S.sweepRatchetStates([{ id: "r", row }], Date.now() + 365 * DAY);
  assert.equal(swept.rewrites.length, 0);
  assert.equal(swept.unchanged, 1);
});
