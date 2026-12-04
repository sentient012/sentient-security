// B4 / SMAX-002 — authenticated checkpoint state across restart, stale replay, conflicting heads and interrupted
// persistence.
//
// The audit requirement (0.13.0 B4, requirements 5-9) is that trust state this device already accepted survives a
// restart and CANNOT be silently reset, rolled back or replaced by a conflicting head; that a corrupt or truncated record
// is a refusal, not a quiet return to trust-on-first-use; and that a reloaded record is EVIDENCE (re-verifiable under
// the pinned log key), not an assertion. The heads below are really signed by a log key, so the re-verification test
// fails if the record is not the exact signed head.
import test from "node:test";
import assert from "node:assert/strict";
import * as C from "../dist/experimental/checkpoint-state.js";
import * as T from "../dist/experimental/transparency.js";
import { signingKeysFromSeeds, newDeviceSeeds, toB64 } from "../dist/business/core.js";

const LOG = "sentient-kt-log-1";
const SCOPE = { account: "user-1", device: "device-1" };
const now = new Date("2026-12-04T00:00:00Z");
const logKeys = signingKeysFromSeeds(newDeviceSeeds());
const logKey = { logId: LOG, ed25519_public_key: toB64(logKeys.ed25519PublicKey), ml_dsa_public_key: toB64(logKeys.mlDsaPublicKey) };

/** A REAL signed head: the log key signs the tree head, so the signature can be re-verified later. */
function head(size, rootHex, at = new Date(now.getTime() - 60_000)) {
  return T.signTreeHead({ logId: LOG, size, root: rootHex, timestamp: at.toISOString() }, logKeys);
}
const root = (byte) => byte.repeat(64);
const seal = (h, over = {}) => C.sealCheckpointState({ head: h, mode: "pinned-log", scope: SCOPE, now, ...over });

test("checkpoint state: a sealed record validates again on the next launch", () => {
  const state = seal(head(10, root("a")));
  assert.equal(state.v, C.CHECKPOINT_STATE_PROTOCOL);
  assert.equal(state.schema, C.CHECKPOINT_STATE_SCHEMA);
  assert.equal(state.account, "user-1");
  assert.equal(state.device, "device-1");
  const read = C.parseCheckpointState(JSON.stringify(state), { logId: LOG, scope: SCOPE, now });
  assert.equal(read.ok, true);
  assert.deepEqual(read.state, state);
});

test("checkpoint state: the reloaded record is re-verifiable under the pinned log key, not merely parseable", () => {
  const signed = head(10, root("a"));
  const stored = JSON.stringify(seal(signed));
  const read = C.parseCheckpointState(stored, { logId: LOG, scope: SCOPE, now });
  assert.equal(read.ok, true);
  const rebuilt = C.checkpointStateHead(read.state);
  assert.equal(T.verifyTreeHead(rebuilt, { ...logKey }), true, "the record carries the log's own signature");

  // A record whose root was edited locally parses, and then FAILS the signature check: the record is evidence, and
  // `evaluateTreeHead` re-verifies it, so a tampered local record cannot become an accepted pinned head.
  const tampered = JSON.parse(stored);
  tampered.root = root("f");
  const readTampered = C.parseCheckpointState(JSON.stringify(tampered), { logId: LOG, scope: SCOPE, now });
  assert.equal(readTampered.ok, true);
  assert.equal(T.verifyTreeHead(C.checkpointStateHead(readTampered.state), { ...logKey }), false);
});

test("checkpoint state: no record is first contact; a truncated record is a refusal, not first contact", () => {
  assert.equal(C.checkpointPersistenceStep({ stored: null, head: head(10, root("a")), mode: "pinned-log", scope: SCOPE, now }).action, "persist");
  assert.equal(C.checkpointPersistenceStep({ stored: "", head: head(10, root("a")), mode: "pinned-log", scope: SCOPE, now }).comparison, "initial");

  const good = JSON.stringify(seal(head(10, root("a"))));
  // An interrupted write leaves a prefix of the record. It must never be read as "nothing pinned".
  for (const truncated of [good.slice(0, good.length - 12), good.slice(0, 40), "{"]) {
    const step = C.checkpointPersistenceStep({ stored: truncated, head: head(12, root("b")), mode: "pinned-log", scope: SCOPE, now });
    assert.equal(step.action, "refuse");
    assert.equal(step.reason, "checkpoint_state_malformed");
  }
});

test("checkpoint state: advancement persists, an unchanged head is kept, a rollback is refused", () => {
  const stored = JSON.stringify(seal(head(10, root("a"))));

  const advanced = C.checkpointPersistenceStep({ stored, head: head(12, root("b")), mode: "pinned-log", scope: SCOPE, now });
  assert.equal(advanced.action, "persist");
  assert.equal(advanced.comparison, "advanced");
  assert.equal(advanced.state.size, 12);

  const unchanged = C.checkpointPersistenceStep({ stored, head: head(10, root("a")), mode: "pinned-log", scope: SCOPE, now });
  assert.equal(unchanged.action, "keep");
  assert.equal(unchanged.state.size, 10);

  const rollback = C.checkpointPersistenceStep({ stored, head: head(9, root("c")), mode: "pinned-log", scope: SCOPE, now });
  assert.equal(rollback.action, "refuse");
  assert.equal(rollback.reason, "checkpoint_rollback");
  assert.equal(rollback.stored.size, 10, "the accepted head must survive the attempt to overwrite it");
});

test("checkpoint state: a conflicting root at the same size is refused and reported with both heads", () => {
  const storedState = seal(head(10, root("a")));
  const stored = JSON.stringify(storedState);
  const step = C.checkpointPersistenceStep({ stored, head: head(10, root("f")), mode: "pinned-log", scope: SCOPE, now });
  assert.equal(step.action, "refuse");
  assert.equal(step.reason, "checkpoint_equivocation");
  assert.equal(step.conflict.stored.root, root("a"));
  assert.equal(step.conflict.presented.root, root("f"));
  assert.equal(step.stored.size, 10);
  assert.equal(C.compareCheckpointState(storedState, head(10, root("f"))), "equivocation");
});

test("checkpoint state: a record from another account, device or log is refused, never adopted", () => {
  const stored = JSON.stringify(seal(head(10, root("a"))));
  const next = head(12, root("b"));
  assert.equal(C.checkpointPersistenceStep({ stored, head: next, mode: "pinned-log", scope: { account: "user-2", device: "device-1" }, now }).reason, "checkpoint_state_account");
  assert.equal(C.checkpointPersistenceStep({ stored, head: next, mode: "pinned-log", scope: { account: "user-1", device: "device-9" }, now }).reason, "checkpoint_state_account");
  const otherLog = { ...next, logId: "sentient-kt-log-2" };
  assert.equal(C.checkpointPersistenceStep({ stored, head: otherLog, mode: "pinned-log", scope: SCOPE, now }).reason, "checkpoint_state_log");
});

test("checkpoint state: a higher schema, a stale record and a future record are named refusals", () => {
  const stored = seal(head(10, root("a")));
  const next = head(12, root("b"));
  const futureSchema = JSON.stringify({ ...stored, schema: C.CHECKPOINT_STATE_SCHEMA + 1 });
  assert.equal(C.checkpointPersistenceStep({ stored: futureSchema, head: next, mode: "pinned-log", scope: SCOPE, now }).reason, "checkpoint_state_schema");

  // A genuinely stale record: BOTH its acceptance time and the head it names are in the past. (A record whose
  // acceptedAt is old but whose head is future-dated is inconsistent, and sealing refuses it.)
  const oldNow = new Date(now.getTime() - 90 * 86400_000);
  const old = JSON.stringify(seal(head(10, root("a"), new Date(oldNow.getTime() - 60_000)), { now: oldNow }));
  assert.equal(C.checkpointPersistenceStep({ stored: old, head: next, mode: "pinned-log", scope: SCOPE, now, maxAgeMs: 30 * 86400_000 }).reason, "checkpoint_state_stale");

  const ahead = JSON.stringify({ ...stored, acceptedAt: new Date(now.getTime() + 3600_000).toISOString() });
  assert.equal(C.checkpointPersistenceStep({ stored: ahead, head: next, mode: "pinned-log", scope: SCOPE, now }).reason, "checkpoint_state_future");

  assert.equal(C.parseCheckpointState(JSON.stringify({ ...stored, v: "sentient-kt-checkpoint-state-v2" }), { logId: LOG, scope: SCOPE, now }).reason, "shape");
  assert.equal(C.parseCheckpointState(JSON.stringify({ ...stored, root: "nothex" }), { logId: LOG, scope: SCOPE, now }).reason, "shape");
  assert.equal(C.parseCheckpointState(JSON.stringify({ ...stored, signature: {} }), { logId: LOG, scope: SCOPE, now }).reason, "shape");
  assert.equal(C.parseCheckpointState("null", { logId: LOG, scope: SCOPE, now }).reason, "shape");
});

test("checkpoint state: the reloaded mode is what the head was authorized as, not the build's current mode", () => {
  const state = seal(head(10, root("a")), { mode: "pinned-log", independence: "single_operator" });
  assert.equal(C.reloadedMode(state), "pinned-log");
  assert.equal(C.reloadedMode({ ...state, mode: "witnessed", independence: "independent_witnesses" }), "witnessed");
  assert.equal(C.reloadedMode(null), null);
  assert.equal(C.checkpointWriteNeedsAtomicStore(), true, "a record is only meaningful if it is written whole");
});

test("checkpoint state: a pre-B4 bare head is upgraded, not discarded, and only after it re-verifies", () => {
  const signed = head(10, root("a"));
  const upgraded = C.upgradeLegacyCheckpointState(signed, { scope: SCOPE, mode: "pinned-log", now });
  assert.ok(upgraded, "an install that already pinned a head keeps it across the upgrade");
  assert.equal(upgraded.account, "user-1");
  assert.equal(upgraded.configHash, null);
  assert.equal(T.verifyTreeHead(C.checkpointStateHead(upgraded), { ...logKey }), true, "the upgraded head is re-verified");

  // A legacy head whose signature was swapped no longer verifies: it must not be adopted as pinned.
  const forged = C.upgradeLegacyCheckpointState({ ...signed, root: root("f") }, { scope: SCOPE, mode: "pinned-log", now });
  assert.equal(T.verifyTreeHead(C.checkpointStateHead(forged), { ...logKey }), false);

  // Anything that is not exactly a legacy signed head is refused by the upgrader.
  for (const bad of [null, "head", 42, {}, { ...signed, v: undefined }, { ...signed, signature: {} }, { ...signed, size: 1.5 }, { ...signed, root: "x" }]) {
    assert.equal(C.upgradeLegacyCheckpointState(bad, { scope: SCOPE, mode: "pinned-log", now }), null);
  }
});

// A client-shaped consumer over real storage objects: the point is that a SECOND instance (a restart) reads what the
// first one persisted, and that the first instance's accepted head is what constrains the second.
function consumer(storage, clock = () => now) {
  return {
    accept(h, over = {}) {
      const step = C.checkpointPersistenceStep({ stored: storage.get("kt-head") ?? null, head: h, mode: "pinned-log", scope: SCOPE, now: clock(), ...over });
      if (step.action === "persist") storage.set("kt-head", JSON.stringify(step.state));
      return step;
    },
    storedHead: () => C.parseCheckpointState(storage.get("kt-head"), { logId: LOG, scope: SCOPE, now: clock() }),
  };
}

test("checkpoint state: an actual restart keeps the accepted head and refuses a stale replay", () => {
  const storage = new Map();
  const first = consumer(storage);
  assert.equal(first.accept(head(10, root("a"))).action, "persist");
  assert.equal(first.accept(head(14, root("b"))).action, "persist");

  // Restart: a new instance reads only what is in storage.
  const second = consumer(storage);
  assert.equal(second.storedHead().ok, true);
  assert.equal(second.storedHead().state.size, 14);

  const replay = second.accept(head(10, root("a")));
  assert.equal(replay.action, "refuse");
  assert.equal(replay.reason, "checkpoint_rollback");
  assert.equal(second.storedHead().state.size, 14, "the restart must not have rolled the state back");

  const conflict = second.accept(head(14, root("f")));
  assert.equal(conflict.action, "refuse");
  assert.equal(conflict.reason, "checkpoint_equivocation");
  assert.equal(second.storedHead().state.size, 14);

  assert.equal(second.accept(head(15, root("c"))).action, "persist");
  assert.equal(second.storedHead().state.size, 15);
  assert.equal(T.verifyTreeHead(C.checkpointStateHead(second.storedHead().state), { ...logKey }), true);
});

test("checkpoint state: a corrupt record on restart fails closed instead of becoming first contact", () => {
  const storage = new Map();
  storage.set("kt-head", "{\"v\":\"sentient-kt-checkpoint-state-v1\",\"schema\":1,\"logId\":\"sent");
  const restarted = consumer(storage);
  assert.equal(restarted.storedHead().ok, false);
  const step = restarted.accept(head(20, root("a")));
  assert.equal(step.action, "refuse");
  assert.equal(step.reason, "checkpoint_state_malformed");
});

test("checkpoint state: a record written by a different account slot never authorizes a head here", () => {
  const storage = new Map();
  consumer(storage).accept(head(30, root("a")));
  // Same bytes, different scope: the record must not be adopted by anyone else's slot.
  assert.equal(C.parseCheckpointState(storage.get("kt-head"), { logId: LOG, scope: { account: "user-2", device: "device-1" }, now }).reason, "account");
});
