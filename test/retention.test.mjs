// B3 / SMAX-003 — retention as enforced behaviour, not documentation.
//
// The audit's finding was that retention was described and never run. These tests pin the parts that
// make it a control rather than a log line:
//
//   1. the policy is validated: an unknown class, a missing class, a bad age or a sweepable security
//      log is refused instead of defaulted;
//   2. expiration is computed from the record's creation time, per class;
//   3. security evidence is never swept, even far past its maximum age;
//   4. a sweep deletes in bounded batches and verifies the deletion;
//   5. a delete that throws, or an identifier that survives it, is reported and raises an alert;
//   6. the receipt carries counts and a digest, never identifiers or contents, and its history is
//      bounded;
//   7. overdue records that could not be deleted are reported.
import test from "node:test";
import assert from "node:assert/strict";
import {
  createRetention,
  validateRetentionPolicy,
  retentionPolicyDigest,
  DEFAULT_RETENTION_POLICY,
  RETENTION_PROTOCOL,
  RECORD_CLASSES,
} from "../dist/experimental/retention.js";

const HOUR = 60 * 60 * 1000;
const T0 = Date.parse("2026-12-03T00:00:00Z");
const policy = (over = {}) => {
  const base = JSON.parse(JSON.stringify(DEFAULT_RETENTION_POLICY));
  for (const [cls, rule] of Object.entries(over)) base[cls] = { ...base[cls], ...rule };
  return base;
};
const rejects = (fn, code) => assert.throws(fn, (error) => error.code === code, `expected ${code}`);

test("retention: the policy is validated, never defaulted", () => {
  assert.deepEqual(Object.keys(validateRetentionPolicy(DEFAULT_RETENTION_POLICY)).sort(), [...RECORD_CLASSES].sort());
  rejects(() => validateRetentionPolicy({ ...DEFAULT_RETENTION_POLICY, "attachments": { maxAgeSeconds: 10, batchSize: 1, securityHold: false } }), "policy_class");
  const missing = JSON.parse(JSON.stringify(DEFAULT_RETENTION_POLICY));
  delete missing["call-signaling"];
  rejects(() => validateRetentionPolicy(missing), "policy_class");
  rejects(() => validateRetentionPolicy(policy({ routing: { maxAgeSeconds: 0 } })), "policy_age");
  rejects(() => validateRetentionPolicy(policy({ routing: { batchSize: 100_000 } })), "policy_batch");
  // Deleting attack evidence is worse than keeping it, so a sweepable security log is refused.
  rejects(() => validateRetentionPolicy(policy({ "security-log": { securityHold: false } })), "security_hold");
  rejects(() => validateRetentionPolicy(null), "policy");
  assert.match(retentionPolicyDigest(DEFAULT_RETENTION_POLICY), /^[0-9a-f]{64}$/);
});

test("retention: expiration is per class and computed from creation time", () => {
  const retention = createRetention({ policy: policy({ routing: { maxAgeSeconds: 60 } }), remove: async () => {} });
  retention.add("routing", "r1", T0);
  retention.add("notification", "n1", T0);
  assert.deepEqual(retention.due(T0 + 30_000), []);
  assert.deepEqual(retention.due(T0 + 90_000), ["r1"], "only the routing record is past its own age");
  assert.deepEqual(retention.due(T0 + 25 * HOUR), ["r1", "n1"], "the notification record expires after a day");
  assert.throws(() => retention.add("routing", "r1", T0), (error) => error.code === "duplicate");
  assert.throws(() => retention.add("nope", "x", T0), (error) => error.code === "class");
});

test("retention: security evidence is never swept, even far past its maximum age", async () => {
  const removed = [];
  const retention = createRetention({ policy: DEFAULT_RETENTION_POLICY, remove: async (ids, cls) => { removed.push([cls, ids]); } });
  retention.add("security-log", "sec-1", T0);
  retention.add("routing", "route-1", T0);
  const longAfter = T0 + 10 * 365 * 24 * HOUR;
  assert.equal(retention.due(longAfter).includes("sec-1"), false, "the security log is not due for deletion");
  const sweep = await retention.sweep(longAfter);
  assert.equal(sweep.classes.find((c) => c.cls === "security-log").deleted, 0);
  assert.equal(sweep.classes.find((c) => c.cls === "security-log").held, 1);
  assert.equal(removed.some(([cls]) => cls === "security-log"), false);
  assert.equal(retention.snapshot().records["security-log"], 1);
});

test("retention: a sweep deletes expired records in bounded batches and verifies the deletion", async () => {
  const store = new Map();
  const retention = createRetention({
    policy: policy({ routing: { maxAgeSeconds: 60, batchSize: 2 } }),
    remove: async (ids) => { for (const id of ids) store.delete(id); },
    exists: async (ids) => ids.filter((id) => store.has(id)),
  });
  for (let i = 0; i < 5; i++) {
    retention.add("routing", `r${i}`, T0 + i);
    store.set(`r${i}`, true);
  }
  const sweep = await retention.sweep(T0 + 2 * HOUR);
  assert.equal(sweep.deleted, 2, "the batch size bounds one sweep iteration");
  assert.equal(sweep.receipt.deleted.routing, 2);
  assert.equal(sweep.receipt.unverified, false);
  // The expired records beyond this iteration's batch are still past their maximum age, so the sweep
  // reports them as overdue instead of pretending five were deleted in one bounded batch.
  assert.deepEqual(sweep.alerts, ["retention_overdue"]);
  assert.equal(sweep.overdue, 3);
  assert.equal(retention.snapshot().records.routing, 3);
  // A second sweep continues with the next batch; nothing was evicted or lost.
  assert.equal((await retention.sweep(T0 + 2 * HOUR)).deleted, 2);
  assert.equal((await retention.sweep(T0 + 2 * HOUR)).deleted, 1);
  assert.equal(retention.snapshot().records.routing, undefined);
});

test("retention: a surviving identifier is retried once, then reported and alerted", async () => {
  const store = new Map([["r1", true]]);
  let calls = 0;
  const retention = createRetention({
    policy: policy({ routing: { maxAgeSeconds: 60 } }),
    remove: async () => { calls += 1; /* the store never actually deletes */ },
    exists: async (ids) => ids.filter((id) => store.has(id)),
  });
  retention.add("routing", "r1", T0);
  const sweep = await retention.sweep(T0 + 2 * HOUR);
  assert.equal(calls, 2, "one delete and exactly one retry");
  assert.equal(sweep.deleted, 0);
  assert.equal(sweep.receipt.unverified, true);
  assert.ok(sweep.alerts.includes("routing:delete_unverified"));
  assert.ok(sweep.alerts.includes("retention_overdue"));
  assert.equal(sweep.overdue, 1);
  assert.equal(retention.snapshot().records.routing, 1, "an undeleted record stays tracked");
  assert.equal(retention.snapshot().failed, 1);
});

test("retention: a delete that throws is reported and the record stays overdue", async () => {
  const retention = createRetention({
    policy: policy({ "relay-log": { maxAgeSeconds: 60 } }),
    remove: async () => { throw new Error("provider down"); },
  });
  retention.add("relay-log", "l1", T0);
  const sweep = await retention.sweep(T0 + 2 * HOUR);
  assert.ok(sweep.alerts.includes("relay-log:delete_failed"));
  assert.equal(sweep.receipt.unverified, false);
  assert.equal(sweep.overdue, 1);
  assert.equal(sweep.deleted, 0);
  assert.equal(retention.snapshot().records["relay-log"], 1);
});

test("retention: receipts carry counts and a digest, never identifiers, and their history is bounded", async () => {
  const retention = createRetention({
    policy: policy({ routing: { maxAgeSeconds: 60 } }),
    remove: async () => {},
    exists: async () => [],
    maxReceipts: 2,
  });
  retention.add("routing", "secret-route-id-1", T0);
  const first = await retention.sweep(T0 + 2 * HOUR);
  assert.equal(first.receipt.v, RETENTION_PROTOCOL);
  assert.match(first.receipt.digest, /^[0-9a-f]{64}$/);
  assert.equal(JSON.stringify(first.receipt).includes("secret-route-id-1"), false, "the receipt does not become a log of activity");
  assert.equal(first.receipt.deleted.routing, 1);
  assert.equal(retention.snapshot().receipts, 1);
  retention.add("routing", "r2", T0 + HOUR);
  await retention.sweep(T0 + 3 * HOUR);
  retention.add("routing", "r3", T0 + 2 * HOUR);
  await retention.sweep(T0 + 4 * HOUR);
  assert.equal(retention.snapshot().receipts, 2, "history is bounded");
  assert.equal(retention.listReceipts().length, 2);
  // A sweep with nothing to delete produces no receipt at all.
  const empty = await retention.sweep(T0 + 5 * HOUR);
  assert.equal(empty.receipt, null);
  assert.equal(retention.snapshot().receipts, 2);
});

test("retention: without a delete function the sweep refuses to claim anything", async () => {
  const retention = createRetention({ policy: DEFAULT_RETENTION_POLICY });
  retention.add("routing", "r1", T0);
  await assert.rejects(() => retention.sweep(T0 + 2 * HOUR), (error) => error.code === "delete_handler");
  // Without a verification function the receipt says so instead of claiming a verified deletion.
  const unverified = createRetention({ policy: DEFAULT_RETENTION_POLICY, remove: async () => {} });
  unverified.add("routing", "r1", T0);
  const sweep = await unverified.sweep(T0 + 2 * HOUR);
  assert.equal(sweep.receipt.unverified, true);
  assert.equal(sweep.deleted, 1);
});
