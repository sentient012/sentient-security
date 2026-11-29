// Backup rollback protection through key-transparency heads (sentient-backup-head-v1).
import test from "node:test";
import assert from "node:assert/strict";
import * as B from "../dist/recovery/backup-epochs.js";

const key = new Uint8Array(32).fill(3);
const user = "u-1";
const manifest = (counter, chunk = `c${counter}`) => B.sealManifest({ backupKey: key, userId: user, epoch: 4, counter, chunks: [chunk] });

test("backup head: chain, authenticity, rollback and substitution refused, interrupted publication tolerated", () => {
  const m1 = manifest(1), m2 = manifest(2), m3 = manifest(3);
  const h1 = B.sealBackupHead({ backupKey: key, userId: user, manifest: m1, previous: null });
  const h2 = B.sealBackupHead({ backupKey: key, userId: user, manifest: m2, previous: h1 });
  assert.equal(h2.prev, B.headDigest(h1));
  assert.equal(B.verifyBackupHead({ backupKey: key, userId: user, head: JSON.parse(JSON.stringify(h2)) }).counter, 2);
  assert.throws(() => B.verifyBackupHead({ backupKey: key, userId: user, head: { ...h2, counter: 9 } }), /head_auth/);
  assert.throws(() => B.verifyBackupHead({ backupKey: new Uint8Array(32).fill(4), userId: user, head: h2 }), /head_index/);
  assert.throws(() => B.verifyBackupHead({ backupKey: key, userId: "u-2", head: h2 }), /head_index/);
  assert.throws(() => B.sealBackupHead({ backupKey: key, userId: user, manifest: m1, previous: h2 }), /rollback/);
  // A new device (local counter 0) is served backup 1 while the log says 2: rollback refused.
  assert.throws(() => B.checkAgainstHead(m1, h2), /rollback/);
  // Same counter, different content: substitution refused.
  assert.throws(() => B.checkAgainstHead(manifest(2, "other"), h2), /substitution/);
  assert.deepEqual(B.checkAgainstHead(m2, h2), { publish: false });
  // Backup 3 completed but its head was never logged (interrupted): still restorable, head published afterwards.
  assert.deepEqual(B.checkAgainstHead(m3, h2), { publish: true });
  assert.deepEqual(B.checkAgainstHead(m1, null), { publish: true });
  assert.notEqual(B.backupHeadIndex(key, user), B.backupHeadIndex(key, "u-2"));
});
