// F-12 (0.9.0): sealed envelopes and group mailbox items reveal only a size bucket, not the exact length.
import test from "node:test";
import assert from "node:assert/strict";
import * as SS from "../dist/experimental/sealed-sender.js";
import * as G from "../dist/experimental/private-group.js";

test("size buckets: plaintexts of different lengths in one bucket give identical ciphertext lengths", () => {
  const lens = new Set([1, 50, 300].map((n) => SS.padToBucket({ content: "x".repeat(n) }).length));
  assert.equal(lens.size, 1);
  assert.equal(SS.padToBucket({ content: "x".repeat(700) }).length, 1024);
  const stateKey = G.newGroupMasterKey();
  const groupId = G.groupIdOf(stateKey);
  const sizes = new Set(["a", "a".repeat(200)].map((t) => G.sealMailboxItem({ stateKey, groupId, keyEpoch: 0, epoch: 0, message: { t } }).c.length));
  assert.equal(sizes.size, 1);
  const item = G.sealMailboxItem({ stateKey, groupId, keyEpoch: 0, epoch: 0, message: { t: "hello" } });
  assert.deepEqual(G.openMailboxItem({ stateKey, groupId, keyEpoch: 0, epoch: 0, item }), { t: "hello" }, "padding is removed on opening");
});
