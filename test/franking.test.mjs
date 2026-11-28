import test from "node:test";
import assert from "node:assert/strict";
import * as X from "../dist/experimental/pqxdh.js";
import * as F from "../dist/experimental/franking.js";

const alice = X.newDeviceIdentity("alice", "a1");
const mallory = X.newDeviceIdentity("mallory", "m1");
const fields = { senderUserId: "alice", senderDeviceId: "a1", recipientUserId: "bob", threadId: "t1", messageId: "00000000-0000-4000-8000-000000000001", body: "abusive text", sentAt: "2026-11-28T10:00:00.000Z" };

test("franking: a franked message verifies (sync and async) under the sender identity", async () => {
  const fr = await F.frankMessage(alice, fields);
  assert.match(fr.commitment, /^[0-9a-f]{64}$/);
  assert.equal(F.verifyFranking({ fields, ...fr, identity: X.publicIdentity(alice) }), fr.commitment);
  assert.equal(await F.verifyFrankingAsync({ fields, ...fr, identity: X.publicIdentity(alice) }), fr.commitment);
});

test("franking: altered text, another sender, a swapped key or signature are refused", async () => {
  const fr = await F.frankMessage(alice, fields);
  const id = X.publicIdentity(alice);
  assert.throws(() => F.verifyFranking({ fields: { ...fields, body: "nice text" }, ...fr, identity: id }), (e) => e.code === "commitment");
  assert.throws(() => F.verifyFranking({ fields: { ...fields, recipientUserId: "carol" }, ...fr, identity: id }), (e) => e.code === "commitment");
  assert.throws(() => F.verifyFranking({ fields, ...fr, identity: X.publicIdentity(mallory) }), (e) => e.code === "identity_mismatch");
  // Mallory cannot frame Alice: a commitment Mallory signs does not verify as Alice's.
  const framed = await F.frankMessage(mallory, { ...fields, senderUserId: "mallory", senderDeviceId: "m1" });
  assert.throws(() => F.verifyFranking({ fields, fk: framed.fk, commitment: F.frankingCommitment(framed.fk, fields), signature: framed.signature, identity: id }), (e) => e.code === "signature");
  await assert.rejects(F.frankMessage(alice, { ...fields, senderUserId: "bob" }), (e) => e.code === "sender_mismatch");
});

test("franking: the commitment hides the message without the key; the stamp binds recipient and time", async () => {
  const a = await F.frankMessage(alice, fields);
  const b = await F.frankMessage(alice, fields);
  assert.notEqual(a.commitment, b.commitment, "fresh key per message: equal texts are unlinkable");
  const key = new Uint8Array(32).fill(7);
  const s = F.frankingStamp(key, a.commitment, "bob", "2026-11-28T10:00:01Z");
  assert.notEqual(s, F.frankingStamp(key, a.commitment, "carol", "2026-11-28T10:00:01Z"));
  assert.match(s, /^[0-9a-f]{64}$/);
});
