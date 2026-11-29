// Deniable franking (sentient-franking-v2, Hecate-style): accountability towards the moderator,
// no transferable proof of authorship for anyone else.
import test from "node:test";
import assert from "node:assert/strict";
import * as F from "../dist/experimental/franking.js";

const moderator = F.newModeratorSecrets();
const modPub = F.moderatorPublicKey(moderator);
const fields = { senderUserId: "alice", senderDeviceId: "a1", recipientUserId: "bob", threadId: "t1", messageId: "00000000-0000-4000-8000-000000000001", body: "abusive text", sentAt: new Date().toISOString() };

async function holder(userId, deviceId) {
  const ephemeral = await F.newFrankingEphemeral();
  const token = F.issueFrankingToken({ moderator, epk: ephemeral.publicKey, senderUserId: userId, senderDeviceId: deviceId });
  return { ephemeral, token: await F.acceptFrankingToken(token, ephemeral, modPub) };
}

test("franking v2: a franked message verifies for the recipient and the moderator attributes it", async () => {
  const a = await holder("alice", "a1");
  const fr = await F.frankMessage({ ...a, fields });
  assert.match(fr.commitment, /^[0-9a-f]{64}$/);
  assert.equal(F.verifyFranking({ fields, franking: fr, moderator: modPub }), fr.commitment);
  assert.equal(await F.verifyFrankingAsync({ fields, franking: fr, moderator: modPub }), fr.commitment);
  const r = F.verifyFrankingReport({ fields, franking: fr, moderator });
  assert.deepEqual([r.senderUserId, r.senderDeviceId], ["alice", "a1"]);
});

test("franking v2: altered text, another recipient, a wrong sender, a forged token or signature are refused", async () => {
  const a = await holder("alice", "a1");
  const m = await holder("mallory", "m1");
  const fr = await F.frankMessage({ ...a, fields });
  assert.throws(() => F.verifyFranking({ fields: { ...fields, body: "nice" }, franking: fr, moderator: modPub }), (e) => e.code === "commitment");
  assert.throws(() => F.verifyFranking({ fields: { ...fields, recipientUserId: "carol" }, franking: fr, moderator: modPub }), (e) => e.code === "commitment");
  // Mallory, holding her own token, cannot frame Alice: the report names the token's holder.
  const framedFields = { ...fields, body: "framed" };
  const framed = await F.frankMessage({ ...m, fields: framedFields });
  assert.equal(F.verifyFranking({ fields: framedFields, franking: framed, moderator: modPub }), framed.commitment, "verifies as SOME token holder");
  assert.throws(() => F.verifyFrankingReport({ fields: framedFields, franking: framed, moderator }), (e) => e.code === "sender_mismatch");
  // Nor can she reuse Alice's token without Alice's ephemeral secret.
  const stolen = { ...framed, token: a.token };
  assert.throws(() => F.verifyFranking({ fields: framedFields, franking: stolen, moderator: modPub }), (e) => e.code === "signature");
  // A self-made token (not signed by the moderator) is refused.
  const rogue = F.newModeratorSecrets();
  const fake = F.issueFrankingToken({ moderator: rogue, epk: m.ephemeral.publicKey, senderUserId: "alice", senderDeviceId: "a1" });
  const fakeFr = await F.frankMessage({ token: fake, ephemeral: m.ephemeral, fields });
  assert.throws(() => F.verifyFranking({ fields, franking: fakeFr, moderator: modPub }), (e) => e.code === "token_signature");
  // Token issued for another epk is refused by the sender check.
  await assert.rejects(F.acceptFrankingToken(a.token, m.ephemeral, modPub), (e) => e.code === "token_epk");
});

test("franking v2: deniability towards third parties — no long-term key, holder only encrypted to the moderator", async () => {
  const a = await holder("alice", "a1");
  const fr = await F.frankMessage({ ...a, fields });
  const evidence = JSON.stringify(fr);
  assert.ok(!evidence.includes("alice"), "the evidence a recipient holds does not name the sender");
  // Without the moderator's identity key the holder cannot be opened.
  const other = { ...F.newModeratorSecrets(), ed25519Seed: moderator.ed25519Seed, mlDsaSeed: moderator.mlDsaSeed };
  assert.throws(() => F.openFrankingToken(other, fr.token), (e) => e.code === "token_identity");
  // A recipient can produce the same kind of evidence for any body with its OWN token: what it can show proves only
  // "some token holder wrote this".
  const b = await holder("bob", "b1");
  const forged = await F.frankMessage({ ...b, fields: { ...fields, body: "anything" } });
  assert.equal(F.verifyFranking({ fields: { ...fields, body: "anything" }, franking: forged, moderator: modPub }), forged.commitment);
});

test("franking v2: expired tokens and out-of-window messages are refused; commitments hide; stamps bind", async () => {
  const eph = await F.newFrankingEphemeral();
  const old = F.issueFrankingToken({ moderator, epk: eph.publicKey, senderUserId: "alice", senderDeviceId: "a1", now: new Date(Date.now() - 4 * 86400_000) });
  await assert.rejects(F.frankMessage({ token: old, ephemeral: eph, fields }), (e) => e.code === "token_expired");
  const a = await holder("alice", "a1");
  const x = await F.frankMessage({ ...a, fields });
  const y = await F.frankMessage({ ...a, fields });
  assert.notEqual(x.commitment, y.commitment, "fresh key per message");
  const key = new Uint8Array(32).fill(7);
  const s = F.frankingStamp(key, x.commitment, "bob", "2026-11-28T10:00:01Z");
  assert.notEqual(s, F.frankingStamp(key, x.commitment, "carol", "2026-11-28T10:00:01Z"));
});
