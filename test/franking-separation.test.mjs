// Franking role separation (0.9.0): the issuer signs and seals holders to the opener's PUBLIC key; the opener
// opens with its key ring and only the issuer's PUBLIC key; neither role can do the other's job.
import test from "node:test";
import assert from "node:assert/strict";
import * as F from "../dist/experimental/franking.js";

const issuer = F.newIssuerSecrets();
const issuerPub = F.issuerPublicKey(issuer);
const opener1 = F.newOpenerSecrets("k1");
const opener2 = F.newOpenerSecrets("k2");
const fields = { senderUserId: "alice", senderDeviceId: "a1", recipientUserId: "bob", threadId: "t1", messageId: "m-1", body: "abusive", sentAt: new Date().toISOString() };

async function franked(opener = opener1, who = ["alice", "a1"], iss = issuer) {
  const ephemeral = await F.newFrankingEphemeral();
  const token = F.issueSeparatedFrankingToken({ issuer: iss, opener: F.openerPublicKey(opener), epk: ephemeral.publicKey, senderUserId: who[0], senderDeviceId: who[1] });
  await F.acceptFrankingToken(token, ephemeral, issuerPub).catch(() => {});
  return F.frankMessage({ token, ephemeral, fields: { ...fields, senderUserId: who[0], senderDeviceId: who[1] } });
}

test("separated roles: opener attributes with issuer PUBLIC key only; clients verify against the pinned issuer key", async () => {
  const fr = await franked();
  assert.equal(F.verifyFranking({ fields, franking: fr, moderator: issuerPub }), fr.commitment);
  assert.equal(await F.verifyFrankingAsync({ fields, franking: fr, moderator: [F.issuerPublicKey(F.newIssuerSecrets()), issuerPub] }), fr.commitment, "pinned key list (rotation overlap)");
  const r = F.verifySeparatedFrankingReport({ fields, franking: fr, ring: { openers: [opener1], issuers: [issuerPub] } });
  assert.deepEqual([r.senderUserId, r.senderDeviceId, r.kid], ["alice", "a1", "k1"]);
  assert.ok(!JSON.stringify(fr).includes("alice"), "evidence does not name the sender");
});

test("separated roles: the issuer cannot open; a wrong/revoked opener key cannot open", async () => {
  const fr = await franked();
  // The issuer holds no opening key at all: a ring with another opener of the same kid fails.
  assert.throws(() => F.openSeparatedFrankingToken({ openers: [{ ...opener2, kid: "k1" }], issuers: [issuerPub] }, fr.token), (e) => e.code === "token_identity");
  // Key-identifier failures carry their own codes so the opener can audit them distinctly (ENG-09).
  assert.throws(() => F.openSeparatedFrankingToken({ openers: [opener2], issuers: [issuerPub] }, fr.token), (e) => e.code === "token_kid_unknown");
  assert.throws(() => F.openSeparatedFrankingToken({ openers: [opener1], issuers: [issuerPub], revokedKids: ["k1"] }, fr.token), (e) => e.code === "token_kid_revoked");
  // A tampered holder cannot even reach the key lookup: the issuer signature over `x` fails first. A malformed kid in a
  // token signed by the PINNED issuer is therefore unreachable from the issuance API; `token_kid_invalid` stays as a
  // defence-in-depth branch for a holder that arrives with a bad identifier.
  const malformed = { ...fr.token, x: fr.token.x.replace(/^o1\.k1\./, "o1.bad!kid.") };
  assert.throws(() => F.openSeparatedFrankingToken({ openers: [opener1], issuers: [issuerPub] }, malformed), (e) => e.code === "token_signature");
});

test("separated roles: the opener cannot mint tokens — a token signed by any other key is refused", async () => {
  const rogue = F.newIssuerSecrets();
  const fr = await franked(opener1, ["alice", "a1"], rogue);
  assert.throws(() => F.verifySeparatedFrankingReport({ fields, franking: fr, ring: { openers: [opener1], issuers: [issuerPub] } }), (e) => e.code === "token_signature");
  assert.throws(() => F.verifySeparatedFrankingReport({ fields, franking: fr, ring: { openers: [opener1], issuers: [] } }), (e) => e.code === "token_signature");
});

test("separated roles: opener key rotation — old kid still opens old tokens, new tokens use the new kid", async () => {
  const old = await franked(opener1);
  const neu = await franked(opener2);
  const ring = { openers: [opener1, opener2], issuers: [issuerPub] };
  assert.equal(F.verifySeparatedFrankingReport({ fields, franking: old, ring }).kid, "k1");
  assert.equal(F.verifySeparatedFrankingReport({ fields, franking: neu, ring }).kid, "k2");
});

test("separated roles: holder box is bound to the token's epk (no transplanting another token's holder)", async () => {
  const a = await franked(opener1, ["alice", "a1"]);
  const m = await franked(opener1, ["mallory", "m1"]);
  const transplanted = { ...m.token, x: a.token.x };
  assert.throws(() => F.openSeparatedFrankingToken({ openers: [opener1], issuers: [issuerPub] }, transplanted), (e) => e.code === "token_signature" || e.code === "token_identity");
  // Framing: Mallory's own message claiming Alice as sender is refused.
  const framedFields = { ...fields, senderUserId: "alice", senderDeviceId: "a1" };
  const framed = { ...m, commitment: F.frankingCommitment(m.fk, framedFields) };
  assert.throws(() => F.verifySeparatedFrankingReport({ fields: framedFields, franking: framed, ring: { openers: [opener1], issuers: [issuerPub] } }), (e) => ["signature", "sender_mismatch"].includes(e.code));
});

test("separated roles: legacy 0.8.0 holder opens only with the legacy AEAD key (old messages)", async () => {
  const legacy = { ...issuer, identityKey: F.newModeratorSecrets().identityKey };
  const ephemeral = await F.newFrankingEphemeral();
  const token = F.issueFrankingToken({ moderator: legacy, epk: ephemeral.publicKey, senderUserId: "alice", senderDeviceId: "a1" });
  const fr = await F.frankMessage({ token, ephemeral, fields });
  assert.throws(() => F.verifySeparatedFrankingReport({ fields, franking: fr, ring: { openers: [opener1], issuers: [issuerPub] } }), (e) => e.code === "token_identity");
  const r = F.verifySeparatedFrankingReport({ fields, franking: fr, ring: { openers: [opener1], issuers: [issuerPub], legacyIdentityKey: legacy.identityKey } });
  assert.equal(r.kid, "legacy");
});
