// Holder-bound anonymous credentials (sentient-sac-v1): BBS blind issuance + per-verifier pseudonyms.
import test from "node:test";
import assert from "node:assert/strict";
import * as S from "../dist/experimental/anon-credential.js";

const master = new Uint8Array(32).fill(7);
const entropyMaster = new Uint8Array(32).fill(9);
const key = S.issuerKeyPair(master, "att-upload:2026q4");
const pub = S.publicOf(key);
const today = S.sacDay();
const adult = { purpose: "att-upload", policyClass: "adult", context: "*", expiryDay: today + 1 };
const binding = (request = S.requestDigest({ size: 10, capabilityHash: "aa" }), scope = `day:${today}`) => ({ aud: "sealed-attachment/create", scope, request });

async function issue(holderSecret, account = "acct-a", attributes = adult, k = key) {
  const pending = await S.requestCredential(holderSecret);
  const response = await S.issueCredential({ key: k, commitment: pending.commitment, attributes, entropy: S.signerNymEntropy(entropyMaster, account, k.kid) });
  return S.finalizeCredential({ holderSecret, pending, response, issuer: S.publicOf(k), expect: { purpose: attributes.purpose } });
}
const verify = (presentation, b = binding(), extra = {}) => S.verifyPresentation({ presentation, keys: [pub], binding: b, purpose: "att-upload", classes: ["adult"], ...extra });

test("sac: issue, present, verify; pseudonym stable within a scope and different across scopes", async () => {
  const hs = S.generateHolderSecret();
  const cred = await issue(hs);
  const p1 = await S.present({ credential: cred, holderSecret: hs, binding: binding() });
  const v1 = await verify(p1);
  assert.equal(v1.attributes.policyClass, "adult");
  const p2 = await S.present({ credential: cred, holderSecret: hs, binding: binding() });
  const v2 = await verify(p2);
  assert.equal(v1.pseudonym, v2.pseudonym, "same holder, same scope");
  assert.notEqual(v1.spentId, v2.spentId, "presentations are randomized");
  assert.notEqual(p1.proof, p2.proof);
  const p3 = await S.present({ credential: cred, holderSecret: hs, binding: binding(undefined, `day:${today + 1}`) });
  const v3 = await verify(p3, binding(undefined, `day:${today + 1}`));
  assert.notEqual(v3.pseudonym, v1.pseudonym, "scopes are unlinkable");
  // A second credential of the same account and holder keeps the pseudonym (quotas cannot be reset by re-issuing).
  const again = await issue(hs);
  assert.equal((await verify(await S.present({ credential: again, holderSecret: hs, binding: binding() }))).pseudonym, v1.pseudonym);
  // Another account (different entropy) has a different pseudonym even with the same holder secret.
  const other = await issue(hs, "acct-b");
  assert.notEqual((await verify(await S.present({ credential: other, holderSecret: hs, binding: binding() }))).pseudonym, v1.pseudonym);
});

test("sac: a copied credential without the holder secret is useless (holder binding)", async () => {
  const hs = S.generateHolderSecret();
  const cred = await issue(hs);
  const thief = S.generateHolderSecret();
  const stolen = await S.present({ credential: cred, holderSecret: thief, binding: binding() });
  await assert.rejects(verify(stolen), { code: "proof" });
});

test("sac: no attribute substitution — a minor cannot turn a credential into an adult one", async () => {
  const hs = S.generateHolderSecret();
  const minor = await issue(hs, "acct-m", { ...adult, policyClass: "minor" });
  const p = await S.present({ credential: minor, holderSecret: hs, binding: binding() });
  await assert.rejects(verify(p), { code: "not_eligible" });
  const forged = { ...p, attributes: { ...p.attributes, policyClass: "adult" } };
  await assert.rejects(verify(forged), { code: "proof" });
  const forgedCred = { ...minor, attributes: { ...minor.attributes, policyClass: "adult" } };
  await assert.rejects(verify(await S.present({ credential: forgedCred, holderSecret: hs, binding: binding() })), { code: "proof" });
  // The holder refuses an issuance whose attributes differ from what it asked for.
  const pending = await S.requestCredential(hs);
  const response = await S.issueCredential({ key, commitment: pending.commitment, attributes: { ...adult, purpose: "att-download" }, entropy: 5n });
  await assert.rejects(S.finalizeCredential({ holderSecret: hs, pending, response, issuer: pub, expect: { purpose: "att-upload" } }), { code: "attributes" });
});

test("sac: presentation binds the exact request, audience, scope and time", async () => {
  const hs = S.generateHolderSecret();
  const cred = await issue(hs);
  const p = await S.present({ credential: cred, holderSecret: hs, binding: binding() });
  await assert.rejects(verify(p, binding(S.requestDigest({ size: 11, capabilityHash: "aa" }))), { code: "proof" });
  await assert.rejects(verify(p, { ...binding(), aud: "sealed-attachment/download" }), { code: "proof" });
  await assert.rejects(verify(p, binding(undefined, `day:${today - 1}`)), { code: "binding" });
  await assert.rejects(verify(p, binding(), { now: new Date(Date.now() + 3600_000) }), { code: "stale" });
  await assert.rejects(verify({ ...p, ts: p.ts + 1 }), { code: "proof" });
  await assert.rejects(verify(p, binding(), { purpose: "att-download" }), { code: "purpose" });
});

test("sac: expiry, wrong issuer key, malformed commitment", async () => {
  const hs = S.generateHolderSecret();
  const expired = await issue(hs, "acct-a", { ...adult, expiryDay: today - 1 });
  await assert.rejects(S.present({ credential: expired, holderSecret: hs, binding: binding() }), { code: "expired" });
  const other = S.issuerKeyPair(master, "att-upload:2027q1");
  const cred = await issue(hs, "acct-a", adult, other);
  await assert.rejects(verify(await S.present({ credential: cred, holderSecret: hs, binding: binding() })), { code: "issuer_key" });
  const imposter = { ...(await S.present({ credential: cred, holderSecret: hs, binding: binding() })), kid: key.kid };
  await assert.rejects(verify(imposter), { code: "proof" });
  const pending = await S.requestCredential(hs);
  const bad = pending.commitment.slice(0, 200) + (pending.commitment[200] === "0" ? "1" : "0") + pending.commitment.slice(201);
  await assert.rejects(S.issueCredential({ key, commitment: bad, attributes: adult, entropy: 5n }), { code: "commitment" });
  await assert.rejects(S.finalizeCredential({ holderSecret: S.generateHolderSecret(), pending, response: await S.issueCredential({ key, commitment: pending.commitment, attributes: adult, entropy: 5n }), issuer: pub, expect: {} }), { code: "signature" });
});
