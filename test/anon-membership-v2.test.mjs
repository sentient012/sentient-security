import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  PGM_V2,
  PgmError,
  wipeHolderMaterial,
  holderCommitment,
  issuerKey,
  issuerParams,
  issueMembership,
  presentMembership,
  verifyMembership,
  sealTagRecord,
  verifyTagRecord,
  openDisclosure,
  membershipDay,
  VE_RECORD,
} from "../dist/experimental/anon-membership-v2.js";

const MASTER = new Uint8Array(32).fill(0x2b);
const SEED = "0123456789abcdef0123456789abcdef";
const AT = new Date("2026-11-30T00:00:00Z");
const NOW = new Date("2026-11-30T00:00:30Z");
const GROUP = { groupId: "g:alpha", seed: SEED };
const BINDING = { aud: "group-server", scope: "post:g:alpha", request: "cd".repeat(32) };

/** Deterministic byte source so a failure is reproducible and the transcript can be pinned. */
const det = (seed) => {
  let counter = 0;
  return (n) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = (seed * 31 + counter * 17 + i * 7 + 3) & 0xff;
    counter++;
    return out;
  };
};
const fixed = (n, mul, add) => Uint8Array.from({ length: n }, (_, i) => (i * mul + add) & 0xff);

const key = issuerKey({ master: MASTER, kid: "kid-2026-q4", groupId: GROUP.groupId, seed: SEED });
const iparams = issuerParams(key);
/** Fixed material keeps the pinned transcript reproducible from a clean checkout. */
const material = { h: fixed(48, 13, 5), a1: fixed(48, 29, 11) };
const attributes = { role: "member", groupEpoch: 7, expiryDay: 24000 };
const credential = issueMembership({ key, commitment: holderCommitment(material, GROUP), attributes, random: det(4) });

const clone = (o) => JSON.parse(JSON.stringify(o));
const rejects = (fn, code) =>
  assert.throws(fn, (err) => err instanceof PgmError && (code === undefined || err.code === code), `expected ${code}`);
const flip = (hex) => (hex[0] === "0" ? "1" : "0") + hex.slice(1);

const present = (over = {}) => presentMembership({ credential, issuer: iparams, material, binding: BINDING, at: AT, random: det(9), ...over });
const presentWith = (seed, over = {}) =>
  presentMembership({ credential, issuer: iparams, material, binding: BINDING, at: AT, random: det(seed), ...over });
const verify = (presentation, over = {}) =>
  verifyMembership({ presentation, key, binding: BINDING, roles: ["member", "admin"], currentEpoch: 7, now: NOW, ...over });

/** Pinned after the first successful run; a change here means the presentation wire format moved. */
const PINNED_TRANSCRIPT = "ef79458909c1e0857fece6840bc2e12b9b146db6c325fdf8c2ce1f312c550c19";

test("issuer parameters carry the verification element and the VE public key, and no secret", () => {
  assert.deepEqual(Object.keys(iparams).sort(), ["I", "W", "groupId", "kid", "seed", "v", "vePublicKey"]);
  assert.equal(iparams.v, PGM_V2);
  const text = JSON.stringify(iparams);
  for (const secret of [key.x0, key.x1, key.w, key.ve, key.y.h, key.y.tag]) assert.equal(text.includes(secret), false);
});

test("the VE public key is derived from the master, not sent by the client", () => {
  const other = issuerKey({ master: MASTER, kid: "kid-2026-q4", groupId: "g:beta", seed: SEED });
  assert.notEqual(issuerParams(other).vePublicKey, iparams.vePublicKey);
  const rotated = issuerKey({ master: MASTER, kid: "kid-2027-q1", groupId: GROUP.groupId, seed: SEED });
  assert.notEqual(issuerParams(rotated).vePublicKey, iparams.vePublicKey);
});

test("issuance, presentation and verification round-trip", () => {
  const p = present();
  const out = verify(p);
  assert.deepEqual(out.attributes, attributes);
  assert.equal(out.kid, "kid-2026-q4");
  assert.equal(out.pseudonym, p.N);
  assert.match(out.spentId, /^[0-9a-f]{128}$/);
  assert.equal(out.revocation, undefined);
});

test("deterministic input produces a byte-identical transcript (protocol drift guard)", () => {
  const a = present();
  const b = present();
  assert.deepEqual(a, b);
  const digest = createHash("sha256").update(JSON.stringify(a)).digest("hex");
  if (process.env.PGM_PIN) console.log("PGM_PIN", digest);
  else assert.equal(digest, PINNED_TRANSCRIPT, "presentation transcript changed: pin the new digest only for an intentional protocol change");
});

test("a different holder secret cannot present the credential", () => {
  rejects(() => verify(present({ material: { h: fixed(48, 7, 1), a1: material.a1 } })), "proof");
});

test("a different tag key breaks the MAC relation (tag substitution)", () => {
  rejects(() => verify(present({ material: { h: material.h, a1: fixed(48, 3, 2) } })), "proof");
});

test("cross-group replay is rejected before any equation runs", () => {
  rejects(() => verify(present(), { key: issuerKey({ master: MASTER, kid: "kid-2026-q4", groupId: "g:beta", seed: SEED }) }), "issuer_params");
});

test("a v1 credential cannot be verified as v2, and the protocols are distinct", async () => {
  const v1 = await import("../dist/experimental/anon-membership.js");
  const key1 = v1.issuerKey({ master: MASTER, kid: "kid-2026-q4", groupId: GROUP.groupId, seed: SEED });
  const holder1 = v1.generateHolderSecret();
  const cred1 = v1.issueMembership({ key: key1, holderSecret: holder1, attributes });
  const p1 = v1.presentMembership({ credential: cred1, issuer: v1.issuerParams(key1), holderSecret: holder1, binding: BINDING, at: AT });
  rejects(() => verify(p1), "presentation");
  assert.equal(v1.PGM_PROTOCOL, "sentient-pgm-v1");
  assert.notEqual(v1.PGM_PROTOCOL, PGM_V2);
});

test("epoch, expiry, role and freshness policy are enforced", () => {
  const p = present();
  rejects(() => verify(p, { currentEpoch: 8 }), "stale_epoch");
  rejects(() => verify(p, { roles: ["admin"] }), "role");
  rejects(() => verify(p, { now: new Date(AT.getTime() + 3600_000) }), "stale");
  rejects(() => present({ at: new Date(24001 * 86_400_000) }), "expired");
});

test("request binding: aud, scope and request must all match", () => {
  const p = present();
  rejects(() => verify(p, { binding: { ...BINDING, request: "ef".repeat(32) } }), "binding");
  rejects(() => verify(p, { binding: { ...BINDING, scope: "post:g:beta" } }), "binding");
  rejects(() => verify(p, { binding: { ...BINDING, aud: "other-server" } }), "binding");
});

test("every presentation uses a fresh nonce, so a replay has a different spent id", () => {
  const a = present();
  const b = presentWith(10);
  assert.notEqual(a.nonce, b.nonce);
  assert.notEqual(verify(a).spentId, verify(b).spentId);
});

test("pseudonyms are stable per scope and unlinkable across scope and audience", () => {
  const s1 = present();
  const s2 = presentWith(11);
  assert.equal(s1.N, s2.N);
  assert.notEqual(s1.C.V, s2.C.V);
  assert.notEqual(s1.N, present({ binding: { ...BINDING, scope: "post:g:beta" } }).N);
  assert.notEqual(s1.N, present({ binding: { ...BINDING, aud: "other-server" } }).N);
});

test("tampering with a disclosed attribute is rejected", () => {
  const p = clone(present());
  p.attributes.role = "owner";
  rejects(() => verify(p), "role");
  const q = clone(present());
  q.attributes.expiryDay = 23000;
  rejects(() => verify(q), "proof");
  const r = clone(present());
  r.attributes.expiryDay = 24000;
  assert.equal(verify(r).attributes.expiryDay, 24000);
});

test("tampering with any commitment or proof element is rejected", () => {
  for (const field of ["W", "h", "tag", "group", "role", "epoch", "expiry", "x0", "x1", "V"]) {
    const p = clone(present());
    p.C[field] = flip(p.C[field]);
    assert.throws(() => verify(p), PgmError, `commitment ${field}`);
  }
  for (const field of Object.keys(present().proof.T)) {
    const p = clone(present());
    p.proof.T[field] = flip(p.proof.T[field]);
    assert.throws(() => verify(p), PgmError, `proof ${field}`);
  }
  for (const field of ["z", "h"]) {
    const p = clone(present());
    p.proof.s[field] = flip(p.proof.s[field]);
    assert.throws(() => verify(p), PgmError, `response ${field}`);
  }
});

test("malformed group elements and scalars are rejected, not coerced", () => {
  const bad = clone(present());
  bad.C.V = "ff".repeat(32);
  rejects(() => verify(bad), "point");
  const short = clone(present());
  short.C.V = short.C.V.slice(0, 62);
  rejects(() => verify(short), "point");
  const zeroScalar = clone(present());
  zeroScalar.proof.s.z = "00".repeat(32);
  rejects(() => verify(zeroScalar), "proof");
  const outOfRange = clone(present());
  outOfRange.proof.s.h = "ff".repeat(32);
  rejects(() => verify(outOfRange), "scalar");
  const notHex = clone(present());
  notHex.C.h = "zz".repeat(32);
  rejects(() => verify(notHex), "point");
});

/* ------------------------------ revocation disclosure ------------------------------ */

test("a revocation disclosure verifies and reveals the tag element and handle", () => {
  const p = present({ revoke: true });
  const out = verify(p, { requireRevocation: true });
  assert.equal(out.revocation.tagElement, p.revocation.A);
  assert.equal(out.revocation.handle, p.revocation.E1);
  // The custodian path recovers exactly the element the holder disclosed, and never the scalar.
  assert.equal(openDisclosure({ disclosure: p.revocation, key }), p.revocation.A);
});

test("policy can demand a disclosure and rejects a presentation that omits it", () => {
  rejects(() => verify(present(), { requireRevocation: true }), "revocation_required");
});

test("a revoked tag element is rejected even though the credential is otherwise valid", () => {
  const p = present({ revoke: true });
  rejects(() => verify(p, { requireRevocation: true, revoked: { tags: [p.revocation.A] } }), "revoked");
});

test("a revoked handle is rejected through the (audience, epoch) registry", () => {
  const p = present({ revoke: true });
  rejects(() => verify(p, { requireRevocation: true, revoked: { handles: [p.revocation.E1] } }), "revoked");
  const otherAud = present({ revoke: true, binding: { ...BINDING, aud: "other-server" } });
  assert.notEqual(otherAud.revocation.E1, p.revocation.E1);
  const otherEpochCredential = issueMembership({ key, commitment: holderCommitment(material, GROUP), attributes: { ...attributes, groupEpoch: 8 } });
  const otherEpoch = presentMembership({ credential: otherEpochCredential, issuer: iparams, material, binding: BINDING, revoke: true, at: AT, random: det(12) });
  assert.equal(otherEpoch.revocation.A, p.revocation.A);
  assert.notEqual(otherEpoch.revocation.E1, p.revocation.E1);
});

test("ciphertext substitution is rejected: another encryption of the same element does not verify", () => {
  // The envelope is inside the Fiat-Shamir challenge, so a substituted ciphertext invalidates the presentation
  // before the disclosure equations are even reached; `pgm-verifiable-encryption.test.mjs` exercises those directly.
  const p = clone(present({ revoke: true }));
  p.revocation.envelope = presentWith(21, { revoke: true }).revocation.envelope;
  assert.notEqual(p.revocation.envelope.c2, present({ revoke: true }).revocation.envelope.c2);
  rejects(() => verify(p, { requireRevocation: true }));
});

test("attribute substitution is rejected: another member's tag element cannot be disclosed", () => {
  const other = { h: fixed(48, 11, 9), a1: fixed(48, 23, 4) };
  const otherCredential = issueMembership({ key, commitment: holderCommitment(other, GROUP), attributes });
  const stranger = presentMembership({ credential: otherCredential, issuer: iparams, material: other, binding: BINDING, revoke: true, at: AT, random: det(13) });
  const p = clone(present({ revoke: true }));
  p.revocation.A = stranger.revocation.A;
  p.revocation.envelope = stranger.revocation.envelope;
  p.revocation.E1 = stranger.revocation.E1;
  rejects(() => verify(p, { requireRevocation: true }));
});

test("another member's handle cannot be substituted", () => {
  const other = { h: fixed(48, 41, 2), a1: fixed(48, 43, 8) };
  const otherCredential = issueMembership({ key, commitment: holderCommitment(other, GROUP), attributes });
  const stranger = presentMembership({ credential: otherCredential, issuer: iparams, material: other, binding: BINDING, revoke: true, at: AT, random: det(22) });
  const p = clone(present({ revoke: true }));
  assert.notEqual(stranger.revocation.E1, p.revocation.E1);
  p.revocation.E1 = stranger.revocation.E1;
  rejects(() => verify(p, { requireRevocation: true }));
});

test("malformed ciphertexts are rejected", () => {
  const identity = clone(present({ revoke: true }));
  identity.revocation.envelope.c1 = "00".repeat(32);
  rejects(() => verify(identity, { requireRevocation: true }));
  const badPoint = clone(present({ revoke: true }));
  badPoint.revocation.envelope.c2 = "ff".repeat(32);
  rejects(() => verify(badPoint, { requireRevocation: true }));
  const zeroResp = clone(present({ revoke: true }));
  zeroResp.revocation.s.k = "00".repeat(32);
  rejects(() => verify(zeroResp, { requireRevocation: true }));
  const zeroA = clone(present({ revoke: true }));
  zeroA.revocation.A = "00".repeat(32);
  rejects(() => verify(zeroA, { requireRevocation: true }));
});

test("the disclosure is bound to the presentation request, not portable", () => {
  const p = present({ revoke: true });
  rejects(() => verify(p, { requireRevocation: true, binding: { ...BINDING, request: "aa".repeat(32) } }), "binding");
});

/* ------------------------------ encrypted membership record ------------------------------ */

test("the encrypted membership record verifies against the element the issuer already holds, and stores no element", () => {
  const element = holderCommitment(material, GROUP).tag;
  const record = sealTagRecord({ material, params: GROUP, issuer: iparams, aud: "group-server", epoch: 7 });
  assert.equal(record.v, VE_RECORD);
  assert.equal(Object.keys(record).includes("A"), false);
  assert.equal(JSON.stringify(record).includes(element), false);
  assert.equal(verifyTagRecord({ record, params: GROUP, issuer: iparams, element }).tagElement, element);
  assert.equal(openDisclosure({ disclosure: record, key }), element);
});

test("the record rejects a different element, a tampered ciphertext and a foreign issuer", () => {
  const element = holderCommitment(material, GROUP).tag;
  const record = sealTagRecord({ material, params: GROUP, issuer: iparams, aud: "group-server", epoch: 7 });
  const otherElement = holderCommitment({ h: fixed(48, 17, 3), a1: fixed(48, 19, 6) }, GROUP).tag;
  assert.throws(() => verifyTagRecord({ record, params: GROUP, issuer: iparams, element: otherElement }), PgmError);
  const tampered = clone(record);
  tampered.envelope.c2 = flip(tampered.envelope.c2);
  assert.throws(() => verifyTagRecord({ record: tampered, params: GROUP, issuer: iparams, element }), PgmError);
  const rotated = issuerKey({ master: MASTER, kid: "kid-2027-q1", groupId: GROUP.groupId, seed: SEED });
  rejects(() => verifyTagRecord({ record, params: GROUP, issuer: issuerParams(rotated), element }), "ve_record");
  const wrongAud = sealTagRecord({ material, params: GROUP, issuer: iparams, aud: "other-server", epoch: 7 });
  assert.notDeepEqual(wrongAud.envelope, record.envelope);
});

/* ------------------------------ issuance and lifecycle ------------------------------ */

test("issuance refuses another group's commitment and degenerate commitments", () => {
  const other = holderCommitment(material, { groupId: "g:beta", seed: SEED });
  rejects(() => issueMembership({ key, commitment: other, attributes }), "holder_commit");
  rejects(() => issueMembership({ key, commitment: { ...other, groupId: GROUP.groupId, seed: SEED, holder: "00".repeat(32) }, attributes }), "holder_commit");
  rejects(() => issueMembership({ key, commitment: { ...other, groupId: GROUP.groupId, seed: SEED, tag: "00".repeat(32) }, attributes }), "holder_commit");
  rejects(() => issueMembership({ key, commitment: holderCommitment(material, GROUP), attributes: { ...attributes, role: "NOT a role" } }), "attributes");
});

test("key rotation invalidates old credentials", () => {
  const rotated = issuerKey({ master: MASTER, kid: "kid-2027-q1", groupId: GROUP.groupId, seed: SEED });
  const fresh = issueMembership({ key: rotated, commitment: holderCommitment(material, GROUP), attributes });
  rejects(() => verify(present(), { key: rotated }), "issuer_params");
  rejects(() => presentMembership({ credential, issuer: issuerParams(rotated), material, binding: BINDING, at: AT }), "issuer_params");
  const p = presentMembership({ credential: fresh, issuer: issuerParams(rotated), material, binding: BINDING, at: AT });
  const out = verifyMembership({ presentation: p, key: rotated, binding: BINDING, roles: ["member"], currentEpoch: 7, now: NOW });
  assert.equal(out.kid, "kid-2027-q1");
});

test("account wipe zeroes both private scalars and the material can no longer present", () => {
  const victim = { h: fixed(48, 31, 7), a1: fixed(48, 37, 13) };
  const c = issueMembership({ key, commitment: holderCommitment(victim, GROUP), attributes });
  wipeHolderMaterial(victim);
  assert.equal(victim.h.every((b) => b === 0), true);
  assert.equal(victim.a1.every((b) => b === 0), true);
  rejects(() => presentMembership({ credential: c, issuer: iparams, material: victim, binding: BINDING, at: AT }), "holder_secret");
});

test("membershipDay uses UTC day numbers", () => {
  assert.equal(membershipDay(new Date("2026-11-30T23:59:59Z")), Math.floor(Date.parse("2026-11-30T00:00:00Z") / 86_400_000));
});
