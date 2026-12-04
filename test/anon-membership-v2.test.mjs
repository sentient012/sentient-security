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
/**
 * Re-pinned in C3 for the epoch-zero remediation (`C2-B2-01`): numeric attributes are now MAC'd through a labeled
 * scalar hash instead of being used as raw multiplicative scalars, so every attribute commitment moved. This is the one
 * transcript change that the drift guard exists to force a reviewer to see.
 */
const PINNED_TRANSCRIPT = "77181abc9a72630de73a4c17c53a6dc41b886db6a3def3638f54b45991524928";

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

/* ------------------------------ presentation privacy (0.12.0) ------------------------------ */

test("a presentation carries no revocation material of any kind", () => {
  const p = present();
  assert.equal(Object.keys(p).includes("revocation"), false);
  // No tag element and no per-epoch handle anywhere in the wire object.
  assert.equal(JSON.stringify(p).includes(holderCommitment(material, GROUP).tag), false);
});

test("a presentation that carries revocation material is rejected, not ignored", () => {
  // The 0.11.0 disclosure shape, rebuilt from public values, must be refused rather than dropped: silently ignoring it
  // would let a modified client believe it had disclosed something that had no effect.
  const p = clone(present());
  p.revocation = {
    A: holderCommitment(material, GROUP).tag,
    E1: "00".repeat(32),
    envelope: { c1: "00".repeat(32), c2: "00".repeat(32) },
    T: {},
    s: { a: "00".repeat(32), k: "00".repeat(32) },
  };
  rejects(() => verify(p), "presentation");
  // Presence, not shape, is what is refused - so an empty placeholder is refused too.
  const q = clone(present());
  q.revocation = {};
  rejects(() => verify(q), "presentation");
});

test("the verifier receives no value it can join to its member-tag table", () => {
  // Each presentation is for a DIFFERENT request (a scope is one-shot: the server spends the nonce). The values two
  // presentations of ONE member share must be exactly the values an unrelated member's presentation also shares, so
  // nothing in the transcript distinguishes "same member" from "different member".
  const bind = (n) => ({ aud: "pgroup.post", scope: `req.${String(n).padStart(32, "0")}`, request: n.toString(16).padStart(2, "0").repeat(32) });
  const a = presentMembership({ credential, issuer: iparams, material, binding: bind(1), at: AT, random: det(31) });
  const b = presentMembership({ credential, issuer: iparams, material, binding: bind(2), at: AT, random: det(32) });
  const other = { h: fixed(48, 11, 9), a1: fixed(48, 23, 4) };
  const otherCredential = issueMembership({ key, commitment: holderCommitment(other, GROUP), attributes });
  const c = presentMembership({ credential: otherCredential, issuer: iparams, material: other, binding: bind(3), at: AT, random: det(33) });
  verify(a, { binding: bind(1) });
  verify(b, { binding: bind(2) });
  verify(c, { binding: bind(3) });
  const shared = (x, y) => Object.keys(x).filter((k) => JSON.stringify(x[k]) === JSON.stringify(y[k])).sort();
  const expected = ["attributes", "aud", "groupId", "kid", "seed", "ts", "v"];
  assert.deepEqual(shared(a, b), expected, "two presentations of one member share only public protocol values");
  assert.deepEqual(shared(a, c), expected, "an unrelated member's presentation shares exactly the same values");
  for (const field of ["C", "N", "proof", "scope", "request", "nonce"]) assert.notEqual(JSON.stringify(a[field]), JSON.stringify(b[field]));
});

test("a repeated identical binding yields the same pseudonym, which is why scopes are one-shot", () => {
  // Documented behaviour, not an oversight: the scope-bound pseudonym N is stable for one binding so a scope must
  // carry a fresh nonce. The spent id still differs, and the server spends the nonce exactly once.
  const a = presentWith(61);
  const b = presentWith(62);
  assert.equal(a.N, b.N);
  assert.notEqual(verify(a).spentId, verify(b).spentId);
});

test("presentations of one member across membership epochs remain unlinkable", () => {
  const e8 = issueMembership({ key, commitment: holderCommitment(material, GROUP), attributes: { ...attributes, groupEpoch: 8 } });
  const p7 = presentWith(41);
  const p8 = presentMembership({ credential: e8, issuer: iparams, material, binding: BINDING, at: AT, random: det(42) });
  const out7 = verify(p7);
  const out8 = verifyMembership({ presentation: p8, key, binding: BINDING, roles: ["member"], currentEpoch: 8, now: NOW });
  assert.equal(out7.attributes.groupEpoch, 7);
  assert.equal(out8.attributes.groupEpoch, 8);
  assert.notEqual(out7.spentId, out8.spentId);
  assert.equal(Object.keys(p8).includes("revocation"), false);
  // No tag element or handle exists to compare across the two epochs.
  assert.equal(JSON.stringify(p8).includes(holderCommitment(material, GROUP).tag), false);
});

test("the spent id differs per presentation, so the server cannot deduplicate by it", () => {
  assert.notEqual(verify(presentWith(51)).spentId, verify(presentWith(52)).spentId);
});

test("the verified result exposes no tag element and no handle", () => {
  const out = verify(present());
  assert.deepEqual(Object.keys(out).sort(), ["attributes", "kid", "pseudonym", "spentId"]);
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
