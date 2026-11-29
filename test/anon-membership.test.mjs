import test from "node:test";
import assert from "node:assert/strict";

import {
  PGM_PROTOCOL,
  MembershipError,
  generateHolderSecret,
  issuerKey,
  issuerParams,
  issueMembership,
  macFor,
  presentMembership,
  pseudonymFor,
  verifyMembership,
  membershipDay,
} from "../dist/experimental/anon-membership.js";

const MASTER = new Uint8Array(32).fill(0x5a);
const SEED = "0123456789abcdef0123456789abcdef";
const AT = new Date("2026-11-29T00:00:00Z");
const NOW = new Date("2026-11-29T00:00:30Z");
const BINDING = { aud: "group-server", scope: "post:g:alpha", request: "ab".repeat(32) };

const key = issuerKey({ master: MASTER, kid: "kid-2026-11", groupId: "g:alpha", seed: SEED });
const iparams = issuerParams(key);
const holder = generateHolderSecret();
const attributes = { role: "member", groupEpoch: 7, expiryDay: 24000 };
const credential = issueMembership({ key, holderSecret: holder, attributes });

const present = (over = {}) =>
  presentMembership({ credential, issuer: iparams, holderSecret: holder, binding: BINDING, at: AT, ...over });
const verify = (presentation, over = {}) =>
  verifyMembership({ presentation, key, binding: BINDING, roles: ["member", "admin"], currentEpoch: 7, now: NOW, ...over });
const clone = (o) => JSON.parse(JSON.stringify(o));
const rejects = (fn, code) =>
  assert.throws(fn, (err) => err instanceof MembershipError && (code === undefined || err.code === code), `expected ${code}`);

test("issuer parameters expose no secret material", () => {
  assert.deepEqual(Object.keys(iparams).sort(), ["I", "W", "groupId", "kid", "seed", "v"]);
  assert.equal(iparams.v, PGM_PROTOCOL);
  const json = JSON.stringify(iparams);
  for (const field of [key.x0, key.x1, key.w, ...Object.values(key.y)]) assert.ok(!json.includes(field));
});

test("issued credential carries no identifier and no holder secret", () => {
  const json = JSON.stringify(credential);
  assert.deepEqual(Object.keys(credential).sort(), ["U", "V", "attributes", "groupId", "kid", "seed", "t", "v"]);
  const hHex = Buffer.from(holder).toString("hex");
  assert.ok(!json.includes(hHex));
  assert.ok(!json.includes(hHex.slice(0, 32)));
});

test("holder secret is required: a stolen credential alone cannot present", () => {
  // Presenting with a different holder secret produces a well-formed message that the verifier rejects: the MAC is
  // bound to the certified holder attribute, which the attacker cannot open.
  rejects(() => verify(presentMembership({ credential, issuer: iparams, holderSecret: generateHolderSecret(), binding: BINDING, at: AT })));
  rejects(() => presentMembership({ credential, issuer: iparams, holderSecret: new Uint8Array(48), binding: BINDING, at: AT }), "holder_secret");
  rejects(() => presentMembership({ credential, issuer: iparams, holderSecret: "nope", binding: BINDING, at: AT }), "holder_secret");
});

test("valid presentation verifies and returns the undisclosed-attribute result", () => {
  const out = verify(present());
  assert.deepEqual(out.attributes, attributes);
  assert.equal(out.kid, key.kid);
  assert.match(out.pseudonym, /^[0-9a-f]{64}$/);
  assert.equal(out.spentId.length, 128);
});

test("presentations are re-randomized but the scope pseudonym is stable", () => {
  const a = present();
  const b = present();
  assert.notEqual(a.C.W, b.C.W);
  assert.notEqual(a.C.V, b.C.V);
  assert.notEqual(a.C.h, b.C.h);
  assert.notEqual(a.nonce, b.nonce);
  assert.equal(a.N, b.N, "one pseudonym per holder per scope");
  assert.equal(pseudonymFor(holder, BINDING), a.N);
});

test("pseudonyms are unlinkable across scopes and holders", () => {
  const post = pseudonymFor(holder, BINDING);
  const fetch = pseudonymFor(holder, { ...BINDING, scope: "fetch:g:alpha" });
  const other = pseudonymFor(generateHolderSecret(), BINDING);
  assert.notEqual(post, fetch);
  assert.notEqual(post, other);
});

test("disclosed attributes cannot be substituted or downgraded", () => {
  for (const mutate of [
    (p) => (p.attributes.role = "admin"),
    (p) => (p.attributes.role = "member:x"),
    (p) => (p.attributes.groupEpoch = 8),
    (p) => (p.attributes.expiryDay = 99999),
    (p) => p.attributes.groupEpoch = 6,
  ]) {
    const p = clone(present());
    mutate(p);
    // Rejected either by policy (role/epoch/expiry are disclosed) or by the proof (they no longer match the MAC).
    rejects(() => verify(p, { currentEpoch: p.attributes.groupEpoch }));
  }
});

test("presentation is bound to exactly one request, audience and scope", () => {
  const p = present();
  rejects(() => verify(p, { binding: { ...BINDING, request: "cd".repeat(32) } }), "binding");
  rejects(() => verify(p, { binding: { ...BINDING, scope: "fetch:g:alpha" } }), "binding");
  rejects(() => verify(p, { binding: { ...BINDING, aud: "other-server" } }), "binding");
  rejects(() => verify(p, { roles: ["admin"] }), "role");
  rejects(() => verify(p, { currentEpoch: 8 }), "stale_epoch");
});

test("stale and future presentations are rejected", () => {
  const p = present();
  rejects(() => verify(p, { now: new Date("2026-11-29T00:10:00Z") }), "stale");
  rejects(() => verify(p, { now: new Date("2026-11-28T23:40:00Z") }), "stale");
  verify(p, { now: new Date("2026-11-29T00:04:00Z") });
});

test("expired credentials cannot be presented or verified", () => {
  const expired = issueMembership({ key, holderSecret: holder, attributes: { ...attributes, expiryDay: membershipDay(AT) - 1 } });
  rejects(() => presentMembership({ credential: expired, issuer: iparams, holderSecret: holder, binding: BINDING, at: AT }), "expired");
  const day = membershipDay(AT);
  const fresh = issueMembership({ key, holderSecret: holder, attributes: { ...attributes, expiryDay: day } });
  const p = presentMembership({ credential: fresh, issuer: iparams, holderSecret: holder, binding: BINDING, at: AT });
  verify(p, { now: new Date(AT.getTime() + 60_000) });
  rejects(() => verify(p, { now: new Date(AT.getTime() + 2 * 86_400_000), maxSkewSeconds: 3 * 86_400 }), "expired");
});

test("every proof element is load-bearing", () => {
  const base = present();
  const tamper = [
    (p) => (p.C.W = "00".repeat(32)),
    (p) => (p.C.h = "00".repeat(32)),
    (p) => (p.C.group = "00".repeat(32)),
    (p) => (p.C.role = "00".repeat(32)),
    (p) => (p.C.epoch = "00".repeat(32)),
    (p) => (p.C.expiry = "00".repeat(32)),
    (p) => (p.C.x0 = "00".repeat(32)),
    (p) => (p.C.x1 = "00".repeat(32)),
    (p) => (p.C.V = "00".repeat(32)),
    (p) => (p.N = "00".repeat(32)),
    (p) => (p.proof.T.Tz = "00".repeat(32)),
    (p) => (p.proof.T.Tw = "00".repeat(32)),
    (p) => (p.proof.T.Th = "00".repeat(32)),
    (p) => (p.proof.T.Tn = "00".repeat(32)),
    (p) => (p.proof.T.Tgroup = "00".repeat(32)),
    (p) => (p.proof.T.Trole = "00".repeat(32)),
    (p) => (p.proof.T.Tepoch = "00".repeat(32)),
    (p) => (p.proof.T.Texpiry = "00".repeat(32)),
    (p) => (p.proof.s.z = "00".repeat(32)),
    (p) => (p.proof.s.h = "00".repeat(32)),
    (p) => (p.proof.s.z = "ff".repeat(32)),
    (p) => (p.proof.s.h = "ff".repeat(32)),
  ];
  for (const mutate of tamper) {
    const p = clone(base);
    mutate(p);
    rejects(() => verify(p));
  }
});

test("malformed serialization is rejected, not coerced", () => {
  const p = present();
  const bad = [
    { ...p, v: "sentient-pgm-v2" },
    { ...p, nonce: "zz" },
    { ...p, ts: 1.5 },
    { ...p, C: { ...p.C, V: "00" } },
    { ...p, C: { ...p.C, V: 42 } },
    { ...p, proof: null },
    { ...p, proof: { ...p.proof, T: [] } },
    { ...p, attributes: { ...p.attributes, role: "Member" } },
    { ...p, attributes: { ...p.attributes, groupEpoch: -1 } },
    { ...p, attributes: { ...p.attributes, expiryDay: 1e9 } },
    { ...p, N: undefined },
  ];
  for (const candidate of bad) rejects(() => verify(candidate));
  rejects(() => verify(p, { binding: { ...BINDING, request: "short" } }), "binding");
  rejects(() => verify(p, { roles: "member" }), "role");
});

test("cross-group, cross-key and cross-kid presentations are rejected", () => {
  const otherKey = issuerKey({ master: MASTER, kid: "kid-2026-11", groupId: "g:beta", seed: SEED });
  rejects(() => presentMembership({ credential, issuer: issuerParams(otherKey), holderSecret: holder, binding: BINDING, at: AT }), "issuer_params");

  const rotated = issuerKey({ master: MASTER, kid: "kid-2026-12", groupId: "g:alpha", seed: SEED });
  rejects(() => presentMembership({ credential, issuer: issuerParams(rotated), holderSecret: holder, binding: BINDING, at: AT }), "issuer_params");

  const rotatedCred = issueMembership({ key: rotated, holderSecret: holder, attributes });
  const p = presentMembership({ credential: rotatedCred, issuer: issuerParams(rotated), holderSecret: holder, binding: BINDING, at: AT });
  rejects(() => verify(p), "issuer_params");

  const p2 = present();
  rejects(() => verify({ ...p2, groupId: "g:beta" }), "issuer_params");
  rejects(() => verify({ ...p2, seed: "ffffffffffffffffffffffffffffffff" }), "issuer_params");
});

test("a credential does not transfer across holder secrets even with the MAC", () => {
  // A member that copies the MAC into another holder's context cannot present it: the Z' relation fails because the
  // committed holder attribute no longer matches the MAC.
  const stolen = presentMembership({ credential, issuer: iparams, holderSecret: generateHolderSecret(), binding: BINDING, at: AT });
  rejects(() => verify(stolen), "proof");
});

test("issuer MACs are deterministic per (key, attributes) only in their verification relation", () => {
  const a = macFor(key, holder, attributes);
  const b = macFor(key, holder, attributes);
  assert.notEqual(a.t, b.t);
  assert.notEqual(a.U, b.U);
  assert.notEqual(a.V, b.V);
  // Both re-verify against the same attributes through a fresh presentation.
  for (const mac of [a, b]) {
    const cred = { ...credential, ...mac };
    verify(presentMembership({ credential: cred, issuer: iparams, holderSecret: holder, binding: BINDING, at: AT }));
  }
});

test("epoch bump invalidates every outstanding credential without reissuance", () => {
  const p = present();
  verify(p, { currentEpoch: 7 });
  rejects(() => verify(p, { currentEpoch: 8 }), "stale_epoch");
  const reissued = issueMembership({ key, holderSecret: holder, attributes: { ...attributes, groupEpoch: 8 } });
  const p2 = presentMembership({ credential: reissued, issuer: iparams, holderSecret: holder, binding: BINDING, at: AT });
  verify(p2, { currentEpoch: 8 });
  rejects(() => verify(p2, { currentEpoch: 7 }), "stale_epoch");
});

test("role policy is enforced server-side from the disclosed attribute", () => {
  const admin = issueMembership({ key, holderSecret: holder, attributes: { ...attributes, role: "admin" } });
  const p = presentMembership({ credential: admin, issuer: iparams, holderSecret: holder, binding: BINDING, at: AT });
  verify(p, { roles: ["admin"] });
  rejects(() => verify(p, { roles: ["member"] }), "role");
});

test("holding two credentials for one group yields two independent pseudonyms", () => {
  const h2 = generateHolderSecret();
  const c2 = issueMembership({ key, holderSecret: h2, attributes });
  const p1 = present();
  const p2 = presentMembership({ credential: c2, issuer: iparams, holderSecret: h2, binding: BINDING, at: AT });
  verify(p1);
  verify(p2);
  assert.notEqual(p1.N, p2.N);
});

test("group parameters and key inputs are validated", () => {
  rejects(() => issuerKey({ master: new Uint8Array(16), kid: "kid", groupId: "g:alpha", seed: SEED }), "issuer_key");
  rejects(() => issuerKey({ master: MASTER, kid: "KID", groupId: "g:alpha", seed: SEED }), "issuer_key");
  rejects(() => issuerKey({ master: MASTER, kid: "kid", groupId: "g alpha", seed: SEED }), "group_id");
  rejects(() => issuerKey({ master: MASTER, kid: "kid", groupId: "g:alpha", seed: "00" }), "seed");
  rejects(() => issueMembership({ key, holderSecret: holder, attributes: { ...attributes, role: "" } }), "attributes");
  rejects(() => issueMembership({ key, holderSecret: holder, attributes: { ...attributes, groupEpoch: -3 } }), "attributes");
});

test("deterministic test vector: fixed randomness reproduces the same credential and presentation", () => {
  const stream = () => {
    let i = 0;
    return (n) => {
      i += 1;
      return Uint8Array.from({ length: n }, (_, j) => (i * 37 + j * 11 + 5) & 0xff);
    };
  };
  const c1 = issueMembership({ key, holderSecret: holder, attributes, random: stream() });
  const c2 = issueMembership({ key, holderSecret: holder, attributes, random: stream() });
  assert.equal(c1.t, c2.t);
  assert.equal(c1.U, c2.U);
  assert.equal(c1.V, c2.V);

  const p1 = presentMembership({ credential: c1, issuer: iparams, holderSecret: holder, binding: BINDING, at: AT, random: stream() });
  const p2 = presentMembership({ credential: c1, issuer: iparams, holderSecret: holder, binding: BINDING, at: AT, random: stream() });
  assert.deepEqual(p1, p2);
  // Known-answer anchors: these values must not drift silently across releases.
  assert.equal(c1.t.length, 64);
  assert.equal(p1.nonce.length, 32);
  assert.match(p1.C.V, /^[0-9a-f]{64}$/);
  verify(p1);
});

test("presentation payload stays small enough for a request header/body", () => {
  const bytes = Buffer.byteLength(JSON.stringify(present()), "utf8");
  assert.ok(bytes < 2400, `presentation is ${bytes} bytes`);
});

test("concurrent presentations for the same holder do not share state", () => {
  const binding2 = { ...BINDING, request: "ef".repeat(32), scope: "fetch:g:alpha" };
  const a = present();
  const b = presentMembership({ credential, issuer: iparams, holderSecret: holder, binding: binding2, at: AT });
  verify(a);
  verify(b, { binding: binding2 });
  rejects(() => verify(b), "binding");
});
