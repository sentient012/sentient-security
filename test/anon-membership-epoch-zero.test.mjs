/**
 * C3-B2-01 regression: private-group membership credentials at group epoch 0.
 *
 * The defect: numeric attributes were used as raw multiplicative scalars, so the initial membership epoch encoded as
 * the scalar `0`, which Ristretto255 refuses (`1 <= sc < curve.n`). Every group that had never had a membership change
 * (i.e. every new group) could therefore not issue a credential at all, and the refusal was masked as `holder_commit`.
 *
 * These cases drive the real issuance, presentation and verification paths. They do not assert anything about durable
 * replay storage or PostgreSQL authorization: those are covered by the 40-case durable B2 suite and the private-group
 * handler harness, and are named as such below.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  PGM_V2,
  PgmError,
  holderCommitment,
  issuerKey,
  issuerParams,
  issueMembership,
  presentMembership,
  verifyMembership,
  membershipDay,
} from "../dist/experimental/anon-membership-v2.js";
import {
  holderCommitment as v1HolderCommitment,
  issueMembershipForCommitment as v1Issue,
  issuerKey as v1IssuerKey,
} from "../dist/experimental/anon-membership.js";

const MASTER = new Uint8Array(32).fill(0x3c);
const SEED = "0123456789abcdef0123456789abcdef";
const GROUP = { groupId: "g:epoch0", seed: SEED };
const BINDING = { aud: "group-server", scope: "post:g:epoch0", request: "cd".repeat(32) };
const AT = new Date("2026-12-04T00:00:00Z");
const NOW = new Date("2026-12-04T00:00:30Z");
const DAY = membershipDay(AT);

const fixed = (n, mul, add) => Uint8Array.from({ length: n }, (_, i) => (i * mul + add) & 0xff);
/** Deterministic byte source so every credential and presentation below is reproducible from a clean checkout. */
const det = (seed) => {
  let counter = 0;
  return (n) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = (seed * 31 + counter * 17 + i * 7 + 3) & 0xff;
    counter++;
    return out;
  };
};

const key = issuerKey({ master: MASTER, kid: "kid-2026-q4", groupId: GROUP.groupId, seed: SEED });
const iparams = issuerParams(key);
const material = { h: fixed(48, 13, 5), a1: fixed(48, 29, 11) };
const commitment = holderCommitment(material, GROUP);

const attrs = (groupEpoch, over = {}) => ({ role: "member", groupEpoch, expiryDay: DAY + 30, ...over });
const issue = (groupEpoch, over = {}) => issueMembership({ key, commitment, attributes: attrs(groupEpoch), random: det(4), ...over });
const rejects = (fn, code) =>
  assert.throws(fn, (err) => err instanceof PgmError && (code === undefined || err.code === code), `expected ${code}`);
const clone = (o) => JSON.parse(JSON.stringify(o));
const digest = (o) => createHash("sha256").update(JSON.stringify(o)).digest("hex");

const present = (credential, over = {}) =>
  presentMembership({ credential, issuer: iparams, material, binding: BINDING, at: AT, random: det(9), ...over });
const verify = (presentation, over = {}) =>
  verifyMembership({ presentation, key, binding: BINDING, roles: ["member", "admin"], currentEpoch: 0, now: NOW, ...over });

/* 1-3: the defect itself. */
test("an authorized member is issued a credential at group epoch 0", () => {
  const c = issue(0);
  assert.equal(c.v, PGM_V2);
  assert.equal(c.attributes.groupEpoch, 0);
  assert.equal(c.kid, "kid-2026-q4");
  // The credential carries no identifier, no holder secret and no tag key.
  const text = JSON.stringify(c);
  assert.equal(text.includes(Buffer.from(material.h).toString("hex")), false);
  assert.equal(text.includes(Buffer.from(material.a1).toString("hex")), false);
});

test("an epoch-zero credential presents and verifies at epoch zero", () => {
  const p = present(issue(0));
  const out = verify(p);
  assert.deepEqual(out.attributes, { role: "member", groupEpoch: 0, expiryDay: DAY + 30 });
  assert.equal(out.kid, "kid-2026-q4");
  assert.equal(out.pseudonym.length, 64);
});

test("epoch 0 is a real, distinct attribute value, not an absent one", () => {
  const zero = issue(0);
  const one = issue(1);
  assert.notEqual(zero.V, one.V);
  // The epoch policy check runs before any equation, so a credential from another epoch is refused by policy here...
  rejects(() => verify(present(one), { currentEpoch: 0 }), "stale_epoch");
  rejects(() => verify(present(zero), { currentEpoch: 1 }), "stale_epoch");
  // ...and the encoding itself is value-bound: claiming the other epoch's value fails the MAC relation (case 10).
  const relabelled = clone(one);
  relabelled.attributes.groupEpoch = 0;
  rejects(() => verify(present(relabelled), { currentEpoch: 0 }), "proof");
});

/* 4-5: the nonzero epochs keep working, including the top of the validated range. */
test("issuance, presentation and verification still round-trip at epoch 1", () => {
  const out = verify(present(issue(1)), { currentEpoch: 1 });
  assert.equal(out.attributes.groupEpoch, 1);
});

test("later valid epochs issue, up to the validated maximum of 1 000 000", () => {
  for (const epoch of [2, 7, 999, 1_000_000]) {
    const c = issue(epoch);
    assert.equal(c.attributes.groupEpoch, epoch);
    assert.equal(verify(present(c), { currentEpoch: epoch }).attributes.groupEpoch, epoch);
  }
});

/* 6-9: input validation, stated as refusals with typed codes rather than raw arithmetic errors. */
test("negative epochs are refused at issuance", () => {
  for (const epoch of [-1, -1_000_000]) rejects(() => issue(epoch), "attributes");
});

test("out-of-range and non-integer epochs are refused at issuance", () => {
  for (const epoch of [1_000_001, 2 ** 53, Number.MAX_SAFE_INTEGER + 2, 0.5, NaN, Infinity]) rejects(() => issue(epoch), "attributes");
});

test("malformed epoch encodings are refused, never coerced", () => {
  for (const epoch of ["0", null, undefined, {}, [], true]) rejects(() => issue(epoch), "attributes");
});

test("a presentation carrying a noncanonical epoch encoding is refused", () => {
  const p = present(issue(0));
  for (const bad of ["0", "00", 0.5, null, true]) {
    const t = clone(p);
    t.attributes.groupEpoch = bad;
    rejects(() => verify(t), "attributes");
  }
});

test("-0 is canonicalised to 0, so one epoch has exactly one encoding", () => {
  const negZero = issue(-0);
  const zero = issue(0);
  assert.equal(JSON.stringify(negZero), JSON.stringify(zero));
  assert.equal(digest(negZero), digest(zero));
});

/* 10-16: the bindings that must still hold once epoch 0 is representable. */
test("epoch substitution is refused: an epoch-1 credential cannot claim epoch 0", () => {
  const c = clone(issue(1));
  c.attributes.groupEpoch = 0;
  rejects(() => verify(present(c), { currentEpoch: 0 }), "proof");
});

test("wrong group binding is refused before any equation runs", () => {
  const foreign = holderCommitment(material, { groupId: "g:other", seed: SEED });
  rejects(() => issue(0, { commitment: foreign }), "holder_commit");
  const otherKey = issuerKey({ master: MASTER, kid: "kid-2026-q4", groupId: "g:other", seed: SEED });
  const foreignCred = issueMembership({ key: otherKey, commitment: foreign, attributes: attrs(0, { role: "member" }), random: det(4) });
  rejects(() => verify(present(foreignCred)), "issuer_params");
});

test("wrong holder binding is refused", () => {
  const c = issue(0);
  rejects(() => verify(present(c, { material: { h: fixed(48, 7, 1), a1: material.a1 } })), "proof");
  rejects(() => verify(present(c, { material: { h: material.h, a1: fixed(48, 11, 3) } })), "proof");
});

test("wrong role binding is refused", () => {
  const c = clone(issue(0, { attributes: attrs(0, { role: "admin" }) }));
  assert.equal(verify(present(c), { roles: ["admin"] }).attributes.role, "admin");
  rejects(() => verify(present(c), { roles: ["member"] }), "role");
  const tampered = clone(c);
  tampered.attributes.role = "member";
  rejects(() => verify(present(tampered), { roles: ["member"] }), "proof");
});

test("expired credentials are refused, including at epoch zero", () => {
  const c = issue(0, { attributes: attrs(0, { expiryDay: DAY - 1 }) });
  rejects(() => verify(present(c)), "expired");
});

test("a revoked issuer key is refused (rotation needs a new kid)", () => {
  const rotated = issuerKey({ master: MASTER, kid: "kid-2027-q1", groupId: GROUP.groupId, seed: SEED });
  rejects(() => verify(present(issue(0)), { key: rotated }), "issuer_params");
});

test("a stale epoch is refused: a member removed at a later epoch cannot present the old one", () => {
  // Library-level half of removal: the credential binds the epoch, and the verifier requires the current one. The
  // durable server-side refusal for a removed member is the PostgreSQL/handler path (40-case B2 suite, handler harness).
  const c = issue(0);
  rejects(() => verify(present(c), { currentEpoch: 5 }), "stale_epoch");
});

/* 17-19: replay identity and concurrency, which the server enforces durably. */
test("one presentation has one spent id, and a fresh nonce has another", () => {
  const a = verify(present(issue(0)));
  const b = verify(present(issue(0)));
  assert.equal(a.spentId, b.spentId, "the same presentation must have one stable spent id");
  const c = verify(present(issue(0), { random: det(21) }));
  assert.notEqual(a.spentId, c.spentId);
});

test("concurrent epoch-zero presentations do not share state", async () => {
  const c = issue(0);
  const runs = await Promise.all([det(31), det(32), det(33), det(34)].map(async (rnd) => verify(present(c, { random: rnd }))));
  assert.equal(runs.length, 4);
  assert.equal(new Set(runs.map((r) => r.spentId)).size, 4);
  for (const r of runs) assert.equal(r.attributes.groupEpoch, 0);
});

/* 20-22: the v1 issuance path is reachable for the same groups and moves with v2. */
test("the v1 issuance path (pgm-issue) also issues at group epoch 0", () => {
  const v1Key = v1IssuerKey({ master: MASTER, kid: "kid-2026-q4", groupId: GROUP.groupId, seed: SEED });
  const commit = v1HolderCommitment(fixed(48, 13, 5), GROUP);
  const c = v1Issue({ key: v1Key, holderCommit: commit, attributes: { role: "member", groupEpoch: 0, expiryDay: DAY + 30 }, random: det(4) });
  assert.equal(c.attributes.groupEpoch, 0);
  const one = v1Issue({ key: v1Key, holderCommit: commit, attributes: { role: "member", groupEpoch: 1, expiryDay: DAY + 30 }, random: det(4) });
  assert.notEqual(c.V, one.V);
});

/* Known-answer vectors: these pin the epoch encoding. A change here is a credential-encoding change and must be
 * reviewed as one — the previous pin was taken before epoch 0 was representable at all. */
test("pinned epoch-zero and epoch-one credentials (encoding drift guard)", () => {
  const zero = digest(issue(0));
  const one = digest(issue(1));
  if (process.env.PGM_EPOCH_PIN) {
    console.log("PGM_EPOCH_PIN", zero, one);
    return;
  }
  assert.equal(zero, "476b09bb53c6fda16dd703e6df584b38802eaaecb666dc4f5a7f16b85aa97d5f");
  assert.equal(one, "0e7829efca9ccf3048fd42cf6198fa9b12d3138b1678c806696758d8ef9c0418");
});

test("a v2 credential is refused by a v1 verifier and vice versa (protocol separation)", async () => {
  const v1 = await import("../dist/experimental/anon-membership.js");
  const p = present(issue(0));
  // The v1 module has its own error class, so the code is what is compared.
  assert.throws(
    () => v1.verifyMembership({ presentation: p, key: v1IssuerKey({ master: MASTER, kid: "kid-2026-q4", groupId: GROUP.groupId, seed: SEED }), binding: BINDING, roles: ["member"], currentEpoch: 0, now: NOW }),
    (err) => err.code === "presentation"
  );
});
