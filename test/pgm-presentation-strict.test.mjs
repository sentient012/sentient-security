// Presentation parsing: one well-formed presentation has exactly one encoding, so the spent id a verifier records
// cannot be changed without changing the algebra. Before 0.12.0 Task 5 both verifiers hashed `pr.proof` as received
// and ignored unknown keys, so appending an unused field to `proof.s` produced a DIFFERENT spent id for the SAME nonce
// and the same valid proof: the nonce table accepted the presentation twice. These tests pin the corrected behaviour.
import test from "node:test";
import assert from "node:assert/strict";

import * as AM from "../dist/experimental/anon-membership.js";
import * as AM2 from "../dist/experimental/anon-membership-v2.js";

const GROUP = "0123456789abcdef0123456789abcdef";
const at = new Date("2026-11-30T00:00:00Z");
const binding = { aud: "pgroup.post", scope: "req.0123456789abcdef0123456789abcdef", request: "12".repeat(32) };
const clone = (value) => JSON.parse(JSON.stringify(value));
const codeOf = (fn) => {
  try {
    fn();
    return null;
  } catch (error) {
    return error.code ?? error.name;
  }
};

/* ------------------------------ v2 ------------------------------ */

function v2Fixture() {
  const seed = AM2.groupSeed(GROUP);
  const key = AM2.issuerKey({ master: new Uint8Array(32).fill(7), kid: "pgm2:2026q4", groupId: GROUP, seed });
  const issuer = AM2.issuerParams(key);
  const material = AM2.generateHolderMaterial();
  const commitment = AM2.holderCommitment(material, { groupId: GROUP, seed });
  const credential = AM2.issueMembership({ key, commitment, attributes: { role: "member", groupEpoch: 3, expiryDay: 210000 } });
  const presentation = AM2.presentMembership({ credential, issuer, material, binding, at });
  const verify = (p) => AM2.verifyMembership({ presentation: p, key, binding, roles: ["member", "admin"], currentEpoch: 3, now: at });
  return { presentation, verify, material };
}

test("v2: an honest presentation verifies and its spent id is stable", () => {
  const { presentation, verify } = v2Fixture();
  const first = verify(presentation);
  const second = verify(presentation);
  assert.equal(first.spentId, second.spentId);
  assert.equal(first.spentId.length, 128);
  // Key ORDER in the JSON is irrelevant: canonicalize sorts keys, so one value still has one encoding.
  const reordered = { ...presentation, proof: { s: presentation.proof.s, T: presentation.proof.T } };
  assert.equal(verify(reordered).spentId, first.spentId);
});

test("v2: an extra key inside the proof is refused instead of producing a second spent id", () => {
  const { presentation, verify } = v2Fixture();
  const original = verify(presentation).spentId;
  for (const tampered of [
    { ...clone(presentation), proof: { ...clone(presentation).proof, s: { ...presentation.proof.s, zz: "00" } } },
    { ...clone(presentation), proof: { ...presentation.proof, extra: "00" } },
    { ...clone(presentation), extra: "00" },
    { ...clone(presentation), C: { ...presentation.C, extra: "00".repeat(32) } },
    { ...clone(presentation), attributes: { ...presentation.attributes, admin: true } },
    { ...clone(presentation), revocation: { A: "00".repeat(32) } },
  ]) {
    assert.notEqual(codeOf(() => verify(tampered)), null, "a presentation with extra material must be refused");
  }
  assert.equal(verify(presentation).spentId, original);
});

test("v2: non-canonical scalars and points are refused", () => {
  const { presentation, verify } = v2Fixture();
  assert.notEqual(codeOf(() => verify({ ...clone(presentation), proof: { ...presentation.proof, s: { ...presentation.proof.s, z: presentation.proof.s.z.toUpperCase() } } })), null);
  assert.notEqual(codeOf(() => verify({ ...clone(presentation), proof: { ...presentation.proof, s: { ...presentation.proof.s, z: "00".repeat(32) } } })), null);
  assert.notEqual(codeOf(() => verify({ ...clone(presentation), C: { ...presentation.C, V: "zz".repeat(32) } })), null);
});

/* ------------------------------ v1 ------------------------------ */

function v1Fixture() {
  // v1 takes the per-group generator seed from its deployment configuration (see pgm-config.ts), not the library.
  const seed = "cd".repeat(16);
  const key = AM.issuerKey({ master: new Uint8Array(32).fill(9), kid: "pgm:2026q4", groupId: GROUP, seed });
  const issuer = AM.issuerParams(key);
  const holderSecret = AM.generateHolderSecret();
  const commitment = AM.holderCommitment(holderSecret, { groupId: GROUP, seed });
  const credential = AM.issueMembershipForCommitment({ key, holderCommit: commitment, attributes: { role: "member", groupEpoch: 3, expiryDay: 210000 } });
  const presentation = AM.presentMembership({ credential, issuer, holderSecret, binding, at });
  const verify = (p) => AM.verifyMembership({ presentation: p, key, binding, roles: ["member", "admin"], currentEpoch: 3, now: at });
  return { presentation, verify };
}

test("v1: an extra key inside the proof is refused instead of producing a second spent id", () => {
  const { presentation, verify } = v1Fixture();
  const original = verify(presentation).spentId;
  assert.notEqual(codeOf(() => verify({ ...clone(presentation), proof: { ...clone(presentation).proof, s: { ...presentation.proof.s, zz: "00" } } })), null);
  assert.notEqual(codeOf(() => verify({ ...clone(presentation), extra: 1 })), null);
  assert.equal(verify(presentation).spentId, original);
});
