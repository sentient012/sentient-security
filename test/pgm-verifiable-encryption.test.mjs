import test from "node:test";
import assert from "node:assert/strict";

import {
  encryptElement,
  decryptElement,
  veBase,
  veCommit,
  vePublicKey,
  veRespond,
  veSecretFromMaster,
  veVerify,
  revocationBase,
} from "../dist/experimental/pgm/verifiable-encryption.js";
import { gen, fail, mul, pointFromHex, pointHex, PgmError, randomScalar, scalarHex, sum } from "../dist/experimental/pgm/primitives.js";
import { ristretto255_hasher } from "@noble/curves/ed25519.js";
import { canonicalBytes } from "../dist/encoding/index.js";

/*
 * Unit tests for the verifiable-encryption scheme itself (sentient-pgm-ve-v1), independent of the credential that
 * composes it. These exercise the CDS equations directly, which the credential-level tests cannot: there the
 * ciphertext is covered by the presentation's Fiat-Shamir challenge, so tampering is rejected before the equations.
 */
const PROTOCOL = "sentient-pgm-v2";
const GROUP = { groupId: "g:alpha", seed: "0123456789abcdef0123456789abcdef" };
const MASTER = new Uint8Array(32).fill(0x2b);

const det = (seed) => {
  let counter = 0;
  return (n) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = (seed * 37 + counter * 13 + i * 5 + 1) & 0xff;
    counter++;
    return out;
  };
};

const q = veSecretFromMaster(MASTER, PROTOCOL, "kid-1", GROUP);
const Q = vePublicKey(PROTOCOL, GROUP, q);
const Gtag = gen(PROTOCOL, GROUP, "gen/attr/tag");
const a = scalarHex(randomScalar(det(3), true));
const A = pointHex(mul(Gtag, BigInt("0x" + a)));
const context = { aud: "group-server", epoch: 7 };

const challenge = (element, envelope, T) =>
  ristretto255_hasher.hashToScalar(canonicalBytes({ kind: "ve-unit-test", ...context, element, envelope, T }));

function seal(over = {}) {
  const rnd = det(5);
  const { envelope, k } = encryptElement({ element: A, publicKey: Q, protocol: PROTOCOL, group: GROUP, random: rnd });
  const ra = randomScalar(rnd, true);
  const rk = randomScalar(rnd, true);
  const T = veCommit({ protocol: PROTOCOL, group: GROUP, tagBase: Gtag, publicKey: Q, envelope, ra, rk });
  const e = challenge(A, envelope, T);
  const s = veRespond({ ra, rk, a: BigInt("0x" + a), k, e });
  return { element: over.element ?? A, envelope, T, s };
}

test("encryption round-trips and never exposes the scalar", () => {
  const { envelope, k } = encryptElement({ element: A, publicKey: Q, protocol: PROTOCOL, group: GROUP, random: det(1) });
  assert.notEqual(envelope.c1, envelope.c2);
  assert.equal(JSON.stringify(envelope).includes(a), false);
  assert.equal(k === 0n, false);
  assert.equal(decryptElement({ envelope, secret: q, protocol: PROTOCOL, group: GROUP }), A);
});

test("a wrong secret decrypts to the wrong element, not an error", () => {
  const { envelope } = encryptElement({ element: A, publicKey: Q, protocol: PROTOCOL, group: GROUP, random: det(2) });
  const wrong = veSecretFromMaster(new Uint8Array(32).fill(9), PROTOCOL, "kid-1", GROUP);
  assert.notEqual(decryptElement({ envelope, secret: wrong, protocol: PROTOCOL, group: GROUP }), A);
});

test("the same element encrypts differently every time (probabilistic)", () => {
  const one = encryptElement({ element: A, publicKey: Q, protocol: PROTOCOL, group: GROUP, random: det(1) });
  const two = encryptElement({ element: A, publicKey: Q, protocol: PROTOCOL, group: GROUP, random: det(2) });
  assert.notDeepEqual(one.envelope, two.envelope);
});

test("a well-formed proof verifies", () => {
  const { envelope, T, s } = seal();
  veVerify({ protocol: PROTOCOL, group: GROUP, tagBase: Gtag, publicKey: Q, element: A, envelope, T, s, e: challenge(A, envelope, T) });
});

test("a wrong response, a tampered commitment and a wrong element are rejected", () => {
  const good = seal();
  const e = challenge(A, good.envelope, good.T);
  const args = { protocol: PROTOCOL, group: GROUP, tagBase: Gtag, publicKey: Q, element: A, envelope: good.envelope, T: good.T, s: good.s, e };

  const badS = { ...good.s, a: scalarHex(BigInt("0x" + good.s.a) + 1n) };
  assert.throws(() => veVerify({ ...args, s: badS }), (err) => err instanceof PgmError && err.code === "ve_proof");

  const badT = { ...good.T, c2: pointHex(pointFromHex(good.T.c2).add(veBase(PROTOCOL, GROUP))) };
  assert.throws(() => veVerify({ ...args, T: badT }), (err) => err.code === "ve_proof");

  const otherA = pointHex(mul(Gtag, 2n));
  assert.throws(() => veVerify({ ...args, element: otherA }), (err) => err.code === "ve_proof");

  assert.throws(() => veVerify({ ...args, e: e + 1n }), (err) => err.code === "ve_proof");
});

test("a zero response, an identity c1 and a zero public key are rejected", () => {
  const good = seal();
  const e = challenge(A, good.envelope, good.T);
  const args = { protocol: PROTOCOL, group: GROUP, tagBase: Gtag, publicKey: Q, element: A, envelope: good.envelope, T: good.T, s: good.s, e };
  assert.throws(() => veVerify({ ...args, s: { ...good.s, k: "00".repeat(32) } }), (err) => err.code === "ve_proof");
  assert.throws(
    () => veVerify({ ...args, envelope: { c1: "00".repeat(32), c2: good.envelope.c2 } }),
    (err) => err.code === "ve_ciphertext"
  );
  assert.throws(() => veVerify({ ...args, publicKey: "00".repeat(32) }), (err) => err.code === "ve_key");
});

test("a ciphertext for one element does not verify against another (binding)", () => {
  const good = seal();
  const e = challenge(A, good.envelope, good.T);
  const otherA = pointHex(mul(Gtag, 7n));
  assert.throws(
    () => veVerify({ protocol: PROTOCOL, group: GROUP, tagBase: Gtag, publicKey: Q, element: otherA, envelope: good.envelope, T: good.T, s: good.s, e }),
    (err) => err.code === "ve_proof"
  );
});

test("revocation handles are separated by audience and by epoch", () => {
  const a1 = BigInt("0x" + a);
  const h1 = pointHex(mul(revocationBase(PROTOCOL, GROUP, "group-server", 7), a1));
  const h2 = pointHex(mul(revocationBase(PROTOCOL, GROUP, "group-server", 8), a1));
  const h3 = pointHex(mul(revocationBase(PROTOCOL, GROUP, "other-server", 7), a1));
  assert.equal(new Set([h1, h2, h3]).size, 3);
  assert.equal(pointHex(sum(mul(revocationBase(PROTOCOL, GROUP, "group-server", 7), a1))), h1);
});

test("a malformed element is rejected at decode time", () => {
  assert.throws(() => pointFromHex("ff".repeat(32)), (err) => err.code === "point");
  assert.throws(() => pointFromHex("00".repeat(31)), (err) => err.code === "point");
  assert.throws(() => encryptElement({ element: "zz".repeat(32), publicKey: Q, protocol: PROTOCOL, group: GROUP }), (err) => err.code === "point");
  assert.equal(fail("x") instanceof PgmError, true);
});
