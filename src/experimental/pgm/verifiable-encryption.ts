/*
 * Verifiable encryption for private-group membership ("sentient-pgm-ve-v1").
 *
 * PUBLISHED CONSTRUCTION
 * Verifiable encryption of a discrete logarithm in a prime-order group, in the "encryption of a group element" form
 * used by Chase, Perrin and Zaverucha, "The Signal Private Group System and Anonymous Credentials Supporting
 * Efficient Verifiable Encryption" (eprint 2019/1416), Section 5, and analysed for key-dependent-message security by
 * Camenisch and Damgård, "Public-key encryption with... verifiable encryption of discrete logarithms" (eprint
 * 2000/031) and Camenisch and Shoup, "Practical Verifiable Encryption and Decryption of Discrete Logarithms"
 * (CRYPTO 2003), Section 1. The proof of knowledge that ties the plaintext to a group element is the general linear
 * relation technique of Camenisch and Stadler, "Proof Systems for General Statements about Discrete Logarithms"
 * (ETH TR 260, 1997) - the "CDS" proofs.
 *
 * Why the element and not the scalar: extracting a scalar from `a·G` is a discrete logarithm. Everything Sentient
 * needs to decide (is this the revoked member's tag? is this the tag the credential certifies?) is a comparison of
 * GROUP ELEMENTS, so the scheme encrypts the element `A = a·G_tag` and decryption is one scalar multiplication.
 * No pairing, no Paillier, no range proof, no trusted setup: exactly the paper's construction, written from its
 * equations.
 *
 * SCHEME (multiplicative in the paper, additive here)
 *   key generation      Q = q·G_ve                                   q secret on the server, Q published
 *   encryption of A     k <-$ Z_q                                    k fresh per ciphertext
 *                       c1 = k·G_ve
 *                       c2 = A + k·Q
 *   decryption          A  = c2 - q·c1
 *   proof (CDS)         relation, unknowns (a, k):
 *                         A  = a·G_tag
 *                         c1 = k·G_ve
 *                         c2 = a·G_tag + k·Q
 *                       commitments with randoms (ra, rk):
 *                         T_A = ra·G_tag
 *                         T_1 = rk·G_ve
 *                         T_2 = ra·G_tag + rk·Q
 *                       e   = H(transcript, A, c1, c2, T_A, T_1, T_2)
 *                       s_a = ra + e·a                        s_k = rk + e·k
 *                       verify: s_a·G_tag == T_A + e·A
 *                               s_k·G_ve  == T_1 + e·c1
 *                               s_a·G_tag + s_k·Q == T_2 + e·c2
 * The three equations are the standard CDS proof for a system of linear relations among group elements; each one is
 * a Schnorr equation, and together they force the encrypted element to be the element whose discrete logarithm the
 * prover knows.
 *
 * WHAT THE VERIFIER LEARNS, AND WHAT IT DOES NOT
 *  - A ciphertext is public: c1, c2 leak nothing about A under DDH in the prime-order group (ElGamal).
 *  - The proof is zero knowledge: it reveals that the prover knows `a` with `A = a·G_tag`, not `a` itself.
 *  - Only the holder of `q` can decrypt. Sentient derives `q` from the per-group membership master and requires the
 *    operator to keep it under split custody (see docs/anon-membership.md); the scheme itself provides no threshold.
 *
 * MALFORMED INPUT
 *  - Points are decoded with Ristretto255's canonical decoding (non-canonical or non-square encodings throw).
 *  - `c1` is rejected if it is the identity: `c1 = 0` is not an encryption of anything and would make the ciphertext
 *    independent of `k`.
 *  - A public key equal to the identity is rejected (it would make `c2 = A` and leak the plaintext).
 */
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import {
  fail,
  gen,
  isZero,
  mod,
  mul,
  pointFromHex,
  pointHex,
  randomScalar,
  scalarFromHex,
  scalarHex,
  scalarOf,
  sum,
  type Params,
  type Point,
  SCALAR_HEX,
} from "./primitives.js";

export const VE_PROTOCOL = "sentient-pgm-ve-v1" as const;
const GEN_VE = "gen/ve";

/** `G_ve`, the verifiable-encryption base, fixed per (protocol, group parameters). */
export const veBase = (protocol: string, params: Params): Point => gen(protocol, params, GEN_VE);

/**
 * The server's verifiable-encryption secret for one issuer key. Derived from the membership master with its own
 * label, so it is independent of the MAC keys and rotates with `kid`.
 */
export function veSecretFromMaster(master: Uint8Array, protocol: string, kid: string, params: Params): bigint {
  if (!(master instanceof Uint8Array) || master.length < 32) throw fail("issuer_key");
  for (;;) {
    const q = scalarOf(hmac(sha512, master, utf8ToBytes(`${protocol}/ve/${params.groupId}/${kid}`)));
    if (q !== 0n) return q;
  }
}

export const vePublicKey = (protocol: string, params: Params, secret: bigint): string => pointHex(mul(veBase(protocol, params), secret));

export type VeEnvelope = { c1: string; c2: string };

/**
 * Encrypt the group element `element` (a canonical point) under `publicKey`. Returns the ciphertext and the
 * encryption randomness, which the caller needs for the proof and must never publish.
 */
export function encryptElement(params: {
  element: string;
  publicKey: string;
  protocol: string;
  group: Params;
  random?: (n: number) => Uint8Array;
}): { envelope: VeEnvelope; k: bigint } {
  const Q = pointFromHex(params.publicKey);
  if (isZero(Q)) throw fail("ve_key");
  const A = pointFromHex(params.element);
  const k = randomScalar(params.random, true);
  const G = veBase(params.protocol, params.group);
  return { envelope: { c1: pointHex(mul(G, k)), c2: pointHex(A.add(mul(Q, k))) }, k };
}

/** Server-side decryption: `A = c2 - q·c1`. Returns the element, never the scalar. */
export function decryptElement(params: { envelope: VeEnvelope; secret: bigint; protocol: string; group: Params }): string {
  const c1 = pointFromHex(params.envelope.c1);
  const c2 = pointFromHex(params.envelope.c2);
  if (isZero(c1)) throw fail("ve_ciphertext");
  return pointHex(c2.subtract(mul(c1, params.secret)));
}

/** Commitments for the CDS proof of `A = a·G_tag`, `c1 = k·G_ve`, `c2 = A + k·Q`. */
export type VeCommitments = { A: string; c1: string; c2: string };

export function veCommit(params: {
  protocol: string;
  group: Params;
  tagBase: Point;
  publicKey: string;
  envelope: VeEnvelope;
  ra: bigint;
  rk: bigint;
}): VeCommitments {
  const Q = pointFromHex(params.publicKey);
  const T1 = mul(veBase(params.protocol, params.group), params.rk);
  const TA = mul(params.tagBase, params.ra);
  return {
    A: pointHex(TA),
    c1: pointHex(T1),
    c2: pointHex(TA.add(mul(Q, params.rk))),
  };
}

/** Responses for the CDS proof. `e` is the caller's challenge (folded into a larger transcript by the protocol). */
export function veRespond(params: { ra: bigint; rk: bigint; a: bigint; k: bigint; e: bigint }): { a: string; k: string } {
  return { a: scalarHex(params.ra + params.e * params.a), k: scalarHex(params.rk + params.e * params.k) };
}

/** Verify the three CDS equations. Returns nothing on success; throws a coded error otherwise. */
export function veVerify(params: {
  protocol: string;
  group: Params;
  tagBase: Point;
  publicKey: string;
  element: string;
  envelope: VeEnvelope;
  T: VeCommitments;
  s: { a: unknown; k: unknown };
  e: bigint;
}): void {
  const Q = pointFromHex(params.publicKey);
  if (isZero(Q)) throw fail("ve_key");
  const A = pointFromHex(params.element);
  const c1 = pointFromHex(params.envelope.c1);
  const c2 = pointFromHex(params.envelope.c2);
  if (isZero(c1)) throw fail("ve_ciphertext");
  const sa = scalarFromHex(params.s.a);
  const sk = scalarFromHex(params.s.k);
  if (sa === 0n || sk === 0n) throw fail("ve_proof");
  const G = veBase(params.protocol, params.group);
  const TA = pointFromHex(params.T.A);
  const T1 = pointFromHex(params.T.c1);
  const T2 = pointFromHex(params.T.c2);
  const e = mod(params.e);
  const checks: [Point, Point][] = [
    [mul(params.tagBase, sa), TA.add(mul(A, e))],
    [mul(G, sk), T1.add(mul(c1, e))],
    [sum(mul(params.tagBase, sa), mul(Q, sk)), T2.add(mul(c2, e))],
  ];
  for (const [left, right] of checks) if (!left.equals(right)) throw fail("ve_proof");
}

/**
 * Revocation tag base `H(group, audience, membership epoch)`. A holder's tag `E1 = a·H` is stable for one
 * (audience, epoch) and unlinkable to its tag in any other audience or epoch, which is what keeps revocation from
 * becoming a permanent identifier.
 */
export const revocationBase = (protocol: string, params: Params, aud: string, epoch: number): Point =>
  gen(protocol, params, `gen/rev/${aud}/${epoch}`);

/** Hex of a scalar's point on the tag base, for tests and server-side comparisons. */
export const tagOnBase = (base: Point, scalar: bigint): string => pointHex(mul(base, scalar));

export { bytesToHex };
export const SCALAR_PATTERN = SCALAR_HEX;
