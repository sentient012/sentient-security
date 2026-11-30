/*
 * Ristretto255 primitives shared by the private-group membership protocols.
 *
 * `sentient-pgm-v1` (../anon-membership.ts) is FROZEN: it keeps its own copy of these helpers so that its generator
 * derivation, and therefore every already-staged v1 credential, cannot change by accident. This module is the shared
 * base for the current protocol, `sentient-pgm-v2` (../anon-membership-v2.ts), and for its verifiable encryption
 * (../pgm/verifiable-encryption.ts).
 *
 * Everything here is arithmetic and encoding only. No protocol decision lives in this file.
 */
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ristretto255, ristretto255_hasher } from "@noble/curves/ed25519.js";

/**
 * Structural view of a Ristretto255 point. Declared here instead of re-exporting noble's class so that this module's
 * emitted declarations stay self-contained (noble's class has protected members, which TypeScript refuses to inline
 * into a declaration file). Every value that flows through these helpers is a real noble point.
 */
export type Point = {
  add(other: Point): Point;
  subtract(other: Point): Point;
  multiply(scalar: bigint): Point;
  negate(): Point;
  equals(other: Point): boolean;
  toBytes(): Uint8Array;
};

const ZERO = ristretto255.Point.ZERO as unknown as Point;
export const ORDER = ristretto255.Point.Fn.ORDER;
export const BASE = ristretto255.Point.BASE as unknown as Point;

export class PgmError extends Error {
  code: string;
  constructor(code: string, message = code) {
    super(message);
    this.name = "PgmError";
    this.code = code;
  }
}
export const fail = (code: string, message?: string) => new PgmError(code, message);

export const enc = (s: string) => utf8ToBytes(s);
/** Lowercase token used for group ids, roles, audience and scope labels. */
export const TOKEN = /^[a-z0-9][a-z0-9:._-]{0,119}$/;
export const HEX32 = /^[0-9a-f]{32}$/;
/** A canonical scalar or Ristretto255 point: 32 bytes, lowercase hex. */
export const SCALAR_HEX = /^[0-9a-f]{64}$/;

export const mod = (x: bigint) => ((x % ORDER) + ORDER) % ORDER;
export const scalarOf = (bytes: Uint8Array) => mod(BigInt("0x" + bytesToHex(bytes)));

export function randomScalar(rnd: (n: number) => Uint8Array = randomBytes, nonzero = false): bigint {
  for (;;) {
    const s = scalarOf(rnd(64));
    if (!nonzero || s !== 0n) return s;
  }
}

export const scalarHex = (x: bigint) => mod(x).toString(16).padStart(64, "0");

export function scalarFromHex(h: unknown): bigint {
  if (typeof h !== "string" || !SCALAR_HEX.test(h)) throw fail("scalar");
  const x = BigInt("0x" + h);
  if (x >= ORDER) throw fail("scalar");
  return x;
}

export const pointHex = (p: Point) => bytesToHex(p.toBytes());

/**
 * Decode a point. Ristretto255 decoding rejects non-canonical encodings and non-square inputs, so a malformed or
 * attacker-chosen group element fails here instead of entering the equations.
 */
export function pointFromHex(h: unknown): Point {
  if (typeof h !== "string" || !SCALAR_HEX.test(h)) throw fail("point");
  try {
    const p = ristretto255.Point.fromBytes(hexToBytes(h));
    // Every decoded Ristretto255 element has order dividing the prime group order; the identity is legal arithmetic
    // but is rejected by the callers that must not accept a "zero" key or commitment.
    return p as unknown as Point;
  } catch {
    throw fail("point");
  }
}

export const mul = (p: Point, x: bigint) => p.multiply(mod(x));
export const mulG = (x: bigint) => mul(BASE, x);
export const sum = (...points: Point[]): Point => points.reduce((a, b) => a.add(b), ZERO);
export const isZero = (p: Point) => p.equals(ZERO);

/** Uniform group element with no known discrete logarithm (Ristretto hash-to-curve). */
export const hashPoint = (protocol: string, label: string): Point =>
  ristretto255_hasher.hashToCurve(enc(`${protocol}/${label}`)) as unknown as Point;

export const hashScalar = (protocol: string, label: string, ...parts: (string | number)[]) =>
  ristretto255_hasher.hashToScalar(enc(`${protocol}/${label}${parts.length ? "/" + parts.join("/") : ""}`));

export type Params = { groupId: string; seed: string };

/** Validate the public per-group parameters. `seed` only derives the group's fixed generators. */
export function groupParams(p: Params): Params {
  if (typeof p?.groupId !== "string" || !TOKEN.test(p.groupId)) throw fail("group_id");
  if (typeof p?.seed !== "string" || !HEX32.test(p.seed)) throw fail("seed");
  return { groupId: p.groupId, seed: p.seed };
}

export const gen = (protocol: string, p: Params, label: string): Point => hashPoint(protocol, `${label}/${p.groupId}/${p.seed}`);

/**
 * Reject any object whose own enumerable keys are not exactly `keys`. Protocol objects are parsed strictly so that a
 * verifier can never accept two different JSON encodings of one value: a stray key would otherwise change a value
 * derived from the raw object (a spent id, a challenge) without changing the algebra it proves.
 */
export function strictKeys(value: unknown, keys: readonly string[], code = "presentation"): void {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw fail(code);
  const actual = Object.keys(value as object);
  if (actual.length !== keys.length) throw fail(code);
  for (const k of keys) if (!Object.prototype.hasOwnProperty.call(value, k)) throw fail(code);
}

export type Binding = { aud: string; scope: string; request: string };

export function checkBinding(b: Binding): Binding {
  if (!b || typeof b !== "object") throw fail("binding");
  if (typeof b.aud !== "string" || !TOKEN.test(b.aud)) throw fail("binding");
  if (typeof b.scope !== "string" || !TOKEN.test(b.scope)) throw fail("binding");
  if (typeof b.request !== "string" || !/^[0-9a-f]{64}$/.test(b.request)) throw fail("binding");
  return { aud: b.aud, scope: b.scope, request: b.request };
}

/** Per-(audience, scope) pseudonym base: pseudonyms are unlinkable across scopes and audiences. */
export const bindingBase = (protocol: string, b: Binding) => hashPoint(protocol, `gen/nym/${b.aud}/${b.scope}`);

export const dayOf = (at: Date) => Math.floor(at.getTime() / 86_400_000);
