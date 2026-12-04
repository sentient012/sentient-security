/*
 * Private group membership credentials ("sentient-pgm-v1"). Published as
 * @sentient012/security/session/anon-membership (experimental).
 *
 * WHAT THIS IS
 * An independent implementation of the keyed-verification anonymous credential (KVAC) construction of Chase, Perrin
 * and Zaverucha, "The Signal Private Group System and Anonymous Credentials Supporting Efficient Verifiable
 * Encryption" (eprint 2019/1416), instantiated over Ristretto255. The MAC is the paper's Section 3.1 construction over
 * a mix of group attributes and scalar attributes:
 *
 *     V = W · U^(x0 + x1·t) · Π_i M_i^(y_i)          W = G_W^w
 *
 * Presentation follows Section 3.2 / 5.12: the presenter blinds every MAC component with one fresh scalar z, sends the
 * commitments, and proves knowledge of (z, t, h) and of the disclosed attribute openings. The verifier - who holds the
 * issuer key - recomputes the MAC relation on the commitments as
 *
 *     Z' = C_V − (W + x0·C_x0 + x1·C_x1 + Σ y_i·C_yi)      // additive notation
 *
 * and the proof equation `s_z·I = T_z + e·Z'` with `I = G_V − (x0·G_x0 + x1·G_x1 + Σ y_i·G_yi)` forces the committed
 * credential to be a valid MAC: for honest openings Z' = z·I, for any forged one Z' differs from z·I by the MAC error,
 * which the prover cannot hide without knowing the issuer key.
 *
 * Attributes: a HIDDEN holder secret (M_h = G_h^h; h never leaves the device) plus DISCLOSED attributes (group id,
 * role, group membership epoch, credential expiry day). A presentation proves the disclosed attributes are exactly the
 * ones the issuer certified, proves knowledge of h, and outputs a per-scope pseudonym N = G_n(scope)^h.
 *
 * WHAT THIS IS NOT (read before using)
 *  - It is NOT a verifiable-encryption scheme. The paper's deterministic tag E1 = H(uid)^a1 (which lets the server
 *    identify - and therefore individually revoke - a member without learning the uid) is NOT implemented, and
 *    neither is the encrypted membership record. Consequently:
 *      * revocation is EPOCH-BASED: bump the group epoch (the existing F-18 rekey already does this on any membership
 *        change) and every credential for the old epoch fails `groupEpoch` policy; the server re-issues to current
 *        members only;
 *      * the server cannot single out one member from a presentation, by construction;
 *      * a holder who hands over its credential AND its holder secret can be impersonated (bearer sharing) until the
 *        epoch ends; per-scope pseudonyms make repeated use by one holder visible.
 *  - It is classical (Ristretto255, ~128-bit): not post-quantum. Membership authorization must never be the only
 *    protection on content that needs PQ confidentiality; message encryption stays hybrid (pqxdh / ratchet).
 *  - It has NOT been independently reviewed. It is staged behind an explicit activation flag in the app and backend
 *    and must not be enabled for real users before specialist review.
 *
 * DEPENDENCIES / LICENSING
 * @noble/curves (MIT) for Ristretto255 arithmetic; @noble/hashes (MIT) for SHA-512 / HMAC / randomness; @scure/base
 * (MIT) through the encoding helpers. No AGPL code and no Signal source is used: the construction is the published
 * paper's, written from its equations.
 *
 * THREAT MODEL (summary; see docs/anon-membership.md)
 *  - A malicious member cannot present attributes the issuer did not certify (MAC unforgeability + the Z' equation).
 *  - A former member cannot present after the epoch bump (epoch policy), and cannot forge.
 *  - An outsider without a credential cannot present (MAC unforgeability).
 *  - The verifier learns the disclosed attributes, the per-scope pseudonym, and the request binding; it does NOT learn
 *    the holder secret or any account identifier.
 *  - Presentations in different scopes are unlinkable to each other (independent pseudonym bases) and unlinkable to
 *    issuance (the issuer never sees a presentation).
 *  - Residual network metadata (IP, timing, sizes, connection correlation) is outside the cryptography.
 */
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ristretto255, ristretto255_hasher } from "@noble/curves/ed25519.js";

import { canonicalBytes } from "../encoding/index.js";

export const PGM_PROTOCOL = "sentient-pgm-v1" as const;
const ORDER = ristretto255.Point.Fn.ORDER;
const BASE = ristretto255.Point.BASE;
type Point = InstanceType<typeof ristretto255.Point>;

export class MembershipError extends Error {
  code: string;
  constructor(code: string, message = code) {
    super(message);
    this.name = "MembershipError";
    this.code = code;
  }
}
const fail = (code: string, message?: string) => new MembershipError(code, message);
const enc = (s: string) => utf8ToBytes(s);
const TOKEN = /^[a-z0-9][a-z0-9:._-]{0,119}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const SCALAR_HEX = /^[0-9a-f]{64}$/;

/* ------------------------------ scalars & points ------------------------------ */

const mod = (x: bigint) => ((x % ORDER) + ORDER) % ORDER;
const scalarOf = (bytes: Uint8Array) => mod(BigInt("0x" + bytesToHex(bytes)));
function randomScalar(rnd: (n: number) => Uint8Array = randomBytes, nonzero = false): bigint {
  for (;;) {
    const s = scalarOf(rnd(64));
    if (!nonzero || s !== 0n) return s;
  }
}
const scalarHex = (x: bigint) => mod(x).toString(16).padStart(64, "0");
function scalarFromHex(h: unknown): bigint {
  if (typeof h !== "string" || !SCALAR_HEX.test(h)) throw fail("scalar");
  const x = BigInt("0x" + h);
  if (x >= ORDER) throw fail("scalar");
  return x;
}
const pointHex = (p: Point) => bytesToHex(p.toBytes());
function pointFromHex(h: unknown): Point {
  if (typeof h !== "string" || !SCALAR_HEX.test(h)) throw fail("point");
  try {
    return ristretto255.Point.fromBytes(hexToBytes(h));
  } catch {
    throw fail("point");
  }
}
const mul = (p: Point, x: bigint) => p.multiply(mod(x));
const mulG = (x: bigint) => mul(BASE, x);
const sum = (...points: Point[]) => points.reduce((a, b) => a.add(b), ristretto255.Point.ZERO);

/** Uniform group element with no known discrete logarithm (Ristretto hash-to-curve). */
const hashPoint = (label: string) => ristretto255_hasher.hashToCurve(enc(`${PGM_PROTOCOL}/${label}`));
const hashScalar = (label: string, ...parts: (string | number)[]) =>
  ristretto255_hasher.hashToScalar(enc(`${PGM_PROTOCOL}/${label}${parts.length ? "/" + parts.join("/") : ""}`));

/** Generator labels. Each attribute position has its OWN blinding generator and its own attribute base (paper §3.1). */
const GEN = {
  W: "gen/W",
  x0: "gen/x0",
  x1: "gen/x1",
  V: "gen/V",
  yh: "gen/yh",
  ygroup: "gen/ygroup",
  yrole: "gen/yrole",
  yepoch: "gen/yepoch",
  yexpiry: "gen/yexpiry",
  attrH: "gen/attr/holder",
  attrS: "gen/attr/scalar",
  nym: "gen/nym",
} as const;

/* ------------------------------ group parameters ------------------------------ */

/**
 * Per-group public parameters. `seed` is a public 32-byte value from which every generator is derived; publishing it
 * keeps the parameters auditable while leaving every discrete logarithm unknown.
 */
export type GroupParams = { v: typeof PGM_PROTOCOL; groupId: string; seed: string };
function groupParams(p: { groupId: string; seed: string }): GroupParams {
  if (typeof p?.groupId !== "string" || !TOKEN.test(p.groupId)) throw fail("group_id");
  if (typeof p?.seed !== "string" || !HEX32.test(p.seed)) throw fail("seed");
  return { v: PGM_PROTOCOL, groupId: p.groupId, seed: p.seed };
}
const gen = (params: GroupParams, label: string) => hashPoint(`${label}/${params.groupId}/${params.seed}`);

/* ------------------------------ attributes ------------------------------ */

export type MembershipAttributes = { role: string; groupEpoch: number; expiryDay: number };
const checkAttributes = (a: MembershipAttributes): MembershipAttributes => {
  if (!a || typeof a !== "object") throw fail("attributes");
  if (typeof a.role !== "string" || !TOKEN.test(a.role)) throw fail("attributes");
  if (!Number.isSafeInteger(a.groupEpoch) || a.groupEpoch < 0 || a.groupEpoch > 1_000_000) throw fail("attributes");
  if (!Number.isSafeInteger(a.expiryDay) || a.expiryDay < 0 || a.expiryDay > 1_000_000) throw fail("attributes");
  return { role: a.role, groupEpoch: a.groupEpoch, expiryDay: a.expiryDay };
};
const roleScalar = (role: string) => hashScalar("attr/role", role);
const groupScalar = (groupId: string) => hashScalar("attr/group", groupId);

/**
 * Numeric attributes are MAC'd through a labeled scalar hash; they are never used as raw multiplicative scalars.
 *
 * The v1 generation has the same defect the v2 module fixes: a group at its initial epoch encodes the epoch as the
 * scalar `0`, which Ristretto255 refuses (`1 <= sc < curve.n`), and the raw-integer encoding conflates "epoch 0" with
 * "absent". `pgm-issue` (the v1 issuance path) is reachable for the same groups as `pgm-issue-valid`, so both
 * derivations move together. See anon-membership-v2.ts for the collision and compatibility analysis.
 */
const numericAttr = (label: string, v: number): bigint => {
  const s = hashScalar(label, v);
  if (s === 0n) throw fail("attributes", `${label} is not a representable scalar`);
  return s;
};
const epochScalar = (epoch: number) => numericAttr("attr/epoch", epoch);
const expiryScalar = (day: number) => numericAttr("attr/expiry", day);

export type HolderSecret = Uint8Array;
/** Fresh holder secret (48 random bytes reduced to a scalar). Keep it in the isolated host / secure storage. */
export function generateHolderSecret(): HolderSecret {
  return randomBytes(48);
}
function holderScalar(secret: HolderSecret): bigint {
  if (!(secret instanceof Uint8Array) || secret.length !== 48) throw fail("holder_secret");
  const h = scalarOf(secret);
  if (h === 0n) throw fail("holder_secret");
  return h;
}

/** The MAC attribute vector M_1..M_5 (holder, group, role, epoch, expiry) in fixed positional order. */
function attributePoints(p: GroupParams, h: bigint, a: MembershipAttributes): Point[] {
  const s = gen(p, GEN.attrS);
  return [
    mul(gen(p, GEN.attrH), h),
    mul(s, groupScalar(p.groupId)),
    mul(s, roleScalar(a.role)),
    mul(s, epochScalar(a.groupEpoch)),
    mul(s, expiryScalar(a.expiryDay)),
  ];
}
const Y_ORDER = ["h", "group", "role", "epoch", "expiry"] as const;
type YName = (typeof Y_ORDER)[number];

/* ------------------------------ issuer key ------------------------------ */

export type IssuerSecret = {
  v: typeof PGM_PROTOCOL;
  kid: string;
  groupId: string;
  seed: string;
  x0: string;
  x1: string;
  w: string;
  y: Record<YName, string>;
};
/** Public issuer parameters: no secret. `W` is the MAC's masking element and `I` the verification element. */
export type IssuerParams = { v: typeof PGM_PROTOCOL; kid: string; groupId: string; seed: string; W: string; I: string };

export type MembershipCredential = {
  v: typeof PGM_PROTOCOL;
  kid: string;
  groupId: string;
  seed: string;
  attributes: MembershipAttributes;
  t: string;
  U: string;
  V: string;
};

/**
 * Issuer key for one (server master, credential epoch). Rotating `kid` invalidates every credential of the previous
 * key; group-epoch bumps are the fast revocation path, this is the long-lived key lifecycle.
 */
export function issuerKey(params: { master: Uint8Array; kid: string; groupId: string; seed: string }): IssuerSecret {
  if (!(params.master instanceof Uint8Array) || params.master.length < 32) throw fail("issuer_key");
  if (typeof params.kid !== "string" || !TOKEN.test(params.kid)) throw fail("issuer_key");
  const p = groupParams({ groupId: params.groupId, seed: params.seed });
  const derive = (label: string) => scalarOf(hmac(sha512, params.master, enc(`${PGM_PROTOCOL}/issuer/${p.groupId}/${params.kid}/${label}`)));
  const x0 = derive("x0");
  const x1 = derive("x1");
  const w = derive("w");
  const y = { h: derive("y/h"), group: derive("y/group"), role: derive("y/role"), epoch: derive("y/epoch"), expiry: derive("y/expiry") };
  for (const value of [x0, x1, w, ...Object.values(y)]) if (value === 0n) throw fail("issuer_key", "degenerate key scalar");
  return {
    v: PGM_PROTOCOL,
    kid: params.kid,
    groupId: p.groupId,
    seed: p.seed,
    x0: scalarHex(x0),
    x1: scalarHex(x1),
    w: scalarHex(w),
    y: { h: scalarHex(y.h), group: scalarHex(y.group), role: scalarHex(y.role), epoch: scalarHex(y.epoch), expiry: scalarHex(y.expiry) },
  };
}

type Secret = { params: GroupParams; x0: bigint; x1: bigint; w: bigint; y: Record<YName, bigint> };
function secretOf(key: IssuerSecret): Secret {
  const params = groupParams({ groupId: key.groupId, seed: key.seed });
  return {
    params,
    x0: scalarFromHex(key.x0),
    x1: scalarFromHex(key.x1),
    w: scalarFromHex(key.w),
    y: { h: scalarFromHex(key.y.h), group: scalarFromHex(key.y.group), role: scalarFromHex(key.y.role), epoch: scalarFromHex(key.y.epoch), expiry: scalarFromHex(key.y.expiry) },
  };
}

/** `I = G_V − (x0·G_x0 + x1·G_x1 + Σ y_i·G_yi)`, the paper's verification element. Public; leaks nothing under DDH. */
function verificationElement(p: GroupParams, s: Pick<Secret, "x0" | "x1" | "y">): Point {
  return sum(
    gen(p, GEN.V),
    mul(gen(p, GEN.x0), -s.x0),
    mul(gen(p, GEN.x1), -s.x1),
    mul(gen(p, GEN.yh), -s.y.h),
    mul(gen(p, GEN.ygroup), -s.y.group),
    mul(gen(p, GEN.yrole), -s.y.role),
    mul(gen(p, GEN.yepoch), -s.y.epoch),
    mul(gen(p, GEN.yexpiry), -s.y.expiry)
  );
}

/** Public parameters for a key (publish these; the verifier needs them and nothing secret). */
export function issuerParams(key: IssuerSecret): IssuerParams {
  const s = secretOf(key);
  return { v: PGM_PROTOCOL, kid: key.kid, groupId: s.params.groupId, seed: s.params.seed, W: pointHex(mulG(s.w)), I: pointHex(verificationElement(s.params, s)) };
}

/* ------------------------------ issuance ------------------------------ */

/**
 * Issuer: MAC the attributes the ISSUER decided for an authenticated member. The returned credential contains no
 * identifier and no holder secret, only its MAC; the caller keeps the holder secret (the only thing that can present
 * the credential).
 */
export function issueMembership(params: {
  key: IssuerSecret;
  holderSecret: HolderSecret;
  attributes: MembershipAttributes;
  random?: (n: number) => Uint8Array;
}): MembershipCredential {
  const s = secretOf(params.key);
  const p = s.params;
  const a = checkAttributes(params.attributes);
  const h = holderScalar(params.holderSecret);
  const rnd = params.random ?? randomBytes;
  const t = scalarOf(rnd(64));
  // U is a fresh uniform point whose discrete log nobody knows (not even the issuer).
  const U = ristretto255_hasher.hashToCurve(rnd(64));
  const M = attributePoints(p, h, a);
  const tag = sum(mul(U, s.x0 + s.x1 * t), ...M.map((m, i) => mul(m, s.y[Y_ORDER[i]])));
  const V = mulG(s.w).add(tag);
  return { v: PGM_PROTOCOL, kid: params.key.kid, groupId: p.groupId, seed: p.seed, attributes: a, t: scalarHex(t), U: pointHex(U), V: pointHex(V) };
}

/** Holder: the public commitment `M_h = G_h^h` that the issuer needs to MAC the hidden holder secret. */
export function holderCommitment(holderSecret: HolderSecret, params: { groupId: string; seed: string }): string {
  const p = groupParams(params);
  return pointHex(mul(gen(p, GEN.attrH), holderScalar(holderSecret)));
}

/**
 * Issuer: MAC a credential for an ALREADY-COMMITTED holder attribute (blind issuance, single hidden attribute). The
 * server never learns the holder secret, so it cannot present the credential it issued. All other attributes are
 * decided by the server and revealed in every presentation.
 */
export function issueMembershipForCommitment(params: {
  key: IssuerSecret;
  holderCommit: string;
  attributes: MembershipAttributes;
  random?: (n: number) => Uint8Array;
}): MembershipCredential {
  const s = secretOf(params.key);
  const p = s.params;
  const a = checkAttributes(params.attributes);
  const Mh = pointFromHex(params.holderCommit);
  if (Mh.equals(ristretto255.Point.ZERO)) throw fail("holder_commit");
  const rnd = params.random ?? randomBytes;
  const t = scalarOf(rnd(64));
  const U = ristretto255_hasher.hashToCurve(rnd(64));
  const sBase = gen(p, GEN.attrS);
  const M = [Mh, mul(sBase, groupScalar(p.groupId)), mul(sBase, roleScalar(a.role)), mul(sBase, epochScalar(a.groupEpoch)), mul(sBase, expiryScalar(a.expiryDay))];
  const tag = sum(mul(U, s.x0 + s.x1 * t), ...M.map((m, i) => mul(m, s.y[Y_ORDER[i]])));
  const V = mulG(s.w).add(tag);
  return { v: PGM_PROTOCOL, kid: params.key.kid, groupId: p.groupId, seed: p.seed, attributes: a, t: scalarHex(t), U: pointHex(U), V: pointHex(V) };
}

/** Issuer-side oracle: the MAC for an attribute vector (tests, rotation checks). Never expose to clients. */
export function macFor(key: IssuerSecret, holderSecret: HolderSecret, attributes: MembershipAttributes): { t: string; U: string; V: string } {
  const c = issueMembership({ key, holderSecret, attributes });
  return { t: c.t, U: c.U, V: c.V };
}

/* ------------------------------ presentation ------------------------------ */

export type Binding = { aud: string; scope: string; request: string };
const checkBinding = (b: Binding): Binding => {
  if (!b || typeof b !== "object") throw fail("binding");
  if (typeof b.aud !== "string" || !TOKEN.test(b.aud)) throw fail("binding");
  if (typeof b.scope !== "string" || !TOKEN.test(b.scope)) throw fail("binding");
  if (typeof b.request !== "string" || !/^[0-9a-f]{64}$/.test(b.request)) throw fail("binding");
  return { aud: b.aud, scope: b.scope, request: b.request };
};
/**
 * Reject any object whose own enumerable keys are not exactly `keys`. This module keeps its own copy of the helper:
 * v1 is frozen, so its parsing rules cannot change by accident when the shared module does. The verifier derives the
 * spent id from the proof, so an extra key it ignored but the hash covered would let one presentation be spent twice.
 */
const strictKeys = (value: unknown, keys: readonly string[], code = "presentation") => {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw fail(code);
  const actual = Object.keys(value as object);
  if (actual.length !== keys.length) throw fail(code);
  for (const k of keys) if (!Object.prototype.hasOwnProperty.call(value, k)) throw fail(code);
};
const PRESENTATION_KEYS = ["v", "kid", "groupId", "seed", "attributes", "aud", "scope", "request", "nonce", "ts", "C", "N", "proof"] as const;
const COMMITMENT_KEYS = ["W", "h", "group", "role", "epoch", "expiry", "x0", "x1", "V"] as const;
const PROOF_KEYS = ["Tz", "Tw", "Th", "Tn", "Tgroup", "Trole", "Tepoch", "Texpiry"] as const;
const nymBase = (b: Binding) => hashPoint(`${GEN.nym}/${b.aud}/${b.scope}`);
const dayOf = (at: Date) => Math.floor(at.getTime() / 86_400_000);

export type Commitments = { W: string; h: string; group: string; role: string; epoch: string; expiry: string; x0: string; x1: string; V: string };
/** Schnorr commitments for the proof (named so the verifier's equations are auditable against the paper). */
export type ProofCommitments = { Tz: string; Tw: string; Th: string; Tn: string; Tgroup: string; Trole: string; Tepoch: string; Texpiry: string };
export type MembershipPresentation = {
  v: typeof PGM_PROTOCOL;
  kid: string;
  groupId: string;
  seed: string;
  attributes: MembershipAttributes;
  aud: string;
  scope: string;
  request: string;
  nonce: string;
  ts: number;
  C: Commitments;
  N: string;
  proof: { T: ProofCommitments; s: { z: string; h: string } };
};

const publicOf = (p: MembershipPresentation) => ({
  v: p.v,
  kid: p.kid,
  groupId: p.groupId,
  seed: p.seed,
  attributes: p.attributes,
  aud: p.aud,
  scope: p.scope,
  request: p.request,
  nonce: p.nonce,
  ts: p.ts,
  C: p.C,
  N: p.N,
});
const challengeOf = (p: MembershipPresentation, T: ProofCommitments) =>
  ristretto255_hasher.hashToScalar(canonicalBytes({ kind: "presentation", ...publicOf(p), T }));

/**
 * Holder: an unlinkable presentation bound to exactly one request. `holderSecret` stays in the isolated host; the
 * credential alone is useless without it.
 */
export function presentMembership(params: {
  credential: MembershipCredential;
  issuer: IssuerParams;
  holderSecret: HolderSecret;
  binding: Binding;
  at?: Date;
  random?: (n: number) => Uint8Array;
}): MembershipPresentation {
  const c = params.credential;
  if (!c || c.v !== PGM_PROTOCOL) throw fail("credential");
  const ip = params.issuer;
  if (!ip || ip.v !== PGM_PROTOCOL || ip.kid !== c.kid || ip.groupId !== c.groupId || ip.seed !== c.seed) throw fail("issuer_params");
  const b = checkBinding(params.binding);
  const at = params.at ?? new Date();
  const a = checkAttributes(c.attributes);
  if (a.expiryDay < dayOf(at)) throw fail("expired");
  const p = groupParams({ groupId: c.groupId, seed: c.seed });
  const h = holderScalar(params.holderSecret);
  const t = scalarFromHex(c.t);
  const U = pointFromHex(c.U);
  const V = pointFromHex(c.V);
  const M = attributePoints(p, h, a);
  const W = pointFromHex(ip.W);
  const I = pointFromHex(ip.I);
  const rnd = params.random ?? randomBytes;

  const z = randomScalar(rnd, true);
  const C: Commitments = {
    W: pointHex(sum(W, mul(gen(p, GEN.W), z))),
    h: pointHex(sum(M[0], mul(gen(p, GEN.yh), z))),
    group: pointHex(sum(M[1], mul(gen(p, GEN.ygroup), z))),
    role: pointHex(sum(M[2], mul(gen(p, GEN.yrole), z))),
    epoch: pointHex(sum(M[3], mul(gen(p, GEN.yepoch), z))),
    expiry: pointHex(sum(M[4], mul(gen(p, GEN.yexpiry), z))),
    x0: pointHex(sum(U, mul(gen(p, GEN.x0), z))),
    x1: pointHex(sum(mul(U, t), mul(gen(p, GEN.x1), z))),
    V: pointHex(sum(V, mul(gen(p, GEN.V), z))),
  };
  const Gn = nymBase(b);
  const N = mul(Gn, h);
  const base: MembershipPresentation = {
    v: PGM_PROTOCOL,
    kid: c.kid,
    groupId: c.groupId,
    seed: c.seed,
    attributes: a,
    aud: b.aud,
    scope: b.scope,
    request: b.request,
    nonce: bytesToHex(rnd(16)),
    ts: Math.floor(at.getTime() / 1000),
    C,
    N: pointHex(N),
    proof: { T: { Tz: "", Tw: "", Th: "", Tn: "", Tgroup: "", Trole: "", Tepoch: "", Texpiry: "" }, s: { z: "", h: "" } },
  };

  // One Schnorr challenge over every linear relation, with the single shared z.
  const rz = randomScalar(rnd, true);
  const rh = randomScalar(rnd);
  const T: ProofCommitments = {
    Tz: pointHex(mul(I, rz)),
    Tw: pointHex(mul(gen(p, GEN.W), rz)),
    Th: pointHex(sum(mul(gen(p, GEN.yh), rz), mul(gen(p, GEN.attrH), rh))),
    Tn: pointHex(mul(Gn, rh)),
    Tgroup: pointHex(mul(gen(p, GEN.ygroup), rz)),
    Trole: pointHex(mul(gen(p, GEN.yrole), rz)),
    Tepoch: pointHex(mul(gen(p, GEN.yepoch), rz)),
    Texpiry: pointHex(mul(gen(p, GEN.yexpiry), rz)),
  };
  const e = challengeOf(base, T);
  base.proof = { T, s: { z: scalarHex(rz + e * z), h: scalarHex(rh + e * h) } };
  return base;
}

export type VerifiedMembership = { attributes: MembershipAttributes; pseudonym: string; spentId: string; kid: string };

/**
 * Verifier (group server, holds the issuer secret): recompute the MAC relation on the commitments, then check the
 * proof of knowledge and the caller's policy (role, current group epoch, expiry, freshness, request binding). Returns
 * the per-scope pseudonym (stable for one holder in one scope) and a spent id to record once.
 */
export function verifyMembership(params: {
  presentation: MembershipPresentation;
  key: IssuerSecret;
  binding: Binding;
  roles: string[];
  currentEpoch: number;
  now?: Date;
  maxSkewSeconds?: number;
}): VerifiedMembership {
  const pr = params.presentation;
  const key = params.key;
  if (!pr || pr.v !== PGM_PROTOCOL) throw fail("presentation");
  strictKeys(pr, PRESENTATION_KEYS);
  strictKeys(pr.attributes, ["role", "groupEpoch", "expiryDay"], "attributes");
  strictKeys(pr.C, COMMITMENT_KEYS);
  strictKeys(pr.proof, ["T", "s"], "proof");
  strictKeys(pr.proof.T, PROOF_KEYS, "proof");
  strictKeys(pr.proof.s, ["z", "h"], "proof");
  if (pr.kid !== key.kid || pr.groupId !== key.groupId || pr.seed !== key.seed) throw fail("issuer_params");
  const b = checkBinding(params.binding);
  if (pr.aud !== b.aud || pr.scope !== b.scope || pr.request !== b.request) throw fail("binding");
  if (typeof pr.nonce !== "string" || !HEX32.test(pr.nonce)) throw fail("presentation");
  const now = params.now ?? new Date();
  if (!Number.isSafeInteger(pr.ts) || Math.abs(now.getTime() / 1000 - pr.ts) > (params.maxSkewSeconds ?? 300)) throw fail("stale");
  const a = checkAttributes(pr.attributes);
  if (a.groupEpoch !== params.currentEpoch) throw fail("stale_epoch");
  if (a.expiryDay < dayOf(now)) throw fail("expired");
  if (!Array.isArray(params.roles) || !params.roles.includes(a.role)) throw fail("role");
  const T = pr.proof?.T;
  const s = pr.proof?.s;
  if (!T || typeof T !== "object") throw fail("proof");
  if (typeof s?.z !== "string" || typeof s?.h !== "string") throw fail("proof");

  const sk = secretOf(key);
  const p = sk.params;
  const C = pr.C;
  const cW = pointFromHex(C.W);
  const ch = pointFromHex(C.h);
  const cg = pointFromHex(C.group);
  const cr = pointFromHex(C.role);
  const ce = pointFromHex(C.epoch);
  const cx = pointFromHex(C.expiry);
  const cx0 = pointFromHex(C.x0);
  const cx1 = pointFromHex(C.x1);
  const cV = pointFromHex(C.V);
  const W = pointFromHex(issuerParams(key).W);
  const I = pointFromHex(issuerParams(key).I);
  const Gn = nymBase(b);

  // (1) Keyed verification: Z' = C_V − (W + x0·C_x0 + x1·C_x1 + Σ y_i·C_yi). Equals z·I only for a valid MAC.
  const Z = sum(
    cV,
    mul(W, -1n),
    mul(cx0, -sk.x0),
    mul(cx1, -sk.x1),
    mul(ch, -sk.y.h),
    mul(cg, -sk.y.group),
    mul(cr, -sk.y.role),
    mul(ce, -sk.y.epoch),
    mul(cx, -sk.y.expiry)
  );

  // (2) Proof of knowledge: s_z·I = T_z + e·Z' plus the commitment openings, all bound to the disclosed attributes.
  const e = challengeOf(pr, T);
  const sz = scalarFromHex(s.z);
  const sh = scalarFromHex(s.h);
  if (sz === 0n || sh === 0n) throw fail("proof");
  const sBase = gen(p, GEN.attrS);
  const checks: [Point, Point][] = [
    [mul(I, sz), pointFromHex(T.Tz).add(mul(Z, e))],
    [mul(gen(p, GEN.W), sz), pointFromHex(T.Tw).add(mul(cW.subtract(W), e))],
    [sum(mul(gen(p, GEN.yh), sz), mul(gen(p, GEN.attrH), sh)), pointFromHex(T.Th).add(mul(ch, e))],
    [mul(Gn, sh), pointFromHex(T.Tn).add(mul(pointFromHex(pr.N), e))],
    [mul(gen(p, GEN.ygroup), sz), pointFromHex(T.Tgroup).add(mul(cg.subtract(mul(sBase, groupScalar(p.groupId))), e))],
    [mul(gen(p, GEN.yrole), sz), pointFromHex(T.Trole).add(mul(cr.subtract(mul(sBase, roleScalar(a.role))), e))],
    [mul(gen(p, GEN.yepoch), sz), pointFromHex(T.Tepoch).add(mul(ce.subtract(mul(sBase, epochScalar(a.groupEpoch))), e))],
    [mul(gen(p, GEN.yexpiry), sz), pointFromHex(T.Texpiry).add(mul(cx.subtract(mul(sBase, expiryScalar(a.expiryDay))), e))],
  ];
  for (const [left, right] of checks) if (!left.equals(right)) throw fail("proof");

  return {
    attributes: a,
    pseudonym: pr.N,
    spentId: bytesToHex(sha512(canonicalBytes({ v: PGM_PROTOCOL, kind: "spent", nonce: pr.nonce, proof: pr.proof }))),
    kid: key.kid,
  };
}

/** Server-side: the pseudonym a holder secret produces in a scope (quota and abuse checks; never sent to clients). */
export function pseudonymFor(holderSecret: HolderSecret, binding: Binding): string {
  return pointHex(mul(nymBase(checkBinding(binding)), holderScalar(holderSecret)));
}

/** UTC day number used for expiry (same convention as the SAC credentials). */
export const membershipDay = (at = new Date()) => dayOf(at);
