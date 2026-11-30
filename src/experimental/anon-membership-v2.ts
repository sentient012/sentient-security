/*
 * Private group membership credentials, current protocol: "sentient-pgm-v2".
 * Published as @sentient012/security/session/anon-membership-v2 (experimental).
 *
 * WHAT THIS IS
 * The keyed-verification anonymous credential of Chase, Perrin and Zaverucha, "The Signal Private Group System and
 * Anonymous Credentials Supporting Efficient Verifiable Encryption" (eprint 2019/1416), Section 3.1, instantiated
 * over Ristretto255, with the paper's per-member tag, the paper's verifiable encryption (Section 5) and individual
 * revocation built on top. Written from the paper's equations. No Signal source, no AGPL dependency.
 *
 * 1. THE MAC (paper Section 3.1, additive notation)
 *
 *      V = W + (x0 + x1·t)·U + y_h·h·G_h + y_tag·a1·G_tag + Σ_i y_i·M_i
 *
 *    Attributes: two HIDDEN ones - the holder secret h and the per-member tag key a1 - and four DISCLOSED ones -
 *    group id, role, group membership epoch, credential expiry day. `t` and `U` are chosen by the issuer at
 *    issuance: `U` is a fresh hash-to-curve point whose discrete logarithm nobody knows, and `t` is random. In the
 *    paper's terms the pair (U, t·U) is the attribute pair with exponents (x0, x1); it gives every credential its
 *    own bases, so two credentials cannot be combined.
 *
 *    Verification element (public):
 *      I = G_V − (x0·G_x0 + x1·G_x1 + y_h·G_yh + y_tag·G_ytag + Σ_i y_i·G_yi)
 *
 * 2. PRESENTATION (paper Sections 3.2 and 5.12)
 *
 *      C_V  = V + z·G_V          C_W = W + z·G_W          C_x0 = U + z·G_x0
 *      C_x1 = t·U + z·G_x1       C_y  = M_y + z·G_y        (one per attribute)
 *
 *    The verifier, who holds the issuer secret, recomputes
 *
 *      Z = C_V − (W + x0·C_x0 + x1·C_x1 + y_h·C_h + y_tag·C_tag + Σ_i y_i·C_yi)
 *
 *    and checks the Schnorr equation `s_z·I = T_z + e·Z`, plus one equation per disclosed attribute forcing
 *    `C_y = M_y(disclosed) + z·G_y`.
 *
 * 3. WHY THERE IS NO SEPARATE PROOF FOR `t` (this corrects v1's documentation)
 *
 *    The Schnorr check makes `Z` extractable: from two accepting transcripts with the same T_z and different
 *    challenges, `Z = ẑ·I` for a known `ẑ`. Substituting the commitments written above gives, identically,
 *
 *      Z = [V_c − W − x0·U_c − x1·X_c − Σ_i y_i·M_i] + ẑ·I,
 *
 *    where (V_c, U_c, X_c, M_i) := (C_V − ẑ·G_V, C_x0 − ẑ·G_x0, C_x1 − ẑ·G_x1, C_y − ẑ·G_y) are the extracted
 *    openings. Since the check says Z = ẑ·I, the extracted tuple satisfies the MAC equation EXACTLY:
 *
 *      V_c = W + x0·U_c + x1·X_c + y_h·M_h + y_tag·M_tag + Σ_i y_i·M_i.
 *
 *    So a valid presentation yields a MAC preimage over the attribute vector (U, X, M_h, M_tag, group, role, epoch,
 *    expiry). It does not need X = t·U for a known t: the x1-attribute is the GROUP ELEMENT X, and `t` is only how
 *    the issuer computes it during issuance. The security of the scheme is MAC unforgeability over that vector, not a
 *    statement about `t`. Consequently v1's "omitted proof for t" was a mis-framing, not a gap. An explicit `t`
 *    proof would have to publish `U` (`C_x0 = U + z·G_x0` hides it) or prove a bilinear relation, and publishing U
 *    would make every presentation of one credential linkable. The right answer is the extraction argument above,
 *    which is what docs/anon-membership.md now records.
 *
 * 4. PER-MEMBER TAG AND INDIVIDUAL REVOCATION
 *
 *    The tag key a1 is chosen by the holder and never disclosed. Its element M_tag = a1·G_tag is MAC'd (so a
 *    presentation cannot substitute another member's element) and, while a revocation registry is active for an
 *    (audience, epoch), the presentation discloses the handle
 *
 *      E1 = a1·H(aud, group, membership epoch)
 *
 *    which is stable for that (audience, epoch) only. The server compares the disclosed tag element and handle
 *    against the registry and rejects a match (`revoked`). Because the element is MAC-bound, a removed member cannot
 *    present under a different tag without invalidating the MAC, and because it is scoped to one audience and one
 *    epoch it is not a permanent identifier: linkability ends when the epoch rolls, and it never applies in another
 *    audience.
 *
 * 5. VERIFIABLE ENCRYPTION (paper Section 5; see ./pgm/verifiable-encryption.ts for the scheme and its analysis)
 *
 *    The presentation's disclosure additionally encrypts the tag element to the issuer:
 *
 *      c1 = k·G_ve            c2 = a1·G_tag + k·Q
 *
 *    and proves, under the SAME Fiat-Shamir challenge as the rest of the presentation, the four linear relations
 *
 *      s_a·G_tag + s_z·G_ytag = T_tag + e·C_tag     (the ciphertext encrypts the credential's tag attribute)
 *      s_a·H_aud              = T_E1  + e·E1        (the handle is the same tag key)
 *      s_k·G_ve               = T_c1  + e·c1
 *      s_a·G_tag + s_k·Q      = T_c2  + e·c2
 *
 *    Together: the ciphertext, the MAC attribute and the revocation handle are the same `a1`. The server can decrypt
 *    the element (custodian path, `openDisclosure`) but never the scalar, so it can attribute a presentation to an
 *    issuance record without learning anything reusable.
 *
 * WHAT THIS IS NOT (read before using)
 *  - Classical (Ristretto255, ~128-bit). Not post-quantum. Membership authorization must never be the only
 *    protection on content that needs PQ confidentiality; message encryption stays hybrid.
 *  - NOT independently reviewed, NOT activated. Staged behind an explicit flag in the app and backend.
 *  - Issuance is against public commitments: the issuer sees M_h and M_tag at issuance, so it can tell two issuance
 *    requests for one holder apart. It cannot present the credential (it never learns h or a1) and normal
 *    presentations are unlinkable to issuance.
 *  - While a registry is active, one member's presentations in that audience and epoch are mutually linkable through
 *    E1. That is the deliberate, scoped cost of individual revocation and it is documented in
 *    docs/anon-membership.md.
 *  - Revocation is enforced by this verifier against a registry the operator maintains. A malicious operator can
 *    always refuse to serve; the credential is not a proof of delivery.
 *
 * LICENSING: Apache-2.0. Dependencies are MIT (@noble/curves, @noble/hashes).
 */
import { hmac } from "@noble/hashes/hmac.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, randomBytes } from "@noble/hashes/utils.js";
import { ristretto255_hasher } from "@noble/curves/ed25519.js";

import { canonicalBytes } from "../encoding/index.js";
import {
  bindingBase,
  enc,
  checkBinding,
  dayOf,
  fail,
  gen,
  groupParams,
  hashScalar,
  isZero,
  mul,
  mulG,
  pointFromHex,
  pointHex,
  PgmError,
  randomScalar,
  scalarFromHex,
  scalarHex,
  scalarOf,
  sum,
  TOKEN,
  type Binding,
  type Params,
  type Point,
} from "./pgm/primitives.js";
import {
  decryptElement,
  encryptElement,
  revocationBase,
  veBase,
  veCommit,
  vePublicKey as vePublicKeyOf,
  veRespond,
  veSecretFromMaster,
  veVerify,
  type VeCommitments,
  type VeEnvelope,
} from "./pgm/verifiable-encryption.js";

export const PGM_V2 = "sentient-pgm-v2" as const;
export { PgmError };

/* ------------------------------ generators ------------------------------ */

/**
 * Each attribute position has its OWN blinding generator (paper Section 3.1) and its own MAC exponent; the disclosed
 * scalar attributes share one attribute base, the two hidden attributes have their own.
 */
const GEN = {
  W: "gen/W",
  x0: "gen/x0",
  x1: "gen/x1",
  V: "gen/V",
  yh: "gen/yh",
  ytag: "gen/ytag",
  ygroup: "gen/ygroup",
  yrole: "gen/yrole",
  yepoch: "gen/yepoch",
  yexpiry: "gen/yexpiry",
  attrH: "gen/attr/holder",
  attrTag: "gen/attr/tag",
  attrS: "gen/attr/scalar",
} as const;

const ATTR = ["h", "tag", "group", "role", "epoch", "expiry"] as const;
type AttrName = (typeof ATTR)[number];

/* ------------------------------ attributes ------------------------------ */

export type MembershipAttributes = { role: string; groupEpoch: number; expiryDay: number };

function checkAttributes(a: MembershipAttributes): MembershipAttributes {
  if (!a || typeof a !== "object") throw fail("attributes");
  if (typeof a.role !== "string" || !TOKEN.test(a.role)) throw fail("attributes");
  if (!Number.isSafeInteger(a.groupEpoch) || a.groupEpoch < 0 || a.groupEpoch > 1_000_000) throw fail("attributes");
  if (!Number.isSafeInteger(a.expiryDay) || a.expiryDay < 0 || a.expiryDay > 1_000_000) throw fail("attributes");
  return { role: a.role, groupEpoch: a.groupEpoch, expiryDay: a.expiryDay };
}

const roleScalar = (role: string) => hashScalar(PGM_V2, "attr/role", role);
const groupScalar = (groupId: string) => hashScalar(PGM_V2, "attr/group", groupId);

/* ------------------------------ holder material ------------------------------ */

/**
 * Everything a holder needs to present: the hidden holder secret `h` and the per-member tag key `a1`. Both stay in
 * the isolated cryptographic host; neither is ever sent to the server, and the server cannot derive either from the
 * commitments.
 */
export type HolderMaterial = { h: Uint8Array; a1: Uint8Array };

export function generateHolderMaterial(): HolderMaterial {
  return { h: randomBytes(48), a1: randomBytes(48) };
}

function holderScalar(secret: Uint8Array): bigint {
  if (!(secret instanceof Uint8Array) || secret.length !== 48) throw fail("holder_secret");
  const h = scalarOf(secret);
  if (h === 0n) throw fail("holder_secret");
  return h;
}

function tagScalar(secret: Uint8Array): bigint {
  if (!(secret instanceof Uint8Array) || secret.length !== 48) throw fail("tag_key");
  const a1 = scalarOf(secret);
  if (a1 === 0n) throw fail("tag_key");
  return a1;
}

/** Zero the private material in place (account wipe, group departure). */
export function wipeHolderMaterial(material: HolderMaterial): void {
  if (!material || typeof material !== "object") return;
  for (const field of ["h", "a1"] as const) {
    try {
      material[field]?.fill(0);
    } catch {
      /* already released or not a typed array */
    }
  }
}

/**
 * Public per-group generator seed. PUBLIC BY DESIGN: it only derives the group's fixed generators (their discrete logs
 * stay unknown because they are hash-to-curve outputs), and both the server and every client must derive the same
 * ones. The issuer secret comes from PGM_ISSUER_MASTER, never from this value.
 */
export function groupSeed(groupId: string): string {
  if (typeof groupId !== "string" || !TOKEN.test(groupId)) throw fail("group_id");
  return bytesToHex(sha256(enc(`sentient-pgm-v2/seed|${groupId}`))).slice(0, 32);
}

export type HolderCommitment = { v: typeof PGM_V2; groupId: string; seed: string; holder: string; tag: string };

/** The two public commitments the issuer MACs. Reveals nothing about `h` or `a1` under DDH. */
export function holderCommitment(material: HolderMaterial, params: Params): HolderCommitment {
  const p = groupParams(params);
  return {
    v: PGM_V2,
    groupId: p.groupId,
    seed: p.seed,
    holder: pointHex(mul(gen(PGM_V2, p, GEN.attrH), holderScalar(material.h))),
    tag: pointHex(mul(gen(PGM_V2, p, GEN.attrTag), tagScalar(material.a1))),
  };
}

/* ------------------------------ issuer key ------------------------------ */

export type IssuerSecret = {
  v: typeof PGM_V2;
  kid: string;
  groupId: string;
  seed: string;
  x0: string;
  x1: string;
  w: string;
  ve: string;
  y: Record<AttrName, string>;
};

/** Public issuer parameters. No secret; `I` is the paper's verification element and `vePublicKey` the VE key. */
export type IssuerParams = {
  v: typeof PGM_V2;
  kid: string;
  groupId: string;
  seed: string;
  W: string;
  I: string;
  vePublicKey: string;
};

export type MembershipCredential = {
  v: typeof PGM_V2;
  kid: string;
  groupId: string;
  seed: string;
  attributes: MembershipAttributes;
  t: string;
  U: string;
  V: string;
};

type Secret = { params: Params; x0: bigint; x1: bigint; w: bigint; ve: bigint; y: Record<AttrName, bigint> };

function secretOf(key: IssuerSecret): Secret {
  if (!key || key.v !== PGM_V2) throw fail("issuer_key");
  const params = groupParams({ groupId: key.groupId, seed: key.seed });
  return {
    params,
    x0: scalarFromHex(key.x0),
    x1: scalarFromHex(key.x1),
    w: scalarFromHex(key.w),
    ve: scalarFromHex(key.ve),
    y: {
      h: scalarFromHex(key.y.h),
      tag: scalarFromHex(key.y.tag),
      group: scalarFromHex(key.y.group),
      role: scalarFromHex(key.y.role),
      epoch: scalarFromHex(key.y.epoch),
      expiry: scalarFromHex(key.y.expiry),
    },
  };
}

/** Issuer key for one (server master, credential key epoch). Rotating `kid` invalidates every credential of the key. */
export function issuerKey(params: { master: Uint8Array; kid: string; groupId: string; seed: string }): IssuerSecret {
  if (!(params.master instanceof Uint8Array) || params.master.length < 32) throw fail("issuer_key");
  if (typeof params.kid !== "string" || !TOKEN.test(params.kid)) throw fail("issuer_key");
  const p = groupParams({ groupId: params.groupId, seed: params.seed });
  const derive = (label: string) =>
    scalarOf(hmac(sha512, params.master, new TextEncoder().encode(`${PGM_V2}/issuer/${p.groupId}/${params.kid}/${label}`)));
  const x0 = derive("x0");
  const x1 = derive("x1");
  const w = derive("w");
  const y: Record<AttrName, bigint> = {
    h: derive("y/h"),
    tag: derive("y/tag"),
    group: derive("y/group"),
    role: derive("y/role"),
    epoch: derive("y/epoch"),
    expiry: derive("y/expiry"),
  };
  for (const value of [x0, x1, w, ...Object.values(y)]) if (value === 0n) throw fail("issuer_key", "degenerate key scalar");
  return {
    v: PGM_V2,
    kid: params.kid,
    groupId: p.groupId,
    seed: p.seed,
    x0: scalarHex(x0),
    x1: scalarHex(x1),
    w: scalarHex(w),
    ve: scalarHex(veSecretFromMaster(params.master, PGM_V2, params.kid, p)),
    y: {
      h: scalarHex(y.h),
      tag: scalarHex(y.tag),
      group: scalarHex(y.group),
      role: scalarHex(y.role),
      epoch: scalarHex(y.epoch),
      expiry: scalarHex(y.expiry),
    },
  };
}

/**
 * `I = G_V − (x0·G_x0 + x1·G_x1 + Σ y_i·G_yi)`, the paper's verification element (additive notation). Public;
 * leaks nothing under DDH.
 */
function verificationElement(p: Params, s: Pick<Secret, "x0" | "x1" | "y">): Point {
  return sum(
    gen(PGM_V2, p, GEN.V),
    mul(gen(PGM_V2, p, GEN.x0), -s.x0),
    mul(gen(PGM_V2, p, GEN.x1), -s.x1),
    mul(gen(PGM_V2, p, GEN.yh), -s.y.h),
    mul(gen(PGM_V2, p, GEN.ytag), -s.y.tag),
    mul(gen(PGM_V2, p, GEN.ygroup), -s.y.group),
    mul(gen(PGM_V2, p, GEN.yrole), -s.y.role),
    mul(gen(PGM_V2, p, GEN.yepoch), -s.y.epoch),
    mul(gen(PGM_V2, p, GEN.yexpiry), -s.y.expiry)
  );
}

export function issuerParams(key: IssuerSecret): IssuerParams {
  const s = secretOf(key);
  return {
    v: PGM_V2,
    kid: key.kid,
    groupId: s.params.groupId,
    seed: s.params.seed,
    W: pointHex(mulG(s.w)),
    I: pointHex(verificationElement(s.params, s)),
    vePublicKey: vePublicKeyOf(PGM_V2, s.params, s.ve),
  };
}

/* ------------------------------ issuance ------------------------------ */

function attributePoints(p: Params, h: bigint, a1: bigint, a: MembershipAttributes): Point[] {
  const s = gen(PGM_V2, p, GEN.attrS);
  return [
    mul(gen(PGM_V2, p, GEN.attrH), h),
    mul(gen(PGM_V2, p, GEN.attrTag), a1),
    mul(s, groupScalar(p.groupId)),
    mul(s, roleScalar(a.role)),
    mul(s, BigInt(a.groupEpoch)),
    mul(s, BigInt(a.expiryDay)),
  ];
}

/**
 * Issuer: MAC the attributes this server decided for an authenticated member, over the holder's two public
 * commitments. The returned credential carries no identifier, no holder secret and no tag key.
 */
export function issueMembership(params: {
  key: IssuerSecret;
  commitment: HolderCommitment;
  attributes: MembershipAttributes;
  random?: (n: number) => Uint8Array;
}): MembershipCredential {
  const s = secretOf(params.key);
  const p = s.params;
  const c = params.commitment;
  if (!c || typeof c !== "object" || (c.v !== undefined && c.v !== PGM_V2)) throw fail("holder_commit");
  if (c.groupId !== p.groupId || c.seed !== p.seed) throw fail("holder_commit", "This commitment is for another group.");
  const Mh = pointFromHex(c.holder);
  const Mtag = pointFromHex(c.tag);
  if (isZero(Mh) || isZero(Mtag)) throw fail("holder_commit");
  const a = checkAttributes(params.attributes);
  const rnd = params.random ?? randomBytes;
  const t = scalarOf(rnd(64));
  const U = ristretto255_hasher.hashToCurve(rnd(64));
  const sBase = gen(PGM_V2, p, GEN.attrS);
  const M = [Mh, Mtag, mul(sBase, groupScalar(p.groupId)), mul(sBase, roleScalar(a.role)), mul(sBase, BigInt(a.groupEpoch)), mul(sBase, BigInt(a.expiryDay))];
  const tag = sum(mul(U, s.x0 + s.x1 * t), ...M.map((m, i) => mul(m, s.y[ATTR[i]])));
  const V = mulG(s.w).add(tag);
  return { v: PGM_V2, kid: params.key.kid, groupId: p.groupId, seed: p.seed, attributes: a, t: scalarHex(t), U: pointHex(U), V: pointHex(V) };
}

/* ------------------------------ presentation ------------------------------ */

export type ProveCommitments = {
  Tz: string;
  Tw: string;
  Th: string;
  Tn: string;
  Tgroup: string;
  Trole: string;
  Tepoch: string;
  Texpiry: string;
};

export type Commitments = {
  W: string;
  h: string;
  tag: string;
  group: string;
  role: string;
  epoch: string;
  expiry: string;
  x0: string;
  x1: string;
  V: string;
};

/** Verifiable-encryption disclosure: the tag element, its revocation handle and the CDS proof, all under `e`. */
export type RevocationDisclosure = {
  A: string;
  E1: string;
  envelope: VeEnvelope;
  T: { tag: string; E1: string; c1: string; c2: string };
  s: { a: string; k: string };
};

export type MembershipPresentation = {
  v: typeof PGM_V2;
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
  proof: { T: ProveCommitments; s: { z: string; h: string } };
  revocation?: RevocationDisclosure;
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
  revocation: p.revocation ? { A: p.revocation.A, E1: p.revocation.E1, envelope: p.revocation.envelope, T: p.revocation.T } : null,
});

const challengeOf = (p: MembershipPresentation) =>
  ristretto255_hasher.hashToScalar(canonicalBytes({ kind: "presentation-v2", ...publicOf(p), T: p.proof.T }));

/**
 * Holder: an unlinkable presentation bound to exactly one request. With `revoke: true` it also carries the
 * verifiable-encryption disclosure that policy requires while a revocation registry is active for this
 * (audience, epoch). Private material stays in the isolated host.
 */
export function presentMembership(params: {
  credential: MembershipCredential;
  issuer: IssuerParams;
  material: HolderMaterial;
  binding: Binding;
  revoke?: boolean;
  at?: Date;
  random?: (n: number) => Uint8Array;
}): MembershipPresentation {
  const c = params.credential;
  if (!c || c.v !== PGM_V2) throw fail("credential");
  const ip = params.issuer;
  if (!ip || ip.v !== PGM_V2 || ip.kid !== c.kid || ip.groupId !== c.groupId || ip.seed !== c.seed) throw fail("issuer_params");
  const b = checkBinding(params.binding);
  const at = params.at ?? new Date();
  const a = checkAttributes(c.attributes);
  if (a.expiryDay < dayOf(at)) throw fail("expired");
  const p = groupParams({ groupId: c.groupId, seed: c.seed });
  const h = holderScalar(params.material.h);
  const a1 = tagScalar(params.material.a1);
  const t = scalarFromHex(c.t);
  const U = pointFromHex(c.U);
  const V = pointFromHex(c.V);
  const M = attributePoints(p, h, a1, a);
  const W = pointFromHex(ip.W);
  const I = pointFromHex(ip.I);
  const rnd = params.random ?? randomBytes;

  const z = randomScalar(rnd, true);
  const C: Commitments = {
    W: pointHex(sum(W, mul(gen(PGM_V2, p, GEN.W), z))),
    h: pointHex(sum(M[0], mul(gen(PGM_V2, p, GEN.yh), z))),
    tag: pointHex(sum(M[1], mul(gen(PGM_V2, p, GEN.ytag), z))),
    group: pointHex(sum(M[2], mul(gen(PGM_V2, p, GEN.ygroup), z))),
    role: pointHex(sum(M[3], mul(gen(PGM_V2, p, GEN.yrole), z))),
    epoch: pointHex(sum(M[4], mul(gen(PGM_V2, p, GEN.yepoch), z))),
    expiry: pointHex(sum(M[5], mul(gen(PGM_V2, p, GEN.yexpiry), z))),
    x0: pointHex(sum(U, mul(gen(PGM_V2, p, GEN.x0), z))),
    x1: pointHex(sum(mul(U, t), mul(gen(PGM_V2, p, GEN.x1), z))),
    V: pointHex(sum(V, mul(gen(PGM_V2, p, GEN.V), z))),
  };
  const Gn = bindingBase(PGM_V2, b);
  const base: MembershipPresentation = {
    v: PGM_V2,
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
    N: pointHex(mul(Gn, h)),
    proof: { T: { Tz: "", Tw: "", Th: "", Tn: "", Tgroup: "", Trole: "", Tepoch: "", Texpiry: "" }, s: { z: "", h: "" } },
  };

  const rz = randomScalar(rnd, true);
  const rh = randomScalar(rnd);
  base.proof.T = {
    Tz: pointHex(mul(I, rz)),
    Tw: pointHex(mul(gen(PGM_V2, p, GEN.W), rz)),
    Th: pointHex(sum(mul(gen(PGM_V2, p, GEN.yh), rz), mul(gen(PGM_V2, p, GEN.attrH), rh))),
    Tn: pointHex(mul(Gn, rh)),
    Tgroup: pointHex(mul(gen(PGM_V2, p, GEN.ygroup), rz)),
    Trole: pointHex(mul(gen(PGM_V2, p, GEN.yrole), rz)),
    Tepoch: pointHex(mul(gen(PGM_V2, p, GEN.yepoch), rz)),
    Texpiry: pointHex(mul(gen(PGM_V2, p, GEN.yexpiry), rz)),
  };

  let k = 0n;
  let ra = 0n;
  let rk = 0n;
  if (params.revoke) {
    const Q = pointFromHex(ip.vePublicKey);
    if (isZero(Q)) throw fail("ve_key");
    const Gtag = gen(PGM_V2, p, GEN.attrTag);
    const Eb = revocationBase(PGM_V2, p, b.aud, a.groupEpoch);
    const sealed = encryptElement({ element: pointHex(M[1]), publicKey: ip.vePublicKey, protocol: PGM_V2, group: p, random: rnd });
    k = sealed.k;
    ra = randomScalar(rnd, true);
    rk = randomScalar(rnd, true);
    base.revocation = {
      A: pointHex(M[1]),
      E1: pointHex(mul(Eb, a1)),
      envelope: sealed.envelope,
      T: {
        tag: pointHex(sum(mul(Gtag, ra), mul(gen(PGM_V2, p, GEN.ytag), rz))),
        E1: pointHex(mul(Eb, ra)),
        c1: pointHex(mul(veBase(PGM_V2, p), rk)),
        c2: pointHex(sum(mul(Gtag, ra), mul(Q, rk))),
      },
      s: { a: "", k: "" },
    };
  }

  const e = challengeOf(base);
  base.proof.s = { z: scalarHex(rz + e * z), h: scalarHex(rh + e * h) };
  if (base.revocation) base.revocation.s = veRespond({ ra, rk, a: a1, k, e });
  return base;
}

export type VerifiedMembership = {
  attributes: MembershipAttributes;
  pseudonym: string;
  spentId: string;
  kid: string;
  /** Present only when the presentation carried a revocation disclosure. */
  revocation?: { tagElement: string; handle: string };
};

/**
 * Verifier (group server, holds the issuer secret): recompute the keyed MAC relation on the commitments, check the
 * proof of knowledge, the revocation disclosure if policy requires it, and the caller's policy.
 */
export function verifyMembership(params: {
  presentation: MembershipPresentation;
  key: IssuerSecret;
  binding: Binding;
  roles: string[];
  currentEpoch: number;
  now?: Date;
  maxSkewSeconds?: number;
  requireRevocation?: boolean;
  revoked?: { tags?: string[]; handles?: string[] };
}): VerifiedMembership {
  const pr = params.presentation;
  const key = params.key;
  if (!pr || pr.v !== PGM_V2) throw fail("presentation");
  if (pr.kid !== key.kid || pr.groupId !== key.groupId || pr.seed !== key.seed) throw fail("issuer_params");
  const b = checkBinding(params.binding);
  if (pr.aud !== b.aud || pr.scope !== b.scope || pr.request !== b.request) throw fail("binding");
  if (typeof pr.nonce !== "string" || !/^[0-9a-f]{32}$/.test(pr.nonce)) throw fail("presentation");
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
  if (!C || typeof C !== "object") throw fail("presentation");
  const cW = pointFromHex(C.W);
  const ch = pointFromHex(C.h);
  const ct = pointFromHex(C.tag);
  const cg = pointFromHex(C.group);
  const cr = pointFromHex(C.role);
  const ce = pointFromHex(C.epoch);
  const cx = pointFromHex(C.expiry);
  const cx0 = pointFromHex(C.x0);
  const cx1 = pointFromHex(C.x1);
  const cV = pointFromHex(C.V);
  const ip = issuerParams(key);
  const W = pointFromHex(ip.W);
  const I = pointFromHex(ip.I);
  const Gn = bindingBase(PGM_V2, b);

  // (1) Keyed verification: Z = C_V − (W + x0·C_x0 + x1·C_x1 + Σ y_i·C_yi). Equals z·I only for a valid MAC.
  const Z = sum(
    cV,
    mul(W, -1n),
    mul(cx0, -sk.x0),
    mul(cx1, -sk.x1),
    mul(ch, -sk.y.h),
    mul(ct, -sk.y.tag),
    mul(cg, -sk.y.group),
    mul(cr, -sk.y.role),
    mul(ce, -sk.y.epoch),
    mul(cx, -sk.y.expiry)
  );

  // (2) Proof of knowledge of (z, h) plus one opening per disclosed attribute.
  const e = challengeOf(pr);
  const sz = scalarFromHex(s.z);
  const sh = scalarFromHex(s.h);
  if (sz === 0n || sh === 0n) throw fail("proof");
  const sBase = gen(PGM_V2, p, GEN.attrS);
  const Gtag = gen(PGM_V2, p, GEN.attrTag);
  const checks: [Point, Point][] = [
    [mul(I, sz), pointFromHex(T.Tz).add(mul(Z, e))],
    [mul(gen(PGM_V2, p, GEN.W), sz), pointFromHex(T.Tw).add(mul(cW.subtract(W), e))],
    [sum(mul(gen(PGM_V2, p, GEN.yh), sz), mul(gen(PGM_V2, p, GEN.attrH), sh)), pointFromHex(T.Th).add(mul(ch, e))],
    [mul(Gn, sh), pointFromHex(T.Tn).add(mul(pointFromHex(pr.N), e))],
    [mul(gen(PGM_V2, p, GEN.ygroup), sz), pointFromHex(T.Tgroup).add(mul(cg.subtract(mul(sBase, groupScalar(p.groupId))), e))],
    [mul(gen(PGM_V2, p, GEN.yrole), sz), pointFromHex(T.Trole).add(mul(cr.subtract(mul(sBase, roleScalar(a.role))), e))],
    [mul(gen(PGM_V2, p, GEN.yepoch), sz), pointFromHex(T.Tepoch).add(mul(ce.subtract(mul(sBase, BigInt(a.groupEpoch))), e))],
    [mul(gen(PGM_V2, p, GEN.yexpiry), sz), pointFromHex(T.Texpiry).add(mul(cx.subtract(mul(sBase, BigInt(a.expiryDay))), e))],
  ];
  for (const [left, right] of checks) if (!left.equals(right)) throw fail("proof");

  // (3) Revocation disclosure, when policy requires it.
  const rev = pr.revocation;
  if (params.requireRevocation && !rev) throw fail("revocation_required");
  let disclosure: { tagElement: string; handle: string } | undefined;
  if (rev) {
    if (!rev.envelope || typeof rev.envelope !== "object") throw fail("ve_ciphertext");
    if (!rev.T || typeof rev.T !== "object") throw fail("ve_proof");
    const A = pointFromHex(rev.A);
    const E1 = pointFromHex(rev.E1);
    if (isZero(A) || isZero(E1)) throw fail("revocation");
    const c1 = pointFromHex(rev.envelope.c1);
    const c2 = pointFromHex(rev.envelope.c2);
    if (isZero(c1)) throw fail("ve_ciphertext");
    const Q = pointFromHex(ip.vePublicKey);
    if (isZero(Q)) throw fail("ve_key");
    const Ebase = revocationBase(PGM_V2, p, b.aud, a.groupEpoch);
    const sa = scalarFromHex(rev.s?.a);
    const kk = scalarFromHex(rev.s?.k);
    if (sa === 0n || kk === 0n) throw fail("ve_proof");
    const Gve = veBase(PGM_V2, p);
    const revChecks: [Point, Point][] = [
      [sum(mul(Gtag, sa), mul(gen(PGM_V2, p, GEN.ytag), sz)), pointFromHex(rev.T.tag).add(mul(ct, e))],
      [mul(Ebase, sa), pointFromHex(rev.T.E1).add(mul(E1, e))],
      [mul(Gve, kk), pointFromHex(rev.T.c1).add(mul(c1, e))],
      [sum(mul(Gtag, sa), mul(Q, kk)), pointFromHex(rev.T.c2).add(mul(c2, e))],
    ];
    for (const [left, right] of revChecks) if (!left.equals(right)) throw fail("ve_proof");
    const aHex = rev.A.toLowerCase();
    const e1Hex = rev.E1.toLowerCase();
    if ((params.revoked?.tags ?? []).some((x) => String(x).toLowerCase() === aHex)) throw fail("revoked");
    if ((params.revoked?.handles ?? []).some((x) => String(x).toLowerCase() === e1Hex)) throw fail("revoked");
    // The ciphertext must decrypt to the element it claims to encrypt.
    const opened = decryptElement({ envelope: rev.envelope, secret: sk.ve, protocol: PGM_V2, group: p });
    if (opened.toLowerCase() !== aHex) throw fail("ve_ciphertext");
    disclosure = { tagElement: aHex, handle: e1Hex };
  }

  return {
    attributes: a,
    pseudonym: pr.N,
    spentId: bytesToHex(sha512(canonicalBytes({ v: PGM_V2, kind: "spent", nonce: pr.nonce, proof: pr.proof, revocation: pr.revocation ?? null }))),
    kid: key.kid,
    ...(disclosure ? { revocation: disclosure } : {}),
  };
}

/* ------------------------------ encrypted membership record ------------------------------ */

export const VE_RECORD = "sentient-pgm-ve-v1" as const;

/**
 * Standalone verifiable-encryption record: the holder proves to the issuer that a ciphertext encrypts its tag
 * element, bound to a context (audience, epoch, request). The record does NOT contain the element: the issuer passes
 * the element it already holds from the issuance request and the challenge binds it, so a stored record reveals
 * nothing about the member. This is the paper's encrypted membership record; decryption is the custodian path.
 */
export type TagRecord = {
  v: typeof VE_RECORD;
  kid: string;
  groupId: string;
  seed: string;
  aud: string;
  epoch: number;
  envelope: VeEnvelope;
  T: VeCommitments;
  s: { a: string; k: string };
};

const tagRecordChallenge = (r: TagRecord, element: string) =>
  ristretto255_hasher.hashToScalar(
    canonicalBytes({ kind: "ve-record", v: r.v, kid: r.kid, groupId: r.groupId, seed: r.seed, aud: r.aud, epoch: r.epoch, element, envelope: r.envelope, T: r.T })
  );

export function sealTagRecord(params: {
  material: HolderMaterial;
  params: Params;
  issuer: IssuerParams;
  aud: string;
  epoch: number;
  random?: (n: number) => Uint8Array;
}): TagRecord {
  const p = groupParams(params.params);
  if (typeof params.aud !== "string" || !TOKEN.test(params.aud)) throw fail("binding");
  if (!Number.isSafeInteger(params.epoch) || params.epoch < 0) throw fail("attributes");
  const a1 = tagScalar(params.material.a1);
  const Gtag = gen(PGM_V2, p, GEN.attrTag);
  const element = pointHex(mul(Gtag, a1));
  const rnd = params.random ?? randomBytes;
  const sealed = encryptElement({ element, publicKey: params.issuer.vePublicKey, protocol: PGM_V2, group: p, random: rnd });
  const ra = randomScalar(rnd, true);
  const rk = randomScalar(rnd, true);
  const record: TagRecord = {
    v: VE_RECORD,
    kid: params.issuer.kid,
    groupId: p.groupId,
    seed: p.seed,
    aud: params.aud,
    epoch: params.epoch,
    envelope: sealed.envelope,
    T: veCommit({ protocol: PGM_V2, group: p, tagBase: Gtag, publicKey: params.issuer.vePublicKey, envelope: sealed.envelope, ra, rk }),
    s: { a: "", k: "" },
  };
  record.s = veRespond({ ra, rk, a: a1, k: sealed.k, e: tagRecordChallenge(record, element) });
  return record;
}

export function verifyTagRecord(params: { record: TagRecord; params: Params; issuer: IssuerParams; element: string }): { tagElement: string } {
  const r = params.record;
  if (!r || r.v !== VE_RECORD) throw fail("ve_record");
  const p = groupParams(params.params);
  if (r.kid !== params.issuer.kid || r.groupId !== p.groupId || r.seed !== p.seed) throw fail("ve_record");
  const element = pointHex(pointFromHex(params.element));
  if (element !== String(params.element).toLowerCase()) throw fail("ve_record");
  veVerify({
    protocol: PGM_V2,
    group: p,
    tagBase: gen(PGM_V2, p, GEN.attrTag),
    publicKey: params.issuer.vePublicKey,
    element,
    envelope: r.envelope,
    T: r.T,
    s: r.s,
    e: tagRecordChallenge(r, element),
  });
  return { tagElement: element };
}

/** Custodian path: the tag element behind a disclosure or record (needs the VE secret). Never returns `a1`. */
export function openDisclosure(params: { disclosure: { envelope: VeEnvelope }; key: IssuerSecret }): string {
  const s = secretOf(params.key);
  return decryptElement({ envelope: params.disclosure.envelope, secret: s.ve, protocol: PGM_V2, group: s.params });
}

export const membershipDay = (at = new Date()) => dayOf(at);
