/*
 * Holder-bound anonymous credentials ("sentient-sac-v1"). Published as
 * @sentient012/security/session/anon-credential. Replaces the transferable VOPRF bearer tokens of
 * session/anon-token for every policy-bearing purpose (attachments, group admission, guardian sponsorship).
 *
 * CONSTRUCTION (no new primitive). BBS signatures over BLS12-381 (draft-irtf-cfrg-bbs-signatures-06,
 * ciphersuite BLS12-381-SHA-256) with Blind BBS issuance (draft-kalos-bbs-blind-signatures-03) and
 * per-verifier pseudonyms (draft-kalos-bbs-per-verifier-linkability-00), implementation
 * @digitalbazaar/bbs-signatures 3.1.0 (BSD-3-Clause), vendored unmodified in src/third_party.
 *
 *   ISSUANCE (authenticated). The holder commits to its HOLDER SECRET (prover_nym, a scalar kept in
 *   this-device-only secure storage) with a proof of knowledge. The issuer evaluates the policy for
 *   the authenticated account and signs, in the clear, the attributes IT determined: purpose, policy
 *   class, context and expiry. The only hidden value is the holder secret. A client therefore cannot
 *   obtain a credential for attributes the issuer did not check (the VOPRF design signed an arbitrary
 *   blinded input next to an overt subject: subject substitution). signer_nym_entropy is derived by
 *   the issuer per (account, purpose, key epoch), so nym_secret = prover_nym + entropy is stable for
 *   one holder of one account and unknown to the issuer.
 *   PRESENTATION (unlinkable). A zero-knowledge proof of a valid signature that discloses the four
 *   attributes, proves knowledge of nym_secret and outputs pseudonym = H(context_id)^nym_secret for a
 *   verifier-chosen scope. The presentation header binds the exact request (audience, request digest,
 *   nonce, time), so a captured presentation authorizes nothing else and is spent once.
 *
 * PROPERTIES (threat model in THREAT_MODEL.md, "Anonymous credentials").
 *   - No substitution: attributes are issuer-chosen and signed; changing any fails verification.
 *   - Holder binding: presenting requires the holder secret. Copying the stored credential (file,
 *     backup, another app) without the secret yields nothing. The secret never leaves the device.
 *   - Unlinkability: presentations are unlinkable to issuance and to each other across scopes.
 *     Within ONE scope (e.g. one purpose on one day, or one group) presentations by one holder share
 *     a pseudonym; that is what makes per-holder quotas and one-member-per-holder rules enforceable.
 *   - Expiry and revocation: credentials carry an expiry day (short-lived) and an issuer key epoch;
 *     policy is re-evaluated at every issuance, so a policy change takes effect at the next expiry.
 *   NOT provided (stated exactly): an eligible holder who deliberately runs presentations for someone
 *   else (an actively cooperating device, or one that hands over its holder secret) can pass its
 *   authorization on; quotas per pseudonym and per-account issuance limits bound the scale of this.
 *   A compromised endpoint is out of scope. Not post-quantum: a quantum adversary can forge (BLS12-381);
 *   unlinkability of past presentations is statistical (does not rely on hardness). IP and timing are
 *   out of scope.
 */
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes, concatBytes } from "@noble/hashes/utils.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { canonicalBytes } from "../encoding/index.js";
// Vendored @digitalbazaar/bbs-signatures 3.1.0 (plain JavaScript).
import * as SuitesJs from "../third_party/bbs-signatures/bbs/ciphersuites.js";
import * as KeysJs from "../third_party/bbs-signatures/bbs/keypair.js";
import * as NymJs from "../third_party/bbs-signatures/bbs/pseudonym/interface.js";

// The vendored files are plain JavaScript; their inferred parameter types are not meaningful.
const { getCiphersuite } = SuitesJs as any;
const { KeyGen, SkToPk } = KeysJs as any;
const Nym = NymJs as any;

export const SAC_PROTOCOL = "sentient-sac-v1" as const;
const CS = getCiphersuite("BLS12-381-SHA-256") as { Fr: { create(x: bigint): bigint; ORDER: bigint }; octet_scalar_length: number };
const enc = (s: string) => utf8ToBytes(s);

export class AnonCredentialError extends Error {
  code: string;
  constructor(code: string) {
    super(code);
    this.name = "AnonCredentialError";
    this.code = code;
  }
}
const fail = (code: string) => new AnonCredentialError(code);

/** Attribute order inside the signature (all disclosed at presentation). */
export type Attributes = { purpose: string; policyClass: string; context: string; expiryDay: number };
export type IssuerKeyPair = { kid: string; secretKey: string; publicKey: string };
export type IssuerPublicKey = { kid: string; publicKey: string };
/** What the holder keeps (secure storage). Useless without the holder secret. */
export type Credential = { v: typeof SAC_PROTOCOL; kid: string; publicKey: string; attributes: Attributes; signature: string; signerNymEntropy: string; secretProverBlind: string };
export type PendingRequest = { commitment: string; secretProverBlind: string };
export type IssuanceResponse = { kid: string; attributes: Attributes; signature: string; signerNymEntropy: string };
/** What the request binds. `request` is the verifier-defined digest of the exact operation. */
export type Binding = { aud: string; scope: string; request: string };
export type Presentation = { v: typeof SAC_PROTOCOL; kid: string; attributes: Attributes; scope: string; nonce: string; ts: number; proof: string; pseudonym: string };

const TOKEN = /^[a-z0-9*][a-z0-9:._|*/-]{0,159}$/;
function checkAttributes(a: Attributes): Attributes {
  if (!a || typeof a !== "object") throw fail("attributes");
  const { purpose, policyClass, context, expiryDay } = a;
  if (!TOKEN.test(String(purpose)) || !TOKEN.test(String(policyClass)) || !TOKEN.test(String(context))) throw fail("attributes");
  if (!Number.isSafeInteger(expiryDay) || expiryDay < 0 || expiryDay > 1_000_000) throw fail("attributes");
  return { purpose, policyClass, context, expiryDay };
}
const messagesOf = (a: Attributes) => [enc(SAC_PROTOCOL), enc(a.purpose), enc(a.policyClass), enc(a.context), enc(String(a.expiryDay))];
const DISCLOSED = [0, 1, 2, 3, 4];
const headerOf = (kid: string) => enc(`${SAC_PROTOCOL}/${kid}`);
const contextIdOf = (purpose: string, scope: string) => enc(`${SAC_PROTOCOL}/nym/${purpose}/${scope}`);
const scalarOf = (bytes: Uint8Array) => CS.Fr.create(BigInt("0x" + bytesToHex(bytes)) % CS.Fr.ORDER);
const scalarHex = (x: bigint) => x.toString(16).padStart(64, "0");
const scalarFromHex = (h: string) => {
  if (typeof h !== "string" || !/^[0-9a-f]{64}$/.test(h)) throw fail("encoding");
  return CS.Fr.create(BigInt("0x" + h));
};
const dayOf = (at: Date) => Math.floor(at.getTime() / 86_400_000);

// ---------------------------------------------------------------------------------------------
// Keys

/** Issuer key for `kid` (e.g. "att-upload:2026q4"), derived from a server master secret (>= 32 bytes). */
export function issuerKeyPair(master: Uint8Array, kid: string): IssuerKeyPair {
  if (!(master instanceof Uint8Array) || master.length < 32 || !TOKEN.test(kid)) throw fail("issuer_key");
  const material = hmac(sha256, master, enc(`${SAC_PROTOCOL}/issuer/${kid}`));
  const sk = KeyGen({ key_material: material, key_info: enc(kid), ciphersuite: CS }) as bigint;
  const pk = SkToPk({ SK: sk, ciphersuite: CS }) as Uint8Array;
  return { kid, secretKey: scalarHex(sk), publicKey: bytesToHex(pk) };
}
export const publicOf = (k: IssuerKeyPair): IssuerPublicKey => ({ kid: k.kid, publicKey: k.publicKey });

/** A fresh holder secret (48 random bytes, reduced to a scalar when used). Keep it in this-device-only storage. */
export function generateHolderSecret(): Uint8Array {
  return randomBytes(48);
}
function holderScalar(secret: Uint8Array): bigint {
  if (!(secret instanceof Uint8Array) || secret.length !== 48) throw fail("holder_secret");
  const x = scalarOf(secret);
  if (x === 0n) throw fail("holder_secret");
  return x;
}

// ---------------------------------------------------------------------------------------------
// Issuance

/** Holder: commitment to the holder secret, with a proof of knowledge. Keep `secretProverBlind` until finalize. */
export async function requestCredential(holderSecret: Uint8Array): Promise<PendingRequest> {
  const { commitment_with_proof, secret_prover_blind } = (await Nym.NymCommit({ prover_nym: holderScalar(holderSecret), committed_messages: [], ciphersuite: CS })) as { commitment_with_proof: Uint8Array; secret_prover_blind: bigint };
  return { commitment: bytesToHex(commitment_with_proof), secretProverBlind: scalarHex(secret_prover_blind) };
}

/**
 * Issuer: entropy for (account, purpose, key epoch). Stable, so the pseudonym of one holder in one scope is
 * stable; derived from a separate master so it reveals nothing about the signing key.
 */
export function signerNymEntropy(entropyMaster: Uint8Array, accountId: string, kid: string): bigint {
  if (!(entropyMaster instanceof Uint8Array) || entropyMaster.length < 32 || typeof accountId !== "string" || !accountId) throw fail("entropy");
  const wide = concatBytes(hmac(sha256, entropyMaster, enc(`${SAC_PROTOCOL}/entropy/1/${kid}/${accountId}`)), hmac(sha256, entropyMaster, enc(`${SAC_PROTOCOL}/entropy/2/${kid}/${accountId}`)));
  return scalarOf(wide.subarray(0, 48));
}

/**
 * Issuer: sign the attributes the ISSUER determined (after evaluating policy for the authenticated account)
 * together with the holder's committed secret. Throws on a malformed commitment or a failed proof of knowledge.
 */
export async function issueCredential(params: { key: IssuerKeyPair; commitment: string; attributes: Attributes; entropy: bigint }): Promise<IssuanceResponse> {
  const attributes = checkAttributes(params.attributes);
  if (typeof params.commitment !== "string" || !/^[0-9a-f]{288}$/.test(params.commitment)) throw fail("commitment");
  let signature: Uint8Array;
  try {
    signature = (await Nym.BlindSignWithNym({ SK: scalarFromHex(params.key.secretKey), PK: hexToBytes(params.key.publicKey), commitment_with_proof: hexToBytes(params.commitment), header: headerOf(params.key.kid), messages: messagesOf(attributes), signer_nym_entropy: params.entropy, ciphersuite: CS })) as Uint8Array;
  } catch {
    throw fail("commitment");
  }
  return { kid: params.key.kid, attributes, signature: bytesToHex(signature), signerNymEntropy: scalarHex(params.entropy) };
}

/**
 * Holder: verify the issued signature against the PINNED issuer key and keep the credential. Refuses
 * attributes other than those requested (an issuer cannot silently downgrade or tag a credential).
 */
export async function finalizeCredential(params: { holderSecret: Uint8Array; pending: PendingRequest; response: IssuanceResponse; issuer: IssuerPublicKey; expect: Partial<Attributes> }): Promise<Credential> {
  const r = params.response;
  if (!r || r.kid !== params.issuer.kid) throw fail("issuer_key");
  const attributes = checkAttributes(r.attributes);
  for (const [k, v] of Object.entries(params.expect || {})) if ((attributes as Record<string, unknown>)[k] !== v) throw fail("attributes");
  const { verified } = (await Nym.BlindVerifyWithNym({ PK: hexToBytes(params.issuer.publicKey), signature: hexToBytes(r.signature), header: headerOf(r.kid), messages: messagesOf(attributes), committed_messages: [], prover_nym: holderScalar(params.holderSecret), signer_nym_entropy: scalarFromHex(r.signerNymEntropy), secret_prover_blind: scalarFromHex(params.pending.secretProverBlind), ciphersuite: CS })) as { verified: boolean };
  if (!verified) throw fail("signature");
  return { v: SAC_PROTOCOL, kid: r.kid, publicKey: params.issuer.publicKey, attributes, signature: r.signature, signerNymEntropy: r.signerNymEntropy, secretProverBlind: params.pending.secretProverBlind };
}

// ---------------------------------------------------------------------------------------------
// Presentation

const presentationHeader = (p: { kid: string; attributes: Attributes; scope: string; nonce: string; ts: number }, b: Binding) =>
  canonicalBytes({ v: SAC_PROTOCOL, kid: p.kid, aud: b.aud, scope: b.scope, request: b.request, nonce: p.nonce, ts: p.ts, attributes: p.attributes });

/** The verifier-defined request digest: SHA-256 over the canonical encoding of the operation's fields. */
export const requestDigest = (fields: Record<string, unknown>) => bytesToHex(sha256(canonicalBytes(fields)));

/** Holder: an unlinkable presentation bound to exactly one request. */
export async function present(params: { credential: Credential; holderSecret: Uint8Array; binding: Binding; at?: Date }): Promise<Presentation> {
  const c = params.credential;
  const b = params.binding;
  if (!c || c.v !== SAC_PROTOCOL) throw fail("credential");
  if (!TOKEN.test(b.aud) || !TOKEN.test(b.scope) || !/^[0-9a-f]{64}$/.test(b.request)) throw fail("binding");
  const at = params.at ?? new Date();
  if (c.attributes.expiryDay < dayOf(at)) throw fail("expired");
  const nymSecret = CS.Fr.create(holderScalar(params.holderSecret) + scalarFromHex(c.signerNymEntropy));
  const base = { kid: c.kid, attributes: c.attributes, scope: b.scope, nonce: bytesToHex(randomBytes(16)), ts: Math.floor(at.getTime() / 1000) };
  const { proof, pseudonym } = (await Nym.ProofGenWithPseudonym({ PK: hexToBytes(c.publicKey), signature: hexToBytes(c.signature), header: headerOf(c.kid), ph: presentationHeader(base, b), nym_secret: nymSecret, context_id: contextIdOf(c.attributes.purpose, b.scope), messages: messagesOf(c.attributes), disclosed_indexes: DISCLOSED, committed_messages: [], disclosed_committed_indexes: [], secret_prover_blind: scalarFromHex(c.secretProverBlind), ciphersuite: CS })) as { proof: Uint8Array; pseudonym: Uint8Array };
  return { v: SAC_PROTOCOL, ...base, proof: bytesToHex(proof), pseudonym: bytesToHex(pseudonym) };
}

export type Verified = { attributes: Attributes; pseudonym: string; spentId: string };

/**
 * Verifier: checks the proof under the issuer key named by `kid` (from `keys`, never from the request),
 * the binding, freshness (|now - ts| <= maxSkewSeconds), expiry, purpose and allowed classes. Returns the
 * pseudonym (stable per holder within `binding.scope`) and a spent id (record it: a presentation works once).
 */
export async function verifyPresentation(params: { presentation: Presentation; keys: IssuerPublicKey[]; binding: Binding; purpose: string; classes: string[]; now?: Date; maxSkewSeconds?: number }): Promise<Verified> {
  const p = params.presentation;
  if (!p || typeof p !== "object" || p.v !== SAC_PROTOCOL || typeof p.kid !== "string") throw fail("presentation");
  const key = params.keys.find((k) => k.kid === p.kid);
  if (!key) throw fail("issuer_key");
  const attributes = checkAttributes(p.attributes);
  if (attributes.purpose !== params.purpose) throw fail("purpose");
  if (!params.classes.includes(attributes.policyClass)) throw fail("not_eligible");
  if (p.scope !== params.binding.scope) throw fail("binding");
  const now = params.now ?? new Date();
  if (attributes.expiryDay < dayOf(now)) throw fail("expired");
  if (!Number.isSafeInteger(p.ts) || Math.abs(now.getTime() / 1000 - p.ts) > (params.maxSkewSeconds ?? 300)) throw fail("stale");
  if (typeof p.nonce !== "string" || !/^[0-9a-f]{32}$/.test(p.nonce) || typeof p.proof !== "string" || !/^[0-9a-f]+$/.test(p.proof) || p.proof.length > 4096 || typeof p.pseudonym !== "string" || !/^[0-9a-f]{96}$/.test(p.pseudonym)) throw fail("presentation");
  let ok = false;
  try {
    ok = (await Nym.ProofVerifyWithPseudonym({ PK: hexToBytes(key.publicKey), proof: hexToBytes(p.proof), header: headerOf(p.kid), ph: presentationHeader({ kid: p.kid, attributes, scope: p.scope, nonce: p.nonce, ts: p.ts }, params.binding), pseudonym: hexToBytes(p.pseudonym), context_id: contextIdOf(attributes.purpose, p.scope), L: 5, disclosed_messages: messagesOf(attributes), disclosed_committed_messages: [], disclosed_indexes: DISCLOSED, disclosed_committed_indexes: [], ciphersuite: CS })) as boolean;
  } catch {
    ok = false;
  }
  if (!ok) throw fail("proof");
  return { attributes, pseudonym: p.pseudonym, spentId: bytesToHex(sha256(concatBytes(enc(`${SAC_PROTOCOL}/spent/`), hexToBytes(p.proof)))) };
}

/** Day number (UTC) used for expiry and for day scopes. */
export const sacDay = (at = new Date()) => dayOf(at);

// --- Authenticated issuer keys (0.9.0, F-17) ---------------------------------------------------------------
// 0.8.0 clients pinned each issuer key on FIRST USE (TOFU). From 0.9.0 the issuer public keys are published in an
// ISSUER KEY SET signed OFFLINE by pinned SAC root keys (hybrid Ed25519 + ML-DSA-65; tools/sac-keyset.mjs):
//   KeySet = { v: "sentient-sac-keyset-v1", version, validFrom, validUntil, keys: [{ purpose, kid, publicKey }],
//              revokedKids: [] } + signatures [{ rootId, signature }] (>= threshold distinct pinned roots).
// A client accepts an issuer key only if (kid, publicKey) is in a valid, unexpired set and the kid is not revoked;
// a newer version supersedes older ones (stored; never rolled back). Rotation = a new set with the next quarters'
// keys, signed before the old set expires; compromise = a set revoking the kid.
// Note: BBS over BLS12-381 is a CLASSICAL construction (not post-quantum); only the key-set signatures are hybrid.
import { signHybrid, verifyHybrid } from "../business/core.js";
export const SAC_KEYSET_PROTOCOL = "sentient-sac-keyset-v1" as const;
const KEYSET_CONTEXT = `${SAC_KEYSET_PROTOCOL}/keyset`;
export type SacRoot = { rootId: string; ed25519_public_key: string; ml_dsa_public_key: string };
export type IssuerKeySetBody = { v: typeof SAC_KEYSET_PROTOCOL; version: number; validFrom: string; validUntil: string; keys: { purpose: string; kid: string; publicKey: string }[]; revokedKids: string[] };
export type IssuerKeySet = IssuerKeySetBody & { signatures: { rootId: string; signature: { ed25519: string; mlDsa: string } }[] };
type RootSigningKeys = { ed25519PrivateKey: Uint8Array; ed25519PublicKey: Uint8Array; mlDsaSecretKey: Uint8Array; mlDsaPublicKey: Uint8Array };
const keysetBody = (s: IssuerKeySetBody): IssuerKeySetBody => ({ v: s.v, version: s.version, validFrom: s.validFrom, validUntil: s.validUntil, keys: s.keys.map((k) => ({ purpose: k.purpose, kid: k.kid, publicKey: k.publicKey })), revokedKids: [...(s.revokedKids || [])] });

export function signIssuerKeySet(body: IssuerKeySetBody, signers: { rootId: string; keys: RootSigningKeys }[]): IssuerKeySet {
  if (body.v !== SAC_KEYSET_PROTOCOL || !Number.isSafeInteger(body.version) || body.version < 1 || !(Date.parse(body.validUntil) > Date.parse(body.validFrom))) throw new Error("sac_keyset_shape");
  const fields = keysetBody(body);
  return { ...fields, signatures: signers.map((s) => ({ rootId: s.rootId, signature: signHybrid(KEYSET_CONTEXT, fields, s.keys) })) };
}

/** Verifies a key set against pinned roots; `minVersion`: the newest version this client already accepted. */
export function verifyIssuerKeySet(set: unknown, roots: { keys: SacRoot[]; threshold: number }, opts: { now?: Date; minVersion?: number } = {}): { ok: true; set: IssuerKeySet } | { ok: false; reason: string } {
  const s = set as IssuerKeySet;
  const now = (opts.now ?? new Date()).getTime();
  if (!s || s.v !== SAC_KEYSET_PROTOCOL || !Number.isSafeInteger(s.version) || !Array.isArray(s.keys) || !Array.isArray(s.signatures)) return { ok: false, reason: "shape" };
  if ((opts.minVersion ?? 0) > s.version) return { ok: false, reason: "rollback" };
  if (!(Date.parse(s.validFrom) <= now && now < Date.parse(s.validUntil))) return { ok: false, reason: "validity" };
  const fields = keysetBody(s);
  const good = new Set<string>();
  for (const sig of s.signatures) {
    const r = roots.keys.find((k) => k.rootId === sig?.rootId);
    if (r && !good.has(r.rootId) && verifyHybrid(KEYSET_CONTEXT, fields, sig.signature, r).both) good.add(r.rootId);
  }
  if (good.size < Math.max(1, roots.threshold)) return { ok: false, reason: "signatures" };
  return { ok: true, set: s };
}

/** The authenticated public key of `kid` for `purpose`, or null (unknown, mismatching or revoked). */
export function issuerKeyFromSet(set: IssuerKeySet, purpose: string, kid: string, publicKey: string): string | null {
  if (set.revokedKids.includes(kid)) return null;
  const k = set.keys.find((x) => x.kid === kid && x.purpose === purpose);
  return k && k.publicKey === publicKey ? k.publicKey : null;
}

/* ------------------------------ presentation and issuance enforcement (B2 / SMAX-004, 0.13.0) --- */
//
// `verifyPresentation` proves a credential is authentic, unexpired and bound to exactly one request.
// It deliberately does not decide what happens NEXT, and a verifier that only calls it accepts the
// same presentation twice and an unlimited number per holder. This gate is that decision, and it is
// written so the permissive answer cannot be reached by accident:
//
//   * REPLAY. A presentation's `spentId` is accepted once. It is kept for at least `REPLAY_WINDOW_MS`
//     (one hour by default, never shorter than the freshness skew `verifyPresentation` allows),
//     because dropping a spent id while the presentation is still fresh re-opens replay. Only after
//     that window can the entry age out, and by then the presentation is stale anyway.
//   * MISUSE. At most `maxPerPseudonym` presentations per pseudonym inside `quotaWindowMs`, so one
//     holder of one credential in one scope cannot spend it an unbounded number of times.
//   * ISSUANCE. At most `maxIssuancesPerAccount` issuances per (account, issuer key) inside the same
//     window, so a stolen endpoint cannot mint an unbounded series of credentials.
//   * REVOCATION. A revoked issuer key `kid` is refused for BOTH presentation and issuance, and the
//     revocation is permanent. Rotation therefore needs a NEW kid: a removed holder's old credential
//     cannot be re-presented under a key the issuer retired, and a removed account cannot be re-issued
//     under the same kid. This is the local enforcement of the removed-member floor; the server-side
//     transaction remains authoritative for issuance.
//   * CAPACITY. Memory is bounded, and the bound is a REFUSAL: evicting a live spent id would turn it
//     back into a replayable presentation, so the gate refuses new presentations instead.
//
// NOT provided, stated exactly: it cannot stop an eligible holder that runs a presentation for someone
// else (the gate has no identity to check), it does not make presentations linkable (a pseudonym is
// still scope-scoped), and it does not replace the server-side refusal of issuance to a removed
// member. It enforces single use and the issuance and revocation floor locally.

export const REPLAY_WINDOW_MS = 60 * 60 * 1000;
export const GATE_QUOTA_WINDOW_MS = 24 * 60 * 60 * 1000;
/** The default freshness skew `verifyPresentation` accepts, in seconds. */
export const PRESENTATION_MAX_SKEW_SECONDS = 300;

export type SpendRefusal = "presentation" | "replay" | "pseudonym_quota" | "issuer_key_revoked" | "capacity";
export type SpendOutcome = { ok: true; pseudonym: string; remaining: number } | { ok: false; reason: SpendRefusal };
export type IssuanceRefusal = "account" | "issuer_key_revoked" | "issuance_rate" | "capacity";
export type IssuanceOutcome = { ok: true; remaining: number } | { ok: false; reason: IssuanceRefusal };

export type CredentialGate = {
  spend(verified: Pick<Verified, "pseudonym" | "spentId">, issuerKeyId: string, at?: Date): SpendOutcome;
  authorizeIssuance(accountId: string, issuerKeyId: string, at?: Date): IssuanceOutcome;
  revokeIssuerKey(issuerKeyId: string): void;
  isIssuerKeyRevoked(issuerKeyId: string): boolean;
  prune(at?: Date): void;
  snapshot(): { spent: number; pseudonyms: number; issuanceBuckets: number; revokedKeys: number; accepted: number; refused: number };
};

/**
 * Create the enforcement gate. Every window is injected so a test (and an operator) can pin the exact
 * behaviour; the defaults are the published ones, not hidden state.
 */
export function createCredentialGate(options: { maxPerPseudonym?: number; maxIssuancesPerAccount?: number; quotaWindowMs?: number; replayWindowMs?: number; maxEntries?: number } = {}): CredentialGate {
  const maxPerPseudonym = Math.max(options.maxPerPseudonym ?? 8, 1);
  const maxIssuances = Math.max(options.maxIssuancesPerAccount ?? 4, 1);
  const quotaWindowMs = Math.max(options.quotaWindowMs ?? GATE_QUOTA_WINDOW_MS, 1);
  // The replay window can be raised, never lowered below the freshness skew: a shorter window would
  // accept a replay of a presentation that verifyPresentation still considers fresh.
  const replayWindowMs = Math.max(options.replayWindowMs ?? REPLAY_WINDOW_MS, (PRESENTATION_MAX_SKEW_SECONDS + 60) * 1000);
  const maxEntries = Math.max(options.maxEntries ?? 100_000, 1);
  const spent = new Map<string, number>();
  const pseudonymUse = new Map<string, number[]>();
  const issuance = new Map<string, number[]>();
  const revoked = new Set<string>();
  const counters = { accepted: 0, refused: 0 };
  const hexOf = (value: unknown, chars: number) => typeof value === "string" && new RegExp(`^[0-9a-f]{${chars}}$`).test(value);

  function prune(t: number): void {
    for (const [id, when] of spent) if (t - when > replayWindowMs) spent.delete(id);
    for (const [key, times] of pseudonymUse) {
      const live = times.filter((when) => when > t - quotaWindowMs);
      if (live.length) pseudonymUse.set(key, live);
      else pseudonymUse.delete(key);
    }
    for (const [key, times] of issuance) {
      const live = times.filter((when) => when > t - quotaWindowMs);
      if (live.length) issuance.set(key, live);
      else issuance.delete(key);
    }
  }

  function spend(verified: Pick<Verified, "pseudonym" | "spentId">, issuerKeyId: string, at: Date = new Date()): SpendOutcome {
    const reject = (reason: SpendRefusal): SpendOutcome => {
      counters.refused += 1;
      return { ok: false, reason };
    };
    const t = at.getTime();
    const result = verified as { pseudonym?: unknown; spentId?: unknown } | null | undefined;
    const pseudonym = result?.pseudonym;
    const spentId = result?.spentId;
    // A malformed verification result is not evidence of a valid presentation.
    if (!hexOf(pseudonym, 96) || !hexOf(spentId, 64) || typeof issuerKeyId !== "string" || !issuerKeyId) return reject("presentation");
    if (revoked.has(issuerKeyId)) return reject("issuer_key_revoked");
    prune(t);
    const id = spentId as string;
    const scope = pseudonym as string;
    if (spent.has(id)) return reject("replay");
    const uses = pseudonymUse.get(scope) ?? [];
    if (uses.length >= maxPerPseudonym) return reject("pseudonym_quota");
    if (spent.size >= maxEntries || pseudonymUse.size >= maxEntries) return reject("capacity");
    spent.set(id, t);
    uses.push(t);
    pseudonymUse.set(scope, uses);
    counters.accepted += 1;
    return { ok: true, pseudonym: scope, remaining: Math.max(0, maxPerPseudonym - uses.length) };
  }

  function authorizeIssuance(accountId: string, issuerKeyId: string, at: Date = new Date()): IssuanceOutcome {
    const reject = (reason: IssuanceRefusal): IssuanceOutcome => {
      counters.refused += 1;
      return { ok: false, reason };
    };
    if (typeof accountId !== "string" || !accountId || accountId.length > 256) return reject("account");
    if (typeof issuerKeyId !== "string" || !issuerKeyId) return reject("issuer_key_revoked");
    const t = at.getTime();
    if (revoked.has(issuerKeyId)) return reject("issuer_key_revoked");
    prune(t);
    const key = `${issuerKeyId}|${accountId}`;
    const times = issuance.get(key) ?? [];
    if (times.length >= maxIssuances) return reject("issuance_rate");
    if (issuance.size >= maxEntries) return reject("capacity");
    times.push(t);
    issuance.set(key, times);
    counters.accepted += 1;
    return { ok: true, remaining: Math.max(0, maxIssuances - times.length) };
  }

  function revokeIssuerKey(issuerKeyId: string): void {
    if (typeof issuerKeyId !== "string" || !issuerKeyId) throw fail("issuer_key");
    revoked.add(issuerKeyId);
  }

  return {
    spend,
    authorizeIssuance,
    revokeIssuerKey,
    isIssuerKeyRevoked: (issuerKeyId: string) => revoked.has(issuerKeyId),
    prune: (at: Date = new Date()) => prune(at.getTime()),
    snapshot: () => ({
      spent: spent.size, pseudonyms: pseudonymUse.size, issuanceBuckets: issuance.size,
      revokedKeys: revoked.size, accepted: counters.accepted, refused: counters.refused,
    }),
  };
}
