/*
 * Deniable message franking for sealed-sender messages ("sentient-franking-v2").
 * Published as @sentient012/security/session/franking.
 *
 * Construction: Hecate-style asymmetric message franking (R. Issa, N. Alhaddad, M. Varia,
 * "Hecate: Abuse Reporting in Secure Messengers with Sealed Sender", USENIX Security 2022),
 * combined with the committing franking tag of Facebook Messenger (Grubbs, Lu, Ristenpart,
 * CRYPTO 2017) and a server delivery stamp. Building blocks are standard: HMAC-SHA-256,
 * XChaCha20-Poly1305, hybrid Ed25519 + ML-DSA-65 signatures. No new primitive.
 *
 *   TOKEN ISSUANCE (authenticated, ahead of time, unrelated to any message). A sender device draws
 *   an EPHEMERAL hybrid signing key pair and asks the moderator (the Sentient server) for a token
 *   on its public half. The moderator returns
 *       token = { epk, x = AEAD_kid(sender user || device || issuedAt ; aad = epk), issuedAt, expiresAt,
 *                 sigma = HybridSign_mod(epk, x, issuedAt, expiresAt) }.
 *   x names the holder, but only the moderator can open it (kid is a server-only key).
 *
 *   SENDING. Per message a fresh franking key fk, the commitment
 *       c = HMAC-SHA-256(fk, canonical(v, sender, sender device, recipient, thread, message id, body, sentAt))
 *   and an ephemeral signature  s = HybridSign_esk(v, c, H(token)). fk, token and s travel INSIDE the
 *   end-to-end encrypted content; only c is given to the delivery server (beside the sealed envelope),
 *   which stamps  HMAC(serverKey, c || recipient || time)  without learning the sender.
 *
 *   RECEIVING. The recipient checks that c opens to the decrypted fields under fk, that sigma verifies
 *   under the PINNED moderator key, the token was valid at sentAt, and s verifies under epk.
 *
 *   REPORTING. The recipient discloses the fields, fk, c, token, s and the stamp. The moderator checks
 *   its stamp (exactly this commitment was delivered to this recipient), re-derives c, verifies sigma
 *   and s, opens x and requires it to name the sender stated in the fields. Unreported messages stay
 *   sealed.
 *
 * PROPERTIES (stated exactly):
 *   - Accountability: a recipient cannot fabricate or alter a reportable message attributed to another
 *     account (it would need that account's ephemeral secret key, or the moderator's keys).
 *   - Report binding: replay to another recipient, or substitution of fields, fails the stamp or the
 *     commitment; a report naming the wrong sender fails the opening of x.
 *   - Deniability towards third parties: the sender's long-term identity key never signs message
 *     content (sealed-sender and ratchet authentication are MAC/DH-based). What a recipient can show
 *     anyone else is a moderator-signed token whose holder is encrypted to the moderator, plus a
 *     signature by a key that appears nowhere else: it proves "some Sentient account holding a token
 *     wrote this", not WHICH account. Version 1 of this module signed with the sender device's
 *     identity key and was NOT deniable; it is removed.
 *   - NOT deniable towards the moderator, nor towards anyone the moderator helps: by design a reported
 *     message is attributable by Sentient's moderation. Messages a sender wrote without a token (none:
 *     the server refuses unfranked sealed messages) are not reportable.
 *   - Forwarding: a sender who hands its ephemeral secret to someone else lets that party write messages
 *     reported as the sender's (as in Hecate). Tokens expire (default 48 h) to bound this.
 */
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { bytesToHex, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { canonicalBytes, canonicalize, fromB64, toB64, utf8Decode } from "../encoding/index.js";
import { hybridSigningInput } from "../business/core.js";
import { pqProvider } from "./crypto-provider.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { hybridSeal, hybridOpen, type SealedBox } from "../kem/index.js";

export const FRANKING_PROTOCOL = "sentient-franking-v2" as const;
const TOKEN_CONTEXT = `${FRANKING_PROTOCOL}/token`;
const MESSAGE_CONTEXT = `${FRANKING_PROTOCOL}/message`;
/** Default token lifetime; senders rotate tokens daily. */
export const FRANKING_TOKEN_TTL_MS = 48 * 60 * 60 * 1000;
/** Clock tolerance when checking a message's sentAt against its token's validity. */
export const FRANKING_CLOCK_GRACE_MS = 10 * 60 * 1000;

export type FrankedFields = {
  senderUserId: string;
  senderDeviceId: string;
  recipientUserId: string;
  threadId: string;
  messageId: string;
  body: string;
  sentAt: string;
};
export type HybridSig = { ed25519: string; mlDsa: string };
export type HybridPublic = { ed25519: string; mlDsa: string };
export type FrankingToken = { v: typeof FRANKING_PROTOCOL; epk: HybridPublic; x: string; issuedAt: string; expiresAt: string; sigma: HybridSig };
/** The sender's ephemeral secret for one token (32-byte seeds). Never leaves the device. */
export type FrankingEphemeral = { ed25519Seed: string; mlDsaSeed: string; publicKey: HybridPublic };
/** What travels inside the encrypted content (and is disclosed in a report). */
export type Franking = { v: typeof FRANKING_PROTOCOL; fk: string; commitment: string; token: FrankingToken; signature: HybridSig };
/** Moderator (server) secrets: hybrid signing seeds and the token-identity AEAD key. */
export type ModeratorSecrets = { ed25519Seed: string; mlDsaSeed: string; identityKey: string };

export class FrankingError extends Error {
  code: string;
  constructor(code: string, message = code) {
    super(message);
    this.name = "FrankingError";
    this.code = code;
  }
}
const fail = (code: string) => new FrankingError(code);

const FIELD_NAMES = ["senderUserId", "senderDeviceId", "recipientUserId", "threadId", "messageId", "body", "sentAt"] as const;
function commitmentOf(fk: Uint8Array, fields: FrankedFields): string {
  if (fk.length !== 32) throw fail("fk_length");
  for (const k of FIELD_NAMES) if (typeof fields?.[k] !== "string") throw fail("fields");
  const f: Record<string, string> = {};
  for (const k of FIELD_NAMES) f[k] = fields[k];
  return bytesToHex(hmac(sha256, fk, canonicalBytes({ v: FRANKING_PROTOCOL, ...f })));
}

/** The commitment to recompute from disclosed fields (server and recipient). */
export function frankingCommitment(fkB64: string, fields: FrankedFields): string {
  return commitmentOf(fromB64(fkB64), fields);
}

const tokenBody = (t: Omit<FrankingToken, "sigma">) => ({ v: t.v, epk: { ed25519: t.epk.ed25519, mlDsa: t.epk.mlDsa }, x: t.x, issuedAt: t.issuedAt, expiresAt: t.expiresAt });
const tokenHash = (t: FrankingToken) => bytesToHex(sha256(utf8ToBytes(canonicalize({ ...tokenBody(t), sigma: t.sigma }))));
const messageBody = (c: string, t: FrankingToken) => ({ v: FRANKING_PROTOCOL, c, th: tokenHash(t) });

// --- Moderator (server) ---------------------------------------------------------------------
export function newModeratorSecrets(rand: (n: number) => Uint8Array = randomBytes): ModeratorSecrets {
  return { ed25519Seed: toB64(rand(32)), mlDsaSeed: toB64(rand(32)), identityKey: toB64(rand(32)) };
}
/** The moderator's public token-verification key (pinned by clients). */
export function moderatorPublicKey(m: Pick<ModeratorSecrets, "ed25519Seed" | "mlDsaSeed">): HybridPublic {
  return { ed25519: toB64(ed25519.getPublicKey(fromB64(m.ed25519Seed))), mlDsa: toB64(ml_dsa65.keygen(fromB64(m.mlDsaSeed)).publicKey) };
}

function checkPublic(epk: unknown): asserts epk is HybridPublic {
  const k = epk as HybridPublic;
  if (!k || typeof k.ed25519 !== "string" || typeof k.mlDsa !== "string") throw fail("epk");
  if (fromB64(k.ed25519).length !== 32 || fromB64(k.mlDsa).length !== 1952) throw fail("epk");
}

const identityAad = (epk: HybridPublic) => canonicalBytes({ v: FRANKING_PROTOCOL, epk: { ed25519: epk.ed25519, mlDsa: epk.mlDsa } });

/** Server: issues a token on an ephemeral public key for an AUTHENTICATED sender device. */
export function issueFrankingToken(params: { moderator: ModeratorSecrets; epk: HybridPublic; senderUserId: string; senderDeviceId: string; now?: Date; ttlMs?: number; rand?: (n: number) => Uint8Array }): FrankingToken {
  checkPublic(params.epk);
  const now = params.now ?? new Date();
  const rand = params.rand ?? randomBytes;
  const issuedAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + Math.min(params.ttlMs ?? FRANKING_TOKEN_TTL_MS, 7 * 24 * 3600_000)).toISOString();
  const nonce = rand(24);
  const sealed = xchacha20poly1305(fromB64(params.moderator.identityKey), nonce, identityAad(params.epk)).encrypt(
    utf8ToBytes(canonicalize({ u: params.senderUserId, d: params.senderDeviceId, t: issuedAt })),
  );
  const unsigned = { v: FRANKING_PROTOCOL, epk: params.epk, x: `${toB64(nonce)}.${toB64(sealed)}`, issuedAt, expiresAt } as const;
  const msg = hybridSigningInput(TOKEN_CONTEXT, tokenBody(unsigned));
  const sigma = { ed25519: toB64(ed25519.sign(msg, fromB64(params.moderator.ed25519Seed))), mlDsa: toB64(ml_dsa65.sign(msg, ml_dsa65.keygen(fromB64(params.moderator.mlDsaSeed)).secretKey)) };
  return { ...unsigned, sigma };
}

/** Server: opens a token's holder (moderation only). Throws unless the token is authentic. */
export function openFrankingToken(moderator: ModeratorSecrets, token: FrankingToken): { senderUserId: string; senderDeviceId: string; issuedAt: string } {
  verifyTokenSync(token, moderatorPublicKey(moderator));
  const [n, c] = String(token.x || "").split(".");
  let opened: { u?: unknown; d?: unknown; t?: unknown };
  try {
    opened = JSON.parse(utf8Decode(xchacha20poly1305(fromB64(moderator.identityKey), fromB64(n), identityAad(token.epk)).decrypt(fromB64(c)), { fatal: true }));
  } catch {
    throw fail("token_identity");
  }
  if (typeof opened.u !== "string" || typeof opened.d !== "string" || opened.t !== token.issuedAt) throw fail("token_identity");
  return { senderUserId: opened.u, senderDeviceId: opened.d, issuedAt: token.issuedAt };
}

// --- Role-separated keys (0.9.0) -----------------------------------------------------------------
//
// 0.8.0 kept ONE secret bundle (token signing seeds + token-identity AEAD key) in every server role.
// From 0.9.0 the roles hold different keys:
//   ISSUER   (privacy-tokens)  : hybrid signing seeds. Signs tokens; seals the holder to the OPENER'S
//                                PUBLIC key; cannot open any token.
//   OPENER   (franking-report) : X25519 + ML-KEM-768 opening keys (key ring by kid). Opens holders;
//                                holds only issuer PUBLIC keys; cannot issue tokens.
//   STAMPER  (database)        : delivery-stamp HMAC key; never leaves SQL.
// A forged attribution therefore needs the issuer signing key AND the database stamp key (the report
// path checks both). Whoever holds both can still forge: designated-verifier franking cannot make
// moderator forgery impossible, only require several separately held keys.
//   x (new) = "o1." kid "." eX25519 "." mlKemCiphertext "." nonce "." sealed   (base64 parts; ~1.8 kB)
//   = hybridSeal(holder; header {v, kid, epk}) with the header re-derived from the token on opening, so the
//   holder is bound to this token's ephemeral key.
// The legacy "nonce.ciphertext" holder (0.8.0 AEAD key) is only ever OPENED, for already-sent messages.
export type IssuerSecrets = { ed25519Seed: string; mlDsaSeed: string };
export type OpenerSecrets = { kid: string; x25519PrivateKey: string; mlKemSeed: string };
export type OpenerPublic = { kid: string; x25519PublicKey: string; mlKemPublicKey: string };
const OPENER_INFO = `${FRANKING_PROTOCOL}/holder-o1`;
const KID = /^[A-Za-z0-9_-]{1,32}$/;
/** Key-identifier refusals keep their own code through the opening path (the opener audits them separately). */
const KEY_REFUSAL_CODES = new Set(["token_kid_invalid", "token_kid_unknown", "token_kid_revoked"]);

export function newIssuerSecrets(rand: (n: number) => Uint8Array = randomBytes): IssuerSecrets {
  return { ed25519Seed: toB64(rand(32)), mlDsaSeed: toB64(rand(32)) };
}
export function newOpenerSecrets(kid: string, rand: (n: number) => Uint8Array = randomBytes): OpenerSecrets {
  if (!KID.test(kid)) throw fail("kid");
  return { kid, x25519PrivateKey: toB64(rand(32)), mlKemSeed: toB64(rand(64)) };
}
export function openerPublicKey(o: OpenerSecrets): OpenerPublic {
  if (!KID.test(o.kid)) throw fail("kid");
  return { kid: o.kid, x25519PublicKey: toB64(x25519.getPublicKey(fromB64(o.x25519PrivateKey))), mlKemPublicKey: toB64(ml_kem768.keygen(fromB64(o.mlKemSeed)).publicKey) };
}
/** Issuer public key = the moderator key clients pin (unchanged from 0.8.0 when the seeds are kept). */
export const issuerPublicKey = (i: IssuerSecrets): HybridPublic => moderatorPublicKey(i);

function sealHolder(opener: OpenerPublic, epk: HybridPublic, holder: Uint8Array, rand: (n: number) => Uint8Array): string {
  if (!KID.test(opener?.kid)) throw fail("kid");
  const box = hybridSeal({ plaintext: holder, recipient: { x25519PublicKey: opener.x25519PublicKey, mlKemPublicKey: opener.mlKemPublicKey }, header: { v: OPENER_INFO, kid: opener.kid, epk: { ed25519: epk.ed25519, mlDsa: epk.mlDsa } }, kdfInfo: OPENER_INFO, rand });
  return ["o1", opener.kid, box.ephemeralX25519PublicKey, box.mlKemCiphertext, box.nonce, box.sealed].join(".");
}

/** ISSUER: token on an ephemeral public key for an AUTHENTICATED sender device; holder sealed to the opener. */
export function issueSeparatedFrankingToken(params: { issuer: IssuerSecrets; opener: OpenerPublic; epk: HybridPublic; senderUserId: string; senderDeviceId: string; now?: Date; ttlMs?: number; rand?: (n: number) => Uint8Array }): FrankingToken {
  checkPublic(params.epk);
  const now = params.now ?? new Date();
  const rand = params.rand ?? randomBytes;
  const issuedAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + Math.min(params.ttlMs ?? FRANKING_TOKEN_TTL_MS, 7 * 24 * 3600_000)).toISOString();
  const x = sealHolder(params.opener, params.epk, utf8ToBytes(canonicalize({ u: params.senderUserId, d: params.senderDeviceId, t: issuedAt })), rand);
  const unsigned = { v: FRANKING_PROTOCOL, epk: params.epk, x, issuedAt, expiresAt } as const;
  const msg = hybridSigningInput(TOKEN_CONTEXT, tokenBody(unsigned));
  const sigma = { ed25519: toB64(ed25519.sign(msg, fromB64(params.issuer.ed25519Seed))), mlDsa: toB64(ml_dsa65.sign(msg, ml_dsa65.keygen(fromB64(params.issuer.mlDsaSeed)).secretKey)) };
  return { ...unsigned, sigma };
}

/**
 * What the opener (report verification) holds: opening keys by kid, trusted issuer PUBLIC keys, revoked kids.
 *
 * SMAX-010: `revokedIssuers` revokes an ISSUER identity (not an opener key id), and `stampers` is the stamper role's
 * delivery-stamp key(s). When `stampers` is configured a report MUST present its delivery stamp: the report path then
 * checks the issuer key AND the stamp key, which is the separation the module has always described.
 */
export type OpenerKeyring = {
  openers: OpenerSecrets[];
  issuers: HybridPublic[];
  legacyIdentityKey?: string;
  revokedKids?: string[];
  revokedIssuers?: string[];
  stampers?: StamperSecrets[];
};
/** Evidence the recipient discloses with a report so the stamper's assertion can be checked. */
export type DeliveryStampEvidence = { stamp: string; recipientUserId: string; deliveredAt: string };

function verifyTokenAny(t: FrankingToken, issuers: HybridPublic[], revokedIssuers?: string[]): HybridPublic {
  checkTokenShape(t);
  if (!Array.isArray(issuers) || !issuers.length) throw fail("token_signature");
  const revoked = new Set(revokedIssuers ?? []);
  // A revoked issuer must not be able to authenticate a token merely by being pinned alongside live keys, so the
  // live keys are tried first and revocation is reported only when it is the reason nothing else matched.
  let signedByRevoked = false;
  for (const k of issuers) {
    if (!verifyHybridSync(TOKEN_CONTEXT, tokenBody(t), t.sigma, k)) continue;
    if (revoked.has(issuerFingerprint(k))) {
      signedByRevoked = true;
      continue;
    }
    return k;
  }
  throw fail(signedByRevoked ? "issuer_revoked" : "token_signature");
}

/** OPENER: opens a token's holder. Requires a signature by one of the trusted issuer keys. */
export function openSeparatedFrankingToken(ring: OpenerKeyring, token: FrankingToken): { senderUserId: string; senderDeviceId: string; issuedAt: string; kid: string } {
  verifyTokenAny(token, ring.issuers, ring.revokedIssuers);
  const x = String(token.x || "");
  let opened: { u?: unknown; d?: unknown; t?: unknown };
  let kid = "legacy";
  try {
    if (x.startsWith("o1.")) {
      const parts = x.split(".");
      kid = parts[1];
      if (parts.length !== 6) throw fail("token_identity");
      // Key-identifier failures are distinct codes so the opener role can audit them separately (ENG-09). The
      // report path must still not turn them into an oracle for a caller: it collapses them to one reason.
      if (!KID.test(kid)) throw fail("token_kid_invalid");
      if (ring.revokedKids?.includes(kid)) throw fail("token_kid_revoked");
      const o = ring.openers.find((r) => r.kid === kid);
      if (!o) throw fail("token_kid_unknown");
      const box: SealedBox = { v: OPENER_INFO, kid, epk: { ed25519: token.epk.ed25519, mlDsa: token.epk.mlDsa }, ephemeralX25519PublicKey: parts[2], mlKemCiphertext: parts[3], nonce: parts[4], sealed: parts[5] };
      const mlKemSecretKey = ml_kem768.keygen(fromB64(o.mlKemSeed)).secretKey;
      try {
        opened = JSON.parse(utf8Decode(hybridOpen({ box, recipientPrivate: { x25519PrivateKey: o.x25519PrivateKey, mlKemSecretKey }, kdfInfo: OPENER_INFO, fail: () => fail("token_identity") }), { fatal: true }));
      } finally {
        mlKemSecretKey.fill(0);
      }
    } else {
      if (!ring.legacyIdentityKey) throw fail("token_identity");
      const [n, c] = x.split(".");
      opened = JSON.parse(utf8Decode(xchacha20poly1305(fromB64(ring.legacyIdentityKey), fromB64(n), identityAad(token.epk)).decrypt(fromB64(c)), { fatal: true }));
    }
  } catch (error) {
    // A key-identifier refusal is already precise: do not flatten it into the generic holder-opening failure.
    if (error instanceof FrankingError && KEY_REFUSAL_CODES.has(error.code)) throw error;
    throw fail("token_identity");
  }
  if (typeof opened.u !== "string" || typeof opened.d !== "string" || opened.t !== token.issuedAt) throw fail("token_identity");
  return { senderUserId: opened.u, senderDeviceId: opened.d, issuedAt: token.issuedAt, kid };
}

/**
 * OPENER: full report verification with role-separated keys (issuer PUBLIC keys only).
 *
 * SMAX-010: when the connector is configured with stamper keys (`ring.stampers`), the delivery stamp is REQUIRED and
 * verified here. Leaving `stampers` unset keeps the previous behaviour for a deployment that has not yet split the
 * stamping role, so this is fail-closed where the role exists and unchanged where it does not.
 */
export function verifySeparatedFrankingReport(p: {
  fields: FrankedFields;
  franking: Franking;
  ring: OpenerKeyring;
  stamp?: DeliveryStampEvidence;
}): { commitment: string; senderUserId: string; senderDeviceId: string; kid: string; stampVerified: boolean } {
  const c = checkCommitment({ fields: p.fields, franking: p.franking, moderator: p.ring.issuers?.[0] });
  verifyTokenAny(p.franking.token, p.ring.issuers, p.ring.revokedIssuers);
  checkValidity(p.franking.token, p.fields.sentAt);
  if (!verifyHybridSync(MESSAGE_CONTEXT, messageBody(c, p.franking.token), p.franking.signature, p.franking.token.epk)) throw fail("signature");
  const holder = openSeparatedFrankingToken(p.ring, p.franking.token);
  if (holder.senderUserId !== p.fields.senderUserId || holder.senderDeviceId !== p.fields.senderDeviceId) throw fail("sender_mismatch");
  let stampVerified = false;
  if (p.ring.stampers?.length) {
    if (!p.stamp) throw fail("stamp_required");
    // The stamp must name the recipient the report is about: a stamp for anybody else proves a different delivery.
    if (p.stamp.recipientUserId !== p.fields.recipientUserId) throw fail("stamp_recipient");
    verifyFrankingDeliveryStamp({ stampers: p.ring.stampers, ...p.stamp, commitment: c });
    stampVerified = true;
  }
  return { commitment: c, senderUserId: holder.senderUserId, senderDeviceId: holder.senderDeviceId, kid: holder.kid, stampVerified };
}

function verifyHybridSync(context: string, body: unknown, sig: HybridSig, pub: HybridPublic): boolean {
  const msg = hybridSigningInput(context, body);
  try {
    return ed25519.verify(fromB64(sig.ed25519), msg, fromB64(pub.ed25519)) && ml_dsa65.verify(fromB64(sig.mlDsa), msg, fromB64(pub.mlDsa));
  } catch {
    return false;
  }
}
async function verifyHybridAsync(context: string, body: unknown, sig: HybridSig, pub: HybridPublic): Promise<boolean> {
  const msg = hybridSigningInput(context, body);
  let ok = false;
  try {
    ok = ed25519.verify(fromB64(sig.ed25519), msg, fromB64(pub.ed25519));
  } catch {
    ok = false;
  }
  return ok && (await pqProvider().mlDsa65Verify(fromB64(pub.mlDsa), msg, fromB64(sig.mlDsa)));
}

function checkTokenShape(t: FrankingToken) {
  if (!t || t.v !== FRANKING_PROTOCOL || typeof t.x !== "string" || !t.sigma?.ed25519 || !t.sigma?.mlDsa) throw fail("token");
  checkPublic(t.epk);
  if (!Number.isFinite(Date.parse(t.issuedAt)) || !Number.isFinite(Date.parse(t.expiresAt))) throw fail("token");
}
function verifyTokenSync(t: FrankingToken, moderator: HybridPublic) {
  checkTokenShape(t);
  if (!verifyHybridSync(TOKEN_CONTEXT, tokenBody(t), t.sigma, moderator)) throw fail("token_signature");
}
function checkValidity(t: FrankingToken, sentAt: string) {
  const at = Date.parse(sentAt);
  if (!Number.isFinite(at) || at < Date.parse(t.issuedAt) - FRANKING_CLOCK_GRACE_MS || at > Date.parse(t.expiresAt) + FRANKING_CLOCK_GRACE_MS) throw fail("token_expired");
}

// --- Sender -----------------------------------------------------------------------------------
/** A fresh ephemeral key pair to request a token for (ML-DSA public key on the native provider). */
export async function newFrankingEphemeral(rand: (n: number) => Uint8Array = randomBytes): Promise<FrankingEphemeral> {
  const ed25519Seed = rand(32);
  const mlDsaSeed = rand(32);
  const publicKey = { ed25519: toB64(ed25519.getPublicKey(ed25519Seed)), mlDsa: toB64(await pqProvider().mlDsa65PublicKey(mlDsaSeed)) };
  return { ed25519Seed: toB64(ed25519Seed), mlDsaSeed: toB64(mlDsaSeed), publicKey };
}

/** Sender: checks a freshly issued token before keeping it (pinned moderator key, our epk). */
export async function acceptFrankingToken(token: FrankingToken, ephemeral: FrankingEphemeral, moderator: HybridPublic | HybridPublic[]): Promise<FrankingToken> {
  checkTokenShape(token);
  if (token.epk.ed25519 !== ephemeral.publicKey.ed25519 || token.epk.mlDsa !== ephemeral.publicKey.mlDsa) throw fail("token_epk");
  if (!(await anyAsync(tokenBody(token), token.sigma, moderator))) throw fail("token_signature");
  return token;
}

/** Sender: franks one message with a held token. */
export async function frankMessage(params: { token: FrankingToken; ephemeral: FrankingEphemeral; fields: FrankedFields; rand?: (n: number) => Uint8Array }): Promise<Franking> {
  const { token, ephemeral, fields } = params;
  checkTokenShape(token);
  if (token.epk.ed25519 !== ephemeral.publicKey.ed25519 || token.epk.mlDsa !== ephemeral.publicKey.mlDsa) throw fail("token_epk");
  checkValidity(token, fields.sentAt);
  const fk = (params.rand ?? randomBytes)(32);
  const commitment = commitmentOf(fk, fields);
  const msg = hybridSigningInput(MESSAGE_CONTEXT, messageBody(commitment, token));
  const mlDsa = await pqProvider().mlDsa65Sign(fromB64(ephemeral.mlDsaSeed), msg);
  const signature = { ed25519: toB64(ed25519.sign(msg, fromB64(ephemeral.ed25519Seed))), mlDsa: toB64(mlDsa) };
  const out: Franking = { v: FRANKING_PROTOCOL, fk: toB64(fk), commitment, token, signature };
  fk.fill(0);
  return out;
}

// --- Recipient and moderator verification -------------------------------------------------------
type VerifyParams = { fields: FrankedFields; franking: Franking; moderator: HybridPublic | HybridPublic[] | undefined };

function checkCommitment(p: VerifyParams): string {
  const f = p.franking;
  if (!f || f.v !== FRANKING_PROTOCOL || typeof f.fk !== "string" || typeof f.commitment !== "string" || !f.signature?.ed25519 || !f.signature?.mlDsa) throw fail("format");
  let c: string;
  try {
    c = frankingCommitment(f.fk, p.fields);
  } catch {
    throw fail("commitment");
  }
  if (c !== f.commitment) throw fail("commitment");
  return c;
}

/** Recipient (on receipt) and moderator: commitment, token and ephemeral signature. Returns c. */
export function verifyFranking(p: VerifyParams): string {
  const c = checkCommitment(p);
  verifyTokenAny(p.franking.token, ([] as HybridPublic[]).concat(p.moderator ?? []));
  checkValidity(p.franking.token, p.fields.sentAt);
  if (!verifyHybridSync(MESSAGE_CONTEXT, messageBody(c, p.franking.token), p.franking.signature, p.franking.token.epk)) throw fail("signature");
  return c;
}

/** Same checks with ML-DSA verification on the async (native) provider. */
export async function verifyFrankingAsync(p: VerifyParams): Promise<string> {
  const c = checkCommitment(p);
  const t = p.franking.token;
  checkTokenShape(t);
  if (!(await anyAsync(tokenBody(t), t.sigma, p.moderator))) throw fail("token_signature");
  checkValidity(t, p.fields.sentAt);
  if (!(await verifyHybridAsync(MESSAGE_CONTEXT, messageBody(c, t), p.franking.signature, t.epk))) throw fail("signature");
  return c;
}

/**
 * Moderator: full report verification. Verifies everything, opens the token's holder and requires
 * it to be the sender named in the fields. Returns the commitment and the attributed sender.
 */
export function verifyFrankingReport(p: { fields: FrankedFields; franking: Franking; moderator: ModeratorSecrets }): { commitment: string; senderUserId: string; senderDeviceId: string } {
  const pub = moderatorPublicKey(p.moderator);
  const commitment = verifyFranking({ fields: p.fields, franking: p.franking, moderator: pub });
  const holder = openFrankingToken(p.moderator, p.franking.token);
  if (holder.senderUserId !== p.fields.senderUserId || holder.senderDeviceId !== p.fields.senderDeviceId) throw fail("sender_mismatch");
  return { commitment, senderUserId: holder.senderUserId, senderDeviceId: holder.senderDeviceId };
}

/**
 * Server stamp over what it delivered (private.franking_stamp in SQL computes the same: hex
 * HMAC-SHA256). The stamp label is unchanged from v1: it binds only the commitment, recipient and time.
 */
export function frankingStamp(serverKey: Uint8Array, commitment: string, recipientUserId: string, deliveredAt: string): string {
  return bytesToHex(hmac(sha256, serverKey, new TextEncoder().encode(`sentient-franking-v1|${commitment}|${recipientUserId}|${deliveredAt}`)));
}

/** Pinned issuer keys may be a list (rotation: old and new key pinned during the overlap). */
async function anyAsync(body: unknown, sig: HybridSig, keys: HybridPublic | HybridPublic[] | undefined): Promise<boolean> {
  for (const k of ([] as HybridPublic[]).concat(keys ?? [])) if (await verifyHybridAsync(TOKEN_CONTEXT, body, sig, k)) return true;
  return false;
}

// --- STAMPER role and role-separation enforcement (SMAX-010) ------------------------------------
//
// The three server roles hold three DIFFERENT secrets and none of them can perform another's operation:
//   ISSUER  (IssuerSecrets)  : hybrid signing seeds. Issues tokens. Cannot open a holder, cannot stamp.
//   OPENER  (OpenerSecrets)  : X25519 + ML-KEM-768 opening keys. Opens holders. Holds issuer PUBLIC keys only.
//   STAMPER (StamperSecrets) : delivery-stamp HMAC key. Stamps delivered commitments, and VERIFIES a stamp presented
//                              with a report. Never sees the sender, the message or the token holder.
// `verifySeparatedFrankingReport` previously described this separation but could not enforce the stamp half, because no
// verification function existed. It does now, and it is required whenever the connector is given stamper keys.

/** The stamper (database) role's key. Never leaves the component that stamps deliveries. */
export type StamperSecrets = { stampKey: string };

export function newStamperSecrets(rand: (n: number) => Uint8Array = randomBytes): StamperSecrets {
  return { stampKey: toB64(rand(32)) };
}

function stampKeyBytes(stamper: StamperSecrets): Uint8Array {
  if (!stamper || typeof stamper.stampKey !== "string") throw fail("stamp_key");
  const key = fromB64(stamper.stampKey);
  if (key.length !== 32) throw fail("stamp_key");
  return key;
}

/** STAMPER: the same bytes `private.franking_stamp` computes in SQL for a delivered commitment. */
export function frankingDeliveryStamp(stamper: StamperSecrets, commitment: string, recipientUserId: string, deliveredAt: string): string {
  return frankingStamp(stampKeyBytes(stamper), commitment, recipientUserId, deliveredAt);
}

/** Constant-time comparison, so a stamp check is not an oracle for a guess at another role's key. */
function hexEqualConstantTime(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * STAMPER (or the report path acting for it): checks that exactly this commitment was delivered to this recipient at
 * this time. Accepts a list of stamp keys so a rotation overlap can accept both. Returns the commitment.
 */
export function verifyFrankingDeliveryStamp(p: {
  stampers: StamperSecrets[];
  stamp: string;
  commitment: string;
  recipientUserId: string;
  deliveredAt: string;
}): string {
  if (!Array.isArray(p.stampers) || !p.stampers.length) throw fail("stamp_required");
  if (typeof p.stamp !== "string" || !/^[0-9a-f]{64}$/.test(p.stamp)) throw fail("stamp_format");
  if (typeof p.commitment !== "string" || typeof p.recipientUserId !== "string" || typeof p.deliveredAt !== "string") throw fail("stamp_fields");
  for (const s of p.stampers) {
    const expected = frankingDeliveryStamp(s, p.commitment, p.recipientUserId, p.deliveredAt);
    if (hexEqualConstantTime(expected, p.stamp)) return p.commitment;
  }
  throw fail("stamp_invalid");
}

/** A stable public identifier for an ISSUER identity, for revocation lists. Derived from public keys only. */
export function issuerFingerprint(pub: HybridPublic): string {
  checkPublic(pub);
  return bytesToHex(sha256(utf8ToBytes(canonicalize({ v: FRANKING_PROTOCOL, ed25519: pub.ed25519, mlDsa: pub.mlDsa }))));
}

/**
 * Refuses a deployment that hands the same secret to two roles, or hands a role no secret at all.
 *
 * Role names on one unrestricted service are not organisational separation. This catches the mechanical subset that
 * CAN be checked: the issuer signing seeds, the opener opening keys and the stamper's stamp key must all be different
 * values. It does not and cannot prove that three different people hold them.
 */
export function assertFrankingRolesSeparated(roles: { issuer?: IssuerSecrets; opener?: OpenerSecrets; stamper?: StamperSecrets }): true {
  const claimed = new Map<string, string>();
  const claim = (role: string, field: string, value: string | undefined) => {
    if (typeof value !== "string" || !value) throw new FrankingError("role_material_missing", `${role}.${field} is required`);
    const prior = claimed.get(value);
    if (prior) throw new FrankingError("role_reuse", `${role}.${field} reuses key material already held by ${prior}`);
    claimed.set(value, `${role}.${field}`);
  };
  if (roles.issuer) {
    claim("issuer", "ed25519Seed", roles.issuer.ed25519Seed);
    claim("issuer", "mlDsaSeed", roles.issuer.mlDsaSeed);
  }
  if (roles.opener) {
    claim("opener", "x25519PrivateKey", roles.opener.x25519PrivateKey);
    claim("opener", "mlKemSeed", roles.opener.mlKemSeed);
  }
  if (roles.stamper) claim("stamper", "stampKey", roles.stamper.stampKey);
  if (claimed.size === 0) throw new FrankingError("role_material_missing", "no role was configured");
  // An opener must never be able to sign: its public keys may not equal a pinned issuer's public keys.
  if (roles.issuer && roles.opener) {
    const issuerPub = issuerPublicKey(roles.issuer);
    const openerPub = openerPublicKey(roles.opener);
    if (issuerPub.ed25519 === openerPub.x25519PublicKey || issuerPub.mlDsa === openerPub.mlKemPublicKey) {
      throw new FrankingError("role_reuse", "opener public keys coincide with issuer public keys");
    }
  }
  return true;
}
