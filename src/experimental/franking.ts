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
export async function acceptFrankingToken(token: FrankingToken, ephemeral: FrankingEphemeral, moderator: HybridPublic): Promise<FrankingToken> {
  checkTokenShape(token);
  if (token.epk.ed25519 !== ephemeral.publicKey.ed25519 || token.epk.mlDsa !== ephemeral.publicKey.mlDsa) throw fail("token_epk");
  if (!(await verifyHybridAsync(TOKEN_CONTEXT, tokenBody(token), token.sigma, moderator))) throw fail("token_signature");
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
type VerifyParams = { fields: FrankedFields; franking: Franking; moderator: HybridPublic };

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
  verifyTokenSync(p.franking.token, p.moderator);
  checkValidity(p.franking.token, p.fields.sentAt);
  if (!verifyHybridSync(MESSAGE_CONTEXT, messageBody(c, p.franking.token), p.franking.signature, p.franking.token.epk)) throw fail("signature");
  return c;
}

/** Same checks with ML-DSA verification on the async (native) provider. */
export async function verifyFrankingAsync(p: VerifyParams): Promise<string> {
  const c = checkCommitment(p);
  const t = p.franking.token;
  checkTokenShape(t);
  if (!(await verifyHybridAsync(TOKEN_CONTEXT, tokenBody(t), t.sigma, p.moderator))) throw fail("token_signature");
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
