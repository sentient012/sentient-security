/*
 * Sealed sender ("sentient-sealed-sender-v1"): sender-anonymous delivery with
 * authenticated, recipient-side sender identification. Published as
 * @sentient012/security/session/sealed-sender.
 *
 * Structure follows Signal's Sealed Sender (2018) with Sentient's hybrid
 * primitives:
 *
 *   1. SENDER CERTIFICATE. The service issues each device a short-lived
 *      certificate (default 24 h) binding account id, device id and the
 *      device's session identity keys, signed with the service's hybrid
 *      (Ed25519 + ML-DSA-65) sender-certificate key. The client pins that key.
 *      It proves to the RECIPIENT which account sent a message; it is never
 *      shown to the server at delivery time.
 *   2. DELIVERY AUTHORIZATION WITHOUT SENDER IDENTITY. Every account has a
 *      32-byte profile key that it shares only with the contacts it paired with
 *      (inside end-to-end encrypted session messages). The 16-byte unidentified
 *      access key (UAK) is derived from it; the server stores only
 *      SHA-256(UAK) for the recipient. A sender proves "a contact of this
 *      recipient" by presenting the UAK; the server learns that SOME holder of
 *      the key sent it, not which one. Blocking or unpairing rotates the profile
 *      key, so a removed contact's UAK stops working (revocation), exactly like
 *      Signal's.
 *   3. SEALED ENVELOPE. { certificate, content } is sealed to the recipient
 *      device with the existing hybrid seal (ephemeral X25519 to the device's
 *      identity key IK + ML-KEM-768 to its signed PQ prekey), so the server sees
 *      neither the sender nor the content; the envelope is confidential against
 *      a quantum adversary if ML-KEM-768 holds.
 *   4. RECIPIENT CHECKS. The recipient verifies the certificate (pinned service
 *      key, expiry, version) and then REQUIRES that the session message inside
 *      authenticates the same account/device and identity (assertSenderMatches).
 *      A certificate alone never authenticates content.
 *
 * NOT hidden: the recipient, the time, the size, and the sender's network
 * address at the transport layer (as with Signal). Rate limiting is per
 * recipient access-key verifier and per network origin on the server.
 */
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { bytesToHex, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { canonicalBytes, constantTimeEqualText, fromB64, toB64, utf8Decode } from "../encoding/index.js";
import { hybridOpen, hybridOpenAsync, hybridSeal, type SealedBox } from "../kem/index.js";
import { assertNotVault, handleOfRef, isVaultRef, keyVault } from "./key-vault.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { pqProvider } from "./crypto-provider.js";
import { signHybrid, verifyHybrid } from "../business/core.js";

export const SEALED_SENDER_PROTOCOL = "sentient-sealed-sender-v1" as const;
export const SENDER_CERTIFICATE_TTL_MS = 24 * 60 * 60 * 1000;
const CERT_CONTEXT = `${SEALED_SENDER_PROTOCOL}/sender-certificate`;
const SEAL_INFO = `${SEALED_SENDER_PROTOCOL}/envelope`;
const UAK_LABEL = utf8ToBytes("sentient-unidentified-access-key-v1");
const PROFILE_FIELD_LABEL = "sentient-profile-field-v1";
const MAX_CONTENT_BYTES = 256 * 1024;

type RandomSource = (length: number) => Uint8Array;
type SigningKeys = { ed25519PrivateKey: Uint8Array; ed25519PublicKey: Uint8Array; mlDsaSecretKey: Uint8Array; mlDsaPublicKey: Uint8Array };
type HybridSig = { ed25519: string; mlDsa: string };

export class SealedSenderError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "SealedSenderError";
    this.code = code;
  }
}
const fail = (code: string, message?: string) => new SealedSenderError(code, message);

// --- Sender certificates -------------------------------------------------------
export type SenderIdentityKeys = { ik: string; ed25519_public_key: string; ml_dsa_public_key: string };
export type SenderCertificateFields = {
  v: typeof SEALED_SENDER_PROTOCOL;
  userId: string;
  deviceId: string;
  identity: SenderIdentityKeys;
  /** ISO time after which recipients refuse it. */
  expires: string;
  /** Which service key signed it (rotation). */
  issuerKeyId: string;
};
export type SenderCertificate = SenderCertificateFields & { signature: HybridSig };
export type CertificateTrustRoot = { keyId: string; ed25519_public_key: string; ml_dsa_public_key: string };

/** Service side: issue a certificate for an authenticated device's published session identity. */
export function issueSenderCertificate(params: {
  userId: string;
  deviceId: string;
  identity: SenderIdentityKeys;
  issuerKeyId: string;
  issuerKeys: SigningKeys;
  now?: Date;
  ttlMs?: number;
}): SenderCertificate {
  const now = params.now ?? new Date();
  const fields: SenderCertificateFields = {
    v: SEALED_SENDER_PROTOCOL,
    userId: params.userId,
    deviceId: params.deviceId,
    identity: { ik: params.identity.ik, ed25519_public_key: params.identity.ed25519_public_key, ml_dsa_public_key: params.identity.ml_dsa_public_key },
    expires: new Date(now.getTime() + (params.ttlMs ?? SENDER_CERTIFICATE_TTL_MS)).toISOString(),
    issuerKeyId: params.issuerKeyId,
  };
  return { ...fields, signature: signHybrid(CERT_CONTEXT, fields, params.issuerKeys) };
}

/** Recipient side: hybrid signature by a pinned service key, not expired, well formed. */
export function verifySenderCertificate(cert: unknown, roots: CertificateTrustRoot[], now: Date = new Date()): cert is SenderCertificate {
  if (!cert || typeof cert !== "object") return false;
  const c = cert as SenderCertificate;
  if (c.v !== SEALED_SENDER_PROTOCOL || typeof c.userId !== "string" || typeof c.deviceId !== "string" || !c.identity || !c.signature) return false;
  const expires = Date.parse(c.expires);
  if (!Number.isFinite(expires) || expires <= now.getTime()) return false;
  const root = roots.find((r) => r.keyId === c.issuerKeyId);
  if (!root) return false;
  const { signature, ...fields } = c;
  const canonicalFields: SenderCertificateFields = {
    v: fields.v, userId: fields.userId, deviceId: fields.deviceId,
    identity: { ik: fields.identity.ik, ed25519_public_key: fields.identity.ed25519_public_key, ml_dsa_public_key: fields.identity.ml_dsa_public_key },
    expires: fields.expires, issuerKeyId: fields.issuerKeyId,
  };
  return verifyHybrid(CERT_CONTEXT, canonicalFields, signature, root).both;
}

/** A certificate is reusable until shortly before it expires (refresh at 80% of its lifetime). */
export function certificateNeedsRefresh(cert: SenderCertificate | null | undefined, now: Date = new Date(), ttlMs = SENDER_CERTIFICATE_TTL_MS): boolean {
  if (!cert) return true;
  const expires = Date.parse(cert.expires);
  return !Number.isFinite(expires) || expires - now.getTime() < ttlMs * 0.2;
}

// --- Profile keys and unidentified access ----------------------------------------
export function newProfileKey(rand: RandomSource = randomBytes): string {
  return toB64(rand(32));
}

/** 16-byte unidentified access key derived from a profile key (what contacts present). */
export function deriveAccessKey(profileKey: string): string {
  const key = fromB64(profileKey);
  if (key.length !== 32) throw fail("profile_key", "A profile key is 32 bytes.");
  return toB64(hmac(sha256, key, UAK_LABEL).slice(0, 16));
}

/** What the server stores for an account: SHA-256 of its current access key (hex). */
export function accessKeyVerifier(accessKey: string): string {
  const key = fromB64(accessKey);
  if (key.length !== 16) throw fail("access_key", "An access key is 16 bytes.");
  return bytesToHex(sha256(key));
}

/** Server-side check (constant time). */
export function accessKeyMatches(accessKey: string, verifierHex: string): boolean {
  try {
    return constantTimeEqualText(accessKeyVerifier(accessKey), String(verifierHex || "").toLowerCase());
  } catch {
    return false;
  }
}

// --- Encrypted profile fields ----------------------------------------------------
/**
 * A profile field (display name, about, avatar key) encrypted under the profile
 * key, bound to the account and field name. The server stores only this.
 */
export function encryptProfileField(params: { profileKey: string; userId: string; field: string; value: string; rand?: RandomSource }): string {
  const rand = params.rand ?? randomBytes;
  const key = fromB64(params.profileKey);
  const nonce = rand(24);
  const aad = canonicalBytes({ v: PROFILE_FIELD_LABEL, userId: params.userId, field: params.field });
  const sealed = xchacha20poly1305(key, nonce, aad).encrypt(utf8ToBytes(params.value));
  return `${PROFILE_FIELD_LABEL}.${toB64(nonce)}.${toB64(sealed)}`;
}

export function decryptProfileField(params: { profileKey: string; userId: string; field: string; ciphertext: string }): string {
  const parts = String(params.ciphertext || "").split(".");
  if (parts.length !== 3 || parts[0] !== PROFILE_FIELD_LABEL) throw fail("profile_format");
  const aad = canonicalBytes({ v: PROFILE_FIELD_LABEL, userId: params.userId, field: params.field });
  try {
    return utf8Decode(xchacha20poly1305(fromB64(params.profileKey), fromB64(parts[1]), aad).decrypt(fromB64(parts[2])), { fatal: true });
  } catch {
    throw fail("profile_auth", "The profile field could not be decrypted with this key.");
  }
}

// --- Sealed envelopes ---------------------------------------------------------------
export type SealedRecipient = {
  userId: string;
  deviceId: string;
  /** Recipient device's X25519 identity key (base64). */
  ik: string;
  /** Recipient device's signed ML-KEM-768 prekey (pqspk). */
  pq: { id: string; pub: string };
};
export type SealedEnvelope = SealedBox & { v: typeof SEALED_SENDER_PROTOCOL; to: string; pq: string };

export function sealMessage(params: {
  certificate: SenderCertificate;
  /** The end-to-end encrypted session message (any JSON), opaque here. */
  content: unknown;
  recipient: SealedRecipient;
  rand?: RandomSource;
}): SealedEnvelope {
  // F-12 (0.9.0): the sealed plaintext is padded to a size bucket (512 B, then powers of two) with a field the
  // recipient ignores, so the delivery server sees a coarse size class instead of the exact message length.
  const inner = padToBucket({ v: SEALED_SENDER_PROTOCOL, certificate: params.certificate, content: params.content, to: params.recipient.deviceId });
  if (inner.length > MAX_CONTENT_BYTES) throw fail("too_large");
  return hybridSeal({
    plaintext: inner,
    recipient: { x25519PublicKey: params.recipient.ik, mlKemPublicKey: params.recipient.pq.pub },
    header: { v: SEALED_SENDER_PROTOCOL, to: params.recipient.deviceId, pq: params.recipient.pq.id },
    kdfInfo: SEAL_INFO,
    rand: params.rand ?? randomBytes,
  }) as SealedEnvelope;
}

/** Private keys a device needs to open envelopes: its identity DH key and its (current or retired) signed PQ prekeys by id. */
export type SealedOpenKeys = { deviceId: string; ikPriv: string; pqSecretById: (id: string) => string | null };

export function openSealedMessage(params: { envelope: unknown; keys: SealedOpenKeys; roots: CertificateTrustRoot[]; now?: Date }): { certificate: SenderCertificate; content: unknown } {
  const env = params.envelope as SealedEnvelope;
  if (!env || env.v !== SEALED_SENDER_PROTOCOL || typeof env.pq !== "string") throw fail("format");
  if (env.to !== params.keys.deviceId) throw fail("not_for_this_device");
  const pqSecret = params.keys.pqSecretById(env.pq);
  assertNotVault(params.keys.ikPriv, pqSecret);
  if (!pqSecret) throw fail("unknown_prekey", "The PQ prekey this envelope was sealed to is no longer held.");
  const plain = hybridOpen({
    box: env,
    recipientPrivate: { x25519PrivateKey: params.keys.ikPriv, mlKemSecretKey: pqSecret },
    kdfInfo: SEAL_INFO,
    fail: (code) => fail(code),
  });
  let inner: any;
  try {
    inner = JSON.parse(utf8Decode(plain, { fatal: true }));
  } catch {
    throw fail("format");
  }
  if (inner?.v !== SEALED_SENDER_PROTOCOL || inner.to !== params.keys.deviceId) throw fail("binding");
  if (!verifySenderCertificate(inner.certificate, params.roots, params.now)) throw fail("certificate", "The sender certificate is invalid, expired or from an unknown issuer.");
  return { certificate: inner.certificate, content: inner.content };
}


/**
 * openSealedMessage with the private keys given by key-vault handles ("vault:..."): the identity X25519 key and the
 * signed ML-KEM prekey (its 64-byte seed handle), or by raw values (then the registered native provider is used).
 * Identical checks and output.
 */
export async function openSealedMessageAsync(params: { envelope: unknown; keys: SealedOpenKeys; roots: CertificateTrustRoot[]; now?: Date }): Promise<{ certificate: SenderCertificate; content: unknown }> {
  const env = params.envelope as SealedEnvelope;
  if (!env || env.v !== SEALED_SENDER_PROTOCOL || typeof env.pq !== "string") throw fail("format");
  if (env.to !== params.keys.deviceId) throw fail("not_for_this_device");
  const pqSecret = params.keys.pqSecretById(env.pq);
  if (!pqSecret) throw fail("unknown_prekey", "The PQ prekey this envelope was sealed to is no longer held.");
  const ik = params.keys.ikPriv;
  const plain = await hybridOpenAsync({
    box: env,
    x25519: async (eph) => {
      if (isVaultRef(ik)) return keyVault().x25519(handleOfRef(ik), eph);
      const p = pqProvider();
      return p.x25519 ? p.x25519(fromB64(ik), eph) : x25519.getSharedSecret(fromB64(ik), eph);
    },
    decapsulate: async (ct) => (isVaultRef(pqSecret) ? keyVault().mlKemDecapsulate(handleOfRef(pqSecret), ct) : ml_kem768.decapsulate(ct, fromB64(pqSecret))),
    kdfInfo: SEAL_INFO,
    fail: (code) => fail(code),
  });
  let inner: any;
  try {
    inner = JSON.parse(utf8Decode(plain, { fatal: true }));
  } catch {
    throw fail("format");
  }
  if (inner?.v !== SEALED_SENDER_PROTOCOL || inner.to !== params.keys.deviceId) throw fail("binding");
  if (!verifySenderCertificate(inner.certificate, params.roots, params.now)) throw fail("certificate", "The sender certificate is invalid, expired or from an unknown issuer.");
  return { certificate: inner.certificate, content: inner.content };
}

/**
 * The recipient MUST call this with the identity the decrypted session message
 * authenticated (the initiator of an initial message, or the peer of the
 * ratchet session it decrypted under). Throws unless the certificate names
 * exactly that account, device and identity keys.
 */
export function assertSenderMatches(certificate: SenderCertificate, authenticated: { userId: string; deviceId: string; ik: string; ed25519_public_key: string; ml_dsa_public_key: string }) {
  const ok = certificate.userId === authenticated.userId
    && certificate.deviceId === authenticated.deviceId
    && certificate.identity.ik === authenticated.ik
    && certificate.identity.ed25519_public_key === authenticated.ed25519_public_key
    && certificate.identity.ml_dsa_public_key === authenticated.ml_dsa_public_key;
  if (!ok) throw fail("sender_mismatch", "The sealed envelope's certificate does not match the sender the session authenticated.");
}

/** Server-side deduplication tag for an envelope (no content, no sender). */
export function envelopeTag(envelope: SealedEnvelope): string {
  return bytesToHex(sha256(utf8ToBytes(`${envelope.ephemeralX25519PublicKey}|${envelope.mlKemCiphertext}|${envelope.nonce}`))).slice(0, 32);
}

/** Canonical JSON padded with a "pad" field to the next size bucket (512 B minimum, then powers of two). */
export function padToBucket(value: Record<string, unknown>): Uint8Array {
  const base = canonicalBytes({ ...value, pad: "" });
  let bucket = 512;
  while (bucket < base.length) bucket *= 2;
  const padLen = bucket - base.length;
  return canonicalBytes({ ...value, pad: "0".repeat(padLen) });
}
