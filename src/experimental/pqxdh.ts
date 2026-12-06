/*
 * Used by Sentient 4.2.0. Published as @sentient012/security/session/pqxdh since 0.2.0.
 * Protocol id: "sentient-pqxdh-v0-experimental".
 *
 * Authenticated initial key agreement following the structure of PQXDH
 * (Signal specification, revision 3, 2023-05-24; public domain):
 *     DH1 = DH(IK_A, SPK_B)   DH2 = DH(EK_A, IK_B)   DH3 = DH(EK_A, SPK_B)
 *     DH4 = DH(EK_A, OPK_B)   (only if a one-time prekey was available)
 *     (CT, SS) = ML-KEM-768.Encaps(PQPK_B)   (one-time PQ prekey preferred, else last-resort)
 *     SK = HKDF-SHA-256(salt = 0^32, ikm = 0xFF^32 || DH1 || DH2 || DH3 [|| DH4] || SS,
 *                       info = "Sentient_CURVE25519_SHA-256_MLKEM768_PQXDH-v0", 64)
 *     SK splits into SK_ec (Double Ratchet root) and SK_pq (post-quantum epoch ratchet root).
 *
 * DEVIATIONS from the PQXDH specification, deliberately and documented:
 *   1. Prekeys are signed with Sentient's existing HYBRID identity signature
 *      (Ed25519 + ML-DSA-65, both required) instead of XEdDSA with the DH
 *      identity key. The DH identity key IK (X25519) is a separate key, bound
 *      to the signing identity by a hybrid signature in the bundle. This avoids
 *      implementing XEdDSA and gives prekey authentication that also resists a
 *      future quantum forger.
 *   2. The initiator SIGNS the initial message transcript with its hybrid
 *      identity key. PQXDH authenticates the initiator only implicitly (DH1),
 *      which a quantum adversary could defeat. The cost is deniability: the
 *      responder can prove to others that the initiator started this session.
 *   3. The associated data binds both full identities (user id, device id,
 *      DH identity key, signing keys) and the protocol id, not just IK_A||IK_B.
 *
 * WHAT THIS DOES NOT FIX BY ITSELF: identity keys still come from Sentient's
 * server. A server that substitutes a whole identity (not just a prekey) is
 * detected only by identity verification (identity-verification.ts) and key
 * pinning (device-list.ts).
 */
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { canonicalBytes, fromB64, toB64 } from "../encoding/index.js";
import { hybridSigningInput, signHybrid, signingKeysFromSeeds, verifyHybrid } from "../business/core.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { pqProvider, wipe } from "./crypto-provider.js";
import { RATCHET_PROTOCOL, decrypt, decryptAsync, encrypt, encryptAsync, initInitiator, initInitiatorAsync, initResponder, type RatchetMessage, type RatchetState } from "./ratchet.js";
import { assertNotVault, handleOfRef, hasKeyVault, isVaultRef, keyVault, vaultRef } from "./key-vault.js";

export const PQXDH_PROTOCOL = "sentient-pqxdh-v0-experimental" as const;
export const EXPERIMENTAL = true as const;
const KDF_INFO = utf8ToBytes("Sentient_CURVE25519_SHA-256_MLKEM768_PQXDH-v0");
const SIGN_CONTEXT = `${PQXDH_PROTOCOL}/prekey`;
const INIT_CONTEXT = `${PQXDH_PROTOCOL}/initial-message`;
const IDENTITY_CONTEXT = `${PQXDH_PROTOCOL}/identity-binding`;

export class PqxdhError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "PqxdhError";
    this.code = code;
  }
}

type RandomSource = (length: number) => Uint8Array;
type SigningKeys = ReturnType<typeof signingKeysFromSeeds>;
type HybridSig = { ed25519: string; mlDsa: string };

/** A device's long-term identity: signing seeds plus an X25519 DH identity key. Stored by the app (secure storage). */
/**
 * Device identity secrets. Since 0.9.0 each private field may be a key-vault handle ("vault:<hex>", session/key-vault):
 * the key then never enters JavaScript, `pub` carries the public halves, and only the *Async functions accept it.
 */
export type DeviceIdentitySecrets = { userId: string; deviceId: string; ed25519Seed: string; mlDsaSeed: string; ikPriv: string; pub?: { ik: string; ed25519: string; mlDsa: string } };

/** Public identity as published and as pinned by peers. */
export type PublicIdentity = {
  userId: string;
  deviceId: string;
  ik: string;
  ed25519_public_key: string;
  ml_dsa_public_key: string;
  /** Hybrid signature binding ik to the signing keys, user and device. */
  binding: HybridSig;
};

export function newDeviceIdentity(userId: string, deviceId: string, rand: RandomSource = randomBytes): DeviceIdentitySecrets {
  return { userId, deviceId, ed25519Seed: toB64(rand(32)), mlDsaSeed: toB64(rand(32)), ikPriv: toB64(rand(32)) };
}

export function signingKeysOf(id: DeviceIdentitySecrets): SigningKeys {
  assertNotVault(id.ed25519Seed, id.mlDsaSeed, id.ikPriv);
  return signingKeysFromSeeds({ ed25519Seed: fromB64(id.ed25519Seed), mlDsaSeed: fromB64(id.mlDsaSeed) });
}

export function publicIdentity(id: DeviceIdentitySecrets): PublicIdentity {
  const keys = signingKeysOf(id);
  const fields = {
    userId: id.userId,
    deviceId: id.deviceId,
    ik: toB64(x25519.getPublicKey(fromB64(id.ikPriv))),
    ed25519_public_key: toB64(keys.ed25519PublicKey),
    ml_dsa_public_key: toB64(keys.mlDsaPublicKey),
  };
  return { ...fields, binding: signHybrid(IDENTITY_CONTEXT, fields, keys) };
}

/** Self-consistency of a published identity (its DH key is bound to its signing keys). It does NOT say the identity is genuine; see identity-verification.ts. */
export function verifyPublicIdentity(id: PublicIdentity): boolean {
  const { binding, ...fields } = id;
  return !!binding && verifyHybrid(IDENTITY_CONTEXT, fields, binding, id).both;
}

// --- Prekeys -------------------------------------------------------------------
export type SignedPrekey = { kind: "x25519-signed" | "x25519-one-time" | "mlkem768-signed" | "mlkem768-one-time"; id: string; pub: string; signature: HybridSig };
export type PrekeyBundle = {
  v: typeof PQXDH_PROTOCOL;
  identity: PublicIdentity;
  /** Protocols this device accepts, signed (downgrade protection). */
  capabilities: { protocols: string[]; signature: HybridSig };
  spk: SignedPrekey;
  pqspk: SignedPrekey;
  opk?: SignedPrekey;
  pqopk?: SignedPrekey;
};

/** Private prekey material the device keeps. One-time entries are deleted after use. */
export type PrekeyStore = {
  spk: { id: string; priv: string; createdAt?: string };
  /** seed: the 64-byte FIPS 203 seed (same secret as dk), kept so native providers can decapsulate. */
  pqspk: { id: string; dk: string; seed?: string; createdAt?: string };
  opks: Record<string, string>;
  pqopks: Record<string, string>;
  /** FIPS 203 seeds of the one-time ML-KEM prekeys (same secrets as pqopks), for native decapsulation. */
  pqSeeds?: Record<string, string>;
  /**
   * "<signed prekey id>|<hash>" of initial messages already accepted with only
   * last-resort prekeys (replay protection). Entries are dropped together with
   * their signed prekey (audit E-8), so a replay can never outlive the key it needs.
   */
  seenInitial: string[];
  /**
   * Signed prekeys replaced by rotateSignedPrekeys, kept for a grace period so
   * initial messages already in flight still open (audit E-3).
   */
  retired?: { spks: { id: string; priv: string; retiredAt: string }[]; pqspks: { id: string; dk: string; seed?: string; retiredAt: string }[] };
};
/**
 * Last-resort replay-cache lifecycle (finding I3C-F1, consolidated remediation).
 *
 * Before: one FIFO of 10,000 digests; the 10,001st last-resort acceptance under a still-live signed prekey EVICTED
 * the oldest digest, after which that earlier initial message was accepted again (replay -> duplicate session /
 * state reset for its genuine sender). A replay record could therefore expire while the key it needs was still live.
 *
 * Now a digest is NEVER evicted while its signed prekey is live; it is dropped only together with its SPK
 * (pruneRetiredPrekeys, audit E-8). Resources stay bounded by refusing instead of evicting:
 *   - at most MAX_SEEN_INITIAL_PER_SPK accepted last-resort initial messages per signed prekey, and
 *   - at most MAX_SEEN_INITIAL across all live signed prekeys.
 * A refusal is PqxdhError("replay_capacity") and happens before any one-time or signed prekey material is used;
 * the remedy is rotateSignedPrekeys (a fresh SPK has a fresh budget; the exhausted one keeps opening nothing new
 * and is pruned after its grace period). One-time-prekey sessions are unaffected (OPK deletion is their replay
 * protection). Reaching the bound legitimately would need 10,000 last-resort sessions on one SPK inside its
 * lifetime; reaching it is treated as abuse and fails closed.
 */
export const MAX_SEEN_INITIAL_PER_SPK = 10000;
export const MAX_SEEN_INITIAL = 30000;

function assertLastResortCapacity(store: PrekeyStore, spkId: string) {
  if (store.seenInitial.length >= MAX_SEEN_INITIAL) {
    throw new PqxdhError("replay_capacity", "Last-resort replay records are full; rotate the signed prekeys.");
  }
  const prefix = `${spkId}|`;
  let n = 0;
  for (const entry of store.seenInitial) if (entry.startsWith(prefix)) n += 1;
  if (n >= MAX_SEEN_INITIAL_PER_SPK) {
    throw new PqxdhError("replay_capacity", "Last-resort replay records for this signed prekey are full; rotate the signed prekeys.");
  }
}
/** Default grace period for a rotated signed prekey: initial messages addressed to it are accepted this long. */
export const SIGNED_PREKEY_GRACE_MS = 14 * 24 * 60 * 60 * 1000;
/** Recommended rotation interval for signed prekeys (the app schedules rotateSignedPrekeys). */
export const SIGNED_PREKEY_ROTATION_MS = 7 * 24 * 60 * 60 * 1000;
export const MAX_ONE_TIME_PREKEYS = 200;
/** Default signed capabilities: the whole session suite (audit E-1). */
export const DEFAULT_PROTOCOLS: readonly string[] = [PQXDH_PROTOCOL, RATCHET_PROTOCOL];

function signPrekey(identity: DeviceIdentitySecrets, kind: SignedPrekey["kind"], id: string, pub: Uint8Array): SignedPrekey {
  const fields = { v: PQXDH_PROTOCOL, kind, id, pub: toB64(pub), userId: identity.userId, deviceId: identity.deviceId };
  return { kind, id, pub: toB64(pub), signature: signHybrid(SIGN_CONTEXT, fields, signingKeysOf(identity)) };
}

/** Public check of a device's signed prekey against its (pinned) identity, e.g. before sealing to its signed ML-KEM prekey. */
export function verifySignedPrekey(identity: PublicIdentity, prekey: SignedPrekey | undefined, kind: SignedPrekey["kind"]): boolean {
  return verifyPrekey(identity, prekey, kind);
}

function verifyPrekey(identity: PublicIdentity, prekey: SignedPrekey | undefined, kind: SignedPrekey["kind"]): boolean {
  if (!prekey || prekey.kind !== kind) return false;
  const fields = { v: PQXDH_PROTOCOL, kind, id: prekey.id, pub: prekey.pub, userId: identity.userId, deviceId: identity.deviceId };
  return verifyHybrid(SIGN_CONTEXT, fields, prekey.signature, identity).both;
}

/** Creates a device's prekeys. Returns the private store and a function to publish bundles (one one-time key of each kind per bundle). */
export function generatePrekeys(identity: DeviceIdentitySecrets, opts: { oneTimeCount?: number; protocols?: string[]; rand?: RandomSource } = {}) {
  const rand = opts.rand ?? randomBytes;
  const count = opts.oneTimeCount ?? 20;
  const spkPriv = rand(32);
  const pqspkSeed = rand(64);
  const pqspk = ml_kem768.keygen(pqspkSeed);
  const store: PrekeyStore = { spk: { id: "spk-" + bytesToHex(rand(8)), priv: toB64(spkPriv) }, pqspk: { id: "pqspk-" + bytesToHex(rand(8)), dk: toB64(pqspk.secretKey), seed: toB64(pqspkSeed) }, opks: {}, pqopks: {}, pqSeeds: {}, seenInitial: [] };
  const opkPublic: SignedPrekey[] = [];
  const pqopkPublic: SignedPrekey[] = [];
  for (let i = 0; i < count; i++) {
    const opkPriv = rand(32);
    const opkId = "opk-" + bytesToHex(rand(8));
    store.opks[opkId] = toB64(opkPriv);
    opkPublic.push(signPrekey(identity, "x25519-one-time", opkId, x25519.getPublicKey(opkPriv)));
    const pqSeed = rand(64);
    const pq = ml_kem768.keygen(pqSeed);
    const pqId = "pqopk-" + bytesToHex(rand(8));
    store.pqopks[pqId] = toB64(pq.secretKey);
    (store.pqSeeds ||= {})[pqId] = toB64(pqSeed);
    pqopkPublic.push(signPrekey(identity, "mlkem768-one-time", pqId, pq.publicKey));
  }
  const protocols = opts.protocols ?? [...DEFAULT_PROTOCOLS];
  const capabilities = signCapabilities(identity, protocols);
  const base = {
    v: PQXDH_PROTOCOL,
    identity: publicIdentity(identity),
    capabilities,
    spk: signPrekey(identity, "x25519-signed", store.spk.id, x25519.getPublicKey(spkPriv)),
    pqspk: signPrekey(identity, "mlkem768-signed", store.pqspk.id, pqspk.publicKey),
  } as const;
  return {
    store,
    /** The server hands out each one-time key at most once; the index stands in for that here. */
    bundle(index?: number): PrekeyBundle {
      return { ...base, ...(index !== undefined && opkPublic[index] ? { opk: opkPublic[index], pqopk: pqopkPublic[index] } : {}) };
    },
  };
}

export function signCapabilities(identity: DeviceIdentitySecrets, protocols: string[] = [...DEFAULT_PROTOCOLS]): PrekeyBundle["capabilities"] {
  return { protocols, signature: signHybrid(`${PQXDH_PROTOCOL}/capabilities`, { protocols, userId: identity.userId, deviceId: identity.deviceId }, signingKeysOf(identity)) };
}

/** Assembles a bundle from published parts (as the server stores and hands them out). */
export function buildBundle(parts: { identity: PublicIdentity; capabilities: PrekeyBundle["capabilities"]; spk: SignedPrekey; pqspk: SignedPrekey; opk?: SignedPrekey; pqopk?: SignedPrekey }): PrekeyBundle {
  return { v: PQXDH_PROTOCOL, identity: parts.identity, capabilities: parts.capabilities, spk: parts.spk, pqspk: parts.pqspk, ...(parts.opk ? { opk: parts.opk } : {}), ...(parts.pqopk ? { pqopk: parts.pqopk } : {}) };
}

/**
 * Rotates the signed X25519 and ML-KEM last-resort prekeys (audit E-3). The
 * previous ones are retired, not deleted, and keep opening initial messages
 * for graceMs. Returns the NEW store (input untouched) and the public parts to
 * upload. Expired retired keys (and their replay records) are pruned.
 */
export function rotateSignedPrekeys(identity: DeviceIdentitySecrets, input: PrekeyStore, opts: { rand?: RandomSource; now?: Date; graceMs?: number } = {}) {
  const rand = opts.rand ?? randomBytes;
  const now = opts.now ?? new Date();
  const store: PrekeyStore = JSON.parse(JSON.stringify(input));
  const retired = store.retired ?? { spks: [], pqspks: [] };
  retired.spks.push({ id: store.spk.id, priv: store.spk.priv, retiredAt: now.toISOString() });
  retired.pqspks.push({ id: store.pqspk.id, dk: store.pqspk.dk, ...(store.pqspk.seed ? { seed: store.pqspk.seed } : {}), retiredAt: now.toISOString() });
  store.retired = retired;
  const spkPriv = rand(32);
  const pqSeed = rand(64);
  const pq = ml_kem768.keygen(pqSeed);
  store.spk = { id: "spk-" + bytesToHex(rand(8)), priv: toB64(spkPriv), createdAt: now.toISOString() };
  store.pqspk = { id: "pqspk-" + bytesToHex(rand(8)), dk: toB64(pq.secretKey), seed: toB64(pqSeed), createdAt: now.toISOString() };
  return {
    store: pruneRetiredPrekeys(store, now, opts.graceMs),
    spk: signPrekey(identity, "x25519-signed", store.spk.id, x25519.getPublicKey(spkPriv)),
    pqspk: signPrekey(identity, "mlkem768-signed", store.pqspk.id, pq.publicKey),
  };
}

/** Drops retired signed prekeys older than graceMs and the replay records bound to them. Pure. */
export function pruneRetiredPrekeys(input: PrekeyStore, now = new Date(), graceMs = SIGNED_PREKEY_GRACE_MS): PrekeyStore {
  const store: PrekeyStore = JSON.parse(JSON.stringify(input));
  if (!store.retired) return store;
  const alive = (at: string) => now.getTime() - Date.parse(at) < graceMs;
  store.retired.spks = store.retired.spks.filter((k) => alive(k.retiredAt));
  store.retired.pqspks = store.retired.pqspks.filter((k) => alive(k.retiredAt));
  const liveSpks = new Set([store.spk.id, ...store.retired.spks.map((k) => k.id)]);
  store.seenInitial = store.seenInitial.filter((entry) => liveSpks.has(entry.split("|")[0]));
  return store;
}

/** Adds one-time prekeys (replenishment). Returns the NEW store and the signed public keys to upload. */
export function addOneTimePrekeys(identity: DeviceIdentitySecrets, input: PrekeyStore, count: number, rand: RandomSource = randomBytes) {
  if (!Number.isSafeInteger(count) || count < 1) throw new PqxdhError("prekey_count");
  const store: PrekeyStore = JSON.parse(JSON.stringify(input));
  if (Object.keys(store.opks).length + count > MAX_ONE_TIME_PREKEYS) throw new PqxdhError("prekey_count", "Too many one-time prekeys.");
  const opks: SignedPrekey[] = [];
  const pqopks: SignedPrekey[] = [];
  for (let i = 0; i < count; i++) {
    const opkPriv = rand(32);
    const opkId = "opk-" + bytesToHex(rand(8));
    store.opks[opkId] = toB64(opkPriv);
    opks.push(signPrekey(identity, "x25519-one-time", opkId, x25519.getPublicKey(opkPriv)));
    const pqSeed = rand(64);
    const pq = ml_kem768.keygen(pqSeed);
    const pqId = "pqopk-" + bytesToHex(rand(8));
    store.pqopks[pqId] = toB64(pq.secretKey);
    (store.pqSeeds ||= {})[pqId] = toB64(pqSeed);
    pqopks.push(signPrekey(identity, "mlkem768-one-time", pqId, pq.publicKey));
  }
  return { store, opks, pqopks };
}

/**
 * Same result format as addOneTimePrekeys, but the ML-KEM key generation and
 * the ML-DSA signatures run on the registered async provider (native worker
 * threads on phones), so a batch of prekeys never blocks the UI thread.
 * Ed25519 and X25519 stay in JavaScript (sub-millisecond).
 */
export async function addOneTimePrekeysAsync(identity: DeviceIdentitySecrets, input: PrekeyStore, count: number, rand: RandomSource = randomBytes) {
  if (!Number.isSafeInteger(count) || count < 1) throw new PqxdhError("prekey_count");
  const store: PrekeyStore = JSON.parse(JSON.stringify(input));
  if (Object.keys(store.opks).length + count > MAX_ONE_TIME_PREKEYS) throw new PqxdhError("prekey_count", "Too many one-time prekeys.");
  const signAsync = (kind: SignedPrekey["kind"], id: string, pub: Uint8Array) => signPrekeyAsync(identity, kind, id, pub);
  const opks: SignedPrekey[] = [];
  const pqopks: SignedPrekey[] = [];
  for (let i = 0; i < count; i++) {
    // Vault-held identities keep one-time X25519 and ML-KEM prekeys in the vault too (destroyed when consumed).
    const opk = await newX25519Prekey(identity, rand, true);
    const opkId = "opk-" + bytesToHex(rand(8));
    store.opks[opkId] = opk.priv;
    const pq = await newPqPrekey(identity, rand);
    const pqId = "pqopk-" + bytesToHex(rand(8));
    store.pqopks[pqId] = pq.dk ?? pq.seed;
    (store.pqSeeds ||= {})[pqId] = pq.seed;
    const [o, q] = await Promise.all([signAsync("x25519-one-time", opkId, opk.pub), signAsync("mlkem768-one-time", pqId, pq.pub)]);
    opks.push(o);
    pqopks.push(q);
  }
  return { store, opks, pqopks };
}

/** verifyPublicIdentity with the ML-DSA half on the async provider. */
export async function verifyPublicIdentityAsync(id: PublicIdentity): Promise<boolean> {
  const { binding, ...fields } = id;
  if (!binding) return false;
  const message = hybridSigningInput(IDENTITY_CONTEXT, fields);
  let edOk = false;
  try {
    edOk = ed25519.verify(fromB64(binding.ed25519), message, fromB64(id.ed25519_public_key));
  } catch {
    edOk = false;
  }
  if (!edOk) return false;
  return pqProvider().mlDsa65Verify(fromB64(id.ml_dsa_public_key), message, fromB64(binding.mlDsa));
}

/** Public signed prekeys of the CURRENT store (re-publish after a restart). */
export function publicSignedPrekeys(identity: DeviceIdentitySecrets, store: PrekeyStore) {
  return {
    spk: signPrekey(identity, "x25519-signed", store.spk.id, x25519.getPublicKey(fromB64(store.spk.priv))),
    pqspk: signPrekey(identity, "mlkem768-signed", store.pqspk.id, ml_kem768.getPublicKey(fromB64(store.pqspk.dk))),
  };
}

export function verifyCapabilities(bundle: PrekeyBundle): string[] | null {
  const c = bundle.capabilities;
  if (!c || !Array.isArray(c.protocols)) return null;
  const ok = verifyHybrid(`${PQXDH_PROTOCOL}/capabilities`, { protocols: c.protocols, userId: bundle.identity.userId, deviceId: bundle.identity.deviceId }, c.signature, bundle.identity).both;
  return ok ? [...c.protocols] : null;
}

// --- Key agreement ---------------------------------------------------------------
function sessionAd(initiator: PublicIdentity, responder: PublicIdentity) {
  const strip = (p: PublicIdentity) => ({ userId: p.userId, deviceId: p.deviceId, ik: p.ik, ed: p.ed25519_public_key, mldsa: p.ml_dsa_public_key });
  return canonicalBytes({ v: PQXDH_PROTOCOL, initiator: strip(initiator), responder: strip(responder) });
}

function deriveSk(dhs: Uint8Array[], ss: Uint8Array) {
  const ikm = concatBytes(new Uint8Array(32).fill(0xff), ...dhs, ss);
  const sk = hkdf(sha256, ikm, new Uint8Array(32), KDF_INFO, 64);
  return { skEc: sk.slice(0, 32), skPq: sk.slice(32) };
}

export type InitialMessage = {
  v: typeof PQXDH_PROTOCOL;
  initiator: PublicIdentity;
  responder: { userId: string; deviceId: string; ik: string };
  ek: string;
  spkId: string;
  opkId?: string;
  pqpkId: string;
  pqpkKind: "mlkem768-signed" | "mlkem768-one-time";
  pqct: string;
  first: RatchetMessage;
  signature: HybridSig;
};

/**
 * Initiator: verify the responder's bundle against the identity the caller
 * EXPECTS (pinned or verified), run the key agreement, and encrypt the first
 * message. Throws on any verification failure; never falls back silently.
 */
export function initiate(params: {
  self: DeviceIdentitySecrets;
  bundle: PrekeyBundle;
  expectedResponder: PublicIdentity;
  plaintext: string;
  rand?: RandomSource;
  pqEpochInterval?: number;
}): { state: RatchetState; message: InitialMessage } {
  const rand = params.rand ?? randomBytes;
  const b = params.bundle;
  if (!b || b.v !== PQXDH_PROTOCOL) throw new PqxdhError("bundle_version");
  const exp = params.expectedResponder;
  if (b.identity.ik !== exp.ik || b.identity.ed25519_public_key !== exp.ed25519_public_key || b.identity.ml_dsa_public_key !== exp.ml_dsa_public_key || b.identity.userId !== exp.userId || b.identity.deviceId !== exp.deviceId) {
    throw new PqxdhError("identity_mismatch", "The bundle's identity is not the expected one (possible key substitution).");
  }
  if (!verifyPublicIdentity(b.identity)) throw new PqxdhError("identity_binding");
  if (!verifyPrekey(b.identity, b.spk, "x25519-signed")) throw new PqxdhError("spk_signature");
  if (!verifyPrekey(b.identity, b.pqspk, "mlkem768-signed")) throw new PqxdhError("pqspk_signature");
  const protocols = verifyCapabilities(b);
  if (!protocols || !protocols.includes(PQXDH_PROTOCOL)) throw new PqxdhError("capabilities");
  const useOpk = b.opk && verifyPrekey(b.identity, b.opk, "x25519-one-time") ? b.opk : undefined;
  const pqpk = b.pqopk && verifyPrekey(b.identity, b.pqopk, "mlkem768-one-time") ? b.pqopk : b.pqspk;
  if (b.opk && !useOpk) throw new PqxdhError("opk_signature");
  if (b.pqopk && pqpk !== b.pqopk) throw new PqxdhError("pqopk_signature");

  const ikA = fromB64(params.self.ikPriv);
  const ekPriv = rand(32);
  const ekPub = x25519.getPublicKey(ekPriv);
  const spkB = fromB64(b.spk.pub);
  const dhs = [x25519.getSharedSecret(ikA, spkB), x25519.getSharedSecret(ekPriv, fromB64(b.identity.ik)), x25519.getSharedSecret(ekPriv, spkB)];
  if (useOpk) dhs.push(x25519.getSharedSecret(ekPriv, fromB64(useOpk.pub)));
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(fromB64(pqpk.pub), rand(32));
  const { skEc, skPq } = deriveSk(dhs, sharedSecret);
  const me = publicIdentity(params.self);
  const ad = sessionAd(me, b.identity);
  let state = initInitiator({ skEc, skPq, responderRatchetPub: spkB, ad, rand, pqEpochInterval: params.pqEpochInterval });
  const first = encrypt(state, params.plaintext, rand);
  state = first.state;
  const unsigned = {
    v: PQXDH_PROTOCOL,
    initiator: me,
    responder: { userId: b.identity.userId, deviceId: b.identity.deviceId, ik: b.identity.ik },
    ek: toB64(ekPub),
    spkId: b.spk.id,
    ...(useOpk ? { opkId: useOpk.id } : {}),
    pqpkId: pqpk.id,
    pqpkKind: pqpk.kind as InitialMessage["pqpkKind"],
    pqct: toB64(cipherText),
    first: first.message,
  };
  return { state, message: { ...unsigned, signature: signHybrid(INIT_CONTEXT, unsigned, signingKeysOf(params.self)) } };
}

/**
 * Responder: authenticate the initiator against the identity the caller
 * expects for that account/device (pinned, verified, or first-seen per the
 * app's policy), consume one-time prekeys, derive the session and decrypt the
 * first message. Returns the NEW prekey store (one-time keys removed).
 */
export function respond(params: {
  self: DeviceIdentitySecrets;
  store: PrekeyStore;
  message: InitialMessage;
  expectedInitiator: PublicIdentity;
  rand?: RandomSource;
  pqEpochInterval?: number;
  /** When given, retired signed prekeys older than graceMs are pruned first (and refused). */
  now?: Date;
  graceMs?: number;
}): { state: RatchetState; store: PrekeyStore; plaintext: string } {
  const m = params.message;
  if (!m || m.v !== PQXDH_PROTOCOL) throw new PqxdhError("message_version");
  const me = publicIdentity(params.self);
  if (m.responder?.ik !== me.ik || m.responder.userId !== me.userId || m.responder.deviceId !== me.deviceId) throw new PqxdhError("wrong_recipient");
  const exp = params.expectedInitiator;
  if (m.initiator.ik !== exp.ik || m.initiator.ed25519_public_key !== exp.ed25519_public_key || m.initiator.ml_dsa_public_key !== exp.ml_dsa_public_key || m.initiator.userId !== exp.userId || m.initiator.deviceId !== exp.deviceId) {
    throw new PqxdhError("identity_mismatch", "The initiator is not the expected identity.");
  }
  if (!verifyPublicIdentity(m.initiator)) throw new PqxdhError("identity_binding");
  const { signature, ...unsigned } = m;
  if (!signature || !verifyHybrid(INIT_CONTEXT, unsigned, signature, m.initiator).both) throw new PqxdhError("initiator_signature");
  const store: PrekeyStore = params.now ? pruneRetiredPrekeys(params.store, params.now, params.graceMs) : JSON.parse(JSON.stringify(params.store));
  const spkEntry = m.spkId === store.spk.id ? store.spk : store.retired?.spks.find((k) => k.id === m.spkId);
  if (!spkEntry) throw new PqxdhError("unknown_spk", "Signed prekey unknown or expired.");
  const digest = `${m.spkId}|${bytesToHex(sha256(canonicalBytes(unsigned)))}`;
  const lastResortOnly = !m.opkId && m.pqpkKind === "mlkem768-signed";
  if (lastResortOnly && store.seenInitial.includes(digest)) throw new PqxdhError("replay", "Initial message replayed.");
  if (lastResortOnly) assertLastResortCapacity(store, m.spkId);

  let opkPriv: Uint8Array | undefined;
  if (m.opkId) {
    const k = store.opks[m.opkId];
    if (!k) throw new PqxdhError("opk_used", "One-time prekey unknown or already used (replay).");
    opkPriv = fromB64(k);
    delete store.opks[m.opkId];
  }
  let dk: Uint8Array;
  if (m.pqpkKind === "mlkem768-one-time") {
    const k = store.pqopks[m.pqpkId];
    if (!k) throw new PqxdhError("pqopk_used");
    dk = fromB64(k);
    delete store.pqopks[m.pqpkId];
    if (store.pqSeeds) delete store.pqSeeds[m.pqpkId];
  } else {
    const pqEntry = m.pqpkId === store.pqspk.id ? store.pqspk : store.retired?.pqspks.find((k) => k.id === m.pqpkId);
    if (!pqEntry) throw new PqxdhError("unknown_pqspk");
    dk = fromB64(pqEntry.dk);
  }
  const ikB = fromB64(params.self.ikPriv);
  const spkPriv = fromB64(spkEntry.priv);
  const ekA = fromB64(m.ek);
  const dhs = [x25519.getSharedSecret(spkPriv, fromB64(m.initiator.ik)), x25519.getSharedSecret(ikB, ekA), x25519.getSharedSecret(spkPriv, ekA)];
  if (opkPriv) dhs.push(x25519.getSharedSecret(opkPriv, ekA));
  const ct = fromB64(m.pqct);
  if (ct.length !== 1088) throw new PqxdhError("pqct_length");
  const ss = ml_kem768.decapsulate(ct, dk);
  const { skEc, skPq } = deriveSk(dhs, ss);
  const ad = sessionAd(m.initiator, me);
  const state = initResponder({ skEc, skPq, ratchetKeyPair: { pub: x25519.getPublicKey(spkPriv), priv: spkPriv }, ad, pqEpochInterval: params.pqEpochInterval });
  const opened = decrypt(state, m.first, params.rand);
  if (lastResortOnly) {
    // Never evicted while the SPK is live (I3C-F1); capacity was checked before any key material was used.
    store.seenInitial.push(digest);
  }
  return { state: opened.state as RatchetState, store, plaintext: opened.plaintext };
}

// --- Asynchronous session setup (native provider) -------------------------------------------
/*
 * initiateAsync / respondAsync run the SAME protocol as initiate / respond (same checks, same
 * transcript, same KDF, same wire format) with the expensive primitives on the registered
 * async provider (crypto-provider.ts): every ML-DSA-65 verification and signature, ML-KEM-768
 * encapsulation, and ML-KEM-768 decapsulation when the prekey seed (FIPS 203) is stored.
 * Ed25519 and X25519 stay on Noble (sub-millisecond). Interoperable with the sync functions in
 * both directions (test/pqxdh-async.test.mjs). Intermediate secrets are zeroed after use.
 */
async function verifyHybridAsync(context: string, fields: Record<string, unknown>, signature: { ed25519?: string; mlDsa?: string } | undefined, identity: PublicIdentity): Promise<boolean> {
  if (!signature?.ed25519 || !signature?.mlDsa) return false;
  const message = hybridSigningInput(context, fields);
  try {
    if (!ed25519.verify(fromB64(signature.ed25519), message, fromB64(identity.ed25519_public_key))) return false;
  } catch {
    return false;
  }
  return pqProvider().mlDsa65Verify(fromB64(identity.ml_dsa_public_key), message, fromB64(signature.mlDsa));
}

async function signHybridAsync(context: string, fields: Record<string, unknown>, self: DeviceIdentitySecrets) {
  const message = hybridSigningInput(context, fields);
  return signMessageAsync(self, message);
}

/** Hybrid signature over a prepared signing input with this identity (vault handles or raw seeds). */
async function signMessageAsync(self: DeviceIdentitySecrets, message: Uint8Array): Promise<{ ed25519: string; mlDsa: string }> {
  if (isVaultRef(self.ed25519Seed) || isVaultRef(self.mlDsaSeed)) {
    if (!isVaultRef(self.ed25519Seed) || !isVaultRef(self.mlDsaSeed)) throw new PqxdhError("vault_partial", "Both signing keys must be in the vault.");
    const [ed, ml] = await Promise.all([keyVault().sign(handleOfRef(self.ed25519Seed), message), keyVault().sign(handleOfRef(self.mlDsaSeed), message)]);
    return { ed25519: toB64(ed), mlDsa: toB64(ml) };
  }
  const keys = signingKeysOf(self);
  const mlDsa = await pqProvider().mlDsa65Sign(fromB64(self.mlDsaSeed), message);
  return { ed25519: toB64(ed25519.sign(message, keys.ed25519PrivateKey)), mlDsa: toB64(mlDsa) };
}

/**
 * Contexts the GENERIC signing API may sign under (finding I3C-F2, consolidated remediation).
 *
 * The device identity keys also sign the PQXDH prekeys, the initial message and the identity binding. The I3
 * results P6 / P3-t / P4 assume no other component signs attacker-influenced data under those contexts with the
 * same keys (PV-P6-CTX). Before this list, `signHybridWithIdentityAsync` and the `signHybrid` secret-op accepted
 * ANY caller-chosen context, so that separation was a property of today's callers, not of the API. It is now
 * enforced here: only these explicitly reviewed protocol contexts are accepted, and the PQXDH-reserved prefix is
 * refused unconditionally. A new caller must add its own constant, protocol-unique context to this list (and to
 * the context-separation review), never reuse another protocol's.
 *   - device-list statements:  `${DEVICE_LIST_PROTOCOL}/statement` (device-list.ts:43)
 *   - call key binding:        CALL_KEY_BINDING (sentient-app lib/e2ee-session/engine.ts:110)
 * The PQXDH module itself signs through the private `signHybridAsync`, which this check does not affect.
 */
export const GENERIC_SIGNING_CONTEXTS: ReadonlySet<string> = new Set([
  "sentient-device-list-v0-experimental/statement",
  "sentient-call-key-binding-v0-experimental",
]);
const RESERVED_CONTEXT_PREFIX = `${PQXDH_PROTOCOL}/`;

export function assertGenericSigningContext(context: unknown): asserts context is string {
  if (typeof context !== "string" || context.startsWith(RESERVED_CONTEXT_PREFIX) || context === PQXDH_PROTOCOL) {
    throw new PqxdhError("signing_context_reserved", "This signing context is reserved for PQXDH.");
  }
  if (!GENERIC_SIGNING_CONTEXTS.has(context)) {
    throw new PqxdhError("signing_context_not_permitted", "This signing context is not permitted for generic identity signing.");
  }
}

/** Generic hybrid signing with an identity for other modules (device lists, call bindings). Context-restricted. */
export async function signHybridWithIdentityAsync(context: string, fields: Record<string, unknown>, self: DeviceIdentitySecrets) {
  assertGenericSigningContext(context);
  return signHybridAsync(context, fields, self);
}

/** X25519 with a private key given as a vault handle, raw base64, or bytes. */
async function dhAny(priv: string | Uint8Array, pub: Uint8Array): Promise<Uint8Array> {
  if (typeof priv === "string" && isVaultRef(priv)) return keyVault().x25519(handleOfRef(priv), pub);
  const raw = typeof priv === "string" ? fromB64(priv) : priv;
  const p = pqProvider();
  return p.x25519 ? p.x25519(raw, pub) : x25519.getSharedSecret(raw, pub);
}
async function decapAny(ref: { seed?: string; dk?: string }, ct: Uint8Array): Promise<Uint8Array> {
  if (ref.seed && isVaultRef(ref.seed)) return keyVault().mlKemDecapsulate(handleOfRef(ref.seed), ct);
  const p = pqProvider();
  if (ref.seed && p.mlKem768DecapsulateSeed) return p.mlKem768DecapsulateSeed(fromB64(ref.seed), ct);
  if (ref.dk && !isVaultRef(ref.dk)) return ml_kem768.decapsulate(ct, fromB64(ref.dk));
  if (ref.seed) return ml_kem768.decapsulate(ct, ml_kem768.keygen(fromB64(ref.seed)).secretKey);
  throw new PqxdhError("pq_key_missing");
}

// --- Key vault (0.9.0, F-10 / PMA-09) -----------------------------------------------------------------
/** A new identity whose private keys are generated INSIDE the registered key vault (never in JavaScript). */
export async function newDeviceIdentityAsync(userId: string, deviceId: string, opts: { label?: string } = {}): Promise<DeviceIdentitySecrets> {
  if (!hasKeyVault()) return newDeviceIdentity(userId, deviceId);
  const v = keyVault();
  const label = opts.label ?? `${userId}:${deviceId}`;
  const [ik, ed, ml] = await Promise.all([v.generate("x25519", { label: `${label}:ik` }), v.generate("ed25519", { label: `${label}:ed25519` }), v.generate("mldsa65", { label: `${label}:mldsa65` })]);
  return { userId, deviceId, ikPriv: vaultRef(ik.handle), ed25519Seed: vaultRef(ed.handle), mlDsaSeed: vaultRef(ml.handle), pub: { ik: toB64(ik.publicKey), ed25519: toB64(ed.publicKey), mlDsa: toB64(ml.publicKey) } };
}

/**
 * Moves an existing JavaScript-held identity into the vault (one-time migration). The vault keys are checked to
 * have exactly the old public keys before the caller replaces its stored secrets; on any mismatch the imported keys
 * are destroyed and the old identity stays as it was (an interrupted migration simply runs again).
 */
export async function migrateIdentityToVault(id: DeviceIdentitySecrets, opts: { label?: string } = {}): Promise<DeviceIdentitySecrets> {
  if (isVaultRef(id.ikPriv) && isVaultRef(id.ed25519Seed) && isVaultRef(id.mlDsaSeed)) return id;
  const v = keyVault();
  const label = opts.label ?? `${id.userId}:${id.deviceId}`;
  const expected = { ik: toB64(x25519.getPublicKey(fromB64(id.ikPriv))), ...((k) => ({ ed25519: toB64(k.ed25519PublicKey), mlDsa: toB64(k.mlDsaPublicKey) }))(signingKeysOf(id)) };
  const raw = [fromB64(id.ikPriv), fromB64(id.ed25519Seed), fromB64(id.mlDsaSeed)];
  const created: string[] = [];
  try {
    const ik = await v.importKey("x25519", raw[0], { label: `${label}:ik` });
    created.push(ik.handle);
    const ed = await v.importKey("ed25519", raw[1], { label: `${label}:ed25519` });
    created.push(ed.handle);
    const ml = await v.importKey("mldsa65", raw[2], { label: `${label}:mldsa65` });
    created.push(ml.handle);
    const got = { ik: toB64(ik.publicKey), ed25519: toB64(ed.publicKey), mlDsa: toB64(ml.publicKey) };
    if (got.ik !== expected.ik || got.ed25519 !== expected.ed25519 || got.mlDsa !== expected.mlDsa) throw new PqxdhError("vault_migration", "Imported keys do not match the identity.");
    return { userId: id.userId, deviceId: id.deviceId, ikPriv: vaultRef(ik.handle), ed25519Seed: vaultRef(ed.handle), mlDsaSeed: vaultRef(ml.handle), pub: got };
  } catch (error) {
    for (const h of created) await v.destroy(h).catch(() => {});
    throw error;
  } finally {
    raw.forEach((r) => r.fill(0));
  }
}

function publicHalves(id: DeviceIdentitySecrets): { ik: string; ed25519: string; mlDsa: string } {
  if (id.pub) return id.pub;
  const keys = signingKeysOf(id);
  return { ik: toB64(x25519.getPublicKey(fromB64(id.ikPriv))), ed25519: toB64(keys.ed25519PublicKey), mlDsa: toB64(keys.mlDsaPublicKey) };
}

export async function publicIdentityAsync(id: DeviceIdentitySecrets): Promise<PublicIdentity> {
  const p = publicHalves(id);
  const fields = { userId: id.userId, deviceId: id.deviceId, ik: p.ik, ed25519_public_key: p.ed25519, ml_dsa_public_key: p.mlDsa };
  return { ...fields, binding: (await signHybridAsync(IDENTITY_CONTEXT, fields, id)) as PublicIdentity["binding"] };
}

async function signPrekeyAsync(identity: DeviceIdentitySecrets, kind: SignedPrekey["kind"], id: string, pub: Uint8Array): Promise<SignedPrekey> {
  const fields = { v: PQXDH_PROTOCOL, kind, id, pub: toB64(pub), userId: identity.userId, deviceId: identity.deviceId };
  return { kind, id, pub: toB64(pub), signature: (await signHybridAsync(SIGN_CONTEXT, fields, identity)) as SignedPrekey["signature"] };
}

export async function signCapabilitiesAsync(identity: DeviceIdentitySecrets, protocols: string[] = [...DEFAULT_PROTOCOLS]): Promise<PrekeyBundle["capabilities"]> {
  return { protocols, signature: (await signHybridAsync(`${PQXDH_PROTOCOL}/capabilities`, { protocols, userId: identity.userId, deviceId: identity.deviceId }, identity)) as PrekeyBundle["capabilities"]["signature"] };
}

/** A new ML-KEM-768 key for a prekey: in the vault when the identity is vault-held, else raw seed. */
async function newPqPrekey(identity: DeviceIdentitySecrets, rand: RandomSource): Promise<{ seed: string; dk?: string; pub: Uint8Array }> {
  if (isVaultRef(identity.ikPriv) && hasKeyVault()) {
    const k = await keyVault().generate("mlkem768");
    return { seed: vaultRef(k.handle), dk: vaultRef(k.handle), pub: k.publicKey };
  }
  const seed = rand(64);
  const kp = await pqProvider().mlKem768Keygen(seed);
  return { seed: toB64(seed), dk: toB64(kp.secretKey), pub: kp.publicKey };
}
async function newX25519Prekey(identity: DeviceIdentitySecrets, rand: RandomSource, persist: boolean): Promise<{ priv: string; pub: Uint8Array }> {
  if (persist && isVaultRef(identity.ikPriv) && hasKeyVault()) {
    const k = await keyVault().generate("x25519");
    return { priv: vaultRef(k.handle), pub: k.publicKey };
  }
  const priv = rand(32);
  return { priv: toB64(priv), pub: x25519.getPublicKey(priv) };
}

/**
 * generatePrekeys for vault-held identities. The signed X25519 prekey stays in JavaScript (it is also the first
 * Double Ratchet key pair and is rotated weekly); ML-KEM prekeys and one-time X25519 prekeys are vault keys.
 */
export async function generatePrekeysAsync(identity: DeviceIdentitySecrets, opts: { oneTimeCount?: number; protocols?: string[]; rand?: RandomSource } = {}) {
  const rand = opts.rand ?? randomBytes;
  const spkPriv = rand(32);
  const pq = await newPqPrekey(identity, rand);
  let store: PrekeyStore = { spk: { id: "spk-" + bytesToHex(rand(8)), priv: toB64(spkPriv) }, pqspk: { id: "pqspk-" + bytesToHex(rand(8)), dk: pq.dk ?? pq.seed, seed: pq.seed, pub: toB64(pq.pub) } as PrekeyStore["pqspk"], opks: {}, pqopks: {}, pqSeeds: {}, seenInitial: [] };
  let opks: SignedPrekey[] = [];
  let pqopks: SignedPrekey[] = [];
  if ((opts.oneTimeCount ?? 20) > 0) ({ store, opks, pqopks } = await addOneTimePrekeysAsync(identity, store, opts.oneTimeCount ?? 20, rand));
  const [identityPub, capabilities, spk, pqspk] = await Promise.all([publicIdentityAsync(identity), signCapabilitiesAsync(identity, opts.protocols ?? [...DEFAULT_PROTOCOLS]), signPrekeyAsync(identity, "x25519-signed", store.spk.id, x25519.getPublicKey(spkPriv)), signPrekeyAsync(identity, "mlkem768-signed", store.pqspk.id, pq.pub)]);
  const base = { v: PQXDH_PROTOCOL, identity: identityPub, capabilities, spk, pqspk } as const;
  return {
    store,
    bundle(index?: number): PrekeyBundle {
      return { ...base, ...(index !== undefined && opks[index] ? { opk: opks[index], pqopk: pqopks[index] } : {}) };
    },
  };
}

export async function rotateSignedPrekeysAsync(identity: DeviceIdentitySecrets, input: PrekeyStore, opts: { rand?: RandomSource; now?: Date; graceMs?: number } = {}) {
  const rand = opts.rand ?? randomBytes;
  const now = opts.now ?? new Date();
  const store: PrekeyStore = JSON.parse(JSON.stringify(input));
  const retired = store.retired ?? { spks: [], pqspks: [] };
  retired.spks.push({ id: store.spk.id, priv: store.spk.priv, retiredAt: now.toISOString() });
  retired.pqspks.push({ id: store.pqspk.id, dk: store.pqspk.dk, ...(store.pqspk.seed ? { seed: store.pqspk.seed } : {}), retiredAt: now.toISOString() });
  store.retired = retired;
  const spkPriv = rand(32);
  const pq = await newPqPrekey(identity, rand);
  store.spk = { id: "spk-" + bytesToHex(rand(8)), priv: toB64(spkPriv), createdAt: now.toISOString() };
  store.pqspk = { id: "pqspk-" + bytesToHex(rand(8)), dk: pq.dk ?? pq.seed, seed: pq.seed, pub: toB64(pq.pub), createdAt: now.toISOString() } as PrekeyStore["pqspk"];
  const pruned = pruneRetiredPrekeys(store, now, opts.graceMs);
  // Pruned retired vault keys: the caller destroys them with releaseVaultKeys(input, store) after persisting.
  return { store: pruned, spk: await signPrekeyAsync(identity, "x25519-signed", store.spk.id, x25519.getPublicKey(spkPriv)), pqspk: await signPrekeyAsync(identity, "mlkem768-signed", store.pqspk.id, pq.pub) };
}

export async function publicSignedPrekeysAsync(identity: DeviceIdentitySecrets, store: PrekeyStore) {
  const pq = store.pqspk as PrekeyStore["pqspk"] & { pub?: string };
  const pqPub = pq.pub ? fromB64(pq.pub) : ml_kem768.getPublicKey(fromB64(pq.dk));
  return { spk: await signPrekeyAsync(identity, "x25519-signed", store.spk.id, x25519.getPublicKey(fromB64(store.spk.priv))), pqspk: await signPrekeyAsync(identity, "mlkem768-signed", store.pqspk.id, pqPub) };
}

const vaultRefsOf = (s: PrekeyStore) => {
  const out = new Set<string>();
  const add = (v: unknown) => isVaultRef(v) && out.add(v);
  add(s.pqspk?.seed);
  add(s.pqspk?.dk);
  Object.values(s.opks || {}).forEach(add);
  Object.values(s.pqopks || {}).forEach(add);
  Object.values(s.pqSeeds || {}).forEach(add);
  for (const r of s.retired?.pqspks ?? []) add(r.seed), add(r.dk);
  for (const r of s.retired?.spks ?? []) add(r.priv);
  return out;
};
/** Destroys vault keys referenced by `before` but no longer by `after` (consumed or expired prekeys). */
export async function releaseVaultKeys(before: PrekeyStore, after: PrekeyStore): Promise<number> {
  if (!hasKeyVault()) return 0;
  const keep = vaultRefsOf(after);
  let n = 0;
  for (const ref of vaultRefsOf(before)) if (!keep.has(ref)) {
    await keyVault().destroy(handleOfRef(ref)).catch(() => {});
    n++;
  }
  return n;
}

const prekeyFields = (identity: PublicIdentity, prekey: SignedPrekey, kind: SignedPrekey["kind"]) =>
  ({ v: PQXDH_PROTOCOL, kind, id: prekey.id, pub: prekey.pub, userId: identity.userId, deviceId: identity.deviceId });
async function verifyPrekeyAsync(identity: PublicIdentity, prekey: SignedPrekey | undefined, kind: SignedPrekey["kind"]) {
  if (!prekey || prekey.kind !== kind) return false;
  return verifyHybridAsync(SIGN_CONTEXT, prekeyFields(identity, prekey, kind), prekey.signature as never, identity);
}

export async function initiateAsync(params: Parameters<typeof initiate>[0]): Promise<ReturnType<typeof initiate>> {
  const rand = params.rand ?? randomBytes;
  const b = params.bundle;
  if (!b || b.v !== PQXDH_PROTOCOL) throw new PqxdhError("bundle_version");
  const exp = params.expectedResponder;
  if (b.identity.ik !== exp.ik || b.identity.ed25519_public_key !== exp.ed25519_public_key || b.identity.ml_dsa_public_key !== exp.ml_dsa_public_key || b.identity.userId !== exp.userId || b.identity.deviceId !== exp.deviceId) {
    throw new PqxdhError("identity_mismatch", "The bundle identity is not the expected one (possible key substitution).");
  }
  const caps = b.capabilities;
  const [idOk, spkOk, pqspkOk, capsOk, opkOk, pqopkOk] = await Promise.all([
    verifyPublicIdentityAsync(b.identity),
    verifyPrekeyAsync(b.identity, b.spk, "x25519-signed"),
    verifyPrekeyAsync(b.identity, b.pqspk, "mlkem768-signed"),
    caps && Array.isArray(caps.protocols)
      ? verifyHybridAsync(`${PQXDH_PROTOCOL}/capabilities`, { protocols: caps.protocols, userId: b.identity.userId, deviceId: b.identity.deviceId }, caps.signature as never, b.identity)
      : Promise.resolve(false),
    b.opk ? verifyPrekeyAsync(b.identity, b.opk, "x25519-one-time") : Promise.resolve(false),
    b.pqopk ? verifyPrekeyAsync(b.identity, b.pqopk, "mlkem768-one-time") : Promise.resolve(false),
  ]);
  if (!idOk) throw new PqxdhError("identity_binding");
  if (!spkOk) throw new PqxdhError("spk_signature");
  if (!pqspkOk) throw new PqxdhError("pqspk_signature");
  if (!capsOk || !caps!.protocols.includes(PQXDH_PROTOCOL)) throw new PqxdhError("capabilities");
  if (b.opk && !opkOk) throw new PqxdhError("opk_signature");
  if (b.pqopk && !pqopkOk) throw new PqxdhError("pqopk_signature");
  const useOpk = b.opk && opkOk ? b.opk : undefined;
  const pqpk = b.pqopk && pqopkOk ? b.pqopk : b.pqspk;

  const ikA = params.self.ikPriv; // vault handle or raw (dhAny)
  const provider = pqProvider();
  const spkB = fromB64(b.spk.pub);
  // X25519 on the native provider when it has it (off the JavaScript thread on phones).
  const nativeDh = provider.x25519 && provider.x25519Generate ? provider.x25519.bind(provider) : null;
  let ekPriv: Uint8Array;
  let ekPub: Uint8Array;
  if (nativeDh && provider.x25519Generate) {
    const g = await provider.x25519Generate();
    ekPriv = g.privateKey;
    ekPub = g.publicKey;
  } else {
    ekPriv = rand(32);
    ekPub = x25519.getPublicKey(ekPriv);
  }
  const dh = (priv: Uint8Array, pub: Uint8Array) => (nativeDh ? nativeDh(priv, pub) : Promise.resolve(x25519.getSharedSecret(priv, pub)));
  const dhs = await Promise.all([dhAny(ikA, spkB), dh(ekPriv, fromB64(b.identity.ik)), dh(ekPriv, spkB), ...(useOpk ? [dh(ekPriv, fromB64(useOpk.pub))] : [])]);

  const { cipherText, sharedSecret } = provider.mlKem768Encapsulate ? await provider.mlKem768Encapsulate(fromB64(pqpk.pub)) : ml_kem768.encapsulate(fromB64(pqpk.pub), rand(32));
  const { skEc, skPq } = deriveSk(dhs, sharedSecret);
  dhs.forEach((d) => d.fill(0));
  sharedSecret.fill(0);
  ekPriv.fill(0);
  const me = await publicIdentityAsync(params.self);
  const ad = sessionAd(me, b.identity);
  let state = await initInitiatorAsync({ skEc, skPq, responderRatchetPub: spkB, ad, rand, pqEpochInterval: params.pqEpochInterval });
  wipe(skEc, skPq);
  const first = await encryptAsync(state, params.plaintext, rand);
  state = first.state;
  const unsigned = {
    v: PQXDH_PROTOCOL,
    initiator: me,
    responder: { userId: b.identity.userId, deviceId: b.identity.deviceId, ik: b.identity.ik },
    ek: toB64(ekPub),
    spkId: b.spk.id,
    ...(useOpk ? { opkId: useOpk.id } : {}),
    pqpkId: pqpk.id,
    pqpkKind: pqpk.kind as InitialMessage["pqpkKind"],
    pqct: toB64(cipherText),
    first: first.message,
  };
  return { state, message: { ...unsigned, signature: (await signHybridAsync(INIT_CONTEXT, unsigned, params.self)) as InitialMessage["signature"] } };
}

export async function respondAsync(params: Parameters<typeof respond>[0]): Promise<ReturnType<typeof respond>> {
  const m = params.message;
  if (!m || m.v !== PQXDH_PROTOCOL) throw new PqxdhError("message_version");
  const halves = publicHalves(params.self);
  const me = { userId: params.self.userId, deviceId: params.self.deviceId, ik: halves.ik, ed25519_public_key: halves.ed25519, ml_dsa_public_key: halves.mlDsa } as PublicIdentity;
  if (m.responder?.ik !== me.ik || m.responder.userId !== me.userId || m.responder.deviceId !== me.deviceId) throw new PqxdhError("wrong_recipient");
  const exp = params.expectedInitiator;
  if (m.initiator.ik !== exp.ik || m.initiator.ed25519_public_key !== exp.ed25519_public_key || m.initiator.ml_dsa_public_key !== exp.ml_dsa_public_key || m.initiator.userId !== exp.userId || m.initiator.deviceId !== exp.deviceId) {
    throw new PqxdhError("identity_mismatch", "The initiator is not the expected identity.");
  }
  const { signature, ...unsigned } = m;
  const [idOk, sigOk] = await Promise.all([
    verifyPublicIdentityAsync(m.initiator),
    signature ? verifyHybridAsync(INIT_CONTEXT, unsigned, signature as never, m.initiator) : Promise.resolve(false),
  ]);
  if (!idOk) throw new PqxdhError("identity_binding");
  if (!sigOk) throw new PqxdhError("initiator_signature");
  const store: PrekeyStore = params.now ? pruneRetiredPrekeys(params.store, params.now, params.graceMs) : JSON.parse(JSON.stringify(params.store));
  const spkEntry = m.spkId === store.spk.id ? store.spk : store.retired?.spks.find((k) => k.id === m.spkId);
  if (!spkEntry) throw new PqxdhError("unknown_spk", "Signed prekey unknown or expired.");
  const digest = `${m.spkId}|${bytesToHex(sha256(canonicalBytes(unsigned)))}`;
  const lastResortOnly = !m.opkId && m.pqpkKind === "mlkem768-signed";
  if (lastResortOnly && store.seenInitial.includes(digest)) throw new PqxdhError("replay", "Initial message replayed.");
  if (lastResortOnly) assertLastResortCapacity(store, m.spkId);
  let opkPriv: string | undefined; // vault handle or raw base64
  if (m.opkId) {
    const k = store.opks[m.opkId];
    if (!k) throw new PqxdhError("opk_used", "One-time prekey unknown or already used (replay).");
    opkPriv = k;
    delete store.opks[m.opkId];
  }
  let pqRef: { seed?: string; dk?: string };
  if (m.pqpkKind === "mlkem768-one-time") {
    const k = store.pqopks[m.pqpkId];
    if (!k) throw new PqxdhError("pqopk_used");
    pqRef = { dk: k, seed: store.pqSeeds?.[m.pqpkId] };
    delete store.pqopks[m.pqpkId];
    if (store.pqSeeds) delete store.pqSeeds[m.pqpkId];
  } else {
    const pqEntry = m.pqpkId === store.pqspk.id ? store.pqspk : store.retired?.pqspks.find((k) => k.id === m.pqpkId);
    if (!pqEntry) throw new PqxdhError("unknown_pqspk");
    pqRef = { dk: pqEntry.dk, seed: pqEntry.seed };
  }
  const spkPriv = fromB64(spkEntry.priv);
  const ekA = fromB64(m.ek);
  const ct = fromB64(m.pqct);
  if (ct.length !== 1088) throw new PqxdhError("pqct_length");
  // Identity and one-time prekey DH by vault handle when held there (the private keys never enter JavaScript).
  const dhs = await Promise.all([dhAny(spkPriv, fromB64(m.initiator.ik)), dhAny(params.self.ikPriv, ekA), dhAny(spkPriv, ekA), ...(opkPriv ? [dhAny(opkPriv, ekA)] : [])]);
  const ss = await decapAny(pqRef, ct);
  const { skEc, skPq } = deriveSk(dhs, ss);
  dhs.forEach((d) => d.fill(0));
  ss.fill(0);
  const ad = sessionAd(m.initiator, me);
  const state = initResponder({ skEc, skPq, ratchetKeyPair: { pub: x25519.getPublicKey(spkPriv), priv: spkPriv }, ad, pqEpochInterval: params.pqEpochInterval });
  wipe(skEc, skPq);
  const opened = await decryptAsync(state, m.first, params.rand);
  if (lastResortOnly) {
    // Never evicted while the SPK is live (I3C-F1); capacity was checked before any key material was used.
    store.seenInitial.push(digest);
  }
  // Consumed one-time keys (and pruned retired keys) stay in the vault until the CALLER has persisted the returned
  // store, then it calls releaseVaultKeys(oldStore, newStore): a crash in between never loses a needed key.
  return { state: opened.state as RatchetState, store, plaintext: opened.plaintext };
}
