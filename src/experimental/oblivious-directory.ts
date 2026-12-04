/*
 * Oblivious directory access (F-11 / PMA-14, 0.10.0). Published as @sentient012/security/session/oblivious-directory.
 *
 * Splits what one operator learns from a key-directory lookup:
 *   RELAY    sees the client's network address and the size/timing of opaque ciphertexts; never the query.
 *   GATEWAY  (the directory operator) decrypts and answers the query; sees only the relay's address.
 * The construction is Oblivious HTTP (RFC 9458) framing over HPKE (RFC 9180) base mode with
 * DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305 (ids 0x0020 / 0x0001 / 0x0003). The encapsulated
 * message is JSON (media type label "message/sentient-dir-req" / "-res"), not Binary HTTP: the framing, key
 * schedule and response encryption follow RFC 9458 section 4 exactly, with those labels.
 *
 * Gateway key configurations are signed (hybrid Ed25519 + ML-DSA-65) by the directory operator's root key, carry a
 * monotonic version and validity window, and a privacy POLICY:
 *   "relay-required"  clients never fall back to direct lookups (fail closed);
 *   "relay-preferred" clients use the relay and may fall back to the padded direct lookup when it is unreachable.
 * A config older than the newest one this client accepted (rollback), unsigned, expired, or with a weakened policy
 * without the root's newer signature is refused.
 *
 * Privacy holds only if relay and gateway are operated by parties that do not collude. Two services run by the same
 * organization provide no such separation; this module is the software an independent relay operator runs.
 */
import { x25519 } from "@noble/curves/ed25519.js";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { extract as hkdfExtract, expand as hkdfExpand } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { canonicalize, fromB64, toB64, utf8Decode } from "../encoding/index.js";
// @ts-ignore -- plain JS module (src/business/core.js)
import { signHybrid, verifyHybrid } from "../business/core.js";
/** Root keys: Ed25519 + ML-DSA-65 (src/business/core.js shapes). */
export type HybridSigningKeys = { ed25519PrivateKey: Uint8Array; mlDsaSecretKey: Uint8Array };
export type HybridPublicKeys = { ed25519_public_key: string; ml_dsa_public_key: string };

export const OBLIVIOUS_DIRECTORY_PROTOCOL = "sentient-oblivious-directory-v1" as const;
export const KEY_CONFIG_CONTEXT = "sentient-oblivious-directory-config-v1";
const KEM_ID = 0x0020, KDF_ID = 0x0001, AEAD_ID = 0x0003;
const NK = 32, NN = 12, NENC = 32;
const REQ_LABEL = "message/sentient-dir-req";
const RES_LABEL = "message/sentient-dir-res";
/** Fixed request / response sizes (bytes of JSON plaintext before encryption): size reveals nothing per query. */
export const REQUEST_PAD = 2048;
/**
 * 64 KiB, not 16 KiB. The client's private lookup sends eight indices (one real, seven decoys drawn from entries it
 * already knows), so a response can legitimately carry eight full identity bundles. The measured hybrid
 * (Ed25519 + ML-DSA-65) identity entry is ~7.4 KB, i.e. ~59.5 KB for eight; 16,384 could not hold three of them.
 * When the response overflowed, `respond` threw, the gateway answered 500, and the client mapped that to
 * `relay_unavailable` — which under `relay-preferred` silently produced the identity-linked direct lookup. That is
 * a metadata-privacy downgrade caused by a size constant, so the pad is sized for the construction's worst case and
 * overflow now fails closed (see `respond`). Measured in tools/bench-metadata-sizes.mjs.
 */
export const RESPONSE_PAD = 65536;

export class ObliviousError extends Error {
  code: string;
  constructor(code: string, message = code) {
    super(message);
    this.name = "ObliviousError";
    this.code = code;
  }
}
const fail = (code: string, message?: string) => new ObliviousError(code, message);
const i2osp = (n: number, w: number) => {
  const out = new Uint8Array(w);
  for (let i = w - 1, x = n; i >= 0; i--, x = Math.floor(x / 256)) out[i] = x & 255;
  return out;
};

/* ------------------------------ HPKE (RFC 9180), base mode ------------------------------------ */

const KEM_SUITE = concatBytes(utf8ToBytes("KEM"), i2osp(KEM_ID, 2));
const HPKE_SUITE = concatBytes(utf8ToBytes("HPKE"), i2osp(KEM_ID, 2), i2osp(KDF_ID, 2), i2osp(AEAD_ID, 2));
const labeledExtract = (suite: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) => hkdfExtract(sha256, concatBytes(utf8ToBytes("HPKE-v1"), suite, utf8ToBytes(label), ikm), salt);
const labeledExpand = (suite: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, L: number) => hkdfExpand(sha256, prk, concatBytes(i2osp(L, 2), utf8ToBytes("HPKE-v1"), suite, utf8ToBytes(label), info), L);

function extractAndExpand(dh: Uint8Array, kemContext: Uint8Array) {
  const eaePrk = labeledExtract(KEM_SUITE, new Uint8Array(0), "eae_prk", dh);
  return labeledExpand(KEM_SUITE, eaePrk, "shared_secret", kemContext, 32);
}
function encap(pkR: Uint8Array, skE: Uint8Array = randomBytes(32)) {
  const pkE = x25519.getPublicKey(skE);
  const dh = x25519.getSharedSecret(skE, pkR);
  if (dh.every((b) => b === 0)) throw fail("hpke_low_order");
  return { sharedSecret: extractAndExpand(dh, concatBytes(pkE, pkR)), enc: pkE };
}
function decap(enc: Uint8Array, skR: Uint8Array) {
  const dh = x25519.getSharedSecret(skR, enc);
  if (dh.every((b) => b === 0)) throw fail("hpke_low_order");
  return extractAndExpand(dh, concatBytes(enc, x25519.getPublicKey(skR)));
}
function keySchedule(sharedSecret: Uint8Array, info: Uint8Array) {
  const pskIdHash = labeledExtract(HPKE_SUITE, new Uint8Array(0), "psk_id_hash", new Uint8Array(0));
  const infoHash = labeledExtract(HPKE_SUITE, new Uint8Array(0), "info_hash", info);
  const ctx = concatBytes(new Uint8Array([0]), pskIdHash, infoHash);
  const secret = labeledExtract(HPKE_SUITE, sharedSecret, "secret", new Uint8Array(0));
  return {
    key: labeledExpand(HPKE_SUITE, secret, "key", ctx, NK),
    baseNonce: labeledExpand(HPKE_SUITE, secret, "base_nonce", ctx, NN),
    exporterSecret: labeledExpand(HPKE_SUITE, secret, "exp", ctx, 32),
  };
}
const exportSecret = (exporterSecret: Uint8Array, context: Uint8Array, L: number) => labeledExpand(HPKE_SUITE, exporterSecret, "sec", context, L);

/** HPKE base-mode single-shot seal (sequence number 0). Exposed for interoperability tests. */
export function hpkeSealBase(pkR: Uint8Array, info: Uint8Array, aad: Uint8Array, pt: Uint8Array, skE?: Uint8Array) {
  const { sharedSecret, enc } = encap(pkR, skE);
  const ks = keySchedule(sharedSecret, info);
  return { enc, ct: chacha20poly1305(ks.key, ks.baseNonce, aad).encrypt(pt), exporterSecret: ks.exporterSecret };
}
export function hpkeOpenBase(enc: Uint8Array, skR: Uint8Array, info: Uint8Array, aad: Uint8Array, ct: Uint8Array) {
  const ks = keySchedule(decap(enc, skR), info);
  return { pt: chacha20poly1305(ks.key, ks.baseNonce, aad).decrypt(ct), exporterSecret: ks.exporterSecret };
}

/* ------------------------------ key configuration ---------------------------------------------- */

export type GatewayKeyConfig = {
  v: typeof OBLIVIOUS_DIRECTORY_PROTOCOL;
  version: number;
  keyId: number;
  publicKey: string;
  relays: { url: string; operator: string }[];
  policy: "relay-required" | "relay-preferred";
  notBefore: string;
  notAfter: string;
  operators: { gateway: string };
};
export type SignedKeyConfig = { config: GatewayKeyConfig; signature: unknown };

export function newGatewayKey(keyId: number) {
  if (!Number.isInteger(keyId) || keyId < 0 || keyId > 255) throw fail("key_id");
  const secretKey = randomBytes(32);
  return { keyId, secretKey, publicKey: x25519.getPublicKey(secretKey) };
}
export function signKeyConfig(config: GatewayKeyConfig, root: HybridSigningKeys): SignedKeyConfig {
  return { config, signature: signHybrid(KEY_CONFIG_CONTEXT, config as unknown as Record<string, unknown>, root) };
}
/**
 * Client check. `pinned` is the newest config this client accepted (null on first use; then the bootstrap shipped
 * in the app is the minimum). Rollback, a policy weakening below `minPolicy`, expiry or a bad signature: refused.
 */
export function verifyKeyConfig(signed: unknown, root: HybridPublicKeys, opts: { pinned?: GatewayKeyConfig | null; now?: Date; minPolicy?: GatewayKeyConfig["policy"] } = {}): GatewayKeyConfig {
  const s = signed as SignedKeyConfig;
  const c = s?.config;
  if (!c || c.v !== OBLIVIOUS_DIRECTORY_PROTOCOL || !Number.isSafeInteger(c.version) || c.version < 1) throw fail("config_format");
  if (!Number.isInteger(c.keyId) || c.keyId < 0 || c.keyId > 255 || fromB64(c.publicKey).length !== 32) throw fail("config_key");
  if (c.policy !== "relay-required" && c.policy !== "relay-preferred") throw fail("config_policy");
  if (!Array.isArray(c.relays) || c.relays.some((r) => typeof r?.url !== "string" || !/^https:\/\//.test(r.url) || typeof r.operator !== "string")) throw fail("config_relays");
  if (verifyHybrid(KEY_CONFIG_CONTEXT, c as unknown as Record<string, unknown>, s.signature as any, root)?.both !== true) throw fail("config_signature"); // Ed25519 AND ML-DSA-65
  const now = (opts.now ?? new Date()).getTime();
  if (!(Date.parse(c.notBefore) <= now && now < Date.parse(c.notAfter))) throw fail("config_expired");
  if (opts.pinned && c.version < opts.pinned.version) throw fail("config_rollback", "An older directory key configuration was offered.");
  if (opts.minPolicy === "relay-required" && c.policy !== "relay-required") throw fail("config_policy_downgrade");
  if (c.policy === "relay-required" && !c.relays.length) throw fail("config_relays");
  return c;
}

/* ------------------------------ OHTTP framing (RFC 9458 section 4) ----------------------------- */

const header = (keyId: number) => concatBytes(new Uint8Array([keyId]), i2osp(KEM_ID, 2), i2osp(KDF_ID, 2), i2osp(AEAD_ID, 2));
const pad = (o: unknown, size: number) => {
  const raw = utf8ToBytes(JSON.stringify(o));
  if (raw.length + 1 > size) throw fail("too_large");
  const out = new Uint8Array(size).fill(0x20); // JSON whitespace after the value: size is fixed
  out.set(raw);
  return out;
};
const unpad = (b: Uint8Array) => JSON.parse(utf8Decode(b));

/** Client: encapsulates one directory request for the gateway key. Keep `context` to open the response. */
export function encapsulateRequest(config: GatewayKeyConfig, request: { op: "oprf" | "lookup"; body: unknown }) {
  const hdr = header(config.keyId);
  const info = concatBytes(utf8ToBytes(REQ_LABEL), new Uint8Array([0]), hdr);
  const sealed = hpkeSealBase(fromB64(config.publicKey), info, new Uint8Array(0), pad({ v: OBLIVIOUS_DIRECTORY_PROTOCOL, ...request }, REQUEST_PAD));
  return { message: concatBytes(hdr, sealed.enc, sealed.ct), context: { enc: sealed.enc, exporterSecret: sealed.exporterSecret } };
}

/** Gateway: opens a request with its key(s); returns the request and a function that encapsulates the response. */
export function decapsulateRequest(message: Uint8Array, keys: { keyId: number; secretKey: Uint8Array }[]) {
  if (message.length < 7 + NENC + 16) throw fail("request_format");
  const keyId = message[0];
  if ((message[1] << 8 | message[2]) !== KEM_ID || (message[3] << 8 | message[4]) !== KDF_ID || (message[5] << 8 | message[6]) !== AEAD_ID) throw fail("request_suite");
  const key = keys.find((k) => k.keyId === keyId);
  if (!key) throw fail("request_key", "Unknown gateway key (rotated?).");
  const hdr = message.subarray(0, 7);
  const enc = message.subarray(7, 7 + NENC);
  const info = concatBytes(utf8ToBytes(REQ_LABEL), new Uint8Array([0]), hdr);
  let opened: { pt: Uint8Array; exporterSecret: Uint8Array };
  try {
    opened = hpkeOpenBase(enc, key.secretKey, info, new Uint8Array(0), message.subarray(7 + NENC));
  } catch {
    throw fail("request_auth");
  }
  const request = unpad(opened.pt) as { v: string; op: "oprf" | "lookup"; body: unknown };
  if (request?.v !== OBLIVIOUS_DIRECTORY_PROTOCOL || (request.op !== "oprf" && request.op !== "lookup")) throw fail("request_format");
  const respond = (response: unknown) => {
    const secret = exportSecret(opened.exporterSecret, utf8ToBytes(RES_LABEL), Math.max(NN, NK));
    const responseNonce = randomBytes(Math.max(NN, NK));
    const prk = hkdfExtract(sha256, secret, concatBytes(enc, responseNonce));
    const k = hkdfExpand(sha256, prk, utf8ToBytes("key"), NK);
    const n = hkdfExpand(sha256, prk, utf8ToBytes("nonce"), NN);
    let plaintext: Uint8Array;
    try {
      plaintext = pad(response, RESPONSE_PAD);
    } catch {
      // FAIL CLOSED, at the fixed size. A response that does not fit used to throw here; the gateway then answered
      // 500 and the client read that as `relay_unavailable`, which under `relay-preferred` silently downgraded to the
      // identity-linked direct lookup. An explicit in-envelope error keeps the size fixed, tells the client the
      // directory refused the answer, and can never be mistaken for a transport failure.
      plaintext = pad({ ok: false, error: "response_too_large" }, RESPONSE_PAD);
    }
    return concatBytes(responseNonce, chacha20poly1305(k, n).encrypt(plaintext));
  };
  return { request: { op: request.op, body: request.body }, respond };
}

/** Client: opens the gateway's response. */
export function decapsulateResponse(context: { enc: Uint8Array; exporterSecret: Uint8Array }, message: Uint8Array): unknown {
  const L = Math.max(NN, NK);
  if (message.length < L + 16) throw fail("response_format");
  // An oversized response is refused rather than allocated and parsed: the envelope has exactly one legal size.
  if (message.length > L + RESPONSE_PAD + 16) throw fail("response_oversized");
  const secret = exportSecret(context.exporterSecret, utf8ToBytes(RES_LABEL), L);
  const prk = hkdfExtract(sha256, secret, concatBytes(context.enc, message.subarray(0, L)));
  const k = hkdfExpand(sha256, prk, utf8ToBytes("key"), NK);
  const n = hkdfExpand(sha256, prk, utf8ToBytes("nonce"), NN);
  try {
    return unpad(chacha20poly1305(k, n).decrypt(message.subarray(L)));
  } catch {
    throw fail("response_auth");
  }
}

/* ------------------------------ relay --------------------------------------------------------- */

/**
 * Relay request handling (what an independent relay operator runs). Forwards ONLY the encapsulated bytes to the
 * configured gateway; drops every client header; applies a per-client token bucket kept in memory only (no logs, no
 * persistence of addresses); fixed-size bodies only. `clientKey` is the relay's own view of the client (e.g. a hash of
 * the address with a per-process random salt) and never leaves the relay.
 */
export function createRelay(params: { gatewayUrl: string; fetch: (url: string, init: { method: string; headers: Record<string, string>; body: Uint8Array }) => Promise<{ status: number; body: Uint8Array }>; perClientPerMinute?: number; now?: () => number }) {
  const buckets = new Map<string, { tokens: number; at: number }>();
  const rate = params.perClientPerMinute ?? 60;
  const now = params.now ?? (() => Date.now());
  const expected = 7 + NENC + REQUEST_PAD + 16;
  return async (clientKey: string, body: Uint8Array): Promise<{ status: number; body: Uint8Array }> => {
    if (body.length !== expected) return { status: 400, body: new Uint8Array(0) };
    const t = now();
    const b = buckets.get(clientKey) ?? { tokens: rate, at: t };
    b.tokens = Math.min(rate, b.tokens + ((t - b.at) / 60_000) * rate);
    b.at = t;
    if (b.tokens < 1) return { status: 429, body: new Uint8Array(0) };
    b.tokens -= 1;
    buckets.set(clientKey, b);
    if (buckets.size > 50_000) buckets.clear(); // bounded memory; never persisted
    return params.fetch(params.gatewayUrl, { method: "POST", headers: { "content-type": "message/ohttp-req" }, body });
  };
}

/** Stable digest of a config (pinning, logs). */
export const keyConfigDigest = (c: GatewayKeyConfig) => toB64(sha256(utf8ToBytes(canonicalize(c))));
