/*
 * Published as @sentient012/security/session/ratchet. Protocol id: "sentient-tr-v1" (0.9.0).
 * Specification: docs/triple-ratchet-v1.md (wire format, state machine, threat model, bounds, vectors).
 *
 * A Triple Ratchet (Signal, "The Double Ratchet Algorithm" revision 4, 2025-11-04, section 6; KDF_HYBRID of 7.2):
 * the Double Ratchet (sections 2-3, X25519) runs alongside a ROLLING sparse continuous key agreement (SCKA) over
 * ML-KEM-768, and every message key combines both chains:
 *     mk = HKDF-SHA-256(salt = pq_mk, ikm = ec_mk, info = "sentient-tr-v1:hybrid-message-key", 32)
 *
 * SCKA ("KEM-SCKA with chunked transport", modelled on the ML-KEM Braid of SPQR, section 5):
 *   - Epochs e = 1, 2, 3, ... follow each other CONTINUOUSLY: the initiator proposes odd epochs, the responder even
 *     ones; as soon as one epoch completes, the other party starts the next. There is no message-count interval.
 *   - The proposer of e draws a fresh ML-KEM-768 key pair and sends  P_ek = ek || MAC(auth_{e-1}, "ek" e ek).
 *     The responder, once it holds P_ek, verifies the MAC, encapsulates (fresh randomness), derives epoch e and
 *     sends  P_ct = ct || MAC(auth_{e-1}, "ct" e ct H(ek)).  The proposer decapsulates, derives epoch e, deletes
 *     its decapsulation seed and starts SENDING in epoch e; the responder starts sending in epoch e when it first
 *     receives a message of epoch e (key confirmation), and then proposes e + 1.
 *   - Payloads are cut into fixed-size chunks by a systematic GF(2^8) erasure code (erasure.ts): every message
 *     carries ONE chunk (constant overhead, default 160 bytes + header), and any K distinct chunks reconstruct the
 *     payload, so loss, reordering and duplicates only delay an epoch.
 *   - auth_e = HKDF(root_e, "auth"): transitions are authenticated by the PREVIOUS post-quantum epoch secret (as
 *     the Braid's authenticator), independently of the classical chain; headers are additionally authenticated as
 *     AEAD associated data under the hybrid message key.
 *   - root_e = HKDF(ikm = ss_e, salt = root_{e-1}, "Chain Add Epoch"); per-direction chains from root_e.
 *
 * Differences from Signal's SPQR (stated exactly): no incremental ML-KEM (the responder encapsulates only after the
 * whole encapsulation key arrived, where the Braid can start from the key's header); a different erasure code and
 * chunk size; no wire compatibility. Not proven, not independently reviewed (docs/triple-ratchet-v1.md, "Assurance").
 *
 * Version and downgrade: a v1 state accepts only v1 headers; v0 ("sentient-tr-v0-experimental") states are
 * DECRYPT-ONLY (ratchet-v0.ts) and encrypt() refuses them (code "retired"), so callers start a new v1 session.
 *
 * Implementation rules (unchanged): pure functions returning a NEW state; nothing is committed unless the AEAD
 * verifies; callers persist the state before acting on the result and serialize per session (SessionMutex).
 */
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { canonicalBytes, fromB64, toB64, utf8Decode } from "../encoding/index.js";
import { pqProvider, wipe } from "./crypto-provider.js";
import { decodeChunks, encodeChunk, dataChunks, MAX_CHUNKS } from "./erasure.js";
import * as V0 from "./ratchet-v0.js";

export const RATCHET_PROTOCOL = "sentient-tr-v1" as const;
export const LEGACY_RATCHET_PROTOCOL = V0.RATCHET_PROTOCOL;
export const EXPERIMENTAL = true as const;
export { RatchetError, SessionMutex } from "./ratchet-v0.js";
import { RatchetError } from "./ratchet-v0.js";

const DR_INFO = utf8ToBytes(`${RATCHET_PROTOCOL}:dr-root`);
const SCKA_INIT_INFO = utf8ToBytes(`${RATCHET_PROTOCOL}:Chain Start`);
const SCKA_RK_INFO = utf8ToBytes(`${RATCHET_PROTOCOL}:Chain Add Epoch`);
const SCKA_CHAINS_INFO = utf8ToBytes(`${RATCHET_PROTOCOL}:Epoch Chains`);
const SCKA_AUTH_INFO = utf8ToBytes(`${RATCHET_PROTOCOL}:Epoch Auth`);
const TR_INFO = utf8ToBytes(`${RATCHET_PROTOCOL}:hybrid-message-key`);
const MSG_INFO = utf8ToBytes(`${RATCHET_PROTOCOL}:aead`);

export const MAX_SKIP = 1000;
export const MAX_STORED_SKIPPED = 2000;
export const MAX_PLAINTEXT_BYTES = 64 * 1024;
export const ML_KEM_EK_BYTES = 1184;
export const ML_KEM_CT_BYTES = 1088;
const MAC_BYTES = 32;
export const EK_PAYLOAD_BYTES = ML_KEM_EK_BYTES + MAC_BYTES;
export const CT_PAYLOAD_BYTES = ML_KEM_CT_BYTES + MAC_BYTES;
/** Bytes of post-quantum payload per message (before base64). */
export const DEFAULT_CHUNK_BYTES = 160;
/**
 * Receiving chains kept: the current epoch and this many earlier ones (founder decision D-04 / CAA-10).
 * Three chains in total. One earlier chain is structurally required (the responder keeps sending in epoch - 1
 * until the proposer confirms epoch); the second adds one transition of tolerance for delayed delivery.
 */
export const PQ_RECV_EPOCHS_RETAINED = 2;
/** Maximum age of a skipped message key (D-04). This is a maximum, not a retention goal. */
export const SKIPPED_KEY_RETENTION_DAYS = 30;
export const SKIPPED_KEY_RETENTION_MS = SKIPPED_KEY_RETENTION_DAYS * 24 * 60 * 60 * 1000;

export type Role = "initiator" | "responder";
export type RandomSource = (length: number) => Uint8Array;
type Chain = { ck: string; n: number };
/** A skipped message key: its scope, the key, and the wall-clock time (ms) it was stored. */
export type SkippedKey = [scope: string, key: string, created: number];

type PqState = {
  /** Newest epoch whose secret this party holds. */
  epoch: number;
  /** Epoch of the sending chain (the responder keeps sending in epoch - 1 until the proposer confirms e). */
  sendEpoch: number;
  root: string;
  /** auth_epoch: authenticates the payloads of epoch + 1. */
  auth: string;
  send: Chain;
  /** Responder: the sending chain of `epoch`, adopted when the peer first sends in it. */
  pendingSend: { epoch: number; ck: string; auth: string } | null;
  recv: Record<string, Chain>;
  /** What this party is transmitting (chunked), or null. `seed`: proposer's decapsulation seed until ct arrives. */
  out: { epoch: number; kind: "ek" | "ct"; payload: string; next: number; seed?: string; ekHash?: string } | null;
  /** What this party is collecting. */
  inc: { epoch: number; kind: "ek" | "ct"; got: Record<string, string> } | null;
  chunk: number;
};

export type RatchetState = {
  v: 1;
  protocol: typeof RATCHET_PROTOCOL;
  role: Role;
  ad: string;
  dhs: { pub: string; priv: string };
  dhr: string | null;
  rk: string;
  cks: string | null;
  ckr: string | null;
  ns: number;
  nr: number;
  pn: number;
  /** Skipped message keys with an absolute creation time; expired entries are never used or kept. */
  skipped: SkippedKey[];
  pq: PqState;
  /** Monotonic operation counter (rollback detection by callers that keep it elsewhere). */
  gen: number;
  /**
   * Highest wall-clock time (ms) observed by an operation on this state. Retention age is measured against
   * max(clock, now), so a backwards clock change cannot extend a skipped key's life. Never decreases.
   */
  clock: number;
};
export type AnyRatchetState = RatchetState | V0.RatchetState;

export type PqChunk = { e: number; k: "ek" | "ct"; i: number; d: string };
export type RatchetHeader = { v: typeof RATCHET_PROTOCOL; dh: string; pn: number; n: number; pqEpoch: number; pqN: number; pq?: PqChunk };
export type RatchetMessage = { header: RatchetHeader; nonce: string; ciphertext: string };
export type AnyRatchetMessage = RatchetMessage | V0.RatchetMessage;

// --- KDFs ----------------------------------------------------------------------------------
function kdfRk(rk: Uint8Array, dhOut: Uint8Array) {
  const out = hkdf(sha256, dhOut, rk, DR_INFO, 64);
  return { rk: out.slice(0, 32), ck: out.slice(32) };
}
function kdfCk(ck: Uint8Array) {
  return { mk: hmac(sha256, ck, new Uint8Array([0x01])), ck: hmac(sha256, ck, new Uint8Array([0x02])) };
}
function epochKeys(root: Uint8Array, role: Role) {
  const out = hkdf(sha256, root, new Uint8Array(32), SCKA_CHAINS_INFO, 64);
  const auth = hkdf(sha256, root, new Uint8Array(32), SCKA_AUTH_INFO, 32);
  const i2r = out.slice(0, 32);
  const r2i = out.slice(32);
  return role === "initiator" ? { send: i2r, recv: r2i, auth } : { send: r2i, recv: i2r, auth };
}
function kdfHybrid(ecMk: Uint8Array, pqMk: Uint8Array) {
  return hkdf(sha256, ecMk, pqMk, TR_INFO, 32);
}
const b = (s: string) => fromB64(s);
const clone = (s: RatchetState): RatchetState => JSON.parse(JSON.stringify(s));

/** Who proposes epoch e (e >= 1): the initiator proposes odd epochs, the responder even ones. */
export function proposerOf(epoch: number): Role {
  return epoch % 2 === 1 ? "initiator" : "responder";
}
function transitionMac(auth: Uint8Array, kind: "ek" | "ct", epoch: number, body: Uint8Array, bind?: Uint8Array) {
  return hmac(sha256, auth, concatBytes(canonicalBytes({ v: RATCHET_PROTOCOL, kind, epoch }), body, bind ?? new Uint8Array(0)));
}
function equal(a: Uint8Array, c: Uint8Array) {
  if (a.length !== c.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ c[i];
  return d === 0;
}

// --- Initialisation ----------------------------------------------------------------------
function initPq(role: Role, skPq: Uint8Array, chunk = DEFAULT_CHUNK_BYTES): PqState {
  if (!Number.isSafeInteger(chunk) || chunk < 16 || chunk > 2048 || dataChunks(EK_PAYLOAD_BYTES, chunk) > MAX_CHUNKS - 1) throw new RatchetError("pq_chunk");
  const root = hkdf(sha256, skPq, new Uint8Array(32), SCKA_INIT_INFO, 32);
  const k = epochKeys(root, role);
  return { epoch: 0, sendEpoch: 0, root: toB64(root), auth: toB64(k.auth), send: { ck: toB64(k.send), n: 0 }, pendingSend: null, recv: { "0": { ck: toB64(k.recv), n: 0 } }, out: null, inc: null, chunk };
}
type InitOpts = { skEc: Uint8Array; skPq: Uint8Array; ad: Uint8Array; rand?: RandomSource; pqChunkBytes?: number; /** ignored (0.8.0 interval option) */ pqEpochInterval?: number };

function base(role: Role, ad: Uint8Array, dhs: { pub: Uint8Array; priv: Uint8Array }, dhr: Uint8Array | null, rk: Uint8Array, cks: Uint8Array | null, pq: PqState): RatchetState {
  return { v: 1, protocol: RATCHET_PROTOCOL, role, ad: toB64(ad), dhs: { pub: toB64(dhs.pub), priv: toB64(dhs.priv) }, dhr: dhr ? toB64(dhr) : null, rk: toB64(rk), cks: cks ? toB64(cks) : null, ckr: null, ns: 0, nr: 0, pn: 0, skipped: [], pq, gen: 0, clock: 0 };
}

export function initInitiator(params: InitOpts & { responderRatchetPub: Uint8Array }): RatchetState {
  const rand = params.rand ?? randomBytes;
  const priv = rand(32);
  const pub = x25519.getPublicKey(priv);
  const dh = x25519.getSharedSecret(priv, params.responderRatchetPub);
  const { rk, ck } = kdfRk(params.skEc, dh);
  const s = base("initiator", params.ad, { pub, priv }, params.responderRatchetPub, rk, ck, initPq("initiator", params.skPq, params.pqChunkBytes));
  wipe(dh, priv, rk, ck);
  return s;
}
export async function initInitiatorAsync(params: InitOpts & { responderRatchetPub: Uint8Array }): Promise<RatchetState> {
  const p = pqProvider();
  if (!p.x25519 || !p.x25519Generate) return initInitiator(params);
  const kp = await p.x25519Generate();
  const dh = await p.x25519(kp.privateKey, params.responderRatchetPub);
  const { rk, ck } = kdfRk(params.skEc, dh);
  const s = base("initiator", params.ad, { pub: kp.publicKey, priv: kp.privateKey }, params.responderRatchetPub, rk, ck, initPq("initiator", params.skPq, params.pqChunkBytes));
  wipe(dh, kp.privateKey, rk, ck);
  return s;
}
export function initResponder(params: InitOpts & { ratchetKeyPair: { pub: Uint8Array; priv: Uint8Array } }): RatchetState {
  return base("responder", params.ad, params.ratchetKeyPair, null, params.skEc, null, initPq("responder", params.skPq, params.pqChunkBytes));
}

// --- Skipped keys ------------------------------------------------------------------------
/** True when a skipped message key has reached its 30-day maximum age (D-04). */
export function skippedKeyExpired(created: number, now: number): boolean {
  return now - created >= SKIPPED_KEY_RETENTION_MS;
}
/** Advances the recorded high-water clock; a backwards wall-clock change never lowers it. */
function advanceClock(state: RatchetState, now: number) {
  const wall = Number.isFinite(now) ? now : Date.now();
  state.clock = Math.max(Number.isFinite(state.clock) ? state.clock : 0, wall);
}
/** Drops skipped message keys past their retention period. Active chains are never touched here. */
function pruneExpiredSkipped(state: RatchetState) {
  state.skipped = state.skipped.filter(([, , created]) => !skippedKeyExpired(created, state.clock));
}
function storeSkipped(state: RatchetState, scope: string, mk: Uint8Array) {
  pruneExpiredSkipped(state);
  state.skipped.push([scope, toB64(mk), state.clock]);
  while (state.skipped.length > MAX_STORED_SKIPPED) state.skipped.shift();
}
function takeSkipped(state: RatchetState, scope: string): Uint8Array | null {
  const i = state.skipped.findIndex(([s]) => s === scope);
  if (i < 0) return null;
  const [, mk, created] = state.skipped.splice(i, 1)[0];
  // Removed before the check: an expired key is never handed to the AEAD, and a successful decryption has
  // already deleted the key above (single use).
  if (typeof created !== "number" || skippedKeyExpired(created, state.clock)) throw new RatchetError("skipped_key_expired", "Skipped message key is past its retention period.");
  return b(mk);
}
function skipEc(state: RatchetState, until: number) {
  if (state.ckr === null) return;
  if (until - state.nr > MAX_SKIP) throw new RatchetError("too_many_skipped", "Too many skipped messages in one chain.");
  let ck = b(state.ckr);
  while (state.nr < until) {
    const step = kdfCk(ck);
    storeSkipped(state, `ec|${state.dhr}|${state.nr}`, step.mk);
    ck = step.ck;
    state.nr += 1;
  }
  state.ckr = toB64(ck);
}
function pqRecvKey(state: RatchetState, epoch: number, n: number): Uint8Array {
  const cached = takeSkipped(state, `pq|${epoch}|${n}`);
  if (cached) return cached;
  const chain = state.pq.recv[String(epoch)];
  if (!chain) throw new RatchetError("pq_epoch_unknown", "Message for an unknown or expired post-quantum epoch.");
  if (n < chain.n) throw new RatchetError("pq_key_used", "Post-quantum message key already used (replay or duplicate).");
  if (n - chain.n > MAX_SKIP) throw new RatchetError("too_many_skipped");
  let ck = b(chain.ck);
  for (let i = chain.n; i < n; i++) {
    const step = kdfCk(ck);
    storeSkipped(state, `pq|${epoch}|${i}`, step.mk);
    ck = step.ck;
  }
  const step = kdfCk(ck);
  state.pq.recv[String(epoch)] = { ck: toB64(step.ck), n: n + 1 };
  return step.mk;
}

// --- Expensive operations: synchronous (Noble) or precomputed by the async wrappers -------------
type Need = { kind: "decap"; seed: string; ct: string } | { kind: "encap"; ek: string } | { kind: "dh"; priv: string; pub: string } | { kind: "dhgen" } | { kind: "kemgen" };
class NeedAsync extends Error {
  constructor(public need: Need) {
    super("need_async");
  }
}
type Ops = {
  decapsulate(seed: Uint8Array, ct: Uint8Array): Uint8Array;
  encapsulate(ek: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  dh(priv: Uint8Array, pub: Uint8Array): Uint8Array;
  dhKeyPair(): { pub: Uint8Array; priv: Uint8Array };
  kemKeyPair(): { ek: Uint8Array; seed: Uint8Array };
};
function nobleOps(rand: RandomSource): Ops {
  return {
    decapsulate: (seed, ct) => {
      const sk = ml_kem768.keygen(seed).secretKey;
      try {
        return ml_kem768.decapsulate(ct, sk);
      } finally {
        sk.fill(0);
      }
    },
    encapsulate: (ek) => ml_kem768.encapsulate(ek, rand(32)),
    dh: (priv, pub) => x25519.getSharedSecret(priv, pub),
    dhKeyPair: () => {
      const priv = rand(32);
      return { priv, pub: x25519.getPublicKey(priv) };
    },
    kemKeyPair: () => {
      const seed = rand(64);
      return { seed, ek: ml_kem768.keygen(seed).publicKey };
    },
  };
}

// --- SCKA transitions --------------------------------------------------------------------
function advance(state: RatchetState, epoch: number, ss: Uint8Array, adoptSend: boolean) {
  if (epoch !== state.pq.epoch + 1) throw new RatchetError("pq_epoch_order");
  const root = hkdf(sha256, ss, b(state.pq.root), SCKA_RK_INFO, 32);
  const k = epochKeys(root, state.role);
  const oldest = epoch - PQ_RECV_EPOCHS_RETAINED; // current + PQ_RECV_EPOCHS_RETAINED earlier chains
  state.pq.epoch = epoch;
  state.pq.root = toB64(root);
  state.pq.recv[String(epoch)] = { ck: toB64(k.recv), n: 0 };
  if (adoptSend) {
    state.pq.sendEpoch = epoch;
    state.pq.send = { ck: toB64(k.send), n: 0 };
    state.pq.auth = toB64(k.auth);
    state.pq.pendingSend = null;
  } else {
    // Responder: authenticator of e and sending chain of e wait for the proposer's confirmation.
    state.pq.pendingSend = { epoch, ck: toB64(k.send), auth: toB64(k.auth) };
  }
  for (const key of Object.keys(state.pq.recv)) if (Number(key) < oldest) delete state.pq.recv[key];
  state.skipped = state.skipped.filter(([scope]) => !scope.startsWith("pq|") || Number(scope.split("|")[1]) >= oldest);
  pruneExpiredSkipped(state);
  wipe(root, k.send, k.recv, k.auth);
}

/** After an authenticated message: confirmation, chunk collection, encapsulation / decapsulation. */
function processPq(state: RatchetState, header: RatchetHeader, ops: Ops) {
  const pq = state.pq;
  // Key confirmation: the proposer sends in epoch e only after decapsulating, so the responder adopts e.
  if (pq.pendingSend && header.pqEpoch >= pq.pendingSend.epoch) {
    pq.sendEpoch = pq.pendingSend.epoch;
    pq.send = { ck: pq.pendingSend.ck, n: 0 };
    pq.auth = pq.pendingSend.auth;
    pq.pendingSend = null;
    if (pq.out?.kind === "ct") pq.out = null;
  }
  const c = header.pq;
  if (!c) return;
  const expected: "ek" | "ct" | null =
    c.k === "ek" && c.e === pq.epoch + 1 && !pq.pendingSend && proposerOf(c.e) !== state.role ? "ek" : c.k === "ct" && pq.out?.kind === "ek" && c.e === pq.out.epoch ? "ct" : null;
  if (!expected) return; // stale, duplicate or out-of-turn chunk: ignored (it was authenticated, so not an attack)
  if (!pq.inc || pq.inc.epoch !== c.e || pq.inc.kind !== c.k) pq.inc = { epoch: c.e, kind: c.k, got: {} };
  if (Object.keys(pq.inc.got).length >= MAX_CHUNKS) return;
  pq.inc.got[String(c.i)] = c.d;
  const length = expected === "ek" ? EK_PAYLOAD_BYTES : CT_PAYLOAD_BYTES;
  const chunks = new Map(Object.entries(pq.inc.got).map(([i, d]) => [Number(i), b(d)] as [number, Uint8Array]));
  const payload = decodeChunks(chunks, length, pq.chunk);
  if (!payload) return;
  const auth = b(pq.auth);
  if (expected === "ek") {
    const ek = payload.slice(0, ML_KEM_EK_BYTES);
    const mac = payload.slice(ML_KEM_EK_BYTES);
    if (!equal(mac, transitionMac(auth, "ek", c.e, ek))) throw new RatchetError("pq_auth", "Post-quantum transition failed authentication.");
    const { cipherText, sharedSecret } = ops.encapsulate(ek);
    const ctMac = transitionMac(auth, "ct", c.e, cipherText, sha256(ek));
    advance(state, c.e, sharedSecret, false);
    wipe(sharedSecret);
    pq.out = { epoch: c.e, kind: "ct", payload: toB64(concatBytes(cipherText, ctMac)), next: 0 };
    pq.inc = null;
  } else {
    const out = pq.out!;
    const ct = payload.slice(0, ML_KEM_CT_BYTES);
    const mac = payload.slice(ML_KEM_CT_BYTES);
    if (!equal(mac, transitionMac(auth, "ct", c.e, ct, b(out.ekHash!)))) throw new RatchetError("pq_auth", "Post-quantum transition failed authentication.");
    const ss = ops.decapsulate(b(out.seed!), ct);
    advance(state, c.e, ss, true);
    wipe(ss);
    pq.out = null; // decapsulation seed deleted
    pq.inc = null;
  }
}

/** Whether the next encrypt() starts proposing (needs a fresh ML-KEM key pair). */
function needsProposal(state: RatchetState) {
  const pq = state.pq;
  return !pq.out && !pq.pendingSend && pq.sendEpoch === pq.epoch && proposerOf(pq.epoch + 1) === state.role;
}

// --- Messages ----------------------------------------------------------------------------
function aeadKeys(mk: Uint8Array) {
  const out = hkdf(sha256, mk, new Uint8Array(32), MSG_INFO, 56);
  return { key: out.slice(0, 32), nonce: out.slice(32) };
}
const messageAd = (state: RatchetState, header: RatchetHeader) => concatBytes(b(state.ad), canonicalBytes(header));

function encryptWith(input: RatchetState, plaintext: string, ops: Ops, now: number): { state: RatchetState; message: RatchetMessage } {
  const state = clone(input);
  advanceClock(state, now);
  pruneExpiredSkipped(state);
  if (state.cks === null) throw new RatchetError("not_ready", "The responder cannot send before receiving the first message.");
  const bytes = utf8ToBytes(plaintext);
  if (bytes.length > MAX_PLAINTEXT_BYTES) throw new RatchetError("too_large");
  const pq = state.pq;
  if (needsProposal(state)) {
    const kp = ops.kemKeyPair();
    const epoch = pq.epoch + 1;
    const mac = transitionMac(b(pq.auth), "ek", epoch, kp.ek);
    pq.out = { epoch, kind: "ek", payload: toB64(concatBytes(kp.ek, mac)), next: 0, seed: toB64(kp.seed), ekHash: toB64(sha256(kp.ek)) };
    wipe(kp.seed);
  }
  const ec = kdfCk(b(state.cks));
  state.cks = toB64(ec.ck);
  const pqStep = kdfCk(b(pq.send.ck));
  const header: RatchetHeader = { v: RATCHET_PROTOCOL, dh: state.dhs.pub, pn: state.pn, n: state.ns, pqEpoch: pq.sendEpoch, pqN: pq.send.n };
  if (pq.out) {
    header.pq = { e: pq.out.epoch, k: pq.out.kind, i: pq.out.next, d: toB64(encodeChunk(b(pq.out.payload), pq.chunk, pq.out.next)) };
    pq.out.next = (pq.out.next + 1) % MAX_CHUNKS;
  }
  pq.send = { ck: toB64(pqStep.ck), n: pq.send.n + 1 };
  state.ns += 1;
  state.gen += 1;
  const mk = kdfHybrid(ec.mk, pqStep.mk);
  const { key, nonce } = aeadKeys(mk);
  const ciphertext = xchacha20poly1305(key, nonce, messageAd(state, header)).encrypt(bytes);
  wipe(ec.mk, ec.ck, pqStep.mk, pqStep.ck, mk, key);
  return { state, message: { header, nonce: toB64(nonce), ciphertext: toB64(ciphertext) } };
}

function validateHeader(h: unknown): asserts h is RatchetHeader {
  const x = h as RatchetHeader;
  const int = (v: unknown) => Number.isSafeInteger(v) && (v as number) >= 0;
  if (!x || typeof x !== "object" || x.v !== RATCHET_PROTOCOL) throw new RatchetError("version", "Unknown protocol version (downgrade or foreign message).");
  const allowed = new Set(["v", "dh", "pn", "n", "pqEpoch", "pqN", "pq"]);
  if (Object.keys(x).some((k) => !allowed.has(k))) throw new RatchetError("header_shape");
  if (typeof x.dh !== "string" || !int(x.pn) || !int(x.n) || !int(x.pqEpoch) || !int(x.pqN)) throw new RatchetError("header_shape");
  if (fromB64(x.dh).length !== 32) throw new RatchetError("header_dh");
  if (x.pq !== undefined) {
    const c = x.pq;
    if (!c || typeof c !== "object" || !int(c.e) || c.e < 1 || (c.k !== "ek" && c.k !== "ct") || !int(c.i) || c.i >= MAX_CHUNKS || typeof c.d !== "string" || c.d.length > 4096) throw new RatchetError("header_pq");
  }
}

function decryptWith(input: RatchetState, message: RatchetMessage, ops: Ops, now: number): { state: RatchetState; plaintext: string } {
  const header = message?.header;
  validateHeader(header);
  if (typeof message.nonce !== "string" || typeof message.ciphertext !== "string") throw new RatchetError("message_shape");
  const state = clone(input);
  advanceClock(state, now);
  if (header.pq && fromB64(header.pq.d).length !== state.pq.chunk) throw new RatchetError("header_pq");
  if (header.pqEpoch + PQ_RECV_EPOCHS_RETAINED < state.pq.epoch) throw new RatchetError("pq_epoch_expired", "Message from an expired post-quantum epoch.");
  if (header.pqEpoch > state.pq.epoch) throw new RatchetError("pq_epoch_ahead", "Message from a post-quantum epoch this session never agreed.");

  let ecMk = takeSkipped(state, `ec|${header.dh}|${header.n}`);
  if (!ecMk) {
    if (header.dh !== state.dhr) {
      skipEc(state, header.pn);
      state.pn = state.ns;
      state.ns = 0;
      state.nr = 0;
      state.dhr = header.dh;
      const dh1 = ops.dh(b(state.dhs.priv), b(state.dhr));
      const r1 = kdfRk(b(state.rk), dh1);
      state.ckr = toB64(r1.ck);
      const kp = ops.dhKeyPair();
      state.dhs = { pub: toB64(kp.pub), priv: toB64(kp.priv) };
      const dh2 = ops.dh(kp.priv, b(state.dhr));
      const r2 = kdfRk(r1.rk, dh2);
      state.rk = toB64(r2.rk);
      state.cks = toB64(r2.ck);
      wipe(dh1, dh2, kp.priv, r1.rk, r1.ck, r2.rk, r2.ck);
    }
    if (header.n < state.nr) throw new RatchetError("ec_key_used", "Message key already used (replay or duplicate).");
    skipEc(state, header.n);
    const step = kdfCk(b(state.ckr!));
    state.ckr = toB64(step.ck);
    state.nr += 1;
    ecMk = step.mk;
  }
  const pqMk = pqRecvKey(state, header.pqEpoch, header.pqN);
  const mk = kdfHybrid(ecMk, pqMk);
  const { key, nonce } = aeadKeys(mk);
  wipe(ecMk, pqMk, mk);
  if (message.nonce !== toB64(nonce)) throw new RatchetError("nonce_mismatch");
  let bytes: Uint8Array;
  try {
    bytes = xchacha20poly1305(key, nonce, messageAd(state, header)).decrypt(b(message.ciphertext));
  } catch {
    throw new RatchetError("authentication", "Message failed authentication.");
  } finally {
    wipe(key);
  }
  const plaintext = utf8Decode(bytes, { fatal: true });
  // The header is authenticated: only now does the SCKA consume its chunk.
  processPq(state, header, ops);
  pruneExpiredSkipped(state);
  state.gen += 1;
  return { state, plaintext };
}

// --- Public API (v0 states: decrypt only) -------------------------------------------------
const isV0 = (s: unknown) => (s as { protocol?: string })?.protocol === V0.RATCHET_PROTOCOL;
function requireV1(s: AnyRatchetState): RatchetState {
  if (isV0(s)) throw new RatchetError("retired", "This session uses the retired sentient-tr-v0 ratchet; start a new session.");
  if ((s as RatchetState)?.protocol !== RATCHET_PROTOCOL || (s as RatchetState).v !== 1) throw new RatchetError("version");
  return s as RatchetState;
}
/** True when a stored state can only decrypt (callers then establish a new v1 session for sending). */
export function isRetired(state: unknown): boolean {
  return isV0(state);
}

export function encrypt(input: AnyRatchetState, plaintext: string, rand: RandomSource = randomBytes, now: number = Date.now()): { state: RatchetState; message: RatchetMessage } {
  return encryptWith(requireV1(input), plaintext, nobleOps(rand), now);
}

/** Runs `fn` with expensive operations on the registered native provider (precomputed, then replayed). */
async function withProvider<T>(fn: (ops: Ops) => T, rand: RandomSource): Promise<T> {
  const p = pqProvider();
  const noble = nobleOps(rand);
  const pre = new Map<string, unknown>();
  const keyOf = (n: Need) => JSON.stringify(n);
  // Cached results are handed out as copies: callers wipe what they receive.
  const copy = (v: unknown): unknown => (v instanceof Uint8Array ? v.slice() : v && typeof v === "object" ? Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k2, x]) => [k2, x instanceof Uint8Array ? x.slice() : x])) : v);
  const cached = <R>(n: Need, sync: () => R): R => {
    const k = keyOf(n);
    if (pre.has(k)) return copy(pre.get(k)) as R;
    const native = n.kind === "decap" ? p.mlKem768DecapsulateSeed : n.kind === "encap" ? p.mlKem768Encapsulate : n.kind === "kemgen" ? p.mlKem768Generate : n.kind === "dhgen" ? p.x25519Generate : p.x25519;
    if (!native) return sync();
    throw new NeedAsync(n);
  };
  const ops: Ops = {
    decapsulate: (seed, ct) => cached({ kind: "decap", seed: toB64(seed), ct: toB64(ct) }, () => noble.decapsulate(seed, ct)),
    encapsulate: (ek) => cached({ kind: "encap", ek: toB64(ek) }, () => noble.encapsulate(ek)),
    dh: (priv, pub) => cached({ kind: "dh", priv: toB64(priv), pub: toB64(pub) }, () => noble.dh(priv, pub)),
    dhKeyPair: () => cached({ kind: "dhgen" }, () => noble.dhKeyPair()),
    kemKeyPair: () => cached({ kind: "kemgen" }, () => noble.kemKeyPair()),
  };
  try {
    for (let round = 0; round < 8; round++) {
      try {
        return fn(ops);
      } catch (error) {
        if (!(error instanceof NeedAsync)) throw error;
        const n = error.need;
        let value: unknown;
        if (n.kind === "decap") value = await p.mlKem768DecapsulateSeed!(b(n.seed), b(n.ct));
        else if (n.kind === "encap") value = await p.mlKem768Encapsulate!(b(n.ek));
        else if (n.kind === "kemgen") {
          const g = await p.mlKem768Generate!();
          value = { ek: g.publicKey, seed: g.seed };
        } else if (n.kind === "dhgen") {
          const g = await p.x25519Generate!();
          value = { pub: g.publicKey, priv: g.privateKey };
        } else value = await p.x25519!(b(n.priv), b(n.pub));
        pre.set(keyOf(n), value);
      }
    }
    throw new RatchetError("provider", "Too many provider round trips.");
  } finally {
    for (const v of pre.values()) {
      const o = v as Record<string, unknown>;
      if (v instanceof Uint8Array) v.fill(0);
      else if (o) for (const f of ["sharedSecret", "seed", "priv"]) if (o[f] instanceof Uint8Array) (o[f] as Uint8Array).fill(0);
    }
  }
}

export async function encryptAsync(input: AnyRatchetState, plaintext: string, rand: RandomSource = randomBytes, now: number = Date.now()): Promise<{ state: RatchetState; message: RatchetMessage }> {
  const s = requireV1(input);
  return withProvider((ops) => encryptWith(s, plaintext, ops, now), rand);
}

export function decrypt(input: AnyRatchetState, message: AnyRatchetMessage, rand: RandomSource = randomBytes, now: number = Date.now()): { state: AnyRatchetState; plaintext: string } {
  if (isV0(input)) return V0.decrypt(input as V0.RatchetState, message as V0.RatchetMessage, rand, now);
  return decryptWith(requireV1(input), message as RatchetMessage, nobleOps(rand), now);
}

export async function decryptAsync(input: AnyRatchetState, message: AnyRatchetMessage, rand: RandomSource = randomBytes, now: number = Date.now()): Promise<{ state: AnyRatchetState; plaintext: string }> {
  if (isV0(input)) return V0.decryptAsync(input as V0.RatchetState, message as V0.RatchetMessage, rand, now);
  const s = requireV1(input);
  return withProvider((ops) => decryptWith(s, message as RatchetMessage, ops, now), rand);
}

/** Bytes of post-quantum material a message carries (constant: one chunk). */
export function pqOverheadBytes(message: RatchetMessage): number {
  return message.header.pq ? fromB64(message.header.pq.d).length : 0;
}

/** Introspection for tests and diagnostics (no secrets). */
export function pqStatus(state: RatchetState) {
  const pq = state.pq;
  return { epoch: pq.epoch, sendEpoch: pq.sendEpoch, transmitting: pq.out ? { epoch: pq.out.epoch, kind: pq.out.kind } : null, collecting: pq.inc ? { epoch: pq.inc.epoch, kind: pq.inc.kind, chunks: Object.keys(pq.inc.got).length } : null, awaitingConfirmation: pq.pendingSend?.epoch ?? null };
}
