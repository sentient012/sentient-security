/*
 * Authenticated call-media rekeying with FRESH contributions ("sentient-call-rekey-v2"), published as
 * @sentient012/security/call/rekey. Replaces v1 (hash-chain K(n+1) = HKDF(K(n)): forward secrecy only).
 *
 * Exchange (over the call's signaling channel; only the CALLER initiates, so rekeys never cross):
 *   1. caller -> callee  { step: "rekey", epoch: n+1, x: X25519 ephemeral A, ek: ML-KEM-768 encapsulation key, mac }
 *   2. callee -> caller  { step: "rekey_ack", epoch: n+1, x: X25519 ephemeral B, ct: ML-KEM ciphertext, confirm, mac }
 *   3. caller -> callee  { step: "rekey", epoch: n+1, confirm, mac }                    (switch-over)
 *   K(n+1) = HKDF-SHA-256(salt = K(n), ikm = X25519(a, B) || ML-KEM shared secret,
 *                         info = v2 | callId | epoch | SHA-256(transcript of 1 and 2))
 *   mac     = HMAC(macKey(K(n)), canonical message without mac)   - authenticates each step under the CURRENT key
 *   confirm = HMAC(K(n+1), role | callId | epoch)                  - key confirmation in both directions
 * The callee installs K(n+1) for receiving at step 2 and switches its senders only at step 3; the caller
 * switches after verifying the callee's confirmation. Ephemeral secrets are wiped after use; the frame layer's
 * old-key ring is bounded (dropKey after each switch keeps only the current and previous epoch).
 *
 * Guarantees (stated exactly):
 *   - forward secrecy across epochs (old keys and ephemerals are erased);
 *   - post-compromise security against a PASSIVE adversary: one who learned K(n) but does not actively
 *     tamper with the rekey exchange cannot compute K(n+1), classically or with a quantum computer (both
 *     the X25519 and the ML-KEM contribution must be broken).
 *   - NOT against an ACTIVE adversary holding K(n) at the moment of the exchange (it can complete the exchange
 *     itself), as for any ratchet; healing then needs a fresh call (new authenticated handshake).
 * Failure: a lost message is resent (bounded attempts); after that the call keeps the current key and retries
 * at the next interval. Replays and skipped epochs are ignored.
 */
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { base64 } from "@scure/base";
import { pqProvider, wipe } from "../experimental/crypto-provider.js";

export const REKEY_PROTOCOL = "sentient-call-rekey-v2" as const;
export const REKEY_INTERVAL_MS = 5 * 60_000;
export const MIN_REKEY_SPACING_MS = 30_000;
export const REKEY_ACK_TIMEOUT_MS = 5_000;
export const REKEY_MAX_ATTEMPTS = 3;
export const KEY_RING_SIZE = 16;

const enc = new TextEncoder();
const MAC_SALT = enc.encode(`${REKEY_PROTOCOL}:mac`);
export type RekeyMessage = { step: "rekey" | "rekey_ack"; epoch: number; mac: string; x?: string; ek?: string; ct?: string; confirm?: string };

// Base64 through @scure/base, not btoa/atob: this module also runs inside the isolated host, whose JavaScript engine
// (JavaScriptCore / a JavaScriptSandbox isolate) is not guaranteed to expose the browser globals.
const b64 = (bytes: Uint8Array) => base64.encode(bytes);
const unb64 = (v: unknown) => {
  if (typeof v !== "string" || v.length > 4096) throw new Error("rekey_field");
  return base64.decode(v);
};
function hex(bytes: Uint8Array) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}
function constantTimeEqual(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
const fieldsOf = (m: Omit<RekeyMessage, "mac">) => [m.step, m.epoch, m.x ?? "", m.ek ?? "", m.ct ?? "", m.confirm ?? ""].join("|");

export function rekeyMacKey(currentKey: Uint8Array, callId: string): Uint8Array {
  return hkdf(sha256, currentKey, MAC_SALT, enc.encode(callId), 32);
}
export function rekeyMac(macKey: Uint8Array, callId: string, m: Omit<RekeyMessage, "mac">): string {
  return hex(hmac(sha256, macKey, enc.encode(`${REKEY_PROTOCOL}|${callId}|${fieldsOf(m)}`)));
}
export function keyIndexForEpoch(epoch: number) {
  return ((epoch % KEY_RING_SIZE) + KEY_RING_SIZE) % KEY_RING_SIZE;
}
/** K(n+1) from the current key and both fresh contributions, bound to the transcript. */
export function nextEpochKey(current: Uint8Array, callId: string, epoch: number, dh: Uint8Array, kem: Uint8Array, transcript: string): Uint8Array {
  const ikm = new Uint8Array(dh.length + kem.length);
  ikm.set(dh);
  ikm.set(kem, dh.length);
  const out = hkdf(sha256, ikm, current, enc.encode(`${REKEY_PROTOCOL}|${callId}|${epoch}|${hex(sha256(enc.encode(transcript)))}`), 32);
  ikm.fill(0);
  return out;
}
const confirmOf = (key: Uint8Array, role: "caller" | "callee", callId: string, epoch: number) => hex(hmac(sha256, key, enc.encode(`${REKEY_PROTOCOL}|confirm|${role}|${callId}|${epoch}`)));

/** What the frame layer must provide. */
export type RekeyTarget = {
  /** Installs `key` at frame-key `index` (receivers can use it at once). */
  installKey(key: Uint8Array, index: number): Promise<void>;
  /** Makes every sender encrypt with the key at `index`. */
  useSendIndex(index: number): Promise<void>;
  /** Optional: forgets the key at `index` (bounded old-key retention). */
  dropKey?(index: number): Promise<void>;
};

async function dhGenerate() {
  const p = pqProvider();
  if (p.x25519Generate) {
    const g = await p.x25519Generate();
    return { priv: g.privateKey, pub: g.publicKey };
  }
  const priv = randomBytes(32);
  return { priv, pub: x25519.getPublicKey(priv) };
}
async function dh(priv: Uint8Array, pub: Uint8Array) {
  const p = pqProvider();
  if (p.x25519) return p.x25519(priv, pub);
  const out = x25519.getSharedSecret(priv, pub);
  if (out.every((b) => b === 0)) throw new Error("x25519_low_order");
  return out;
}
async function kemGenerate() {
  const p = pqProvider();
  if (p.mlKem768Generate) {
    const g = await p.mlKem768Generate();
    return { ek: g.publicKey, seed: g.seed };
  }
  const seed = randomBytes(64);
  return { ek: ml_kem768.keygen(seed).publicKey, seed };
}
async function kemEncapsulate(ek: Uint8Array) {
  const p = pqProvider();
  return p.mlKem768Encapsulate ? p.mlKem768Encapsulate(ek) : ml_kem768.encapsulate(ek);
}
async function kemDecapsulate(seed: Uint8Array, ct: Uint8Array) {
  const p = pqProvider();
  return p.mlKem768DecapsulateSeed ? p.mlKem768DecapsulateSeed(seed, ct) : ml_kem768.decapsulate(ct, ml_kem768.keygen(seed).secretKey);
}

/** State machine (no timers, no network): the call engine feeds it messages and ticks and sends what it returns. */
export class CallRekeyer {
  private epoch = 0;
  private key: Uint8Array;
  private pending: { epoch: number; dhPriv: Uint8Array; kemSeed: Uint8Array; offer: RekeyMessage; attempts: number; sentAt: number } | null = null;
  private calleePending: { epoch: number; key: Uint8Array; ack: RekeyMessage } | null = null;
  private lastRekeyAt: number;
  private busy: Promise<unknown> = Promise.resolve();

  constructor(private readonly opts: { callId: string; role: "caller" | "callee"; baseKey: Uint8Array; target: RekeyTarget; now?: () => number }) {
    this.key = opts.baseKey.slice();
    this.lastRekeyAt = this.now();
  }
  private now() { return this.opts.now ? this.opts.now() : Date.now(); }
  currentEpoch() { return this.epoch; }
  private mac(m: Omit<RekeyMessage, "mac">): RekeyMessage {
    return { ...m, mac: rekeyMac(rekeyMacKey(this.key, this.opts.callId), this.opts.callId, m) };
  }
  private valid(m: RekeyMessage) {
    const { mac, ...rest } = m;
    return constantTimeEqual(String(mac || ""), rekeyMac(rekeyMacKey(this.key, this.opts.callId), this.opts.callId, rest));
  }
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.busy.then(fn, fn);
    this.busy = next.catch(() => undefined);
    return next;
  }
  private async switchTo(epoch: number, key: Uint8Array) {
    await this.opts.target.useSendIndex(keyIndexForEpoch(epoch));
    // Bounded retention: keep the new and the previous epoch only.
    if (epoch >= 2) await this.opts.target.dropKey?.(keyIndexForEpoch(epoch - 2)).catch(() => {});
    this.key.fill(0);
    this.key = key;
    this.epoch = epoch;
    this.lastRekeyAt = this.now();
  }

  /** Caller only: starts a rekey if one is due (or `force`, e.g. after a network handoff); resends a lost offer. */
  maybeStart(force = false): Promise<RekeyMessage | null> {
    return this.serial(async () => {
      if (this.opts.role !== "caller") return null;
      const now = this.now();
      if (this.pending) {
        if (now - this.pending.sentAt < REKEY_ACK_TIMEOUT_MS) return null;
        if (this.pending.attempts >= REKEY_MAX_ATTEMPTS) {
          wipe(this.pending.dhPriv, this.pending.kemSeed);
          this.pending = null;
          this.lastRekeyAt = now; // keep the current key; try again at the next interval
          return null;
        }
        this.pending.attempts++;
        this.pending.sentAt = now;
        return this.pending.offer;
      }
      const due = now - this.lastRekeyAt >= REKEY_INTERVAL_MS;
      const spaced = now - this.lastRekeyAt >= MIN_REKEY_SPACING_MS;
      if (!(due || (force && spaced))) return null;
      const epoch = this.epoch + 1;
      const d = await dhGenerate();
      const k = await kemGenerate();
      const offer = this.mac({ step: "rekey", epoch, x: b64(d.pub), ek: b64(k.ek) });
      this.pending = { epoch, dhPriv: d.priv, kemSeed: k.seed, offer, attempts: 1, sentAt: now };
      return offer;
    });
  }

  /** Handles a rekey message from the peer; returns a reply to send (or null). Invalid input is ignored. */
  handle(message: Partial<RekeyMessage> | null | undefined): Promise<RekeyMessage | null> {
    return this.serial(async () => {
      const m = message as RekeyMessage;
      if (!m || (m.step !== "rekey" && m.step !== "rekey_ack") || !Number.isSafeInteger(m.epoch)) return null;
      try {
        if (m.step === "rekey" && this.opts.role === "callee") return await this.calleeHandle(m);
        if (m.step === "rekey_ack" && this.opts.role === "caller") return await this.callerHandle(m);
      } catch {
        return null; // malformed contribution: ignored (the caller resends or gives up)
      }
      return null;
    });
  }

  private async calleeHandle(m: RekeyMessage): Promise<RekeyMessage | null> {
    if (!this.valid(m)) return null;
    // Step 3: the caller confirmed; switch senders.
    if (m.confirm && !m.x) {
      const p = this.calleePending;
      if (!p || p.epoch !== m.epoch || !constantTimeEqual(m.confirm, confirmOf(p.key, "caller", this.opts.callId, m.epoch))) return null;
      this.calleePending = null;
      await this.switchTo(m.epoch, p.key);
      return null;
    }
    if (this.calleePending && this.calleePending.epoch === m.epoch) return this.calleePending.ack; // duplicate offer
    if (m.epoch !== this.epoch + 1) return null; // skipped or replayed
    const peerX = unb64(m.x);
    const ek = unb64(m.ek);
    if (peerX.length !== 32 || ek.length !== 1184) return null;
    const d = await dhGenerate();
    const shared = await dh(d.priv, peerX);
    const kem = await kemEncapsulate(ek);
    const transcript = `${fieldsOf({ step: "rekey", epoch: m.epoch, x: m.x, ek: m.ek })}|${b64(d.pub)}|${b64(kem.cipherText)}`;
    const key = nextEpochKey(this.key, this.opts.callId, m.epoch, shared, kem.sharedSecret, transcript);
    wipe(d.priv, shared, kem.sharedSecret);
    await this.opts.target.installKey(key, keyIndexForEpoch(m.epoch)); // receive at once; send after the switch-over
    const ack = this.mac({ step: "rekey_ack", epoch: m.epoch, x: b64(d.pub), ct: b64(kem.cipherText), confirm: confirmOf(key, "callee", this.opts.callId, m.epoch) });
    this.calleePending?.key.fill(0);
    this.calleePending = { epoch: m.epoch, key, ack };
    return ack;
  }

  private async callerHandle(m: RekeyMessage): Promise<RekeyMessage | null> {
    const p = this.pending;
    if (!p || p.epoch !== m.epoch || !this.valid(m)) return null;
    const peerX = unb64(m.x);
    const ct = unb64(m.ct);
    if (peerX.length !== 32 || ct.length !== 1088) return null;
    const shared = await dh(p.dhPriv, peerX);
    const ss = await kemDecapsulate(p.kemSeed, ct);
    const transcript = `${fieldsOf({ step: "rekey", epoch: m.epoch, x: p.offer.x, ek: p.offer.ek })}|${m.x}|${m.ct}`;
    const key = nextEpochKey(this.key, this.opts.callId, m.epoch, shared, ss, transcript);
    wipe(shared, ss);
    if (!m.confirm || !constantTimeEqual(m.confirm, confirmOf(key, "callee", this.opts.callId, m.epoch))) {
      key.fill(0);
      return null; // the callee derived another key (tampering): keep the current key
    }
    wipe(p.dhPriv, p.kemSeed);
    this.pending = null;
    await this.opts.target.installKey(key, keyIndexForEpoch(m.epoch));
    const done = this.mac({ step: "rekey", epoch: m.epoch, confirm: confirmOf(key, "caller", this.opts.callId, m.epoch) });
    await this.switchTo(m.epoch, key);
    // The switch-over message is MACed under the key both still shared when the exchange began.
    return done;
  }

  dispose() {
    this.key.fill(0);
    if (this.pending) wipe(this.pending.dhPriv, this.pending.kemSeed);
    this.pending = null;
    this.calleePending?.key.fill(0);
    this.calleePending = null;
  }
}
