/*
 * Automatic rekeying of the post-quantum call frame layer ("sentient-call-rekey-v1"),
 * moved from the Sentient app (2026-11-28) so the app and the Business Terminal share
 * ONE implementation. Published as @sentient012/security/call/rekey.
 *
 * After the hybrid handshake both devices hold the same mediaBaseKey (K0). Every rekey moves
 * both to the next epoch key:
 *
 *   K(n+1) = HKDF-SHA-256(ikm = K(n), salt = "sentient-call-rekey-v1", info = callId || n+1, 32)
 *   MAC key = HKDF-SHA-256(ikm = K0, salt = "sentient-call-rekey-v1:mac", info = callId, 32)
 *
 * Messages travel on the existing call signaling channel (signal type pqc_handshake):
 *   { step: "rekey",     epoch: n+1, mac }   caller -> callee   (only the CALLER initiates, so
 *   { step: "rekey_ack", epoch: n+1, mac }   callee -> caller    two rekeys never cross)
 * mac = HMAC-SHA-256(MAC key, "rekey" | "rekey_ack" || callId || epoch). The signaling server
 * cannot forge, replay into another call, or skip epochs (epoch must be exactly current + 1;
 * a duplicate of the current epoch only re-sends the ack).
 *
 * Switching (no audible gap): the new key is installed at frame-key index (n+1) mod 16 BEFORE
 * anyone encrypts with it; receivers pick the key by the index carried in each frame, so frames
 * of both epochs decrypt during the switch and reordering. The callee switches its senders after
 * installing; the caller switches its senders when the authenticated ack arrives. A peer that
 * does not understand rekey (older app, Business Terminal before this change) never acks: the
 * caller then simply stays on the current key. Nothing is torn down.
 *
 * When: every REKEY_INTERVAL_MS of connected media, and shortly after an ICE restart /
 * network handoff (bounded by MIN_REKEY_SPACING_MS).
 *
 * Guarantee (stated exactly): FORWARD SECRECY across epochs. K(n+1) is a one-way function of
 * K(n), and this module drops its copy of K(n) after the switch, so a later compromise of the
 * current key does not reveal earlier epochs' media (subject to the native key ring keeping up
 * to 16 recent keys until they are overwritten, and JS memory limits). It does NOT give
 * post-compromise security: an attacker who learns K(n) can derive every later epoch key.
 * Recovery from compromise needs a new handshake with fresh key agreement (a new call).
 * Every key is per call: nothing is ever reused across calls.
 */
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";

export const REKEY_INTERVAL_MS = 5 * 60_000;
export const MIN_REKEY_SPACING_MS = 30_000;
export const REKEY_ACK_TIMEOUT_MS = 5_000;
export const REKEY_MAX_ATTEMPTS = 3;
export const KEY_RING_SIZE = 16;
const SALT = new TextEncoder().encode("sentient-call-rekey-v1");
const MAC_SALT = new TextEncoder().encode("sentient-call-rekey-v1:mac");
const enc = new TextEncoder();

export type RekeyMessage = { step: "rekey" | "rekey_ack"; epoch: number; mac: string };

function hex(bytes: Uint8Array) {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}
function constantTimeEqual(a: string, b: string) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function nextEpochKey(current: Uint8Array, callId: string, nextEpoch: number): Uint8Array {
  return hkdf(sha256, current, SALT, enc.encode(`${callId}|${nextEpoch}`), 32);
}
export function rekeyMacKey(baseKey: Uint8Array, callId: string): Uint8Array {
  return hkdf(sha256, baseKey, MAC_SALT, enc.encode(callId), 32);
}
export function rekeyMac(macKey: Uint8Array, step: RekeyMessage["step"], callId: string, epoch: number): string {
  return hex(hmac(sha256, macKey, enc.encode(`${step}|${callId}|${epoch}`)));
}
export function keyIndexForEpoch(epoch: number) {
  return ((epoch % KEY_RING_SIZE) + KEY_RING_SIZE) % KEY_RING_SIZE;
}

/** What the frame layer must provide. */
export type RekeyTarget = {
  /** Installs `key` at frame-key `index` (receivers can use it at once). */
  installKey(key: Uint8Array, index: number): Promise<void>;
  /** Makes every sender encrypt with the key at `index`. */
  useSendIndex(index: number): Promise<void>;
};

/**
 * Pure state machine (no timers, no I/O): unit-testable. The call engine feeds it messages and
 * ticks; it returns what to send.
 */
export class CallRekeyer {
  private epoch = 0;
  private key: Uint8Array;
  private readonly macKey: Uint8Array;
  private pending: { epoch: number; key: Uint8Array; attempts: number; sentAt: number } | null = null;
  private lastRekeyAt: number;
  private busy: Promise<unknown> = Promise.resolve();

  constructor(private readonly opts: { callId: string; role: "caller" | "callee"; baseKey: Uint8Array; target: RekeyTarget; now?: () => number }) {
    this.key = opts.baseKey.slice();
    this.macKey = rekeyMacKey(opts.baseKey, opts.callId);
    this.lastRekeyAt = this.now();
  }
  private now() { return this.opts.now ? this.opts.now() : Date.now(); }
  currentEpoch() { return this.epoch; }

  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.busy.then(fn, fn);
    this.busy = next.catch(() => undefined);
    return next;
  }

  /** Caller only: starts a rekey if one is due (or `force`, e.g. after a network handoff). */
  maybeStart(force = false): Promise<RekeyMessage | null> {
    return this.serial(async () => {
      if (this.opts.role !== "caller") return null;
      const now = this.now();
      if (this.pending) {
        // Lost message or ack: resend the same epoch a bounded number of times, then give up
        // (the call stays on the current key; nothing breaks).
        if (now - this.pending.sentAt < REKEY_ACK_TIMEOUT_MS) return null;
        if (this.pending.attempts >= REKEY_MAX_ATTEMPTS) { this.pending.key.fill(0); this.pending = null; this.lastRekeyAt = now; return null; }
        this.pending.attempts++;
        this.pending.sentAt = now;
        return { step: "rekey", epoch: this.pending.epoch, mac: rekeyMac(this.macKey, "rekey", this.opts.callId, this.pending.epoch) };
      }
      const due = now - this.lastRekeyAt >= REKEY_INTERVAL_MS;
      const spaced = now - this.lastRekeyAt >= MIN_REKEY_SPACING_MS;
      if (!(due || (force && spaced))) return null;
      const epoch = this.epoch + 1;
      const key = nextEpochKey(this.key, this.opts.callId, epoch);
      await this.opts.target.installKey(key, keyIndexForEpoch(epoch));
      this.pending = { epoch, key, attempts: 1, sentAt: now };
      return { step: "rekey", epoch, mac: rekeyMac(this.macKey, "rekey", this.opts.callId, epoch) };
    });
  }

  /** Handles a rekey message from the peer; returns a reply to send (or null). Invalid input is ignored. */
  handle(message: Partial<RekeyMessage> | null | undefined): Promise<RekeyMessage | null> {
    return this.serial(async () => {
      if (!message || (message.step !== "rekey" && message.step !== "rekey_ack") || !Number.isSafeInteger(message.epoch)) return null;
      const epoch = message.epoch as number;
      if (!constantTimeEqual(String(message.mac || ""), rekeyMac(this.macKey, message.step, this.opts.callId, epoch))) return null;
      if (message.step === "rekey") {
        if (this.opts.role !== "callee") return null;
        if (epoch === this.epoch && epoch > 0) return { step: "rekey_ack", epoch, mac: rekeyMac(this.macKey, "rekey_ack", this.opts.callId, epoch) }; // duplicate: ack again
        if (epoch !== this.epoch + 1) return null; // skipped or replayed epoch
        const key = nextEpochKey(this.key, this.opts.callId, epoch);
        await this.opts.target.installKey(key, keyIndexForEpoch(epoch));
        await this.opts.target.useSendIndex(keyIndexForEpoch(epoch));
        this.key.fill(0);
        this.key = key;
        this.epoch = epoch;
        this.lastRekeyAt = this.now();
        return { step: "rekey_ack", epoch, mac: rekeyMac(this.macKey, "rekey_ack", this.opts.callId, epoch) };
      }
      // rekey_ack
      if (this.opts.role !== "caller" || !this.pending || this.pending.epoch !== epoch) return null;
      await this.opts.target.useSendIndex(keyIndexForEpoch(epoch));
      this.key.fill(0);
      this.key = this.pending.key;
      this.epoch = epoch;
      this.pending = null;
      this.lastRekeyAt = this.now();
      return null;
    });
  }

  dispose() {
    this.key.fill(0);
    this.macKey.fill(0);
    this.pending?.key.fill(0);
    this.pending = null;
  }
}
