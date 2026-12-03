/*
 * Privacy-preserving inventory of retained sentient-hybrid-v1 ciphertext (SMAX-011).
 *
 * Purpose: an operator needs to know HOW MUCH retired-protocol ciphertext is still stored, how old it is, and whether
 * the device keys that could open it still exist — so a retirement decision can be made from evidence instead of
 * guesswork. It must be possible to answer that question WITHOUT reading anyone's messages.
 *
 * What this module deliberately does NOT do:
 *   - it never returns, logs, or exposes plaintext, ciphertext bytes, message ids, thread ids, user ids, device
 *     credential ids or key material. The only thing it returns is integer counts;
 *   - it does not decrypt anything, and it does not need a key to run;
 *   - it does not scan the database itself. The caller passes the stored column values it is already authorized to
 *     read (or, better, pre-classified results — see `countClassified`), and gets aggregate counts back.
 *
 * Classification reuses the strict structural classifier the decryption path uses (`classifyPayload`), so an inventory
 * and the reader can never disagree about what counts as sentient-hybrid-v1.
 */
import { classifyPayload, type PayloadClassification } from "./index.js";

/** One stored row, described without its contents being retained. */
export type LegacyCiphertextInventoryEntry = {
  /** The stored `e2ee_payload` column value (object or JSON text). Used only to classify; never returned. */
  payload: unknown;
  /** When the row was written, ISO-8601, or null/absent when the store does not record it. */
  storedAt?: string | null;
  /** Whether this device still holds the X25519 private key and ML-KEM seed for the envelope's device. */
  keyHeld?: boolean;
};

export type LegacyAgeBucket = "0-30d" | "31-90d" | "91-365d" | "366d+" | "unknown";
export type LegacyEnvelopeCountBucket = "0" | "1" | "2" | "3-5" | "6+";

export type LegacyCiphertextInventory = {
  /** The one retired protocol this inventory describes. */
  protocol: "sentient-hybrid-v1";
  /** Rows examined. */
  total: number;
  /** Which stored formats were seen. `absent` is a row with no ciphertext at all (never end-to-end encrypted). */
  byFormat: { "sentient-hybrid-v1": number; unknown_version: number; malformed: number; absent: number };
  /** Age of the *row*, not of the message. `unknown` means the store has no usable timestamp. */
  byAgeDays: Record<LegacyAgeBucket, number>;
  /** Can the keys that would open this row still be found on the device? `unknown` when the caller did not say. */
  byKeyAvailability: { held: number; missing: number; unknown: number };
  /** How many recipient-device envelopes each stored payload carries (a coarse size/recipient count, no identities). */
  byEnvelopeCount: Record<LegacyEnvelopeCountBucket, number>;
  /** Rows that carry the retired protocol but are structurally broken: unrecoverable even with the keys. */
  undecryptableShape: number;
};

const DAY_MS = 24 * 60 * 60 * 1000;

function ageBucket(storedAt: string | null | undefined, now: Date): LegacyAgeBucket {
  if (typeof storedAt !== "string") return "unknown";
  const at = Date.parse(storedAt);
  if (!Number.isFinite(at)) return "unknown";
  const days = Math.floor((now.getTime() - at) / DAY_MS);
  if (days < 0) return "unknown"; // a future timestamp is a data fault, not a bucket
  if (days <= 30) return "0-30d";
  if (days <= 90) return "31-90d";
  if (days <= 365) return "91-365d";
  return "366d+";
}

function envelopeBucket(count: number): LegacyEnvelopeCountBucket {
  if (count <= 0) return "0";
  if (count === 1) return "1";
  if (count === 2) return "2";
  if (count <= 5) return "3-5";
  return "6+";
}

function emptyInventory(): LegacyCiphertextInventory {
  return {
    protocol: "sentient-hybrid-v1",
    total: 0,
    byFormat: { "sentient-hybrid-v1": 0, unknown_version: 0, malformed: 0, absent: 0 },
    byAgeDays: { "0-30d": 0, "31-90d": 0, "91-365d": 0, "366d+": 0, unknown: 0 },
    byKeyAvailability: { held: 0, missing: 0, unknown: 0 },
    byEnvelopeCount: { "0": 0, "1": 0, "2": 0, "3-5": 0, "6+": 0 },
    undecryptableShape: 0,
  };
}

/**
 * Counts retained ciphertext by format, row age and key availability.
 *
 * `now` is injectable so age buckets are testable without waiting.
 */
export function inventoryLegacyCiphertext(entries: readonly LegacyCiphertextInventoryEntry[], now: Date = new Date()): LegacyCiphertextInventory {
  const out = emptyInventory();
  if (!Array.isArray(entries)) return out;
  for (const entry of entries) {
    out.total += 1;
    const classification: PayloadClassification = classifyPayload(entry?.payload);
    switch (classification.kind) {
      case "hybrid-v1":
        out.byFormat["sentient-hybrid-v1"] += 1;
        out.byEnvelopeCount[envelopeBucket(classification.payload.envelopes.length)] += 1;
        break;
      case "unknown_version":
        out.byFormat.unknown_version += 1;
        break;
      case "malformed":
        out.byFormat.malformed += 1;
        out.undecryptableShape += 1;
        break;
      default:
        out.byFormat.absent += 1;
        break;
    }
    out.byAgeDays[ageBucket(entry?.storedAt, now)] += 1;
    if (entry?.keyHeld === true) out.byKeyAvailability.held += 1;
    else if (entry?.keyHeld === false) out.byKeyAvailability.missing += 1;
    else out.byKeyAvailability.unknown += 1;
  }
  return out;
}

/**
 * The same aggregate from ALREADY-classified rows, for a caller that must not hand the raw column to a library at all
 * (for example an operator running a `count(*) ... group by` in SQL). Nothing but a count crosses this boundary.
 */
export function countClassifiedLegacyRows(
  rows: readonly { kind: PayloadClassification["kind"]; envelopes?: number; storedAt?: string | null; keyHeld?: boolean }[],
  now: Date = new Date(),
): LegacyCiphertextInventory {
  const out = emptyInventory();
  if (!Array.isArray(rows)) return out;
  for (const row of rows) {
    out.total += 1;
    switch (row?.kind) {
      case "hybrid-v1":
        out.byFormat["sentient-hybrid-v1"] += 1;
        out.byEnvelopeCount[envelopeBucket(Number(row.envelopes ?? 0))] += 1;
        break;
      case "unknown_version":
        out.byFormat.unknown_version += 1;
        break;
      case "malformed":
        out.byFormat.malformed += 1;
        out.undecryptableShape += 1;
        break;
      default:
        out.byFormat.absent += 1;
        break;
    }
    out.byAgeDays[ageBucket(row?.storedAt, now)] += 1;
    if (row?.keyHeld === true) out.byKeyAvailability.held += 1;
    else if (row?.keyHeld === false) out.byKeyAvailability.missing += 1;
    else out.byKeyAvailability.unknown += 1;
  }
  return out;
}
