/*
 * Enforceable retention and deletion (B3 / SMAX-003, 0.13.0). Published as
 * @sentient012/security/session/retention.
 *
 * The independent audit's finding was that retention was DOCUMENTED (docs/operations/monitoring.md,
 * THREAT_MODEL.md) and never ENFORCED: temporary routing, notification, call-signaling, directory and
 * relay records had no code that expired them, verified a deletion, or reported a sweep that did not
 * happen. A retention policy nobody runs is not a privacy control. This module is that code, written to
 * be exercised without infrastructure.
 *
 * What it enforces, per record class:
 *   * an explicit policy. There is no implicit default and no unknown class: a policy naming a class
 *     this module does not know is refused rather than silently ignored.
 *   * expiration computed from the record's own creation time, not from a wall-clock sweep interval.
 *   * SECURITY AND ABUSE EVIDENCE IS NEVER SWEPT by the product sweep. Records of a `securityHold`
 *     class are retained past their maximum age on purpose, and a policy that tries to make the
 *     security log sweepable is refused: deleting attack evidence is worse than keeping it.
 *   * batched deletion, bounded per class per sweep iteration.
 *   * DELETION VERIFICATION. When the caller supplies an existence check, identifiers still present
 *     after removal are retried once and then reported as a failure that raises an alert. Without that
 *     check the receipt says `unverified` instead of claiming a verified deletion.
 *   * a bounded, privacy-preserving receipt: counts and a digest over identifiers, never record
 *     contents and never the identifiers themselves, so the audit trail does not become the log of
 *     user activity the retention exists to prevent.
 *   * overdue detection: records past expiry that the sweep could not delete raise an alert, and a
 *     delete that throws is reported rather than assumed to have succeeded.
 *
 * LIMITS, stated exactly: in-memory scheduling only. The caller owns the record store, the clock and
 * the delete function; a process restart loses the scheduled state, and persistence, provider
 * execution and production database behaviour are deployment responsibilities. Nothing here has been
 * verified against a live provider.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { canonicalize } from "../encoding/index.js";

export const RETENTION_PROTOCOL = "sentient-retention-v1" as const;

/** Record classes the product writes that have a retention policy. */
export const RECORD_CLASSES = [
  "routing",
  "notification",
  "call-signaling",
  "directory-log",
  "relay-log",
  "error-log",
  "security-log",
] as const;
export type RecordClass = (typeof RECORD_CLASSES)[number];

export class RetentionError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "RetentionError";
    this.code = code;
  }
}
const fail = (code: string, message?: string) => new RetentionError(code, message);

export type RetentionRule = {
  /** Maximum age of a record of this class, in seconds, counted from `createdAt`. */
  maxAgeSeconds: number;
  /** Maximum identifiers deleted per class in one sweep iteration. */
  batchSize: number;
  /** Evidence class: kept past its maximum age and never swept by the product sweep. */
  securityHold: boolean;
};
export type RetentionPolicy = Record<RecordClass, RetentionRule>;
export type RetainedRecord = { id: string; cls: RecordClass; createdAt: number };

/** Published starting point. An operator publishes its own; this one is the validated baseline. */
export const DEFAULT_RETENTION_POLICY: RetentionPolicy = {
  routing: { maxAgeSeconds: 60 * 60, batchSize: 500, securityHold: false },
  notification: { maxAgeSeconds: 24 * 60 * 60, batchSize: 500, securityHold: false },
  "call-signaling": { maxAgeSeconds: 24 * 60 * 60, batchSize: 500, securityHold: false },
  "directory-log": { maxAgeSeconds: 7 * 24 * 60 * 60, batchSize: 250, securityHold: false },
  "relay-log": { maxAgeSeconds: 60 * 60, batchSize: 250, securityHold: false },
  "error-log": { maxAgeSeconds: 30 * 24 * 60 * 60, batchSize: 250, securityHold: false },
  "security-log": { maxAgeSeconds: 365 * 24 * 60 * 60, batchSize: 250, securityHold: true },
};

/**
 * Validate a published policy. A missing class, an unknown class, a non-positive maximum age, a bad
 * batch size or a sweepable security log is refused (never defaulted), because a default is exactly
 * how the wrong retention gets deployed without anyone noticing.
 */
export function validateRetentionPolicy(policy: unknown): RetentionPolicy {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) throw fail("policy");
  const input = policy as Record<string, unknown>;
  for (const key of Object.keys(input)) {
    if (!(RECORD_CLASSES as readonly string[]).includes(key)) throw fail("policy_class", `Unknown record class ${key}.`);
  }
  const out = {} as RetentionPolicy;
  for (const cls of RECORD_CLASSES) {
    const rule = input[cls] as Partial<RetentionRule> | undefined;
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) throw fail("policy_class", `No retention rule for ${cls}.`);
    if (!Number.isSafeInteger(rule.maxAgeSeconds) || (rule.maxAgeSeconds as number) < 1) throw fail("policy_age", `Invalid maximum age for ${cls}.`);
    if (!Number.isSafeInteger(rule.batchSize) || (rule.batchSize as number) < 1 || (rule.batchSize as number) > 10_000) throw fail("policy_batch", `Invalid batch size for ${cls}.`);
    if (typeof rule.securityHold !== "boolean") throw fail("policy_hold", `Missing security-hold flag for ${cls}.`);
    if (cls === "security-log" && rule.securityHold !== true) {
      throw fail("security_hold", "The security log must be retained past the product retention sweep.");
    }
    out[cls] = { maxAgeSeconds: rule.maxAgeSeconds as number, batchSize: rule.batchSize as number, securityHold: rule.securityHold };
  }
  return out;
}

/** Stable digest of a policy (evidence, deployment review). */
export const retentionPolicyDigest = (policy: RetentionPolicy) => bytesToHex(sha256(utf8ToBytes(canonicalize(policy))));

export type DeletionReceipt = {
  v: typeof RETENTION_PROTOCOL;
  at: string;
  deleted: Partial<Record<RecordClass, number>>;
  /** True when the delete could not be verified (no existence check, or identifiers survived it). */
  unverified: boolean;
  /** Digest over the deleted identifiers. The identifiers themselves never appear in the receipt. */
  digest: string;
};

export type SweepClass = { cls: RecordClass; deleted: number; failed: number; held: number };
export type SweepResult = {
  at: string;
  classes: SweepClass[];
  deleted: number;
  /** Records still past their maximum age after the sweep (a delete that failed or was refused). */
  overdue: number;
  /** Stable alert codes, never record contents. */
  alerts: string[];
  receipt: DeletionReceipt | null;
};

export type RetentionDeps = {
  policy: RetentionPolicy;
  /** Injected clock in milliseconds. */
  now?: () => number;
  /** Deletes these identifiers from the backing store. Must be idempotent. */
  remove?: (ids: string[], cls: RecordClass) => Promise<void>;
  /** Returns the subset of `ids` that still exist after a delete (deletion verification). */
  exists?: (ids: string[]) => Promise<string[]>;
  /** Bounded receipt history. */
  maxReceipts?: number;
  /** Bounded store. At capacity new records are refused, never evicted. */
  maxRecords?: number;
};

export type Retention = {
  policy: RetentionPolicy;
  add(cls: RecordClass, id: string, createdAt?: number): void;
  /** Identifiers past their maximum age that a sweep may delete (never a security-hold class). */
  due(at?: number): string[];
  sweep(at?: number): Promise<SweepResult>;
  listReceipts(): DeletionReceipt[];
  snapshot(): { tracked: number; records: Partial<Record<RecordClass, number>>; receipts: number; admitted: number; deleted: number; failed: number; sweeps: number };
};

export function createRetention(deps: RetentionDeps): Retention {
  const policy = validateRetentionPolicy(deps.policy);
  const now = deps.now ?? (() => Date.now());
  const maxReceipts = Math.max(deps.maxReceipts ?? 64, 1);
  const maxRecords = Math.max(deps.maxRecords ?? 100_000, 1);
  const records = new Map<string, RetainedRecord>();
  const receiptLog: DeletionReceipt[] = [];
  const stats = { admitted: 0, deleted: 0, failed: 0, sweeps: 0 };

  function add(cls: RecordClass, id: string, createdAt?: number): void {
    if (!(RECORD_CLASSES as readonly string[]).includes(cls)) throw fail("class");
    if (typeof id !== "string" || !id || id.length > 256) throw fail("id");
    const at = createdAt ?? now();
    if (!Number.isSafeInteger(at) || at < 0) throw fail("created_at");
    if (records.has(id)) throw fail("duplicate");
    // Refuse rather than evict: dropping an unexpired record is itself a retention failure, and
    // dropping a spent/expired one silently would make the policy look enforced.
    if (records.size >= maxRecords) throw fail("capacity", "The retention store is full: refuse new records rather than evicting one.");
    records.set(id, { id, cls, createdAt: at });
    stats.admitted += 1;
  }

  const expiredAt = (record: RetainedRecord, at: number) => at - record.createdAt > policy[record.cls].maxAgeSeconds * 1000;

  function due(at?: number): string[] {
    const t = at ?? now();
    const out: string[] = [];
    for (const record of records.values()) if (!policy[record.cls].securityHold && expiredAt(record, t)) out.push(record.id);
    return out;
  }

  async function deleteAndVerify(ids: string[], cls: RecordClass, alerts: string[]): Promise<{ gone: string[]; failed: number; unverified: boolean }> {
    const remove = deps.remove;
    if (!remove) throw fail("delete_handler", "Retention cannot be enforced without a delete function.");
    try {
      await remove(ids, cls);
    } catch {
      alerts.push(`${cls}:delete_failed`);
      return { gone: [], failed: ids.length, unverified: false };
    }
    const exists = deps.exists;
    if (!exists) return { gone: ids, failed: 0, unverified: true };
    let still: string[];
    try {
      still = (await exists(ids)).filter((id) => ids.includes(id));
    } catch {
      alerts.push(`${cls}:verify_failed`);
      return { gone: [], failed: 0, unverified: true };
    }
    if (still.length) {
      // One retry, then report: a loop that keeps retrying forever would hide a store that never
      // deletes, and reporting success without the retry would hide where the deletion failed.
      try {
        await remove(still, cls);
      } catch {
        alerts.push(`${cls}:delete_failed`);
      }
      try {
        still = (await exists(still)).filter((id) => ids.includes(id));
      } catch {
        alerts.push(`${cls}:verify_failed`);
      }
      if (still.length) {
        alerts.push(`${cls}:delete_unverified`);
        return { gone: ids.filter((id) => !still.includes(id)), failed: still.length, unverified: true };
      }
    }
    return { gone: ids, failed: 0, unverified: false };
  }

  async function sweep(at?: number): Promise<SweepResult> {
    const t = at ?? now();
    const alerts: string[] = [];
    const classes: SweepClass[] = [];
    const deletedBy: Partial<Record<RecordClass, number>> = {};
    const deletedIds: string[] = [];
    let unverified = false;
    let attempted = false;
    let failed = 0;

    for (const cls of RECORD_CLASSES) {
      const rule = policy[cls];
      const expired = [...records.values()]
        .filter((record) => record.cls === cls && expiredAt(record, t))
        .sort((a, b) => a.createdAt - b.createdAt);
      if (rule.securityHold) {
        // Never swept. Reported so an operator can see the evidence volume without deleting it.
        classes.push({ cls, deleted: 0, failed: 0, held: expired.length });
        continue;
      }
      const batch = expired.slice(0, rule.batchSize);
      if (!batch.length) {
        classes.push({ cls, deleted: 0, failed: 0, held: 0 });
        continue;
      }
      attempted = true;
      const outcome = await deleteAndVerify(batch.map((record) => record.id), cls, alerts);
      for (const id of outcome.gone) {
        records.delete(id);
        deletedIds.push(id);
      }
      failed += outcome.failed;
      unverified = unverified || outcome.unverified;
      deletedBy[cls] = outcome.gone.length;
      classes.push({ cls, deleted: outcome.gone.length, failed: outcome.failed, held: 0 });
    }

    let overdue = 0;
    for (const record of records.values()) if (!policy[record.cls].securityHold && expiredAt(record, t)) overdue += 1;
    if (overdue) alerts.push("retention_overdue");

    stats.sweeps += 1;
    stats.deleted += deletedIds.length;
    stats.failed += failed;

    const atIso = new Date(t).toISOString();
    let receipt: DeletionReceipt | null = null;
    if (attempted) {
      // The digest covers the identifiers, the receipt does not: an audit can prove which sweep ran
      // against a stored identifier list without the receipt becoming a log of who was contacted.
      const digest = bytesToHex(sha256(utf8ToBytes(canonicalize({ v: RETENTION_PROTOCOL, at: atIso, ids: [...deletedIds].sort() }))));
      receipt = { v: RETENTION_PROTOCOL, at: atIso, deleted: deletedBy, unverified, digest };
      receiptLog.push(receipt);
      while (receiptLog.length > maxReceipts) receiptLog.shift();
    }

    return { at: atIso, classes, deleted: deletedIds.length, overdue, alerts, receipt };
  }

  function snapshot() {
    const byClass: Partial<Record<RecordClass, number>> = {};
    for (const record of records.values()) byClass[record.cls] = (byClass[record.cls] ?? 0) + 1;
    return { tracked: records.size, records: byClass, receipts: receiptLog.length, admitted: stats.admitted, deleted: stats.deleted, failed: stats.failed, sweeps: stats.sweeps };
  }

  return { policy, add, due, sweep, listReceipts: () => receiptLog.map((receipt) => ({ ...receipt })), snapshot };
}
