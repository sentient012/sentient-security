/*
 * Versioned serialization, validation and migration for ratchet session state.
 * Published as @sentient012/security/session/ratchet-state.
 *
 * WHY THIS EXISTS
 * ---------------
 * Before this module, a persisted session was "whatever JSON.stringify(state) produced", and reading it was
 * "JSON.parse of the row". Nothing identified the storage schema, nothing validated the shape, and a truncated or
 * partially written row reached the ratchet as a half-built object. That is a storage-format concern, not a
 * wire-protocol one, and the two are deliberately kept separate here:
 *
 *   - the WIRE protocol id stays `sentient-tr-v1` (ratchet.ts); this module never changes a header, a KDF input or
 *     an AEAD associated-data byte, so a schema change cannot make two peers disagree about a message;
 *   - the STORAGE schema below only decides whether a row may be handed to the ratchet at all.
 *
 * SCHEMA HISTORY (single write version, dual read)
 *   schema 1  legacy: the bare state object, as written by every release before 0.13.1. No version marker, so it is
 *             recognized by shape (`v`/`protocol` at the top level and no `schema` key). Read, validated, and
 *             re-written as the current schema on the next commit.
 *   schema 2  the envelope form: { schema: 2, protocol, state }, current through 0.13.0. It makes an unsupported
 *             format a refusal instead of a crash, and lets a future schema be rejected explicitly by an old build.
 *   schema 3  the current form: schema 2 plus retained-key metadata. A skipped message key is
 *             [scope, key, created] instead of [scope, key], and the state carries a monotonic `clock` high-water
 *             mark so retention age cannot be extended by moving the wall clock backwards. Historical entries with
 *             no creation time are dropped by the migration (conservative: the policy is a MAXIMUM retention).
 *
 * RETENTION NORMALIZATION (schema 3)
 *   Before structural validation, a state is pruned to the approved retention policy (founder decision D-04):
 *   receive chains older than `PQ_RECV_EPOCHS_RETAINED` and expired skipped message keys. This is what lets a
 *   session persisted by 0.13.0 - which may hold the current epoch plus THREE earlier chains - load after the
 *   constant moved from 3 to 2 instead of failing `state_malformed`. The prune happens before validation, is
 *   applied to a copy, and touches only retention surplus; everything else is still refused rather than repaired.
 *
 * RULES THE CALLER STILL OWNS (unchanged, and not replaced by this module)
 *   - persist the returned state BEFORE acting on the result of encrypt/decrypt;
 *   - serialize every operation on one session (SessionMutex);
 *   - protection against restoring an entire device-storage snapshot is a non-rollbackable-counter problem, not a
 *     serialization problem; `gen` only makes a restore DETECTABLE (docs/triple-ratchet-v1.md §4, "Rollback").
 *
 * A state that fails validation is refused, never repaired. Repairing an unauthenticated row would turn a storage
 * fault into a silent key-state change.
 */
import { canonicalize, fromB64 } from "../encoding/index.js";
import { MAX_STORED_SKIPPED, PQ_RECV_EPOCHS_RETAINED, RATCHET_PROTOCOL, SKIPPED_KEY_RETENTION_MS, LEGACY_RATCHET_PROTOCOL } from "./ratchet.js";
import { RatchetError } from "./ratchet-v0.js";

/** The storage schema this build writes. */
export const RATCHET_STATE_SCHEMA = 3;
/** The oldest storage schema this build can read (and upgrades on write). */
export const RATCHET_STATE_SCHEMA_MIN = 1;
/** The protocol id whose state this module validates in full. */
export const STATE_PROTOCOL = RATCHET_PROTOCOL;

export type StateVerdict = {
  /** The storage schema the row was written with (1 for a bare legacy state). */
  schema: number;
  /** The protocol the row belongs to. */
  protocol: string;
  /** True for a retired sentient-tr-v0 session: decrypt-only, refused by encrypt(). */
  retired: boolean;
  /** True when reading upgraded the row's storage schema (the caller then writes it back). */
  migrated: boolean;
};

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const isInt = (v: unknown, min = 0): v is number => Number.isSafeInteger(v) && (v as number) >= min;

/** A base64 field that must decode to exactly `length` bytes; returns the decoded length or -1. */
function fixed(value: unknown, length: number): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  try {
    return fromB64(value).length === length;
  } catch {
    return false;
  }
}

function fail(code: string, detail: string): never {
  throw new RatchetStateError(code, detail);
}

/** A storage-format refusal. Deliberately a different type from RatchetError so callers can tell "bad row" from "bad message". */
export class RatchetStateError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "RatchetStateError";
    this.code = code;
  }
}

const V1_KEYS = ["v", "protocol", "role", "ad", "dhs", "dhr", "rk", "cks", "ckr", "ns", "nr", "pn", "skipped", "pq", "gen", "clock"];
const PQ_KEYS = ["epoch", "sendEpoch", "root", "auth", "send", "pendingSend", "recv", "out", "inc", "chunk"];
const MAX_CHUNKS = 255;
const CHUNK_MIN = 16;
const CHUNK_MAX = 2048;

function checkChain(value: unknown, where: string, allowEmpty = false) {
  if (!isObject(value)) fail("state_malformed", `${where} is not an object`);
  for (const key of Object.keys(value)) if (key !== "ck" && key !== "n") fail("state_malformed", `${where} has an unknown field ${key}`);
  if (!fixed(value.ck, 32)) fail("state_malformed", `${where}.ck is not a 32-byte key`);
  if (!isInt(value.n)) fail("state_malformed", `${where}.n is not a counter`);
  if (!allowEmpty && (value.n as number) < 0) fail("state_malformed", `${where}.n is negative`);
}

/**
 * Structural validation of one sentient-tr-v1 state. Every check is a refusal (throw), never a coercion: a field of
 * the wrong type, an unknown field, a key of the wrong length or an out-of-range counter means the row did not come
 * from this implementation, and the ratchet must not be handed it.
 */
function validateV1(state: Record<string, unknown>): void {
  if (state.v !== 1) fail("state_malformed", "v is not 1");
  if (state.protocol !== RATCHET_PROTOCOL) fail("state_protocol_unsupported", `protocol is ${String(state.protocol)}`);
  for (const key of Object.keys(state)) if (!V1_KEYS.includes(key)) fail("state_version_unsupported", `unknown state field ${key}`);
  if (state.role !== "initiator" && state.role !== "responder") fail("state_malformed", "role");
  if (typeof state.ad !== "string") fail("state_malformed", "ad");
  if (!isObject(state.dhs) || !fixed(state.dhs.pub, 32) || !fixed(state.dhs.priv, 32)) fail("state_malformed", "dhs");
  if (state.dhr !== null && !fixed(state.dhr, 32)) fail("state_malformed", "dhr");
  if (!fixed(state.rk, 32)) fail("state_malformed", "rk");
  if (state.cks !== null && !fixed(state.cks, 32)) fail("state_malformed", "cks");
  if (state.ckr !== null && !fixed(state.ckr, 32)) fail("state_malformed", "ckr");
  for (const key of ["ns", "nr", "pn", "gen"] as const) if (!isInt(state[key])) fail("state_malformed", String(key));
  if (!isInt(state.clock)) fail("state_malformed", "clock");

  if (!Array.isArray(state.skipped)) fail("state_malformed", "skipped");
  if ((state.skipped as unknown[]).length > MAX_STORED_SKIPPED) fail("state_malformed", "skipped exceeds MAX_STORED_SKIPPED");
  for (const entry of state.skipped as unknown[]) {
    if (!Array.isArray(entry) || entry.length !== 3 || typeof entry[0] !== "string" || !fixed(entry[1], 32) || !isInt(entry[2])) fail("state_malformed", "skipped entry");
    if ((entry[2] as number) > (state.clock as number)) fail("state_inconsistent", "a skipped key was created after the recorded clock");
  }

  const pq = state.pq;
  if (!isObject(pq)) fail("state_malformed", "pq");
  for (const key of Object.keys(pq)) if (!PQ_KEYS.includes(key)) fail("state_version_unsupported", `unknown pq field ${key}`);
  if (!isInt(pq.epoch)) fail("state_malformed", "pq.epoch");
  if (!isInt(pq.sendEpoch)) fail("state_malformed", "pq.sendEpoch");
  const epoch = pq.epoch as number;
  if ((pq.sendEpoch as number) > epoch) fail("state_inconsistent", "pq.sendEpoch is ahead of pq.epoch");
  if (!fixed(pq.root, 32)) fail("state_malformed", "pq.root");
  if (!fixed(pq.auth, 32)) fail("state_malformed", "pq.auth");
  checkChain(pq.send, "pq.send");

  if (pq.pendingSend !== null) {
    const p = pq.pendingSend;
    if (!isObject(p) || !isInt(p.epoch, 1) || !fixed(p.ck, 32) || !fixed(p.auth, 32)) fail("state_malformed", "pq.pendingSend");
    for (const key of Object.keys(p)) if (!["epoch", "ck", "auth"].includes(key)) fail("state_version_unsupported", `unknown pendingSend field ${key}`);
    if (p.epoch !== epoch) fail("state_inconsistent", "pq.pendingSend is not for the current epoch");
  }

  if (!isObject(pq.recv)) fail("state_malformed", "pq.recv");
  const keep = new Set(pq.recv && Object.keys(pq.recv));
  if (!keep.has(String(epoch))) fail("state_inconsistent", "the current epoch has no receiving chain");
  if (keep.size > PQ_RECV_EPOCHS_RETAINED + 1) fail("state_malformed", "more receiving chains retained than the protocol allows");
  for (const [key, chain] of Object.entries(pq.recv)) {
    const n = Number(key);
    if (!Number.isSafeInteger(n) || n < 0 || String(n) !== key) fail("state_malformed", `pq.recv key ${key}`);
    if (n > epoch) fail("state_inconsistent", "a receiving chain is ahead of the current epoch");
    checkChain(chain, `pq.recv[${key}]`);
  }

  if (pq.out !== null) {
    const out = pq.out;
    if (!isObject(out) || !isInt(out.epoch, 1) || (out.kind !== "ek" && out.kind !== "ct") || !isInt(out.next) || typeof out.payload !== "string") fail("state_malformed", "pq.out");
    for (const key of Object.keys(out)) if (!["epoch", "kind", "payload", "next", "seed", "ekHash"].includes(key)) fail("state_version_unsupported", `unknown out field ${key}`);
    if (out.epoch !== epoch && out.epoch !== epoch + 1) fail("state_inconsistent", "pq.out is not this or the next epoch");
    if (out.kind === "ek" && (!fixed(out.seed, 64) || !fixed(out.ekHash, 32))) fail("state_malformed", "an ek proposal has no decapsulation seed");
    if ((out.next as number) >= MAX_CHUNKS) fail("state_malformed", "pq.out.next out of range");
  }

  if (pq.inc !== null) {
    const inc = pq.inc;
    if (!isObject(inc) || !isInt(inc.epoch, 1) || (inc.kind !== "ek" && inc.kind !== "ct") || !isObject(inc.got)) fail("state_malformed", "pq.inc");
    for (const key of Object.keys(inc)) if (!["epoch", "kind", "got"].includes(key)) fail("state_version_unsupported", `unknown inc field ${key}`);
    if (inc.epoch !== epoch && inc.epoch !== epoch + 1) fail("state_inconsistent", "pq.inc is not this or the next epoch");
    const got = inc.got as Record<string, unknown>;
    if (Object.keys(got).length > MAX_CHUNKS) fail("state_malformed", "pq.inc holds too many chunks");
    for (const [key, value] of Object.entries(got)) {
      const n = Number(key);
      if (!Number.isSafeInteger(n) || n < 0 || n >= MAX_CHUNKS || String(n) !== key) fail("state_malformed", `pq.inc key ${key}`);
      if (typeof value !== "string" || value.length === 0 || value.length > 4096) fail("state_malformed", `pq.inc[${key}]`);
    }
  }

  if (!isInt(pq.chunk) || (pq.chunk as number) < CHUNK_MIN || (pq.chunk as number) > CHUNK_MAX) fail("state_malformed", "pq.chunk");
  if (state.cks === null && state.ns !== 0) fail("state_inconsistent", "a null sending chain with a non-zero sending counter");
}

/**
 * Structural validation of a retired sentient-tr-v0 state. Lighter than v1 on purpose: this build only decrypts with
 * it, and the format is frozen, so the checks are the ones that keep a corrupt row out of the decrypt path.
 */
function validateV0(state: Record<string, unknown>): void {
  if (state.protocol !== LEGACY_RATCHET_PROTOCOL) fail("state_protocol_unsupported", `protocol is ${String(state.protocol)}`);
  if (state.v !== 1) fail("state_malformed", "v is not 1");
  if (state.role !== "initiator" && state.role !== "responder") fail("state_malformed", "role");
  if (!fixed(state.rk, 32)) fail("state_malformed", "rk");
  if (!isObject(state.dhs) || !fixed(state.dhs.pub, 32) || !fixed(state.dhs.priv, 32)) fail("state_malformed", "dhs");
  if (state.cks !== null && !fixed(state.cks, 32)) fail("state_malformed", "cks");
  if (state.ckr !== null && !fixed(state.ckr, 32)) fail("state_malformed", "ckr");
  if (!Array.isArray(state.skipped) || (state.skipped as unknown[]).length > MAX_STORED_SKIPPED) fail("state_malformed", "skipped");
  if (!isObject(state.pq)) fail("state_malformed", "pq");
  if (!isInt(state.pq.epoch)) fail("state_malformed", "pq.epoch");
}

function deepEqual(a: unknown, b: unknown): boolean {
  return canonicalize(a) === canonicalize(b);
}

/**
 * Retention migration for a sentient-tr-v1 state, applied to a private copy BEFORE structural validation.
 *
 * It only ever removes retention surplus:
 *   - skipped keys written before retention metadata existed (2-tuples) are dropped: no creation time can be
 *     established, and the policy is a maximum, so the conservative reading is "already expired";
 *   - skipped keys past 30 days are dropped;
 *   - post-quantum skipped keys older than the retained epoch window are dropped;
 *   - receive chains older than the retained epoch window are dropped (the 4-chain -> 3-chain migration);
 *   - a missing `clock` is established, and age is measured against max(clock, now) so a clock rollback cannot
 *     extend a key's life.
 * Nothing else is rewritten: a shape this build does not understand is still refused by validateV1.
 */
function normalizeRetentionV1(state: Record<string, unknown>, now: number): void {
  const clock = isInt(state.clock) ? (state.clock as number) : now;
  if (!isInt(state.clock)) state.clock = clock;
  const effective = Math.max(clock, now);
  const pq = isObject(state.pq) ? state.pq : null;
  const epoch = pq !== null && isInt(pq.epoch) ? (pq.epoch as number) : null;
  const oldest = epoch === null ? null : epoch - PQ_RECV_EPOCHS_RETAINED;

  if (Array.isArray(state.skipped)) {
    const kept: unknown[] = [];
    for (const entry of state.skipped as unknown[]) {
      if (!Array.isArray(entry) || typeof entry[0] !== "string" || !fixed(entry[1], 32)) {
        kept.push(entry); // not a skipped-key record: validation refuses it
        continue;
      }
      if (entry.length === 2) continue; // historical: no creation time, treated as expired
      if (entry.length !== 3 || !isInt(entry[2])) {
        kept.push(entry); // current shape is wrong: validation refuses it
        continue;
      }
      const created = entry[2] as number;
      if (effective - created >= SKIPPED_KEY_RETENTION_MS) continue;
      if (entry[0].startsWith("pq|") && oldest !== null) {
        const e = Number(entry[0].split("|")[1]);
        if (Number.isSafeInteger(e) && e < oldest) continue;
      }
      kept.push(entry);
    }
    state.skipped = kept;
  }

  if (pq !== null && isObject(pq.recv) && oldest !== null) {
    const recv = pq.recv as Record<string, unknown>;
    for (const key of Object.keys(recv)) {
      const n = Number(key);
      if (Number.isSafeInteger(n) && n < oldest) delete recv[key];
    }
  }
}

/** Retention migration for a retired sentient-tr-v0 state: the container stays frozen, the same policy applies. */
function normalizeRetentionV0(state: Record<string, unknown>, now: number): void {
  const clock = isInt(state.clock) ? (state.clock as number) : 0;
  const effective = Math.max(clock, now);
  const pq = isObject(state.pq) ? state.pq : null;
  const epoch = pq !== null && isInt(pq.epoch) ? (pq.epoch as number) : null;
  const oldest = epoch === null ? null : epoch - PQ_RECV_EPOCHS_RETAINED;

  if (Array.isArray(state.skipped)) {
    state.skipped = (state.skipped as unknown[]).filter((entry) => {
      if (!Array.isArray(entry)) return true;
      if (entry.length === 2) return false; // historical: no creation time, treated as expired
      if (entry.length === 3 && !isInt(entry[2])) return false;
      if (entry.length === 3) {
        if (effective - (entry[2] as number) >= SKIPPED_KEY_RETENTION_MS) return false;
        if (oldest !== null && typeof entry[0] === "string" && entry[0].startsWith("pq|")) {
          const e = Number(entry[0].split("|")[1]);
          if (Number.isSafeInteger(e) && e < oldest) return false;
        }
      }
      return true;
    });
  }

  if (pq !== null && isObject(pq.recv) && oldest !== null) {
    const recv = pq.recv as Record<string, unknown>;
    for (const key of Object.keys(recv)) {
      const n = Number(key);
      if (Number.isSafeInteger(n) && n < oldest) delete recv[key];
    }
  }
}

/**
 * Reads a persisted session row.
 *
 * Accepts, in order: a schema-2 envelope, a schema-1 bare state, or already-parsed JSON of either. Refuses anything
 * else. Returns the state plus a verdict; when `migrated` is true the caller should persist the normalized form once
 * (dual read, single write).
 *
 * `state` is returned as a fresh object (validated fields only), so a caller can hand it straight to encrypt/decrypt.
 */
export function parseRatchetState(input: unknown, now: number = Date.now()): { state: any; verdict: StateVerdict } {
  let value: unknown = input;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      fail("state_malformed", "not JSON");
    }
  }
  if (!isObject(value)) fail("state_malformed", "not an object");

  const hasSchema = Object.prototype.hasOwnProperty.call(value, "schema");
  let schema: number;
  let state: Record<string, unknown>;
  if (hasSchema) {
    if (!isInt(value.schema) || (value.schema as number) < 1) fail("state_version_unsupported", `schema ${String(value.schema)}`);
    schema = value.schema as number;
    if (schema > RATCHET_STATE_SCHEMA) fail("state_version_unsupported", `schema ${schema} is newer than this build writes (${RATCHET_STATE_SCHEMA})`);
    if (schema < RATCHET_STATE_SCHEMA_MIN) fail("state_version_unsupported", `schema ${schema} is no longer readable`);
    if (!isObject(value.state)) fail("state_malformed", "envelope has no state");
    if (value.protocol !== undefined && typeof value.protocol !== "string") fail("state_malformed", "envelope protocol");
    if (value.protocol !== undefined && value.protocol !== (value.state as Record<string, unknown>).protocol) fail("state_inconsistent", "envelope protocol does not match the state");
    state = value.state;
  } else {
    // Legacy: the bare state object. It has no marker, so its shape is the version.
    if (!Object.prototype.hasOwnProperty.call(value, "protocol")) fail("state_malformed", "no schema and no protocol");
    schema = 1;
    state = value;
  }

  const protocol = state.protocol;
  if (typeof protocol !== "string") fail("state_malformed", "protocol");

  // Work on a private copy: retention migration mutates, and the caller's object must never change.
  const working = JSON.parse(JSON.stringify(state)) as Record<string, unknown>;
  const before = JSON.stringify(working);
  if (protocol === RATCHET_PROTOCOL) {
    normalizeRetentionV1(working, now);
    validateV1(working);
  } else if (protocol === LEGACY_RATCHET_PROTOCOL) {
    normalizeRetentionV0(working, now);
    validateV0(working);
  } else fail("state_protocol_unsupported", `unknown session protocol ${protocol}`);

  const retired = protocol === LEGACY_RATCHET_PROTOCOL;
  const normalized = JSON.stringify(working) !== before;
  return {
    state: working as any,
    verdict: { schema, protocol, retired, migrated: !retired && (schema !== RATCHET_STATE_SCHEMA || normalized) },
  };
}

/**
 * Writes a session row in the current schema. Validates first, so a caller can never persist a state this build
 * would refuse to read. Retired v0 rows are written bare (their schema is frozen: upgrading the container of a
 * decrypt-only state buys nothing and would make an old build unable to read its own history).
 */
export function serializeRatchetState(state: unknown, now: number = Date.now()): string {
  // Parsing normalizes retention first, so persistence never writes an expired skipped key back to storage.
  const { state: normalized, verdict } = parseRatchetState(state, now);
  if (verdict.retired) return JSON.stringify(normalized);
  return JSON.stringify({ schema: RATCHET_STATE_SCHEMA, protocol: RATCHET_PROTOCOL, state: normalized });
}

/**
 * Dual-read/single-write helper for a store row: returns the validated state and, when the row was written with an
 * older schema, the text to write back. `write` is null when the row is already current, so a caller can skip an
 * unnecessary write (and the ratchet state is never rewritten for a schema that did not change).
 */
export function readRatchetState(row: string | null | undefined, now: number = Date.now()): { state: any; verdict: StateVerdict; write: string | null } {
  if (row === null || row === undefined || row === "") fail("state_malformed", "no session row");
  const { state, verdict } = parseRatchetState(row, now);
  return { state, verdict, write: verdict.migrated ? serializeRatchetState(state, now) : null };
}

/** One persisted session row as the store holds it. */
export type PersistedRatchetRow = { id: string; row: string | null | undefined };

export type RatchetSweepRewrite = {
  /** Store row key. */
  id: string;
  /**
   * The exact text that was read. A caller performing a compare-and-swap writes only while the stored text still
   * equals this, which is how a sweep can never overwrite a state another writer advanced in between.
   */
  previous: string;
  /** The replacement text: the same state under the current schema with retention surplus removed. */
  row: string;
};

export type RatchetSweepRefusal = { id: string; code: string; detail: string };

export type RatchetSweepResult = {
  scanned: number;
  rewrites: RatchetSweepRewrite[];
  unchanged: number;
  refusals: RatchetSweepRefusal[];
};

/**
 * Dormant-session retention sweep (CFA-02, the residual of CAA-10/D-04).
 *
 * Retention was LAZY: `readRatchetState` normalizes on read, so a session nobody touches keeps its expired skipped
 * message keys at rest indefinitely. A conversation that is never reopened therefore kept a decryption capability
 * past the 30-day maximum. This function is the missing half: it takes every persisted row - loaded or not - and
 * returns the ones whose stored text must be rewritten.
 *
 * Properties, each of which a consumer may rely on:
 *   - It performs no I/O. The caller reads the rows and writes the rewrites, so the sweep inherits whatever atomicity
 *     and durability the store already has.
 *   - It never throws. A row this build cannot read is reported as a refusal (with its schema error code) and is left
 *     untouched: a sweep must not be able to destroy state it cannot interpret.
 *   - It is idempotent. Re-running it over the rewritten rows returns no rewrites.
 *   - It only ever REMOVES retention surplus. Active receive chains, the root key, the sending chain, the clock
 *     high-water mark and every unexpired skipped key survive byte-for-byte, which `sameState` can be used to check.
 *   - It is compare-and-swap friendly: every rewrite carries the exact `previous` text, so a caller that writes
 *     conditionally cannot overwrite a newer ratchet state.
 *   - It cannot resurrect a key: the rewrite is derived from the stored row, and normalization only drops.
 *
 * The enforceable guarantee is LOGICAL expiry plus deletion at the next maintenance run that the operating system
 * actually executes. It is not "erased at 30 days" on a device that is powered off, suspended, or denied background
 * execution, and it is not forensic erasure from flash storage or backups.
 */
export function sweepRatchetStates(
  rows: Iterable<PersistedRatchetRow>,
  now: number = Date.now()
): RatchetSweepResult {
  const result: RatchetSweepResult = { scanned: 0, rewrites: [], unchanged: 0, refusals: [] };
  for (const entry of rows) {
    result.scanned += 1;
    const id = entry && typeof entry.id === "string" ? entry.id : "";
    try {
      const read = readRatchetState(entry ? entry.row : null, now);
      if (read.write === null) {
        result.unchanged += 1;
        continue;
      }
      result.rewrites.push({ id, previous: String(entry!.row), row: read.write });
    } catch (error) {
      const code =
        error instanceof RatchetStateError || error instanceof RatchetError
          ? (error as { code?: string }).code || "state_malformed"
          : "state_sweep_failed";
      result.refusals.push({ id, code, detail: (error as Error)?.message || "unreadable row" });
    }
  }
  return result;
}

/** True when `candidate` is byte-identical in canonical form to `expected` (migration must not change a state). */
export function sameState(a: unknown, b: unknown): boolean {
  return deepEqual(a, b);
}

/**
 * Explains why a state was refused, for diagnostics and tests. Never throws; returns the problems it found.
 * This is the same rule set as parseRatchetState, reported instead of raised.
 */
export function explainRatchetState(input: unknown, now: number = Date.now()): { ok: true; verdict: StateVerdict } | { ok: false; code: string; detail: string } {
  try {
    return { ok: true, verdict: parseRatchetState(input, now).verdict };
  } catch (error) {
    if (error instanceof RatchetStateError) return { ok: false, code: error.code, detail: error.message };
    if (error instanceof RatchetError) return { ok: false, code: error.code, detail: error.message };
    return { ok: false, code: "state_malformed", detail: (error as Error)?.message || "invalid state" };
  }
}
