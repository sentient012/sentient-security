/*
 * Authenticated client checkpoint state (B4 / SMAX-002, 0.13.0).
 * Published as @sentient012/security/session/checkpoint-state.
 *
 * WHY THIS EXISTS. `evaluateTreeHead` answers "may this head follow the last one this client accepted". It only does
 * so if the caller has the last head AND actually passes it in. Both consumers stored that head as a bare JSON blob in
 * the encrypted KV / IndexedDB and re-parsed it naked on the next launch:
 *
 *   - there was no schema version, so a future record could be read as a current one;
 *   - nothing bound the record to the account and device that accepted it, so a record restored into another slot was
 *     taken at face value;
 *   - an unparseable or truncated record (an interrupted write) threw inside `head()`, and the error path was
 *     indistinguishable from a network outage: a client could fall back to its own "nothing pinned" branch;
 *   - the record did not say whether the head had been authorized in `pinned-log` or `witnessed` mode, so a reloaded
 *     state could not be described honestly afterwards;
 *   - the stored head could not be re-verified at all, because its signature was not kept. A record that only says
 *     "size 10, root X" is an assertion, not evidence.
 *
 * This module keeps the WHOLE signed head, so the reloaded state is handed back to `evaluateTreeHead` — which
 * re-verifies the log signature under the pinned log key — instead of being trusted for having been parsed. The rule
 * enforced here: ACCEPTED TRUST STATE IS READ BACK ONLY IF IT VALIDATES. A record that cannot be validated is a
 * refusal (`checkpoint_state_*`), never a quiet reset to first contact: a silent reset would let anyone who can corrupt
 * local storage turn a verified session back into trust-on-first-use.
 *
 * LIMITS, stated. This protects against interrupted writes, corrupt records, foreign records, stale replay and a second
 * root at the same size. It does not defeat a complete rollback of the device's storage to an older consistent snapshot
 * by an attacker who can also suppress the log's newer heads; that needs an external authenticated freshness anchor and
 * is not claimed here.
 */

export const CHECKPOINT_STATE_PROTOCOL = "sentient-kt-checkpoint-state-v1" as const;
/** The only schema this build writes. A higher schema is refused rather than guessed at. */
export const CHECKPOINT_STATE_SCHEMA = 1;
const MAX_FUTURE_MS = 10 * 60 * 1000;

export type CheckpointStateMode = "pinned-log" | "witnessed";
export type CheckpointStateIndependence = "single_operator" | "independent_witnesses" | "unknown";
export type HeadsSignature = { ed25519: string; mlDsa: string };

/** The scope a stored head belongs to. A record is only valid in the slot that wrote it. */
export type CheckpointStateScope = { account: string; device: string };

export type CheckpointState = {
  v: typeof CHECKPOINT_STATE_PROTOCOL;
  schema: number;
  /** The log protocol version of the head (`sentient-kt-v0-experimental`), kept so the head can be rebuilt exactly. */
  headV: string;
  logId: string;
  size: number;
  root: string;
  /** The log's own tree-head timestamp (part of what the log signed). */
  timestamp: string;
  /** The log's hybrid signature over the head, so the reloaded state is re-verified rather than trusted. */
  signature: HeadsSignature;
  /** The verified witness configuration the head was authorized under, or null when no cosignatures were required. */
  configHash: string | null;
  /** What the head was ACTUALLY authorized as. Never upgraded on reload. */
  mode: CheckpointStateMode;
  independence: CheckpointStateIndependence;
  account: string;
  device: string;
  /** When this device accepted it (its own clock), not the log's. */
  acceptedAt: string;
};

/** A signed tree head, as the log issues it. Structural only: this method does not verify the signature. */
export type SignedHead = { v: string; logId: string; size: number; root: string; timestamp: string; signature: HeadsSignature };

export type CheckpointStateFailure =
  | "absent" | "malformed" | "shape" | "schema" | "log" | "account" | "stale" | "future";

const isHex64 = (s: unknown) => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
const isTime = (s: unknown) => typeof s === "string" && Number.isFinite(Date.parse(s));
const MODES: readonly string[] = ["pinned-log", "witnessed"];
const INDEPENDENCE: readonly string[] = ["single_operator", "independent_witnesses", "unknown"];
const signatureOf = (s: unknown): s is HeadsSignature =>
  !!s && typeof s === "object" && typeof (s as HeadsSignature).ed25519 === "string" && !!(s as HeadsSignature).ed25519
  && typeof (s as HeadsSignature).mlDsa === "string" && !!(s as HeadsSignature).mlDsa;

function shapeOf(raw: unknown): CheckpointState | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Partial<CheckpointState>;
  if (r.v !== CHECKPOINT_STATE_PROTOCOL) return null;
  if (!Number.isSafeInteger(r.schema) || !Number.isSafeInteger(r.size) || (r.size as number) < 0) return null;
  if (typeof r.headV !== "string" || !r.headV) return null;
  if (typeof r.logId !== "string" || !r.logId || !isHex64(r.root)) return null;
  if (!isTime(r.timestamp) || !isTime(r.acceptedAt)) return null;
  if (!signatureOf(r.signature)) return null;
  if (r.configHash !== null && !isHex64(r.configHash)) return null;
  if (typeof r.mode !== "string" || !MODES.includes(r.mode)) return null;
  if (typeof r.independence !== "string" || !INDEPENDENCE.includes(r.independence)) return null;
  if (typeof r.account !== "string" || !r.account || typeof r.device !== "string") return null;
  return r as CheckpointState;
}

/**
 * Rebuild the exact signed head a record carries, so a caller can re-run `evaluateTreeHead` against the pinned log key.
 * Returning the signature is the point: a reloaded record is evidence, not an assertion.
 */
export function checkpointStateHead(state: CheckpointState): SignedHead {
  return {
    v: state.headV, logId: state.logId, size: state.size, root: state.root,
    timestamp: state.timestamp, signature: { ed25519: state.signature.ed25519, mlDsa: state.signature.mlDsa },
  };
}

/**
 * Build the record a client is about to persist. Refuses (throws) on anything it could not validate on the way back
 * in, so a state is never written that this module would then have to reject.
 */
export function sealCheckpointState(params: {
  head: SignedHead;
  configHash?: string | null;
  mode: CheckpointStateMode;
  independence?: CheckpointStateIndependence;
  scope: CheckpointStateScope;
  now?: Date;
}): CheckpointState {
  const state: CheckpointState = {
    v: CHECKPOINT_STATE_PROTOCOL,
    schema: CHECKPOINT_STATE_SCHEMA,
    headV: params.head.v,
    logId: params.head.logId,
    size: params.head.size,
    root: params.head.root,
    timestamp: params.head.timestamp,
    signature: { ed25519: params.head.signature.ed25519, mlDsa: params.head.signature.mlDsa },
    configHash: params.configHash ?? null,
    mode: params.mode,
    independence: params.independence ?? "unknown",
    account: params.scope.account,
    device: params.scope.device,
    acceptedAt: (params.now ?? new Date()).toISOString(),
  };
  const problem = validateCheckpointState(state, {
    logId: params.head.logId,
    scope: params.scope,
    now: params.now,
    maxAgeMs: Number.POSITIVE_INFINITY,
  });
  if (!problem.ok) throw new Error(`checkpoint_state_${problem.reason}`);
  return state;
}

/** Parse + validate a stored record string. Never throws: every failure is a named refusal. */
export function parseCheckpointState(
  raw: string | null | undefined,
  options: { logId: string; scope: CheckpointStateScope; now?: Date; maxAgeMs?: number },
): { ok: true; state: CheckpointState } | { ok: false; reason: CheckpointStateFailure } {
  if (raw === null || raw === undefined || raw === "") return { ok: false, reason: "absent" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  const problem = validateCheckpointState(parsed, options);
  return problem.ok ? { ok: true, state: problem.state } : { ok: false, reason: problem.reason };
}

export function validateCheckpointState(
  raw: unknown,
  options: { logId: string; scope: CheckpointStateScope; now?: Date; maxAgeMs?: number },
): { ok: true; state: CheckpointState } | { ok: false; reason: CheckpointStateFailure } {
  const state = shapeOf(raw);
  if (!state) return { ok: false, reason: "shape" };
  if (state.schema !== CHECKPOINT_STATE_SCHEMA) return { ok: false, reason: "schema" };
  if (state.logId !== options.logId) return { ok: false, reason: "log" };
  if (state.account !== options.scope.account || state.device !== options.scope.device) return { ok: false, reason: "account" };
  const now = (options.now ?? new Date()).getTime();
  const accepted = Date.parse(state.acceptedAt);
  const tree = Date.parse(state.timestamp);
  if (accepted > now + MAX_FUTURE_MS || tree > now + MAX_FUTURE_MS) return { ok: false, reason: "future" };
  if (Number.isFinite(options.maxAgeMs) && now - accepted > (options.maxAgeMs as number)) return { ok: false, reason: "stale" };
  return { ok: true, state };
}

export type CheckpointComparison = "initial" | "unchanged" | "advanced" | "rollback" | "equivocation" | "log_changed";

/**
 * Compare a validated stored state with the head a client just accepted. The order matters: a different log is named
 * first, because "different tree size in a different log" is not a rollback of this log.
 */
export function compareCheckpointState(previous: CheckpointState | null, next: { logId: string; size: number; root: string }): CheckpointComparison {
  if (!previous) return "initial";
  if (previous.logId !== next.logId) return "log_changed";
  if (next.size < previous.size) return "rollback";
  if (next.size === previous.size) return next.root === previous.root ? "unchanged" : "equivocation";
  return "advanced";
}

export type CheckpointPersistenceDecision =
  | { action: "persist"; state: CheckpointState; comparison: CheckpointComparison }
  | { action: "keep"; state: CheckpointState; comparison: "unchanged" }
  | { action: "refuse"; reason: string; stored?: CheckpointState | null; conflict?: { stored: CheckpointState; presented: { logId: string; size: number; root: string } } };

/**
 * The single step both consumers take around a newly authorized head.
 *
 * `stored` is the raw record read from persistent storage (null when there is none). The step decides whether the new
 * head may replace it. It NEVER returns "persist" for a state that does not validate, and it NEVER reports a corrupt or
 * conflicting record as "first contact" — either would convert a local tampering event into a trust reset.
 */
export function checkpointPersistenceStep(params: {
  stored: string | null | undefined;
  /** The head that `enforceDirectoryTrust`/`evaluateTreeHead` just authorized. */
  head: SignedHead;
  configHash?: string | null;
  mode: CheckpointStateMode;
  independence?: CheckpointStateIndependence;
  scope: CheckpointStateScope;
  now?: Date;
  maxAgeMs?: number;
}): CheckpointPersistenceDecision {
  const read = parseCheckpointState(params.stored, {
    logId: params.head.logId,
    scope: params.scope,
    now: params.now,
    maxAgeMs: params.maxAgeMs,
  });
  if (!read.ok) {
    // No record at all is a genuine first contact. Anything else (corrupt, truncated, foreign, from a newer schema,
    // from another account, too old) is a refusal: silently treating it as first contact would be a trust downgrade.
    if (read.reason === "absent") {
      return { action: "persist", comparison: "initial", state: sealCheckpointState({ head: params.head, configHash: params.configHash, mode: params.mode, independence: params.independence, scope: params.scope, now: params.now }) };
    }
    return { action: "refuse", reason: `checkpoint_state_${read.reason}` };
  }
  const comparison = compareCheckpointState(read.state, params.head);
  if (comparison === "unchanged") return { action: "keep", state: read.state, comparison };
  if (comparison === "rollback" || comparison === "equivocation" || comparison === "log_changed") {
    // The stored head is the one this device accepted. A smaller size, a second root at the same size, or a different
    // log is not an advancement, and the stored state must survive the attempt to overwrite it.
    return {
      action: "refuse",
      reason: `checkpoint_${comparison}`,
      stored: read.state,
      conflict: { stored: read.state, presented: params.head },
    };
  }
  return {
    action: "persist",
    comparison,
    state: sealCheckpointState({ head: params.head, configHash: params.configHash, mode: params.mode, independence: params.independence, scope: params.scope, now: params.now }),
  };
}

/**
 * Upgrade a record written by a build BEFORE this one. Those builds stored the bare signed head, so there is no schema,
 * no scope and no mode to validate. Reinterpreting that head as "nothing pinned" would reset a verified session to
 * trust-on-first-use on upgrade, so it is upgraded instead — but ONLY as the direct input of a fresh verification: the
 * returned state's head must be re-verified under the pinned log key (this function cannot verify it and does not claim
 * to). Anything that is not exactly a legacy signed head returns null, which the caller must treat as a refusal.
 */
export function upgradeLegacyCheckpointState(
  legacy: unknown,
  options: { scope: CheckpointStateScope; mode: CheckpointStateMode; configHash?: string | null; now?: Date },
): CheckpointState | null {
  if (!legacy || typeof legacy !== "object") return null;
  const h = legacy as Partial<SignedHead>;
  if (typeof h.v !== "string" || !h.v || typeof h.logId !== "string" || !h.logId) return null;
  if (!Number.isSafeInteger(h.size) || (h.size as number) < 0 || !isHex64(h.root)) return null;
  if (!isTime(h.timestamp) || !signatureOf(h.signature)) return null;
  const size = h.size as number;
  const root = h.root as string;
  const timestamp = h.timestamp as string;
  return sealCheckpointState({
    head: { v: h.v, logId: h.logId, size, root, timestamp, signature: { ed25519: h.signature.ed25519, mlDsa: h.signature.mlDsa } },
    mode: options.mode,
    configHash: options.configHash,
    scope: options.scope,
    now: options.now,
  });
}

/**
 * A record is only meaningful if it is written as a whole. Callers with an atomic multi-row write SHOULD use it; this
 * flag exists so the requirement is visible in code rather than assumed.
 */
export function checkpointWriteNeedsAtomicStore(): true {
  return true;
}

/** The mode a reloaded state may claim: it is what the head was authorized as, never the build's current mode. */
export function reloadedMode(state: CheckpointState | null): CheckpointStateMode | null {
  return state ? state.mode : null;
}
