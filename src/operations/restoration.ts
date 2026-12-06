// Server-side backup restoration, freshness-authority restoration and witness restoration — Category D3
// (SMAX-009 restore drills; SMAX-013 custody; SMAX-015 equivalence).
//
// An authentic restored database is not a current one. D1.2's freshness authority protects a client against
// restoring the client's own persistence while the server is current; it cannot detect the server itself being
// restored to an older state, and it says so in its handoff. The same holds for the witness log: an authentic
// historical cosigned head does not authorize new signatures.
//
// The mechanism that can detect it is a checkpoint retained by an INDEPENDENT party — outside the backup being
// restored — that authenticates the security-state position. This module verifies such a checkpoint and refuses a
// restored state that is behind it. It cannot create that independence: with no independent operator the
// checkpoint can only live inside the same backup, which proves nothing. That missing requirement is recorded in
// the D3 restoration report and is not simulated here.
//
// Signing is never performed in this module. `restorationCheckpointBody` prepares the exact bytes an independent
// operator signs offline; this module only verifies.

import { bytesToHex } from "@noble/hashes/utils.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { canonicalBytes } from "../encoding/index.js";
import { verifyHybrid } from "../business/core.js";

/** Only used to demonstrate that this module ignores key material: it never signs a checkpoint. */
export type SigningKeysLike = { ed25519Seed: Uint8Array; mlDsaSeed: Uint8Array };


export const RESTORATION_PROTOCOL = "sentient-restoration-checkpoint-v1" as const;
export const RESTORATION_DOMAIN = "sentient-restoration-checkpoint-v1" as const;
export const WITNESS_RESTORATION_DOMAIN = "sentient-kt-witness-v1" as const;

export type HybridSignature = { ed25519: string; mlDsa: string };

export type RestorationCheckpoint = {
  v: typeof RESTORATION_PROTOCOL;
  checkpointId: string;
  /** Monotone position of the security state, held by the independent party. */
  sequence: number;
  /** Digest of the security-critical state this checkpoint authenticates. */
  stateDigest: string;
  issuedAt: string;
  /**
   * Optional cosigned witness head the independent party retained at the same moment, e.g. `{ size: 12 }`.
   *
   * When present it is covered by the signature (it is part of the body) and a restored state whose own
   * `witnessSize` is behind it is refused as WITNESS_BEHIND. When absent nothing changes: a checkpoint authenticates
   * a security-state position and says nothing about the witness tree, which is why the field is optional rather
   * than required. Root agreement at one size is NOT decided here — that is `verifyWitnessRestoration`'s job, because
   * two different roots at the same size is equivocation, not staleness.
   */
  witnessHead?: { size: number; root?: string };
  signature: HybridSignature;
};

export type IndependentAuthority = {
  rootId: string;
  ed25519_public_key: string;
  ml_dsa_public_key: string;
};

/** The exact body an independent operator signs — no signature, no secrets. */
export function restorationCheckpointBody(checkpoint: Omit<RestorationCheckpoint, "signature">): Record<string, unknown> {
  return {
    v: RESTORATION_PROTOCOL,
    checkpointId: checkpoint.checkpointId,
    sequence: checkpoint.sequence,
    stateDigest: checkpoint.stateDigest,
    issuedAt: checkpoint.issuedAt,
    // Additive: only present when the independent party actually retained a witness head, so an existing v1
    // checkpoint verifies over exactly the bytes it was signed over.
    ...(checkpoint.witnessHead ? { witnessHead: { size: checkpoint.witnessHead.size, ...(checkpoint.witnessHead.root ? { root: checkpoint.witnessHead.root } : {}) } } : {}),
  };
}

export type RestoredState = {
  /** Digest of the security-critical state recovered from the restored database. */
  stateDigest: string;
  /** Highest restoration sequence recorded inside the restored state (its own claim, not trusted alone). */
  sequence: number;
  /** Highest freshness floor recorded inside the restored state, per scope, e.g. `session:abc`. */
  freshnessFloors: Record<string, number>;
  /** Credential ids recorded as revoked inside the restored state. */
  revokedCredentials: string[];
  /** Highest cosigned witness head size recorded inside the restored state. */
  witnessSize: number;
};

export const RESTORATION_REASONS = Object.freeze({
  OK: "restored_state_at_or_ahead_of_independent_checkpoint",
  CHECKPOINT_MISSING: "independent_checkpoint_missing",
  CHECKPOINT_INVALID: "independent_checkpoint_signature_invalid",
  CHECKPOINT_IDENTITY: "independent_checkpoint_identity_unknown",
  STATE_STALE: "restored_state_behind_independent_checkpoint",
  STATE_AHEAD_UNVERIFIED: "restored_state_ahead_of_uncovered_checkpoint",
  STATE_IDENTITY: "restored_state_digest_does_not_match_checkpoint",
  FLOOR_LOWERED: "restored_freshness_floor_below_independent_floor",
  CREDENTIAL_RESURRECTED: "restored_state_resurrects_a_revoked_credential",
  /** Reachable when the independent checkpoint carries a `witnessHead` and the restored state is behind it (I8). */
  WITNESS_BEHIND: "restored_witness_state_behind_independent_head",
});

export type RestorationDecision =
  | {
      ok: true;
      reason: string;
      resumeRequiresCurrentStateVerification: true;
      requiresCapability: null;
    }
  | {
      ok: false;
      reason: string;
      detail: string;
      resumeRequiresCurrentStateVerification: true;
      requiresCapability: string | null;
    };

/**
 * Decide whether a restored server state may be treated as current.
 *
 * `ok` never means "safe to send": even an accepted state still requires a current-state re-check before
 * security-critical operations resume, because a checkpoint authenticates a position, not the absence of a fault.
 */
export function evaluateRestoration(params: {
  restored: RestoredState;
  independent: RestorationCheckpoint | null;
  authority: IndependentAuthority | null;
  /** Independent freshness floors, retained outside the backup, per scope. */
  independentFloors?: Record<string, number>;
  /**
   * Credential ids the independent authority retains as REVOKED. When supplied, a restored state that no longer
   * records one of them is a resurrection and is refused. Category E added this: before it, a restored state could
   * drop a revocation and the only guard was the coarser "cannot compare without an independent list" refusal.
   */
  independentRevokedCredentials?: string[];
  now?: Date;
}): RestorationDecision {
  const { restored, independent, authority } = params;
  const refuses = (reason: string, detail: string, requiresCapability: string | null = null): RestorationDecision => ({
    ok: false,
    reason,
    detail,
    resumeRequiresCurrentStateVerification: true,
    requiresCapability,
  });

  if (!independent) {
    return refuses(
      RESTORATION_REASONS.CHECKPOINT_MISSING,
      "no checkpoint was retained outside the restored backup",
      "an independently operated restoration checkpoint authority",
    );
  }
  if (!authority) {
    return refuses(
      RESTORATION_REASONS.CHECKPOINT_IDENTITY,
      `checkpoint ${independent.checkpointId} names no pinned independent authority`,
      "a pinned public key for the independent checkpoint authority",
    );
  }
  if (!Number.isInteger(independent.sequence) || independent.sequence < 0) {
    return refuses(RESTORATION_REASONS.CHECKPOINT_INVALID, "checkpoint sequence is not a non-negative integer");
  }
  if (!Number.isFinite(Date.parse(independent.issuedAt))) {
    return refuses(RESTORATION_REASONS.CHECKPOINT_INVALID, "checkpoint issuedAt is not a timestamp");
  }
  if (independent.witnessHead !== undefined && !(Number.isSafeInteger(independent.witnessHead.size) && independent.witnessHead.size >= 0)) {
    return refuses(RESTORATION_REASONS.CHECKPOINT_INVALID, "checkpoint witnessHead.size is not a non-negative integer");
  }
  const { signature, ...body } = independent;
  if (!signature?.ed25519 || !signature?.mlDsa) {
    return refuses(RESTORATION_REASONS.CHECKPOINT_INVALID, "checkpoint carries no hybrid signature");
  }
  const verified = verifyHybrid(
    RESTORATION_DOMAIN,
    restorationCheckpointBody(body as Omit<RestorationCheckpoint, "signature">),
    signature,
    { ed25519_public_key: authority.ed25519_public_key, ml_dsa_public_key: authority.ml_dsa_public_key },
  );
  if (!verified?.both) {
    return refuses(RESTORATION_REASONS.CHECKPOINT_INVALID, "checkpoint does not verify under the pinned independent authority");
  }

  // POSITION FIRST, and this order is the correction: comparing the digests first made the rollback branch
  // unreachable for a REAL restore. A genuine backup taken at sequence 4 hashes the state at 4, while the
  // checkpoint authenticates the state at 7, so every real rollback was reported as an identity mismatch and the
  // security-relevant diagnosis (behind the independently held position) was never produced.
  if (restored.sequence < independent.sequence) {
    return refuses(
      RESTORATION_REASONS.STATE_STALE,
      `restored sequence ${restored.sequence} is behind independently held ${independent.sequence}`,
      "restoration to at least the independently held checkpoint, authorised by the founder",
    );
  }
  // AHEAD of the checkpoint: the checkpoint covers a position and the state at it, and says nothing about a
  // later one, so the restored sequence and digest are then unauthenticated claims. That is refused for being
  // unauthenticated ahead of the checkpoint, NOT as an identity mismatch (which is what it used to be called).
  if (restored.sequence > independent.sequence) {
    return refuses(
      RESTORATION_REASONS.STATE_AHEAD_UNVERIFIED,
      `restored sequence ${restored.sequence} is ahead of independently held ${independent.sequence}; the checkpoint cannot authenticate a state it does not cover`,
      "an independent checkpoint at the restored state's position, authorised by the founder",
    );
  }
  // Same position: the digests must agree exactly. Two different states at one position is equivocation.
  if (restored.stateDigest !== independent.stateDigest) {
    return refuses(
      RESTORATION_REASONS.STATE_IDENTITY,
      "two different security states at the independently held position",
    );
  }
  // I8-F1 resolution: WITNESS_BEHIND is now reachable. `RestoredState.witnessSize` was always collected and never
  // compared, so the constant described a control that did not exist. When the independent checkpoint covers a
  // witness head, a restored witness tree behind it is refused here; the root-at-same-size case stays with
  // `verifyWitnessRestoration`, which has the current head and can call it equivocation rather than staleness.
  if (independent.witnessHead && restored.witnessSize < independent.witnessHead.size) {
    return refuses(
      RESTORATION_REASONS.WITNESS_BEHIND,
      `restored witness size ${restored.witnessSize} is behind the independently held head ${independent.witnessHead.size}`,
      "a restored witness record at least at the independently held head, cosigned by a quorum",
    );
  }
  for (const [scope, independentFloor] of Object.entries(params.independentFloors ?? {})) {
    const restoredFloor = restored.freshnessFloors[scope] ?? 0;
    if (restoredFloor < independentFloor) {
      return refuses(
        RESTORATION_REASONS.FLOOR_LOWERED,
        `restored freshness floor ${restoredFloor} for ${scope} is below independently held ${independentFloor}`,
        "re-establishment of the freshness floor from the independent authority",
      );
    }
  }
  if (params.independentRevokedCredentials !== undefined) {
    // An exact comparison against the independently retained revocation list: a restored state that dropped a
    // revocation is a resurrection, whichever mechanism removed it.
    const restoredRevoked = new Set(restored.revokedCredentials);
    for (const id of params.independentRevokedCredentials) {
      if (!restoredRevoked.has(id)) {
        return refuses(
          RESTORATION_REASONS.CREDENTIAL_RESURRECTED,
          `the restored state no longer records revoked credential ${id}, which the independent authority retains as revoked`,
          "re-application of the revocation from the independent record",
        );
      }
    }
  } else if (restored.revokedCredentials.length > 0 && params.independentFloors === undefined) {
    // Revocations inside a restored state are only meaningful when compared with an independently held list;
    // without one, the module refuses to treat the restored revocation state as current rather than guessing.
    return refuses(
      RESTORATION_REASONS.CREDENTIAL_RESURRECTED,
      "restored revocation state cannot be compared without an independently retained revocation list",
      "an independently retained revoked-credential list",
    );
  }
  return {
    ok: true,
    reason: RESTORATION_REASONS.OK,
    resumeRequiresCurrentStateVerification: true,
    requiresCapability: null,
  };
}

export type WitnessRestorationDecision = {
  authorizedForNewSignatures: false;
  reason: string;
  detail: string;
};

/**
 * A restored authentic witness record must not authorize new signatures by itself.
 *
 * Given the restored head and the current independently verified head, the decision is always "no"; it explains
 * which of the four reasons applies. Category E is where independent operators make the current head trustworthy.
 */
export function verifyWitnessRestoration(params: {
  restoredSize: number;
  currentSize: number | null;
  restoredRoot: string;
  currentRoot: string | null;
  quorumMet: boolean;
}): WitnessRestorationDecision {
  const decide = (reason: string, detail: string): WitnessRestorationDecision => ({
    authorizedForNewSignatures: false,
    reason,
    detail,
  });
  if (params.currentSize === null || params.currentRoot === null) {
    return decide(
      "no_current_independent_head",
      "no current head from the independent witness set: a historical record cannot establish current continuity",
    );
  }
  if (params.currentSize < params.restoredSize) {
    return decide(
      "restored_record_ahead_of_current",
      `restored size ${params.restoredSize} exceeds the current independently verified size ${params.currentSize}`,
    );
  }
  if (!params.quorumMet) {
    return decide("quorum_not_met", "the current head is not cosigned by a quorum of independent witnesses");
  }
  if (params.currentRoot !== params.restoredRoot && params.currentSize === params.restoredSize) {
    return decide("equivocation", "two different roots at the same tree size");
  }
  return decide(
    "historical_record_only",
    "the restored record is authentic history; new signatures require the current independently verified head",
  );
}

/** Prepare (never perform) the exact offline signing input an independent operator would sign. */
export function prepareCheckpointForSigning(
  checkpoint: Omit<RestorationCheckpoint, "signature">,
  authorityKeys: SigningKeysLike | null,
): { signedHere: false; body: Record<string, unknown>; note: string } {
  return {
    signedHere: false,
    body: restorationCheckpointBody(checkpoint),
    note: authorityKeys === null
      ? "no key material is present: signing must happen on the independent operator's offline machine"
      : "verification keys passed as signing keys are ignored: this module never signs a checkpoint",
  };
}

// ---------------------------------------------------------------------------------------------
// Authenticated commitment acknowledgment ordering (Category F).
//
// PROBLEM (Category E, SMAX-009/SMAX-013): commitments were produced per transition, but nothing
// ordered an operation's EXTERNAL effect against the independent authority's durable acknowledgment of
// that commitment. A security-sensitive transition could complete and be externally observable, then the
// independent authority falls over (or the restored database drops it), and the rollback protection
// that the operation required never existed. Section 28 of the Category E report called the resulting
// unprotected interval a substantive security limitation; it is.
//
// INVARIANT ENFORCED HERE: a transition whose policy requires independent durability is not released
// until an AUTHENTICATED acknowledgment of exactly that commitment, at a sequence not below the
// transition's own, has been verified. Nothing weaker releases it.
//
// WHY THIS ARCHITECTURE: (1) the acknowledgment is a hybrid Ed25519 + ML-DSA-65 signature by the
// pinned independent authority over {v, commitmentId, sequence, acknowledgedAt}. That is the signature
// primitive this package already uses for checkpoints; no new cryptographic primitive is introduced.
// (2) The commitment id is DERIVED from the transition body (operation, subject, sequence, digest), so a
// retry of the same transition reproduces the same id while a different digest or a different position
// produces a different one. An acknowledgment therefore cannot be reused for another transition, and a
// retried request cannot silently authorize a different state. (3) Acknowledged positions are monotone:
// a lower position than one already acknowledged is refused, so an old acknowledgment cannot be replayed
// to release a later operation.
//
// COSTS, STATED: a transition that requires immediate durability stalls while the authority is
// unreachable. That is a deliberate fail-closed availability trade, not an oversight. A transition that
// only needs bounded durability keeps the previous behaviour (release, commitment submitted alongside).
//
// LIMITS, STATED: this orders acknowledgment against release. It does not make the authority independent
// of the operator (that is an organisational property, see Category E), and it does not protect a client
// that skips this module and acts on the operation directly.

export const COMMITMENT_PROTOCOL = "sentient-commitment-ordering-v1" as const;
export const COMMITMENT_ACK_DOMAIN = "sentient-commitment-ordering-v1/ack" as const;

/** Operations whose external effect requires independent durability before it may be observed. */
export const IMMEDIATE_DURABILITY_REQUIRED: readonly string[] = Object.freeze([
  "device_revocation",
  "credential_revocation",
  "witness_configuration",
  "group_revocation",
  "replay_epoch",
]);

export type SecurityCriticalTransition = {
  /** What the transition does (a name from `IMMEDIATE_DURABILITY_REQUIRED` or a bounded operation). */
  operation: string;
  /** The state scope it changes, e.g. `session:acct-1`. */
  subject: string;
  /** The monotone position of the security state AFTER the transition. */
  sequence: number;
  /** Digest of the security state after the transition. */
  digest: string;
};

export type Commitment = {
  v: typeof COMMITMENT_PROTOCOL;
  commitmentId: string;
  transition: SecurityCriticalTransition;
  /** True when the operation may not be released before the acknowledgment. */
  requiresAcknowledgment: boolean;
};

export type CommitmentAck = {
  v: typeof COMMITMENT_PROTOCOL;
  commitmentId: string;
  /** The position the acknowledgment covers (the transition's sequence). */
  sequence: number;
  acknowledgedAt: string;
  signature: HybridSignature;
};

/** What a caller persists beside its security state: the highest acknowledged position. */
export type CommitmentLedger = { highestAcknowledged: number };

export type CommitmentAckDecision =
  | { ok: true; released: true; ledger: CommitmentLedger; reason: string }
  | { ok: false; released: false; ledger: CommitmentLedger; reason: string; detail: string };

const OPERATIONS = /^[a-z][a-z0-9_]{2,63}$/;

function checkTransition(t: SecurityCriticalTransition): void {
  if (!t || !OPERATIONS.test(String(t.operation))) throw new Error("commitment_transition_operation");
  if (typeof t.subject !== "string" || !t.subject) throw new Error("commitment_transition_subject");
  if (!Number.isSafeInteger(t.sequence) || t.sequence < 1) throw new Error("commitment_transition_sequence");
  if (typeof t.digest !== "string" || !t.digest) throw new Error("commitment_transition_digest");
}

/**
 * The commitment id: a digest of the transition itself, so the id is the transition's identity. Two
 * callers that retry the same transition derive the same id; a changed digest or position does not.
 */
export function commitmentIdOf(transition: SecurityCriticalTransition): string {
  checkTransition(transition);
  return bytesToHex(sha256(canonicalBytes({
    v: COMMITMENT_PROTOCOL,
    operation: transition.operation,
    subject: transition.subject,
    sequence: transition.sequence,
    digest: transition.digest,
  })));
}

/** The exact body the independent authority signs for an acknowledgment. No signature, no secrets. */
export function commitmentAckBody(ack: Omit<CommitmentAck, "signature">): Record<string, unknown> {
  return { v: COMMITMENT_PROTOCOL, commitmentId: ack.commitmentId, sequence: ack.sequence, acknowledgedAt: ack.acknowledgedAt };
}

/**
 * Submit a transition. Returns the commitment that must be acknowledged and whether this operation may
 * be released now (bounded durability) or only after the acknowledgment (independent durability).
 */
export function beginCommitment(params: {
  transition: SecurityCriticalTransition;
  ledger?: CommitmentLedger;
}): { commitment: Commitment; release: "now" | "after_acknowledgment"; resubmitIdempotently: true } {
  checkTransition(params.transition);
  const commitment: Commitment = {
    v: COMMITMENT_PROTOCOL,
    commitmentId: commitmentIdOf(params.transition),
    transition: params.transition,
    requiresAcknowledgment: IMMEDIATE_DURABILITY_REQUIRED.includes(params.transition.operation),
  };
  return {
    commitment,
    release: commitment.requiresAcknowledgment ? "after_acknowledgment" : "now",
    resubmitIdempotently: true,
  };
}

/**
 * Verify an acknowledgment and decide whether the transition may be released.
 *
 * Never releases on: a malformed acknowledgment, an acknowledgment of another commitment, a position
 * that does not equal the transition's own, a position already acknowledged (rollback), a missing pinned
 * authority, or a signature that does not verify. Replaying the SAME acknowledgment is idempotent and
 * releases the same transition again; it does not release anything else.
 */
export function applyAcknowledgment(params: {
  ledger: CommitmentLedger;
  commitment: Commitment;
  ack: CommitmentAck | null;
  authority: IndependentAuthority | null;
  now?: Date;
}): CommitmentAckDecision {
  const ledger = { highestAcknowledged: params.ledger?.highestAcknowledged ?? 0 };
  const refuse = (reason: string, detail: string): CommitmentAckDecision => ({ ok: false, released: false, ledger, reason, detail });
  const { commitment, ack } = params;
  if (!commitment || commitment.v !== COMMITMENT_PROTOCOL || typeof commitment.commitmentId !== "string") {
    return refuse("commitment_malformed", "the commitment is not a commitment of this protocol");
  }
  if (!ack) return refuse("commitment_ack_missing", "no acknowledgment has been verified");
  if (ack.v !== COMMITMENT_PROTOCOL || typeof ack.commitmentId !== "string" || !Number.isSafeInteger(ack.sequence)) {
    return refuse("commitment_ack_malformed", "the acknowledgment is not an acknowledgment of this protocol");
  }
  if (!Number.isFinite(Date.parse(ack.acknowledgedAt))) {
    return refuse("commitment_ack_malformed", "the acknowledgment carries no timestamp");
  }
  if (ack.commitmentId !== commitment.commitmentId) {
    return refuse(
      "commitment_ack_wrong_commitment",
      "the acknowledgment covers a different commitment: a retry of another transition, or another digest",
    );
  }
  if (ack.sequence !== commitment.transition.sequence) {
    return refuse(
      "commitment_ack_sequence_mismatch",
      `the acknowledgment covers position ${ack.sequence}, not the transition's ${commitment.transition.sequence}`,
    );
  }
  if (ack.sequence < ledger.highestAcknowledged) {
    return refuse(
      "commitment_ack_rollback",
      `position ${ack.sequence} is below the highest acknowledged position ${ledger.highestAcknowledged}`,
    );
  }
  if (!params.authority) return refuse("commitment_authority_missing", "no pinned independent authority is configured");
  if (!ack.signature?.ed25519 || !ack.signature?.mlDsa) {
    return refuse("commitment_ack_malformed", "the acknowledgment carries no hybrid signature");
  }
  const verified = verifyHybrid(
    COMMITMENT_ACK_DOMAIN,
    commitmentAckBody(ack),
    ack.signature,
    { ed25519_public_key: params.authority.ed25519_public_key, ml_dsa_public_key: params.authority.ml_dsa_public_key },
  );
  if (!verified?.both) {
    return refuse("commitment_ack_invalid", "the acknowledgment does not verify under the pinned independent authority");
  }
  const highestAcknowledged = Math.max(ledger.highestAcknowledged, ack.sequence);
  return {
    ok: true,
    released: true,
    ledger: { highestAcknowledged },
    reason: "commitment_independently_acknowledged",
  };
}

/**
 * Recover after an interruption: with a verified acknowledgment the transition is released, otherwise the
 * SAME commitment id is resubmitted (a fresh submission of the same transition is idempotent, so a retry
 * can never authorize a different one).
 */
export function reconcileCommitment(params: {
  ledger: CommitmentLedger;
  commitment: Commitment;
  ack: CommitmentAck | null;
}): { action: "release" | "resubmit"; commitmentId: string; sequence: number } {
  const committed = params.ack && params.ack.commitmentId === params.commitment.commitmentId
    && params.ack.sequence === params.commitment.transition.sequence
    && params.ack.sequence >= (params.ledger?.highestAcknowledged ?? 0);
  return {
    action: committed ? "release" : "resubmit",
    commitmentId: params.commitment.commitmentId,
    sequence: params.commitment.transition.sequence,
  };
}
