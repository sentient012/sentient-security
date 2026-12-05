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
  STATE_IDENTITY: "restored_state_digest_does_not_match_checkpoint",
  FLOOR_LOWERED: "restored_freshness_floor_below_independent_floor",
  CREDENTIAL_RESURRECTED: "restored_state_resurrects_a_revoked_credential",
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

  // Identity first: a checkpoint for a different state says nothing about this one.
  if (restored.stateDigest !== independent.stateDigest) {
    return refuses(
      RESTORATION_REASONS.STATE_IDENTITY,
      "the restored security state is not the state the independent checkpoint authenticates",
    );
  }
  // The decisive case: an authentic restored state behind the independently held position is a rollback.
  if (restored.sequence < independent.sequence) {
    return refuses(
      RESTORATION_REASONS.STATE_STALE,
      `restored sequence ${restored.sequence} is behind independently held ${independent.sequence}`,
      "restoration to at least the independently held checkpoint, authorised by the founder",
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
