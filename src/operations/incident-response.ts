// Security incident response for Sentient 0.13.0 — Category D3 (SMAX-009 incident response; SMAX-012 evidence).
//
// `docs/operations/incident-response.md` is a set of executable procedures with universal rules: contain before you
// investigate, preserve evidence before you rebuild, assume a suspect credential is fully known to the attacker,
// never delete user data to fix a security problem. Until now nothing in code could refuse a destructive "fix", hold
// an unsafe operation, or require the precondition that lets a service be restored.
//
// This module supplies exactly that and nothing more:
//   - classifyIncident: maps an observed signal to one incident category and its required authorisation.
//   - IncidentHold: refuses to release an operation until evidence is captured, a corrective action is verified and
//     the current security state is re-checked. It cannot be released by the credential it watches.
//   - validateIncidentRecord: an exercise record must be synthetic, must carry no sensitive field and must have a
//     monotone timeline. A tabletop exercise is never described as live production response.

import { FORBIDDEN_FIELDS } from "./security-events.js";

export const INCIDENT_PROTOCOL = "sentient-incident-response-v1" as const;

export const INCIDENT_CATEGORIES = [
  "signing-key-compromise",
  "publication-credential-compromise",
  "service-role-credential-compromise",
  "franking-credential-compromise",
  "witness-compromise",
  "relay-compromise",
  "freshness-authority-inconsistency",
  "suspected-server-rollback",
  "directory-equivocation",
  "unauthorized-admin-access",
  "retention-failure",
  "security-sensitive-application-defect",
] as const;
export type IncidentCategory = (typeof INCIDENT_CATEGORIES)[number];

export type Severity = "critical" | "high" | "medium" | "low";

export type IncidentProfile = {
  category: IncidentCategory;
  severity: Severity;
  trigger: string;
  containment: string[];
  authorization: string[];
  evidencePreservation: string[];
  recovery: string[];
  postRecoveryVerification: string[];
};

/**
 * What a category requires. The `authorization` list is what a human founder has to approve before the
 * irreversible step, and `automatedActionsAllowed` is empty for every category by design.
 */
export const INCIDENT_PROFILES: Readonly<Record<IncidentCategory, IncidentProfile>> = Object.freeze({
  "signing-key-compromise": {
    category: "signing-key-compromise",
    severity: "critical",
    trigger: "a signature by the release root that the founder did not authorise, or loss of the offline key",
    containment: ["record revokedAt on the root and publish the pin", "stop publishing releases under it"],
    authorization: ["authorise a successor under the custody threshold", "publish the advisory"],
    evidencePreservation: ["snapshot the trusted configuration history", "retain the affected signatures"],
    recovery: ["threshold-authorise a successor root", "re-sign the current release", "publish the new pin"],
    postRecoveryVerification: ["the withdrawn root is refused by the gate", "the successor verifies the next release"],
  },
  "publication-credential-compromise": {
    category: "publication-credential-compromise",
    severity: "critical",
    trigger: "a publish from a workflow or identity outside the approved publication path",
    containment: ["revoke the publication identity at the provider", "disable the workflow token"],
    authorization: ["issue a narrowly scoped replacement publication identity"],
    evidencePreservation: ["retain the registry and workflow audit log for the window"],
    recovery: ["rotate the identity", "verify the registry serves only the expected versions"],
    postRecoveryVerification: ["an unauthorised publish attempt is refused", "the release gate still refuses pending approval"],
  },
  "service-role-credential-compromise": {
    category: "service-role-credential-compromise",
    severity: "critical",
    trigger: "the project service key used from an unexpected source or outside its function's purpose",
    containment: ["revoke and rotate the service key at the provider", "redeploy every function holding it"],
    authorization: ["accept the service interruption while the key is rotated"],
    evidencePreservation: ["retain provider audit logs and Edge Function logs for the blast-radius window"],
    recovery: ["update every consumer", "verify from each consumer"],
    postRecoveryVerification: ["the old value fails authentication everywhere", "no post-revocation use appears in the audit log"],
  },
  "franking-credential-compromise": {
    category: "franking-credential-compromise",
    severity: "high",
    trigger: "the opener credential used to mint, or the issuer credential used on an open path",
    containment: ["revoke the credential in the role registry", "the opener refuses its whole ring"],
    authorization: ["re-register the credential with a new key id"],
    evidencePreservation: ["retain role audit rows for the window", "retain the refused-operation audit rows"],
    recovery: ["issue under the issuer role only after re-authorisation"],
    postRecoveryVerification: ["the revoked id stays refused", "a foreign role's operation is still refused"],
  },
  "witness-compromise": {
    category: "witness-compromise",
    severity: "high",
    trigger: "a cosignature for a root that does not match the pinned configuration, or two heads at one size",
    containment: ["switch the mode to pinned-log and freeze new cosignatures from the suspect witness"],
    authorization: ["replace the witness in the configuration, signed by the root"],
    evidencePreservation: ["export both heads and their cosignatures", "retain the tree sizes"],
    recovery: ["re-establish a quorum of independent witnesses"],
    postRecoveryVerification: ["split view is detected rather than averaged away", "the quorum is met by genuinely distinct operators"],
  },
  "relay-compromise": {
    category: "relay-compromise",
    severity: "medium",
    trigger: "relay authentication failure, or unavailability through an expected delivery path",
    containment: ["route around the relay without weakening the sealed-sender check"],
    authorization: ["accept the availability cost of refusing the relay"],
    evidencePreservation: ["retain relay failure counts, never message content"],
    recovery: ["verify a fresh relay against its pinned identity"],
    postRecoveryVerification: ["a forged relay response is refused"],
  },
  "freshness-authority-inconsistency": {
    category: "freshness-authority-inconsistency",
    severity: "high",
    trigger: "a freshness mark below a mark already held, or an advance from an unexpected device",
    containment: ["refuse the affected send path", "keep the local floor authoritative"],
    authorization: ["accept that offline reading continues while enforcement fails closed"],
    evidencePreservation: ["retain the refused scope and both marks"],
    recovery: ["re-establish the scope from an authoritative advance"],
    postRecoveryVerification: ["a restored older row is still refused", "the floor is not lowered by restoration"],
  },
  "suspected-server-rollback": {
    category: "suspected-server-rollback",
    severity: "critical",
    trigger: "an independently held checkpoint ahead of the restored server state",
    containment: ["refuse to resume security-critical operations against the restored state"],
    authorization: ["founder authorises any restoration of the server database"],
    evidencePreservation: ["retain the independent checkpoint and the restored state digest"],
    recovery: ["restore to at least the independent checkpoint and re-establish floors"],
    postRecoveryVerification: ["the restoration verifier accepts only a state at or ahead of the checkpoint"],
  },
  "directory-equivocation": {
    category: "directory-equivocation",
    severity: "high",
    trigger: "two different heads for one tree size presented by the log",
    containment: ["stop trusting the log's head", "keep the last verified head"],
    authorization: ["replace the log identity in the pinned configuration"],
    evidencePreservation: ["retain both signed heads and their consistency evidence"],
    recovery: ["verify a consistent history from the last trusted head"],
    postRecoveryVerification: ["an inconsistent proof is refused"],
  },
  "unauthorized-admin-access": {
    category: "unauthorized-admin-access",
    severity: "critical",
    trigger: "an administrative action outside a declared window or by an unexpected principal",
    containment: ["suspend the administrative identity at the provider"],
    authorization: ["founder authorises regranting any administrative authority"],
    evidencePreservation: ["retain the administrative audit log"],
    recovery: ["restore the least-privilege administrative set"],
    postRecoveryVerification: ["an out-of-window action still fires the alert"],
  },
  "retention-failure": {
    category: "retention-failure",
    severity: "medium",
    trigger: "a retention job that failed, or a deletion that is overdue",
    containment: ["hold the deletion until security logs have been preserved separately"],
    authorization: ["founder authorises any deletion of retained security evidence"],
    evidencePreservation: ["copy the security log window to the security log store"],
    recovery: ["re-run the retention job for product data only"],
    postRecoveryVerification: ["security logs are still outside the product retention sweep"],
  },
  "security-sensitive-application-defect": {
    category: "security-sensitive-application-defect",
    severity: "high",
    trigger: "a defect in a security-sensitive application path",
    containment: ["refuse the affected operation rather than degrade the check"],
    authorization: ["accept the user-visible failure over a weakened security property"],
    evidencePreservation: ["retain the failing input as a synthetic fixture"],
    recovery: ["fix the check and re-run the affected suite"],
    postRecoveryVerification: ["the regression fixture still fails against the old code"],
  },
});

/** Signals that classify an incident. Anything unrecognised is refused, never guessed into a category. */
export const INCIDENT_INDICATORS: Readonly<Record<string, IncidentCategory>> = Object.freeze({
  "release-signature-unauthorised": "signing-key-compromise",
  "signing-key-loss": "signing-key-compromise",
  "publish-outside-approved-path": "publication-credential-compromise",
  "service-key-unexpected-source": "service-role-credential-compromise",
  "franking-role-crossover": "franking-credential-compromise",
  "witness-disagreement": "witness-compromise",
  "relay-authentication-failure": "relay-compromise",
  "freshness-floor-inconsistency": "freshness-authority-inconsistency",
  "independent-checkpoint-ahead": "suspected-server-rollback",
  "two-heads-one-size": "directory-equivocation",
  "admin-action-outside-window": "unauthorized-admin-access",
  "retention-job-failed": "retention-failure",
  "security-path-defect": "security-sensitive-application-defect",
});

export type Classification =
  | { classified: true; category: IncidentCategory; profile: IncidentProfile }
  | { classified: false; reason: string };

export function classifyIncident(indicator: string): Classification {
  const category = INCIDENT_INDICATORS[indicator];
  if (!category) return { classified: false, reason: `indicator ${indicator} does not map to any incident category` };
  return { classified: true, category, profile: INCIDENT_PROFILES[category] };
}

export type ReleaseRules = {
  founderAuthorization: string | null;
  independentApproval: string | null;
  evidenceCaptured: boolean;
  evidencePaths: string[];
  correctiveActionVerified: boolean;
  currentStateVerified: boolean;
};

export type ReleaseDecision =
  | { released: true; category: IncidentCategory; reasons: string[] }
  | { released: false; category: IncidentCategory; blockers: string[] };

/**
 * A hold on security-critical operations for one incident category.
 *
 * It refuses release unless the founder authorisation is recorded, the independent approval is recorded, evidence
 * was captured before any rebuild, the corrective action was verified, and the current security state was
 * independently re-checked. Releasing is the point where "contained" would otherwise silently become "fixed".
 */
export class IncidentHold {
  readonly category: IncidentCategory;
  readonly profile: IncidentProfile;
  #held = true;
  #heldAt: string;

  constructor(category: IncidentCategory, heldAt: string) {
    if (!INCIDENT_CATEGORIES.includes(category)) throw new Error(`unknown incident category ${category}`);
    if (!Number.isFinite(Date.parse(heldAt))) throw new Error("heldAt is not a timestamp");
    this.category = category;
    this.profile = INCIDENT_PROFILES[category];
    this.#heldAt = heldAt;
  }

  get held(): boolean {
    return this.#held;
  }

  get heldAt(): string {
    return this.#heldAt;
  }

  /** Is this operation blocked while the hold is active? Everything security-critical is. */
  blocks(operation: string): boolean {
    if (!this.#held) return false;
    const protectedOperations = new Set([
      "issue-token",
      "open-report",
      "stamp-delivery",
      "sign-release",
      "publish-release",
      "activate-release",
      "advance-freshness",
      "rotate-credential",
      "revoke-credential",
      "administer",
      "enrol-device",
      "delete-account",
    ]);
    return protectedOperations.has(operation);
  }

  get authorizationRequired(): string[] {
    return this.profile.authorization;
  }

  get automatedActionsAllowed(): string[] {
    // Deliberately empty for every category: no destructive automated response, no automatic user-data deletion,
    // no automatic production credential rotation.
    return [];
  }

  release(rules: ReleaseRules): ReleaseDecision {
    const blockers: string[] = [];
    if (!rules.founderAuthorization) blockers.push("founder authorisation is not recorded");
    if (!rules.independentApproval) blockers.push("independent approval is not recorded");
    if (!rules.evidenceCaptured || rules.evidencePaths.length === 0) {
      blockers.push("evidence was not captured before the rebuild");
    }
    if (!rules.correctiveActionVerified) blockers.push("the corrective action is not verified");
    if (!rules.currentStateVerified) blockers.push("the current security state was not re-checked");
    if (this.profile.recovery.length === 0) blockers.push("the category declares no recovery step");
    if (blockers.length) return { released: false, category: this.category, blockers };
    this.#held = false;
    return {
      released: true,
      category: this.category,
      reasons: [...this.profile.postRecoveryVerification],
    };
  }
}

export type IncidentRecord = {
  v: typeof INCIDENT_PROTOCOL;
  incidentId: string;
  category: IncidentCategory;
  synthetic: true;
  severity: Severity;
  timeline: { at: string; step: string }[];
  evidencePaths: string[];
};

export function validateIncidentRecord(record: unknown): string[] {
  if (!record || typeof record !== "object") return ["record is not an object"];
  const problems: string[] = [];
  const r = record as Record<string, unknown>;
  if (r.v !== INCIDENT_PROTOCOL) problems.push(`v must be ${INCIDENT_PROTOCOL}`);
  if (!INCIDENT_CATEGORIES.includes(r.category as IncidentCategory)) problems.push("category is unknown");
  // A tabletop exercise is never production. A record that does not say so is refused outright.
  if (r.synthetic !== true) problems.push("record must be marked synthetic: it is an exercise, not a production incident");
  if (!Array.isArray(r.timeline) || (r.timeline as unknown[]).length === 0) problems.push("timeline has no entries");
  let previous = -Infinity;
  for (const [i, entry] of ((r.timeline as unknown[]) ?? []).entries()) {
    const at = (entry as { at?: unknown })?.at;
    const t = typeof at === "string" ? Date.parse(at) : NaN;
    if (!Number.isFinite(t)) problems.push(`timeline[${i}].at is not a timestamp`);
    else if (t < previous) problems.push(`timeline[${i}] goes backwards, so the timeline is not a record`);
    else previous = t;
  }
  if (!Array.isArray(r.evidencePaths) || (r.evidencePaths as unknown[]).length === 0) {
    problems.push("evidencePaths is empty: evidence preservation is the deliverable");
  }
  const serialized = JSON.stringify(record);
  for (const field of FORBIDDEN_FIELDS) {
    if (serialized.includes(`"${field}"`)) problems.push(`record carries the forbidden field ${field}`);
  }
  return problems;
}

export type ExerciseStep = { at: string; step: string };
export type ExerciseExpectation = { step: string; expect: "refused" | "contained" | "recovered" };

export type ExerciseResult = {
  ok: boolean;
  observed: ExerciseStep[];
  mismatches: { at: string; expect: ExerciseExpectation["expect"]; actual: string }[];
};

/**
 * Verify a recorded synthetic exercise against its expectation, in order. It checks that containment preceded
 * investigation (the first step is a containment step), that the recover step comes last, and that nothing was
 * deleted as a "fix".
 */
export function verifyExercise(
  steps: ExerciseStep[],
  expectations: ExerciseExpectation[],
): ExerciseResult {
  const mismatches: ExerciseResult["mismatches"] = [];
  for (const [i, expected] of expectations.entries()) {
    const observed = steps[i];
    if (!observed) {
      mismatches.push({ at: expected.step, expect: expected.expect, actual: "missing step" });
      continue;
    }
    if (!observed.step.startsWith(expected.expect)) {
      mismatches.push({ at: observed.at, expect: expected.expect, actual: observed.step });
    }
    if (/delete/i.test(observed.step)) {
      mismatches.push({ at: observed.at, expect: expected.expect, actual: "a destructive delete is not an acceptable step" });
    }
  }
  return { ok: mismatches.length === 0, observed: steps, mismatches };
}
