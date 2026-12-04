// Publication credential governance for Sentient 0.13.0 — Category D3 (SMAX-009 IAM, SMAX-013 custody).
//
// The release pipeline can build and assess a candidate. It must not be able to publish one: publication is a
// separately authorised act, by a separately scoped identity, in a protected environment, after a founder has
// authorised it in writing. `tools/category-c-gate.mjs` already refuses prepublication without approval; this module
// governs the CREDENTIALS and the SEQUENCE around that gate rather than duplicating it.
//
// It authorises nothing. `sequenceState` returns "blocked" or "ready-for-founder-authorisation"; it never returns
// "authorised". No provider IAM is modified by this module and no credential is created, rotated or revoked.

export const PUBLICATION_GOVERNANCE_VERSION = "sentient-publication-governance-v1" as const;

export const PUBLICATION_STAGES = [
  "development",
  "candidate",
  "independent-assessment",
  "founder-authorization",
  "signing",
  "prepublication-verification",
  "publication",
  "registry-verification",
  "consumer-adoption",
  "deployment",
] as const;
export type PublicationStage = (typeof PUBLICATION_STAGES)[number];

export type StageIdentity = {
  stage: PublicationStage;
  /** The credential or workflow identity that acts at this stage. A reference, never a secret value. */
  identity: string;
  environment: "development" | "release";
  protectedEnvironment: boolean;
  permissions: string[];
};

export type PublicationGovernance = {
  v: typeof PUBLICATION_GOVERNANCE_VERSION;
  stages: StageIdentity[];
  approval: { founder: boolean; independent: boolean };
  emergency: { disable: boolean; rotation: boolean; revocation: boolean };
  credentialExpiry: string | null;
  /** Identities that are allowed to publish. It must contain the publication stage's identity and nothing else. */
  workflowCanPublish: string[];
};

/** Permission strings a credential may hold. A stage's permissions must not cover another stage's action. */
export const STAGE_ACTIONS: Readonly<Record<PublicationStage, string>> = Object.freeze({
  development: "npm:build",
  candidate: "npm:pack",
  "independent-assessment": "npm:read",
  "founder-authorization": "npm:authorize",
  signing: "npm:sign",
  "prepublication-verification": "npm:verify",
  publication: "npm:publish",
  "registry-verification": "npm:read",
  "consumer-adoption": "npm:install",
  deployment: "npm:deploy",
});

export function validatePublicationGovernance(doc: unknown): string[] {
  if (!doc || typeof doc !== "object") return ["governance is not an object"];
  const d = doc as Record<string, unknown>;
  const problems: string[] = [];
  if (d.v !== PUBLICATION_GOVERNANCE_VERSION) problems.push(`v must be ${PUBLICATION_GOVERNANCE_VERSION}`);
  const stages = Array.isArray(d.stages) ? (d.stages as unknown[]) : [];
  const byStage = new Map<PublicationStage, Record<string, unknown>>();
  for (const [i, stage] of stages.entries()) {
    const s = (stage ?? {}) as Record<string, unknown>;
    const name = s.stage as PublicationStage;
    if (!PUBLICATION_STAGES.includes(name)) {
      problems.push(`stages[${i}].stage ${String(s.stage)} is not a known stage`);
      continue;
    }
    if (byStage.has(name)) problems.push(`stages[${i}].stage ${name} is duplicated`);
    byStage.set(name, s);
    if (typeof s.identity !== "string" || s.identity === "") problems.push(`stages[${i}].identity is required`);
    if (s.environment !== "development" && s.environment !== "release") {
      problems.push(`stages[${i}].environment must be development or release`);
    }
    if (!Array.isArray(s.permissions)) problems.push(`stages[${i}].permissions must be an array`);
  }
  for (const stage of PUBLICATION_STAGES) {
    if (!byStage.has(stage)) problems.push(`stage ${stage} is not declared`);
  }

  // Every stage must act under its own identity; a shared identity collapses the separation entirely.
  const identities = new Map<string, PublicationStage[]>();
  for (const [stage, s] of byStage) {
    const identity = s.identity as string;
    if (typeof identity !== "string") continue;
    identities.set(identity, [...(identities.get(identity) ?? []), stage]);
  }
  for (const [identity, stagesSharing] of identities) {
    if (stagesSharing.length > 1) problems.push(`identity ${identity} acts for ${stagesSharing.join(", ")}`);
  }

  const publication = byStage.get("publication");
  if (publication) {
    if (publication.environment !== "release") problems.push("the publication stage must run in the release environment");
    if (publication.protectedEnvironment !== true) problems.push("the publication stage must use a protected environment");
    const permissions = Array.isArray(publication.permissions) ? (publication.permissions as string[]) : [];
    for (const stage of byStage.keys()) {
      if (stage === "publication") continue;
      if (permissions.includes(STAGE_ACTIONS[stage])) {
        problems.push(`the publication identity also holds ${STAGE_ACTIONS[stage]}, so it can act as ${stage}`);
      }
    }
  }
  for (const [stage, s] of byStage) {
    if (stage === "publication" || stage === "deployment") continue;
    if (s.environment === "release" && s.protectedEnvironment !== true) {
      problems.push(`${stage} runs in the release environment but is not protected`);
    }
  }

  const approval = (d.approval ?? {}) as Record<string, unknown>;
  if (approval.founder !== true) problems.push("founder approval must be recorded for authorisation");
  if (approval.independent !== true) problems.push("an independent assessment must be recorded");

  const emergency = (d.emergency ?? {}) as Record<string, unknown>;
  for (const ability of ["disable", "rotation", "revocation"] as const) {
    if (emergency[ability] !== true) problems.push(`emergency ${ability} of the publication credential is required`);
  }
  if (typeof d.credentialExpiry !== "string" || !Number.isFinite(Date.parse(d.credentialExpiry))) {
    problems.push("credentialExpiry must be a timestamp");
  }
  if (!Array.isArray(d.workflowCanPublish)) problems.push("workflowCanPublish must be an array");
  return problems;
}

export type StageEvidence = { present: boolean; at?: string; mode?: "development" | "release"; commit?: string };

export type SequenceState = {
  /** Never "authorised": authorisation is a founder act recorded outside this module. */
  state: "ready-for-founder-authorisation" | "blocked";
  blockers: string[];
};

/**
 * Check the release SEQUENCE the pipeline claims, independently of the gate that verifies the artifact.
 *
 * A development success is not an authorisation, a candidate is not a publication, and an adoption is not a
 * deployment. The sequence is checked in order, and an earlier stage in `development` mode never satisfies a
 * later release stage.
 */
export function sequenceState(evidence: Partial<Record<PublicationStage, StageEvidence>>): SequenceState {
  const blockers: string[] = [];
  let previous = -Infinity;
  for (const [index, stage] of PUBLICATION_STAGES.entries()) {
    const entry = evidence[stage];
    if (!entry?.present) {
      blockers.push(`${stage} has no evidence`);
      continue;
    }
    const at = entry.at ? Date.parse(entry.at) : NaN;
    if (!Number.isFinite(at)) blockers.push(`${stage} has no timestamp`);
    else if (at < previous) blockers.push(`${stage} is out of order`);
    else previous = at;
    if (index >= PUBLICATION_STAGES.indexOf("signing") && entry.mode !== "release") {
      blockers.push(`${stage} was produced in development mode, which is not a release act`);
    }
    if (index < PUBLICATION_STAGES.indexOf("candidate") && entry.mode === "release") {
      blockers.push(`${stage} claims a release mode before a candidate exists`);
    }
  }
  if (!evidence["independent-assessment"]?.commit) {
    blockers.push("independent-assessment names no assessed commit");
  }
  if (evidence["prepublication-verification"] && evidence.candidate && evidence["prepublication-verification"].commit !== evidence.candidate.commit) {
    blockers.push("prepublication verification is not bound to the candidate commit it verifies");
  }
  return {
    state: blockers.length === 0 ? "ready-for-founder-authorisation" : "blocked",
    blockers,
  };
}
