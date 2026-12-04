// Release-signing custody and signing-root continuity for Sentient 0.13.0 — Category D3 (SMAX-013).
//
// Two different claims live here, and conflating them is the historical mistake this phase exists to avoid:
//
//   1. CUSTODY is a procedure. The founder's policy says the root private material is generated and used
//      offline, backed up encrypted to two independent locations, split 2-of-3 between distinct custodians and
//      never held by CI. A repository cannot verify how a key is stored. It CAN refuse a custody policy that
//      contradicts itself, and report what is not yet in place — that is `validateCustodyPolicy` and
//      `custodyReadiness`. Neither one claims the founder has adopted it.
//   2. CONTINUITY is a cryptographic claim. `sentient-release-1` was replaced by `sentient-release-2` with no
//      authorised transition, and no signature by the old root exists. `evaluateRootContinuity` therefore reports
//      continuity ABSENT from the available public evidence and names the exact missing material. It does not
//      manufacture a transition statement. `transitionCeremony` returns instructions only; it signs nothing and is
//      `executable: false` because it requires founder authorisation that has not been given.

import { verifyHybrid } from "../business/core.js";

export const CUSTODY_POLICY_VERSION = "sentient-release-custody-v1" as const;
export const TRANSITION_DOMAIN = "sentient-release-root-transition-v1" as const;

export type CustodyShare = {
  custodianId: string;
  location: string;
  mechanism: "fido2" | "piv" | "hsm" | "air-gapped-shamir";
  /** Whether this share has actually been taken into custody. The policy document can only declare it. */
  implemented?: boolean;
};

export type EncryptedBackup = {
  location: string;
  recipient: string;
  mechanism: "age" | "hsm-envelope";
  /** Whether this backup exists. A declared location is a plan, not a backup. */
  implemented?: boolean;
};

export type CustodyPolicy = {
  v: typeof CUSTODY_POLICY_VERSION;
  rootId: string;
  offlineKeyGeneration: boolean;
  signingLocation: "offline-machine" | "ci" | "developer-laptop";
  encryptedBackups: EncryptedBackup[];
  threshold: { required: number; total: number };
  shares: CustodyShare[];
  passphraseStoredBesideBackup: boolean;
  provenance: "slsa" | "npm-provenance" | "none";
  transparencyLog: string | null;
  /** Published transparency entries for shipped releases. Zero means no signature has been logged. */
  transparencyEntries?: number;
  ciHoldsPrivateMaterial: boolean;
};

const BACKUP_MECHANISMS = ["age", "hsm-envelope"];
const SHARE_MECHANISMS = ["fido2", "piv", "hsm", "air-gapped-shamir"];

/** Structural validation. Returns every contradiction; empty means the policy is internally consistent. */
export function validateCustodyPolicy(policy: unknown): string[] {
  if (!policy || typeof policy !== "object") return ["policy is not an object"];
  const p = policy as Record<string, unknown>;
  const problems: string[] = [];
  if (p.v !== CUSTODY_POLICY_VERSION) problems.push(`v must be ${CUSTODY_POLICY_VERSION}`);
  if (typeof p.rootId !== "string" || p.rootId === "") problems.push("rootId is required");
  // CI and developer machines are the two places the policy forbids private material.
  if (p.ciHoldsPrivateMaterial === true) problems.push("CI must never hold private release material");
  if (p.signingLocation !== "offline-machine") {
    problems.push(`signingLocation must be offline-machine, not ${String(p.signingLocation)}`);
  }
  if (p.offlineKeyGeneration !== true) problems.push("key generation must be offline");
  if (p.passphraseStoredBesideBackup === true) {
    problems.push("a backup passphrase must never be stored beside its backup");
  }
  if (p.provenance !== "slsa" && p.provenance !== "npm-provenance") {
    problems.push("publication provenance is required");
  }
  if (typeof p.transparencyLog !== "string" || p.transparencyLog === "") {
    problems.push("a public transparency log for signatures is required");
  }

  const backups = Array.isArray(p.encryptedBackups) ? (p.encryptedBackups as unknown[]) : [];
  if (backups.length < 2) problems.push("at least two encrypted backups are required");
  const locations = new Set<string>();
  const recipients = new Set<string>();
  for (const [i, backup] of backups.entries()) {
    const b = (backup ?? {}) as Record<string, unknown>;
    if (typeof b.location !== "string" || b.location === "") problems.push(`encryptedBackups[${i}].location is required`);
    else if (locations.has(b.location)) problems.push(`encryptedBackups[${i}].location ${b.location} is not independent`);
    else locations.add(b.location);
    if (typeof b.recipient !== "string" || b.recipient === "") problems.push(`encryptedBackups[${i}].recipient is required`);
    else if (recipients.has(b.recipient)) {
      problems.push(`encryptedBackups[${i}].recipient ${b.recipient} is shared, so one loss takes both`);
    } else recipients.add(b.recipient);
    if (!BACKUP_MECHANISMS.includes(String(b.mechanism))) problems.push(`encryptedBackups[${i}].mechanism is not established`);
  }

  const threshold = (p.threshold ?? {}) as Record<string, unknown>;
  const required = threshold.required;
  const total = threshold.total;
  if (!(Number.isInteger(required) && (required as number) >= 2)) {
    problems.push("the signing threshold must require at least two custodians");
  }
  if (!(Number.isInteger(total) && (total as number) >= (required as number))) {
    problems.push("the threshold total must be at least the required share count");
  }
  const shares = Array.isArray(p.shares) ? (p.shares as unknown[]) : [];
  const custodians = new Set<string>();
  for (const [i, share] of shares.entries()) {
    const s = (share ?? {}) as Record<string, unknown>;
    if (typeof s.custodianId !== "string" || s.custodianId === "") problems.push(`shares[${i}].custodianId is required`);
    else if (custodians.has(s.custodianId)) problems.push(`shares[${i}] is held by ${s.custodianId}, who already holds one`);
    else custodians.add(s.custodianId);
    if (!SHARE_MECHANISMS.includes(String(s.mechanism))) problems.push(`shares[${i}].mechanism is not established`);
    if (typeof s.location !== "string" || s.location === "") problems.push(`shares[${i}].location is required`);
  }
  if (shares.length !== total) problems.push(`shares has ${shares.length} entries but the threshold total is ${String(total)}`);
  // A nominal threshold is not a control: distinct shares must be held by distinct people.
  if (Number.isInteger(required) && custodians.size < (required as number)) {
    problems.push(`only ${custodians.size} distinct custodians for a ${String(required)}-of-${String(total)} threshold`);
  }
  return problems;
}

export type CustodyReadiness = {
  structuralProblems: string[];
  ready: boolean;
  missing: string[];
};

/**
 * Distinguishes "the document is coherent" from "the founder has implemented it". Everything the repository
 * cannot observe is reported as missing; nothing here can claim a token or an HSM exists.
 */
export function custodyReadiness(policy: CustodyPolicy): CustodyReadiness {
  const structuralProblems = validateCustodyPolicy(policy);
  const missing: string[] = [];
  const backups = policy.encryptedBackups.filter((b) => b.implemented === true);
  if (backups.length < 2) missing.push("two encrypted backups in independent locations, actually taken");
  const shares = policy.shares.filter(
    (s) => s.implemented === true && (s.mechanism === "hsm" || s.mechanism === "fido2" || s.mechanism === "piv"),
  );
  if (shares.length === 0) missing.push("a hardware token or HSM actually holding the classical half");
  if (new Set(shares.map((s) => s.custodianId)).size < 2) {
    missing.push("two independent custodians who have each taken a share");
  }
  if (!policy.transparencyLog || (policy.transparencyEntries ?? 0) === 0) {
    missing.push("a published transparency log entry");
  }
  return {
    structuralProblems,
    ready: structuralProblems.length === 0 && missing.length === 0,
    missing,
  };
}

export type RootPin = {
  rootId: string;
  ed25519_public_key: string;
  ml_dsa_public_key: string;
  supersedes?: string[];
  revokedAt?: string | null;
};

export type RootTransition = {
  from: string;
  to: string;
  signature?: { ed25519: string; mlDsa: string };
};

export type ContinuityVerdict = {
  established: boolean;
  reason: "continuity_established" | "continuity_absent" | "transition_invalid";
  missing: string[];
  detail: string;
};

/** The body a predecessor root would sign to authorise its successor. Nothing here can create it. */
export function transitionBody(from: string, to: string): Record<string, unknown> {
  return { v: TRANSITION_DOMAIN, from, to };
}

/**
 * Establish (or refuse to establish) continuity between two release roots from public evidence only.
 *
 * Continuity needs BOTH an explicit transition statement signed by the predecessor AND a pinned succession in
 * which the predecessor is withdrawn. A statement signed only by the successor proves nothing about the
 * predecessor, so it is not accepted as continuity.
 */
export function evaluateRootContinuity(params: {
  manifest: { transition?: RootTransition };
  pins: RootPin[];
  verify?: boolean;
}): ContinuityVerdict {
  const absent = (detail: string, missing: string[]): ContinuityVerdict => ({
    established: false,
    reason: "continuity_absent",
    missing,
    detail,
  });
  const invalid = (detail: string): ContinuityVerdict => ({
    established: false,
    reason: "transition_invalid",
    missing: [],
    detail,
  });

  const transition = params.manifest.transition;
  if (!transition) {
    return absent(
      "the manifest carries no transition statement; a successor signature asserts only the successor",
      [
        `a transition statement signed by ${params.pins.find((p) => p.revokedAt == null && (p.supersedes ?? []).length)?.supersedes?.[0] ?? "the predecessor root"}`,
        "an authorised successor record pinned before the predecessor material was destroyed",
      ],
    );
  }
  const predecessor = params.pins.find((pin) => pin.rootId === transition.from);
  const successor = params.pins.find((pin) => pin.rootId === transition.to);
  if (!predecessor) return invalid(`predecessor ${transition.from} is not pinned, so nothing can check the transition`);
  if (!successor) return invalid(`successor ${transition.to} is not pinned`);
  if (!transition.signature?.ed25519 || !transition.signature?.mlDsa) {
    return invalid("the transition statement carries no hybrid signature");
  }
  if (!(successor.supersedes ?? []).includes(predecessor.rootId)) {
    return invalid(`${successor.rootId} is not pinned as the successor of ${predecessor.rootId}`);
  }
  if (!predecessor.revokedAt) {
    return invalid(`${predecessor.rootId} was never withdrawn, so there is no transition to make`);
  }
  const verified = verifyHybrid(TRANSITION_DOMAIN, transitionBody(predecessor.rootId, successor.rootId), transition.signature, {
    ed25519_public_key: predecessor.ed25519_public_key,
    ml_dsa_public_key: predecessor.ml_dsa_public_key,
  });
  if (!verified?.both) {
    // Explicitly false: we do not substitute a successor-signed statement for the predecessor's authorisation.
    return invalid("the transition statement does not verify under the predecessor root");
  }
  return {
    established: true,
    reason: "continuity_established",
    missing: [],
    detail: `${predecessor.rootId} authorised ${successor.rootId} and was withdrawn`,
  };
}

export type CeremonyStep = { step: number; action: string; requires: string };

/**
 * The founder ceremony a future transition would need. It is preparation: no step is executed, and every
 * irreversible step names the founder authorisation it requires.
 */
export function transitionCeremony(params: {
  from: string;
  to: string;
  reason: "routine-rotation" | "compromise" | "loss-of-share";
}): { executable: false; requiresFounderAuthorization: true; steps: CeremonyStep[] } {
  const steps: CeremonyStep[] = [
    { step: 1, action: "independent assessment of the candidate digest", requires: "an independent reviewer" },
    { step: 2, action: "verify the candidate archive digest against the receipt", requires: "the recorded digests" },
    { step: 3, action: "sign the successor with the outgoing root on the offline machine", requires: "a threshold of custodian shares" },
    { step: 4, action: "publish the successor while the outgoing root is still trusted", requires: "founder publication authorisation" },
    { step: 5, action: "sign the next release under the successor and verify it", requires: "the successor private material" },
    { step: 6, action: "record the outgoing root as withdrawn and publish the new pins", requires: "founder publication authorisation" },
    { step: 7, action: "destroy the outgoing material with a witnessed record", requires: "the recorded custody witnesses" },
  ];
  if (params.reason === "compromise") {
    steps.unshift({ step: 0, action: `publish the withdrawal of ${params.from} immediately and an advisory`, requires: "the founder advisory" });
  }
  return { executable: false, requiresFounderAuthorization: true, steps };
}
