// Production-equivalence verification for Sentient 0.13.0 — Category D3 (SMAX-015).
//
// D2 explicitly did not establish production equivalence: a local source, a disposable PostgreSQL run and a matching
// migration filename are all necessary and none of them is a comparison with the deployed project. This module is the
// executable comparison the audit asked for, and it has the property the audit named: absence of evidence is never
// treated as successful correspondence.
//
// An observation is metadata only. `sanitizeObservation` keeps an allow-list of fields and scans for forbidden ones,
// so a caller cannot smuggle a record, a message body or a credential value into a comparison artefact.

import { FORBIDDEN_FIELDS } from "./security-events.js";

export const OBSERVATION_SCHEMA = "sentient-production-observation-v1" as const;

/** Fields an observation may carry. Everything else is dropped and reported, not silently kept. */
export const OBSERVATION_FIELDS: readonly string[] = Object.freeze([
  "v",
  "capturedAt",
  "observedBy",
  "release",
  "commits",
  "migrations",
  "schema",
  "policies",
  "grants",
  "functions",
  "rls",
  "edgeFunctions",
  "worker",
  "deno",
  "assets",
  "headers",
  "flags",
]);

export type Observation = {
  v: typeof OBSERVATION_SCHEMA;
  capturedAt: string;
  observedBy: string;
  release: { version: string; manifestSha256: string; rootId: string };
  commits: Record<string, string>;
  migrations: string[];
  schema: Record<string, string>;
  policies: Record<string, string>;
  grants: Record<string, string>;
  functions: Record<string, string>;
  rls: Record<string, string>;
  edgeFunctions: Record<string, string>;
  worker?: { name: string; sourceSha256: string };
  deno?: { lockSha256: string };
  assets?: Record<string, string>;
  headers?: Record<string, string>;
  flags?: Record<string, string | number | boolean>;
};

export function sanitizeObservation(observation: unknown): {
  observation: Record<string, unknown>;
  removed: string[];
  problems: string[];
} {
  const removed: string[] = [];
  if (!observation || typeof observation !== "object" || Array.isArray(observation)) {
    return { observation: {}, removed, problems: ["observation is not an object"] };
  }
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(observation as Record<string, unknown>)) {
    if (!OBSERVATION_FIELDS.includes(key)) {
      removed.push(`observation.${key}`);
      continue;
    }
    out[key] = value;
  }
  const problems: string[] = [];
  let serialized = "";
  try {
    serialized = JSON.stringify(out);
  } catch {
    problems.push("observation is not serialisable");
  }
  for (const field of FORBIDDEN_FIELDS) {
    if (serialized.includes(`"${field}"`)) problems.push(`observation carries the forbidden field ${field}`);
  }
  return { observation: out, removed, problems };
}

export type Finding = { code: string; detail: string};

/** Compare a claimed/expected state with a supplied observed state. */
export type EquivalenceParams = {
  expected: Record<string, unknown>;
  observed: unknown;
  /** Which fields the caller insists must be observed. Missing evidence for any of them is a refusal, not a pass. */
  required?: string[];
};

export type EquivalenceVerdict = {
  verdict: "equivalent" | "not_equivalent" | "insufficient_evidence";
  findings: Finding[];
  removed: string[];
};

const record = (value: unknown): Record<string, unknown> | null =>
  value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;

const sameValue = (a: unknown, b: unknown): boolean => {
  if (a && b && typeof a === "object" && typeof b === "object") {
    return stableString(a) === stableString(b);
  }
  return a === b;
};

/** Sorted-key serialisation, so object comparison does not depend on insertion order. */
const stableString = (value: unknown): string => {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableString).join(",")}]`;
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableString((value as Record<string, unknown>)[k])}`).join(",")}}`;
};

function compareMaps(
  expected: Record<string, unknown> | null,
  observed: Record<string, unknown> | null,
  label: string,
  findings: Finding[],
  missingEvidence: string[],
): void {
  if (!expected) return;
  if (!observed) {
    missingEvidence.push(label);
    return;
  }
  for (const [key, want] of Object.entries(expected)) {
    if (!(key in observed)) {
      findings.push({ code: `${label}:missing`, detail: `${label}.${key} was not observed` });
      continue;
    }
    if (!sameValue(want, observed[key])) {
      findings.push({ code: `${label}:mismatch`, detail: `${label}.${key} differs from the expected state` });
    }
  }
  for (const key of Object.keys(observed)) {
    if (!(key in expected)) findings.push({ code: `${label}:unexpected`, detail: `${label}.${key} was not expected` });
  }
}

/**
 * The executable comparison. `insufficient_evidence` is returned whenever the observation is missing something the
 * comparison needs — and it is deliberately not "equivalent".
 */
export function compareProductionState(params: EquivalenceParams): EquivalenceVerdict {
  const { observation: observedRaw, removed, problems } = sanitizeObservation(params.observed);
  const findings: Finding[] = problems.map((detail) => ({ code: "observation:invalid", detail }));
  const missingEvidence: string[] = [];

  const expected = params.expected ?? {};
  const required = params.required ?? ["release", "commits", "migrations", "schema", "policies", "grants", "functions", "rls", "edgeFunctions", "headers"];
  for (const field of required) {
    if (!(field in observedRaw)) missingEvidence.push(field);
  }
  if (!Number.isFinite(Date.parse(String(observedRaw.capturedAt)))) {
    findings.push({ code: "observation:timestamp", detail: "capturedAt is not a timestamp" });
  }
  if (observedRaw.v !== OBSERVATION_SCHEMA) {
    findings.push({ code: "observation:version", detail: `v must be ${OBSERVATION_SCHEMA}` });
  }
  if (observedRaw.observedBy !== "authorized-read-only-operator") {
    findings.push({ code: "observation:authority", detail: "the observation was not produced by an authorized read-only operator" });
  }

  const observed = observedRaw;
  compareMaps(record(expected.release), record(observed.release), "release", findings, missingEvidence);
  compareMaps(record(expected.commits), record(observed.commits), "commits", findings, missingEvidence);
  compareMaps(record(expected.schema), record(observed.schema), "schema", findings, missingEvidence);
  compareMaps(record(expected.policies), record(observed.policies), "policies", findings, missingEvidence);
  compareMaps(record(expected.grants), record(observed.grants), "grants", findings, missingEvidence);
  compareMaps(record(expected.functions), record(observed.functions), "functions", findings, missingEvidence);
  compareMaps(record(expected.rls), record(observed.rls), "rls", findings, missingEvidence);
  compareMaps(record(expected.edgeFunctions), record(observed.edgeFunctions), "edgeFunctions", findings, missingEvidence);
  compareMaps(record(expected.headers), record(observed.headers), "headers", findings, missingEvidence);
  compareMaps(record(expected.assets), record(observed.assets), "assets", findings, missingEvidence);
  compareMaps(record(expected.flags), record(observed.flags), "flags", findings, missingEvidence);
  compareMaps(record(expected.worker), record(observed.worker), "worker", findings, missingEvidence);
  compareMaps(record(expected.deno), record(observed.deno), "deno", findings, missingEvidence);

  const expectedMigrations = Array.isArray(expected.migrations) ? (expected.migrations as string[]) : null;
  const observedMigrations = Array.isArray(observed.migrations) ? (observed.migrations as string[]) : null;
  if (expectedMigrations) {
    if (!observedMigrations) missingEvidence.push("migrations");
    else {
      const want = new Set(expectedMigrations);
      const have = new Set(observedMigrations);
      for (const migration of want) if (!have.has(migration)) findings.push({ code: "migrations:missing", detail: `migration ${migration} was not observed` });
      for (const migration of have) if (!want.has(migration)) findings.push({ code: "migrations:unexpected", detail: `migration ${migration} was not expected` });
    }
  }

  if (missingEvidence.length > 0) {
    return {
      verdict: "insufficient_evidence",
      findings: [
        ...findings,
        { code: "observation:missing_evidence", detail: `not observed: ${[...new Set(missingEvidence)].join(", ")}` },
      ],
      removed,
    };
  }
  if (findings.length > 0) return { verdict: "not_equivalent", findings, removed };
  return { verdict: "equivalent", findings: [], removed };
}

export type EquivalenceSummary = {
  verdict: EquivalenceVerdict["verdict"];
  verifiedFields: string[];
  remaining: string[];
  claimsEquivalence: boolean;
};

/**
 * What a verdict may be reported as. Only "equivalent" from `compareProductionState` permits the claim, and the
 * summary always states which evidence is still missing.
 */
export function summarizeEquivalence(
  verdict: EquivalenceVerdict,
  verifiedFields: string[],
  remaining: string[],
): EquivalenceSummary {
  return {
    verdict: verdict.verdict,
    verifiedFields,
    remaining,
    claimsEquivalence: verdict.verdict === "equivalent" && remaining.length === 0,
  };
}
