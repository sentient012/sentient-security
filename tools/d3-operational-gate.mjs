#!/usr/bin/env node
/*
 * Category D3 — the executable OPERATIONAL RESILIENCE GATE for Sentient Security 0.13.0.
 *
 * `tools/category-c-gate.mjs` answers "is this artifact the approved release?". It does not answer any of the
 * operational questions this phase exists for: is custody coherent, is the release sequence separated, is the
 * monitoring plan usable, is the dependency pin reproducible? This gate answers those, from files in the
 * repository, and refuses to answer with a green result when the answer is "nothing has been observed".
 *
 * STATUS SEMANTICS (a weaker mode can never stand in for a stronger one)
 *   pass     the claim is structurally valid AND the evidence it needs is present.
 *   pending  the requirement is not met and cannot be met from this repository (a founder act, an independent
 *            operator, a deployed provider). `--mode development` allows it and prints it.
 *   fail     the configuration is internally invalid, or a change it forbids is present.
 *
 *   --mode development  exit 0 only when no check failed; pending items are printed.
 *   --mode activation   exit 0 only when every check passed; pending is a failure.
 *
 * It performs no network access, signs nothing, publishes nothing, rotates nothing, and reads no secret.
 */
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateTrustConfig } from "./release-trust-policy.mjs";
import {
  custodyReadiness,
  evaluateRootContinuity,
  validateCustodyPolicy,
} from "../dist/operations/release-custody.js";
import { sequenceState, validatePublicationGovernance } from "../dist/operations/publication-governance.js";
import { EVENT_SOURCES, REQUIRED_COVERAGE, validateAlertPlan } from "../dist/operations/security-events.js";
import { compareProductionState, OBSERVATION_SCHEMA } from "../dist/operations/production-equivalence.js";

export const D3_GATE_SCHEMA = "sentient-operational-resilience-gate-v1";
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

const readJson = (relative) => {
  const full = path.join(root, relative);
  if (!existsSync(full)) return { found: false, relative };
  try {
    return { found: true, relative, value: JSON.parse(readFileSync(full, "utf8")) };
  } catch (error) {
    return { found: true, relative, error: String(error.message ?? error) };
  }
};

const checks = [];
const add = (id, status, detail) => checks.push({ id, status, detail });

function custodyCheck() {
  const doc = readJson("docs/release-custody.json");
  if (!doc.found) return add("custody-policy", "fail", `${doc.relative} is missing`);
  if (doc.error) return add("custody-policy", "fail", `${doc.relative} is not JSON`);
  const problems = validateCustodyPolicy(doc.value);
  if (problems.length) return add("custody-policy", "fail", problems.join("; "));
  const readiness = custodyReadiness(doc.value);
  add("custody-policy", "pass", `policy is coherent for ${doc.value.rootId}`);
  add(
    "custody-readiness",
    readiness.ready ? "pass" : "pending",
    readiness.ready ? "custody is recorded as implemented" : `not yet in place: ${readiness.missing.join("; ")}`,
  );
}

function trustCheck() {
  const doc = readJson("docs/release-trust-config.json");
  if (!doc.found || doc.error) return add("release-trust-config", "fail", "trust configuration is unreadable");
  const problems = validateTrustConfig(doc.value);
  if (problems.length) return add("release-trust-config", "fail", problems.join("; "));
  add("release-trust-config", "pass", `${doc.value.roots.length} pinned roots`);
  const continuity = evaluateRootContinuity({ manifest: {}, pins: doc.value.roots });
  add(
    "signing-root-continuity",
    continuity.established ? "pass" : continuity.reason === "continuity_absent" ? "pending" : "fail",
    continuity.established ? continuity.detail : `${continuity.reason}: ${continuity.detail}`,
  );
}

function publicationCheck() {
  const doc = readJson("docs/publication-governance.json");
  if (!doc.found) return add("publication-governance", "fail", `${doc.relative} is missing`);
  if (doc.error) return add("publication-governance", "fail", `${doc.relative} is not JSON`);
  const problems = validatePublicationGovernance(doc.value);
  if (problems.length) return add("publication-governance", "fail", problems.join("; "));
  add("publication-governance", "pass", "every stage has its own identity and the publication credential is separated");

  const evidence = readJson("docs/operations/publication-sequence.json");
  if (!evidence.found) return add("publication-sequence", "pending", "no release stage evidence has been recorded");
  if (evidence.error) return add("publication-sequence", "fail", "release stage evidence is unreadable");
  const state = sequenceState(evidence.value);
  add(
    "publication-sequence",
    state.state === "ready-for-founder-authorisation" ? "pass" : "fail",
    state.state === "ready-for-founder-authorisation"
      ? "sequence is complete; authorisation remains a founder act"
      : state.blockers.join("; "),
  );
}

function monitoringCheck() {
  const baseline = readJson("docs/operations/monitoring-baseline.json");
  if (!baseline.found || baseline.error) return add("monitoring-baseline", "fail", "baseline is missing or unreadable");
  const missing = [];
  if (!Array.isArray(baseline.value.adminActors) || baseline.value.adminActors.length === 0) missing.push("adminActors");
  if (!Array.isArray(baseline.value.adminWindows) || baseline.value.adminWindows.length === 0) missing.push("adminWindows");
  if (!Array.isArray(baseline.value.pinnedRoots) || baseline.value.pinnedRoots.length === 0) missing.push("pinnedRoots");
  for (const field of ["backupCadenceHoursMax", "keyChangesPerDayMax"]) {
    if (!Number.isFinite(baseline.value[field])) missing.push(field);
  }
  if (missing.length) return add("monitoring-baseline", "fail", `baseline is incomplete: ${missing.join(", ")}`);
  if (baseline.value.capturedFrom !== "observed-traffic") {
    add(
      "monitoring-baseline",
      "pending",
      "baseline is recorded from documentation, not from observed traffic: deviations are not yet meaningful",
    );
  } else {
    add("monitoring-baseline", "pass", "baseline records observed administrators, windows, cadence and pinned roots");
  }

  const plan = readJson("docs/operations/alert-rules.json");
  if (!plan.found) return add("monitoring-plan", "pending", "no alert rules are configured: nothing is deployed");
  if (plan.error) return add("monitoring-plan", "fail", "alert rules are unreadable");
  const rules = plan.value.rules ?? [];
  const verdict = validateAlertPlan(rules);
  if (verdict.problems.length) return add("monitoring-plan", "fail", verdict.problems.join("; "));
  add(
    "monitoring-plan",
    verdict.ok ? "pass" : "pending",
    verdict.ok ? "every decisive signal has an owned rule" : `no rule yet for: ${verdict.uncovered.join(", ")}`,
  );

  // ENGINEERING COMPLETE, DELIVERY NOT. A rule with an owning rota, a runbook, an incident category and declared event
  // sources is the part this repository can establish. A destination and a NAMED human are organisational, so they stay
  // pending: an alert that pages nobody is exactly the gap this check exists to keep visible.
  const covered = new Set(rules.map((rule) => rule.kind));
  const uncategorised = rules.filter((rule) => REQUIRED_COVERAGE.includes(rule.kind) && !rule.incidentCategory);
  const undeclaredSources = rules.filter((rule) => {
    const sources = Array.isArray(rule.sources) ? rule.sources : [];
    return sources.length === 0 || sources.some((source) => !EVENT_SOURCES.includes(source));
  });
  add(
    "monitoring-alert-sources",
    undeclaredSources.length === 0 && uncategorised.length === 0 ? "pass" : "fail",
    undeclaredSources.length === 0 && uncategorised.length === 0
      ? `${rules.length} rule(s) name a declared event source and an incident category`
      : `${undeclaredSources.length} rule(s) without a declared event source, ${uncategorised.length} required rule(s) without an incident category`,
  );
  const required = REQUIRED_COVERAGE.filter((kind) => covered.has(kind));
  const delivered = rules.filter((rule) => rule.notification && Array.isArray(rule.notification.recipients) && rule.notification.recipients.length > 0 && typeof rule.ownerAssignedHuman === "string");
  add(
    "monitoring-recipients",
    delivered.length === rules.length && required.length === REQUIRED_COVERAGE.length ? "pass" : "pending",
    delivered.length === rules.length && required.length === REQUIRED_COVERAGE.length
      ? "every rule names a delivery destination and a responsible human"
      : `${required.length}/${REQUIRED_COVERAGE.length} required signals have an owned rule; ${delivered.length}/${rules.length} rules have a named human and a delivery destination (a rota name is not a paged human)`,
  );
}

function dependencyCheck() {
  // The reported defect: the franking handler's lockfile could not be reproduced, because it pinned an
  // esm.sh `tslib` build whose bytes changed under a fixed URL. Remediated by pinning the Supabase client
  // to the npm registry, which removes the CDN build from that deployment graph entirely.
  const stale = "c38da5dd6da6281964435002ce204cd586634fe3bdfb24a0ee116f48cf3292e9";
  const remediated = path.join(
    root,
    "..",
    "sentient-website/supabase/functions/franking-report/deno.lock",
  );
  if (!existsSync(remediated)) return add("deno-frozen-lockfile", "fail", "the franking handler lockfile is missing");
  const text = readFileSync(remediated, "utf8");
  if (text.includes(stale)) {
    return add("deno-frozen-lockfile", "fail", "the franking handler lockfile still pins the stale esm.sh tslib artifact");
  }
  const cdn = (text.match(/https:\/\/esm\.sh\//g) ?? []).length;
  add(
    "deno-frozen-lockfile",
    cdn === 0 ? "pass" : "fail",
    cdn === 0
      ? "the franking handler's graph resolves entirely from the npm/JSR registries with recorded integrity"
      : `the franking handler's graph still resolves ${cdn} CDN URL(s)`,
  );

  // Honest remainder: other Edge Function graphs and the workspace lockfile still resolve the CDN build.
  const remaining = ["sentient-website/deno.lock", "sentient-app/deno.lock"].filter((relative) => {
    const full = path.join(root, "..", relative);
    return existsSync(full) && readFileSync(full, "utf8").includes("https://esm.sh/tslib@2.8.1");
  });
  add(
    "deno-workspace-lockfile",
    remaining.length === 0 ? "pass" : "pending",
    remaining.length === 0
      ? "no workspace lockfile resolves the mutable CDN artifact"
      : `other deployment graphs still resolve the CDN artifact: ${remaining.join(", ")} (remediate per function) `,
  );
}

function equivalenceCheck() {
  const observed = readJson("docs/operations/production-observation.json");
  if (!observed.found) {
    return add("production-equivalence", "pending", "no authorised production observation has been recorded");
  }
  if (observed.error) return add("production-equivalence", "fail", "production observation is unreadable");
  const expectedDoc = readJson("docs/operations/production-expected-state.json");
  if (!expectedDoc.found || expectedDoc.error) {
    return add("production-equivalence", "fail", "expected state is missing or unreadable");
  }
  const verdict = compareProductionState({ expected: expectedDoc.value, observed: observed.value });
  add(
    "production-equivalence",
    verdict.verdict === "equivalent" ? "pass" : verdict.verdict === "insufficient_evidence" ? "pending" : "fail",
    verdict.verdict === "equivalent"
      ? "the sanitized observation corresponds to the expected state"
      : verdict.findings.map((f) => `${f.code}: ${f.detail}`).join("; "),
  );
}

// `--name value` and `--name=value` are both accepted. Reading only the first form silently ran
// `--mode=activation` as a DEVELOPMENT run: the strongest mode quietly became the weakest, and it printed ACCEPTED.
const arg = (name, fallback) => {
  const eq = process.argv.find((a) => a.startsWith(`${name}=`));
  if (eq) return eq.slice(name.length + 1);
  const index = process.argv.indexOf(name);
  return index === -1 ? fallback : process.argv[index + 1];
};

const mode = arg("--mode", "development");
if (mode !== "development" && mode !== "activation") {
  console.error(`unknown mode ${mode}`);
  process.exit(2);
}

custodyCheck();
trustCheck();
publicationCheck();
monitoringCheck();
dependencyCheck();
equivalenceCheck();

for (const check of checks) {
  console.log(`${check.status.padEnd(8)} ${check.id} — ${check.detail}`);
}

const failed = checks.filter((c) => c.status === "fail");
const pending = checks.filter((c) => c.status === "pending");
const receipt = {
  v: D3_GATE_SCHEMA,
  mode,
  checkedAt: new Date().toISOString(),
  checks,
  failed: failed.length,
  pending: pending.length,
  observationSchema: OBSERVATION_SCHEMA,
};
if (process.argv.includes("--json")) console.log(JSON.stringify(receipt, null, 2));

const failing = failed.length > 0 || (mode === "activation" && pending.length > 0);
console.log(`\n${failing ? "REFUSED" : "ACCEPTED"} — ${checks.length} checks, ${failed.length} failed, ${pending.length} pending (mode ${mode})`);
process.exit(failing ? 1 : 0);
