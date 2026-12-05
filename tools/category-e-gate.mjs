#!/usr/bin/env node
// Category E — DEPLOYMENT-READINESS GATE (development | activation).
//
//   node tools/category-e-gate.mjs --mode=development [--receipts <dir>] [--registry <file>]
//   node tools/category-e-gate.mjs --mode=activation  [--receipts <dir>] [--registry <file>] [--authorization <file>]
//
// WHAT IT CHECKS
//   The repository artefacts a Category E deployment needs, and — when given a receipt directory — the recorded
//   output of the controlled rehearsals. It reports the readiness LADDER explicitly:
//
//     software prepared → locally deployed → locally verified → real operator enrolled →
//     independence verified → production configuration authorized → production activated
//
//   Development mode allows the last four to be false: that is the honest state of an internal engineering effort.
//   Activation mode requires every rung, including a founder authorization artefact, and REFUSES otherwise. It never
//   infers an external approval from local evidence.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { validatePlan } from "./operator-alerting.mjs";
import { checkIndependence, validateRegistry } from "./operator-onboarding.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..");
const readJson = (path) => JSON.parse(readFileSync(resolve(path), "utf8"));
const exists = (path) => existsSync(resolve(ROOT, path));

const TOOLS = [
  { file: "tools/operator-onboarding.mjs", exports: ["validateRegistry", "checkIndependence", "buildOperatorRecord", "buildRegistry", "describeIndependenceLimits"] },
  { file: "tools/witness-deployment-set.mjs", exports: ["build", "inspect", "TOPOLOGY"] },
  { file: "tools/witness-network-rehearsal.mjs", exports: ["rehearse", "createLogServer"] },
  { file: "tools/relay-gateway-package.mjs", exports: ["build", "inspect"] },
  { file: "tools/relay-network-rehearsal.mjs", exports: ["rehearse"] },
  { file: "tools/restoration-authority-service.mjs", exports: ["startAuthorityService", "signCommitment", "initAuthority"] },
  { file: "tools/operator-alerting.mjs", exports: ["buildPlan", "validatePlan", "exercise"] },
  { file: "tools/operator-backup-restore.mjs", exports: ["backup", "verifyArchive", "restore", "scenarios"] },
  { file: "tools/category-e-rehearsal.mjs", exports: ["rehearse"] },
  { file: "tools/category-e-gate.mjs", exports: ["evaluate"] },
];

const DOCS = [
  "docs/operators/operator-trust-model.md",
  "docs/operators/role-matrix.json",
  "docs/operators/deployment-requirements.json",
  "docs/operators/alert-routing.json",
  "docs/operators/incident-runbooks.md",
];

/** Receipts the controlled rehearsals produce. A missing one is `pending`, never a pass. */
const RECEIPTS = [
  { id: "witness", file: "witness-rehearsal.json", minimum: 15 },
  { id: "relay", file: "relay-rehearsal.json", minimum: 12 },
  { id: "restoration", file: "restoration-authority-receipt.json", minimum: 15 },
  { id: "backup", file: "backup-scenarios.json", minimum: 8 },
  { id: "alerts", file: "alert-exercise.json", minimum: 17 },
  { id: "integrated", file: "integrated-rehearsal.json", minimum: 15 },
];

export async function evaluate(options = {}) {
  const mode = options.mode ?? "development";
  const problems = [];
  const pending = [];
  const checks = [];
  const record = (id, ok, detail) => { checks.push({ id, ok: !!ok, detail }); if (!ok) problems.push(`${id}: ${typeof detail === "string" ? detail : JSON.stringify(detail)}`); return ok; };

  /* ------------------------ software ---------------------------------- */
  for (const tool of TOOLS) {
    let ok = false;
    let detail = "missing";
    try {
      const module = await import(pathToFileURL(resolve(ROOT, tool.file)).href);
      const missing = tool.exports.filter((name) => typeof module[name] === "undefined");
      ok = missing.length === 0;
      detail = ok ? "imported" : `missing exports: ${missing.join(", ")}`;
    } catch (error) {
      detail = String(error?.message || error);
    }
    record(`tool:${tool.file}`, ok, detail);
  }

  /* ------------------------ docs ------------------------------------ */
  for (const doc of DOCS) record(`doc:${doc}`, exists(doc), "artifact missing");

  const roleMatrix = exists("docs/operators/role-matrix.json") ? readJson(join(ROOT, "docs/operators/role-matrix.json")) : null;
  const roleIds = new Set((roleMatrix?.roles ?? []).map((role) => role.id));
  const requiredRoles = ["platform-operator", "transparency-witness", "oblivious-relay", "directory-gateway", "restoration-authority", "franking-issuer", "franking-opener"];
  record("role-matrix:roles", requiredRoles.every((role) => roleIds.has(role)), [...requiredRoles].filter((role) => !roleIds.has(role)));
  record("role-matrix:separation", (roleMatrix?.roles ?? []).every((role) => Array.isArray(role.mustBeSeparateFrom))
    && (roleMatrix?.combinationsThatUndermineTheModel ?? []).length >= 4,
    "every role must declare mustBeSeparateFrom and the undermining combinations must be recorded");
  record("role-matrix:witness-not-platform", (roleMatrix?.roles ?? []).find((role) => role.id === "transparency-witness")?.mustBeSeparateFrom?.includes("platform-operator") === true,
    "a witness that may share an administrator with the platform is not a witness");
  record("role-matrix:relay-not-gateway", (roleMatrix?.roles ?? []).find((role) => role.id === "oblivious-relay")?.mustBeSeparateFrom?.includes("directory-gateway") === true,
    "the relay and the gateway must be recorded as separate");
  record("role-matrix:authority-not-platform", (roleMatrix?.roles ?? []).find((role) => role.id === "restoration-authority")?.mustBeSeparateFrom?.includes("platform-operator") === true,
    "an authority administered by the platform is an oracle");

  const requirements = exists("docs/operators/deployment-requirements.json") ? readJson(join(ROOT, "docs/operators/deployment-requirements.json")) : null;
  const bases = new Set((requirements?.operators ?? []).map((operator) => operator.basis ?? ""));
  record("requirements:operators", ["transparency-witness", "oblivious-relay", "directory-gateway", "restoration-authority"].every((id) => (requirements?.operators ?? []).some((operator) => operator.id === id)),
    "a Category E operator type has no recorded requirement");
  record("requirements:measured-vs-projected", [...bases].every((basis) => /measured|projected/.test(basis)) && (requirements?.measurements ?? []).length >= 8,
    "requirements must distinguish measured from projected, with the measurements recorded");

  const alertPlan = exists("docs/operators/alert-routing.json") ? readJson(join(ROOT, "docs/operators/alert-routing.json")) : null;
  const alertValidation = alertPlan ? validatePlan(alertPlan) : { ok: false, problems: ["alert-routing.json missing"] };
  record("alerts:plan", alertValidation.ok, alertValidation.problems ?? []);

  /* ------------------------ packaging -------------------------------- */
  const pkg = readJson(join(ROOT, "package.json"));
  const files = pkg.files ?? [];
  const shipped = TOOLS.map((tool) => tool.file.replace(/^tools\//, "tools/"));
  const packagingOk = shipped.every((entry) => files.some((pattern) => pattern === entry || pattern === "tools" || pattern === "tools/" || (pattern.endsWith("/") && entry.startsWith(pattern))));
  record("packaging:tools-shipped", packagingOk, { files, missing: shipped.filter((entry) => !files.some((pattern) => pattern === entry || pattern === "tools" || pattern === "tools/")) });

  /* ------------------------ receipts -------------------------------- */
  const receiptDir = options.receipts ? resolve(options.receipts) : null;
  const receiptState = {};
  if (!receiptDir) {
    for (const receipt of RECEIPTS) { pending.push(`receipt:${receipt.id}`); receiptState[receipt.id] = "pending"; }
  } else {
    for (const receipt of RECEIPTS) {
      const path = join(receiptDir, receipt.file);
      if (!existsSync(path)) { pending.push(`receipt:${receipt.id}`); receiptState[receipt.id] = "pending"; continue; }
      const value = readJson(path);
      const entries = value.checks ?? value.steps ?? value.scenarios ?? null;
      const passed = Array.isArray(entries) ? entries.filter((entry) => entry.ok === true).length : null;
      const ok = value.ok === true && (passed === null || passed >= receipt.minimum);
      receiptState[receipt.id] = ok ? `${passed ?? "?"}/${receipt.minimum}` : "failed";
      record(`receipt:${receipt.id}`, ok, { ok: value.ok, passed, minimum: receipt.minimum });
    }
  }

  /* ------------------------ operators --------------------------------- */
  let registry = null;
  if (options.registry) {
    registry = readJson(options.registry);
    const structural = validateRegistry(registry);
    record("registry:structure", structural.ok === true || (structural.problems ?? []).length === 0, structural.problems ?? []);
    const independence = checkIndependence(registry, { allowLocalEndpoints: true });
    record("registry:independence", independence.ok !== false && (independence.findings ?? []).length === 0, independence.findings ?? []);
  } else {
    pending.push("registry");
  }

  /* ------------------------ readiness -------------------------------- */
  const realOperators = (registry?.operators ?? []).filter((operator) => operator.synthetic !== true && operator.status === "active");
  const attested = registry?.independenceAttestation;
  const levels = {
    softwarePrepared: checks.filter((check) => check.id.startsWith("tool:") || check.id.startsWith("doc:") || check.id.startsWith("role-matrix:") || check.id.startsWith("requirements:") || check.id.startsWith("alerts:") || check.id.startsWith("packaging:")).every((check) => check.ok),
    locallyDeployed: receiptState.integrated === "15/15" || receiptState.integrated === "pending" ? receiptState.integrated === "15/15" : false,
    locallyVerified: RECEIPTS.every((receipt) => typeof receiptState[receipt.id] === "string" && receiptState[receipt.id] !== "failed" && receiptState[receipt.id] !== "pending"),
    realOperatorEnrolled: realOperators.length > 0,
    independenceVerified: Boolean(attested && attested.by && attested.at && attested.scope),
    productionConfigurationAuthorized: Boolean(options.authorization),
    productionActivated: false,
  };

  const developmentRefusals = [];
  if (mode === "development") {
    if (!levels.softwarePrepared) developmentRefusals.push("software is not prepared");
  }
  if (mode === "activation") {
    if (!levels.softwarePrepared) developmentRefusals.push("software is not prepared");
    if (!levels.locallyDeployed) developmentRefusals.push("the integrated topology has not been deployed and run locally");
    if (!levels.locallyVerified) developmentRefusals.push("not every rehearsal receipt is present and passing");
    if (!levels.realOperatorEnrolled) developmentRefusals.push("no real (non-synthetic) operator is enrolled");
    if (!levels.independenceVerified) developmentRefusals.push("organizational independence has no human attestation");
    if (!levels.productionConfigurationAuthorized) developmentRefusals.push("no founder authorization artefact was supplied");
  }
  const actionable = mode === "development" ? developmentRefusals : [...developmentRefusals];
  const ok = problems.length === 0 && actionable.length === 0;

  return {
    v: "sentient-category-e-gate-v1",
    mode,
    ok,
    checks,
    problems,
    pending,
    receipts: receiptState,
    readiness: levels,
    outstanding: [
      "real independent operators have not been recruited (external, founder-authorized)",
      "the shared Supabase service-role credential still bypasses restoration enforcement at the provider level",
      "production trust roots, witness keys, relay credentials, authority keys and franking keys are NOT installed",
      "twelve pre-existing Deno deployment graphs retain frozen type diagnostics",
    ],
    refusal: ok ? null : { mode, reasons: actionable.length ? actionable : problems },
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const argv = process.argv.slice(2);
  // `--name=value` AND `--name value` are both accepted. A mode flag that silently fails to parse would run the
  // DEVELOPMENT gate while the caller believes it asked for ACTIVATION, which is the worst possible failure here.
  const flag = (name, dflt) => {
    const prefix = `--${name}=`;
    const inline = argv.find((argument) => argument.startsWith(prefix));
    if (inline) return inline.slice(prefix.length);
    const i = argv.indexOf(`--${name}`);
    if (i < 0) return dflt;
    const next = argv[i + 1];
    return next && !next.startsWith("--") ? next : true;
  };
  const mode = String(flag("mode", "development"));
  if (!["development", "activation"].includes(mode)) { console.error("--mode must be development or activation"); process.exit(2); }
  evaluate({
    mode,
    receipts: typeof flag("receipts") === "string" ? flag("receipts") : undefined,
    registry: typeof flag("registry") === "string" ? flag("registry") : undefined,
    authorization: typeof flag("authorization") === "string" ? flag("authorization") : undefined,
  }).then((result) => {
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  }).catch((error) => { console.error(JSON.stringify({ ok: false, error: String(error?.stack || error) }, null, 2)); process.exit(1); });
}
