#!/usr/bin/env node
// Category E — OPERATOR ALERT ROUTING with independent ownership (SMAX-009 operational privilege).
//
//   node tools/operator-alerting.mjs plan <out.json> [--environment development]
//   node tools/operator-alerting.mjs validate <plan.json>
//   node tools/operator-alerting.mjs exercise <plan.json> --out <dir>
//
// WHAT THIS IS
//   A concrete alert plan built from the SHIPPED event model (`dist/operations/security-events.js`): one rule per
//   event kind the operator roles emit, an owner per rule, and a suppression list that never intersects the
//   principals the rule watches. `validateAlertPlan` is the library's own coverage check; this tool refuses a plan
//   the library refuses and adds the operator-specific requirement that a compromise alert is owned by a rota that
//   does NOT belong to the operator it is about.
//
// WHAT IT IS NOT
//   A delivered alert. `exercise` writes alerts to per-owner directories with synthetic owners; no email, pager or
//   webhook is contacted. A production plan needs an observed baseline and real recipients — both are founder acts,
//   which is why the packaged `docs/operations/alert-rules.json` stays empty on purpose.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  createEvent,
  evaluateAlert,
  EVENT_KINDS,
  EVENT_SEVERITY,
  REQUIRED_COVERAGE,
  validateAlertPlan,
} from "../dist/operations/security-events.js";

export const ALERT_PLAN_SCHEMA = "sentient-operator-alert-plan-v1";

/** The operator roles in the Category E topology. */
export const OPERATORS = Object.freeze([
  "witness-alpha", "witness-beta", "witness-gamma", "witness-delta",
  "relay-alpha", "gateway-beta", "restoration-authority", "platform",
]);

/**
 * Audit rotas. They are deliberately NOT named after any operator: the rota that owns an operator's compromise
 * alert is a party independent of that operator, and it is never a credential the operator holds.
 */
export const AUDIT_ROTAS = Object.freeze(["rota-audit-alpha", "rota-audit-beta", "rota-audit-gamma"]);

/** Which operators a signal is about. Every event kind gets a rule. */
const SIGNAL_OPERATORS = {
  "witness.equivocation": ["witness-alpha", "witness-beta", "witness-gamma", "witness-delta"],
  "witness.quorum_failure": ["witness-alpha", "witness-beta", "witness-gamma", "witness-delta"],
  "witness.invalid_checkpoint": ["witness-alpha", "witness-beta", "witness-gamma", "witness-delta"],
  "relay.unavailable": ["relay-alpha"],
  "relay.authentication_failure": ["relay-alpha", "gateway-beta"],
  "credential.revoked_use": OPERATORS,
  "credential.unexpected_rotation": ["relay-alpha", "gateway-beta", "restoration-authority"],
  "operation.unauthorized_role_request": OPERATORS,
  "configuration.unauthorized_rollback": ["restoration-authority", "platform"],
  "freshness.rollback_refused": ["platform", "restoration-authority"],
  "freshness.inconsistent_state": ["platform"],
  "freshness.service_failure": ["platform"],
  "privilege.unexpected_change": ["platform"],
  "release.integrity_failure": ["platform"],
  "retention.job_failure": ["platform"],
  "retention.overdue_deletion": ["platform"],
  "admin.security_event": ["platform"],
};

/** The event source a signal is emitted from, so the synthetic event is structurally valid. */
const SOURCE_BY_KIND = {
  witness: "witness",
  relay: "relay",
  freshness: "freshness-authority",
  retention: "retention-job",
  release: "release-pipeline",
  admin: "admin",
  credential: "edge-function",
  privilege: "admin",
  operation: "admin",
  configuration: "admin",
};

function sourceFor(kind) {
  return SOURCE_BY_KIND[kind.split(".")[0]] ?? "admin";
}

/**
 * Build the plan: one rule per event kind, owned by an audit rota chosen so that no watched operator's own rota can
 * read, silence or suppress it. `validateAlertRule` (in the library) refuses an intersection between `watches` and
 * `silenceableBy`; this builder never creates one.
 */
export function buildPlan(options = {}) {
  const rules = [];
  for (const kind of EVENT_KINDS) {
    const watches = SIGNAL_OPERATORS[kind] ?? ["platform"];
    const owner = AUDIT_ROTAS[rules.length % AUDIT_ROTAS.length];
    rules.push({
      id: `operator-${kind.replace(/\./g, "-")}`,
      kind,
      severity: EVENT_SEVERITY[kind],
      owner,
      runbook: "docs/operators/incident-runbooks.md",
      mode: kind === "credential.unexpected_rotation" ? "deviation" : "threshold",
      ...(kind === "credential.unexpected_rotation" ? { deviation: "rotation_principal" } : { threshold: 1 }),
      dedupeWindowMs: 5 * 60 * 1000,
      watches,
      // Only a party that is neither watched nor the owner may silence it.
      silenceableBy: [AUDIT_ROTAS.find((rota) => rota !== owner)],
    });
  }
  return {
    v: ALERT_PLAN_SCHEMA,
    environment: options.environment ?? "development",
    synthetic: true,
    generatedAt: new Date().toISOString(),
    delivery: "local-file-sink only; no email, pager or webhook is configured",
    operators: OPERATORS,
    auditRotas: AUDIT_ROTAS,
    rules,
  };
}

/** The library's coverage check plus the operator-specific ownership rule. */
export function validatePlan(plan) {
  const problems = [];
  if (!plan || plan.v !== ALERT_PLAN_SCHEMA) problems.push(`schema must be ${ALERT_PLAN_SCHEMA}`);
  const library = validateAlertPlan(plan?.rules ?? []);
  problems.push(...library.problems);
  if (library.uncovered.length) problems.push(`uncovered signals: ${library.uncovered.join(", ")}`);
  const covered = new Set((plan?.rules ?? []).map((rule) => rule.kind));
  for (const kind of REQUIRED_COVERAGE) if (!covered.has(kind)) problems.push(`required signal ${kind} has no rule`);
  for (const rule of plan?.rules ?? []) {
    if (!EVENT_KINDS.includes(rule.kind)) problems.push(`rule ${rule.id}: ${rule.kind} is not an event kind`);
    if (!AUDIT_ROTAS.includes(rule.owner)) problems.push(`rule ${rule.id}: owner ${String(rule.owner)} is not an independent audit rota`);
    for (const operator of rule.watches ?? []) {
      if (rule.owner === `oncall-${operator}`) problems.push(`rule ${rule.id}: the alert for ${operator} is owned by that operator`);
    }
    if (Array.isArray(rule.silenceableBy)) {
      for (const silencer of rule.silenceableBy) {
        if ((rule.watches ?? []).includes(silencer)) problems.push(`rule ${rule.id}: a watched principal may silence its own alert`);
        if (silencer === rule.owner) problems.push(`rule ${rule.id}: the owner may silence its own alert`);
        if (!AUDIT_ROTAS.includes(silencer)) problems.push(`rule ${rule.id}: silencing party ${silencer} is not an independent audit rota`);
      }
      if (rule.silenceableBy.length === 0) problems.push(`rule ${rule.id}: no silencing party at all (an unsilenceable rule pages forever)`);
    }
  }
  return { ok: problems.length === 0, problems, uncovered: library.uncovered, rules: plan?.rules?.length ?? 0 };
}

/** Emit one representative event per rule and deliver the resulting alert to its owner's directory. */
export function exercise(plan, outDir) {
  const root = resolve(outDir);
  mkdirSync(root, { recursive: true });
  const baseline = {
    adminActors: [],
    adminWindows: [],
    expectedFunctions: [],
    keyChangesPerDayMax: 1,
    backupCadenceHoursMax: 24,
    pinnedRoots: ["synthetic-root-1"],
  };
  const delivered = [];
  const refused = [];
  for (const rule of plan.rules) {
    const event = createEvent(rule.kind, new Date().toISOString(), {
      source: sourceFor(rule.kind),
      outcome: rule.kind.includes("unavailable") ? "failed" : "refused",
      action: rule.kind,
      targetType: "operator",
      pointers: { signal: rule.kind },
      // A deviation by actor fires only when the actor is NOT in the recorded baseline, so the synthetic event
      // must name one — an unattributed event is not a deviation and would be silently (and wrongly) quiet.
      ...(rule.mode === "deviation" ? { actor: "unexpected-rotation-principal" } : {}),
      count: 1,
    });
    if (!event.ok) { refused.push({ rule: rule.id, problems: event.problems }); continue; }
    const decision = evaluateAlert(rule, event.event, baseline);
    if (!decision.fire) { refused.push({ rule: rule.id, reason: decision.reason }); continue; }
    const ownerDir = join(root, decision.alert.owner);
    mkdirSync(ownerDir, { recursive: true });
    const fileName = `${decision.alert.alertId.replace(/[^A-Za-z0-9._-]/g, "_")}.json`;
    writeFileSync(join(ownerDir, fileName), JSON.stringify(decision.alert, null, 2) + "\n");
    delivered.push({
      rule: rule.id, kind: rule.kind, owner: decision.alert.owner,
      severity: decision.alert.severity, alertId: decision.alert.alertId,
    });
  }
  // The adversarial check: a rule that lets the watched principal silence itself is refused by the library.
  const selfSilencing = {
    id: "self-silencing", kind: "witness.equivocation", severity: "critical",
    owner: "rota-audit-alpha", runbook: "docs/operators/incident-runbooks.md", mode: "threshold", threshold: 1,
    dedupeWindowMs: 60_000, watches: ["witness-alpha"], silenceableBy: ["witness-alpha"],
  };
  const tampered = validateAlertPlan([...plan.rules, selfSilencing]);
  const selfSilencingRefusedByLibrary = tampered.ok === false;
  return {
    ok: delivered.length === plan.rules.length && refused.length === 0 && selfSilencingRefusedByLibrary,
    rules: plan.rules.length,
    delivered,
    refused,
    selfSilencingRefusedByLibrary,
    owners: [...new Set(delivered.map((d) => d.owner))],
    receipt: root,
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const [cmd, target, ...rest] = process.argv.slice(2);
  const flag = (name, dflt) => { const i = rest.indexOf(`--${name}`); return i >= 0 ? rest[i + 1] : dflt; };
  if (cmd === "plan") {
    const plan = buildPlan({ environment: flag("environment", "development") });
    const validation = validatePlan(plan);
    writeFileSync(resolve(target ?? "operator-alert-plan.json"), JSON.stringify(plan, null, 2) + "\n");
    console.log(JSON.stringify({ wrote: resolve(target ?? "operator-alert-plan.json"), rules: plan.rules.length, ...validation }, null, 2));
    process.exit(validation.ok ? 0 : 1);
  } else if (cmd === "validate") {
    const result = validatePlan(JSON.parse(readFileSync(resolve(target), "utf8")));
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  } else if (cmd === "exercise") {
    const plan = JSON.parse(readFileSync(resolve(target), "utf8"));
    const result = exercise(plan, flag("out", "operator-alerts"));
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  } else {
    console.error("usage: operator-alerting.mjs plan <out.json> | validate <plan.json> | exercise <plan.json> --out <dir>");
    process.exit(2);
  }
}
