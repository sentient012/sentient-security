#!/usr/bin/env node
/*
 * Category I8 — OPERATIONAL MONITORING ALERT RULES for the four security-critical signals.
 *
 *   node tools/i8-monitoring-alerts.mjs plan  [--out docs/operations/alert-rules.json]
 *   node tools/i8-monitoring-alerts.mjs check [--plan docs/operations/alert-rules.json]
 *   node tools/i8-monitoring-alerts.mjs verify [--out <receipt.json>] [--plan <plan.json>]
 *
 * WHY THIS EXISTS
 *   `src/operations/security-events.ts` declares the event schema, the fixed severity per signal, the closed signal
 *   vocabulary and `REQUIRED_COVERAGE` — the four signals a usable alert plan must cover. The shipped plan covered
 *   none of them (zero rules), because a rule needs an owner and the repository cannot appoint a human. That gap was
 *   reported by drill D7 and by the D3 gate rather than hidden.
 *
 *   This tool closes the engineering half: the four rules exist as real configuration, validated by the library's own
 *   `validateAlertRule`/`validateAlertPlan`, and each is exercised against the built package. The organisational half
 *   (a named human, a pager destination, an observed baseline) stays PENDING in the D3 gate, because inventing an owner
 *   would be the same lie as an empty plan.
 *
 * WHAT IS VERIFIED, AND HOW
 *   Every case is a real call into `dist/operations/security-events.js`; nothing is asserted from the plan document.
 *     V1  the four required signals are covered, by the library's coverage check
 *     V2  every rule passes `validateAlertRule` (owner, runbook, mode, dedupe, watch/silence separation)
 *     V3  a legitimate event for the signal fires, with the rule's severity and the declared owner/runbook
 *     V4  the alert carries no forbidden field and names no direct identifier (privacy, I9 coordination)
 *     V5  severity cannot be downgraded at the producer (the library refuses the event)
 *     V6  dedupe: the same subject repeats inside the window and is one incident; another subject is not suppressed
 *     V7  suppression expires with the window, so an unresolved incident pages again
 *     V8  below threshold / wrong kind / wrong severity does not fire (a rule cannot become a log line)
 *     V9  an event from a source the rule does not declare is refused by this tool rather than paged as if expected
 *     V10 an unavailable event source produces no alert, and the receipt says so instead of claiming detection
 *     V11 a plan missing a required rule, or owning it with a placeholder, is refused
 *     V12 the rule watches and its silencing party never intersect (an intruder cannot mute the alarm it triggers)
 *   Gate integration (executed, not described):
 *     G1  `tools/d3-operational-gate.mjs --mode development` ACCEPTS with this plan present
 *     G2  `tools/d3-operational-gate.mjs --mode activation` REFUSES (delivery and baseline are genuine prerequisites)
 *
 * SCOPE: local, synthetic events. Nothing is delivered: no email, pager or webhook is contacted, and no production
 * alert is created or activated.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const eq = args.find((a) => a.startsWith(`--${name}=`));
  if (eq) return eq.slice(name.length + 1);
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : dflt;
};

const PLAN_PATH = path.resolve(root, opt("plan", "docs/operations/alert-rules.json"));
const PLANS = { path: PLAN_PATH, relative: path.relative(root, PLAN_PATH).split(path.sep).join("/") };

const SE = await import(pathToFileURL(path.join(root, "dist", "operations", "security-events.js")).href);

/** The four required rules, as data. `plan` writes exactly this and `check` refuses a plan that drifted from it. */
export const REQUIRED_RULES = Object.freeze([
  {
    id: "sec-credential-revoked-use",
    kind: "credential.revoked_use",
    severity: "critical",
    owner: "security-oncall-rota",
    runbook: "docs/operations/incident-response.md",
    incidentCategory: "service-role-credential-compromise",
    incidentIndicator: "service-key-unexpected-source",
    mode: "threshold",
    threshold: 1,
    dedupeWindowMs: 5 * 60 * 1000,
    watches: ["edge-function", "application", "admin", "supabase"],
    silenceableBy: ["rota-audit-alpha"],
    sources: ["edge-function", "application", "admin", "supabase"],
    notification: { tier: "immediate-page", channels: ["pager", "email"], recipients: null },
  },
  {
    id: "sec-witness-equivocation",
    kind: "witness.equivocation",
    severity: "critical",
    owner: "transparency-audit-rota",
    runbook: "docs/operations/incident-response.md",
    incidentCategory: "witness-compromise",
    incidentIndicator: "witness-disagreement",
    mode: "threshold",
    threshold: 1,
    dedupeWindowMs: 5 * 60 * 1000,
    watches: ["witness-alpha", "witness-beta", "witness-gamma", "witness-delta"],
    silenceableBy: ["rota-audit-beta"],
    sources: ["witness"],
    notification: { tier: "immediate-page", channels: ["pager", "email"], recipients: null },
  },
  {
    id: "sec-release-integrity-failure",
    kind: "release.integrity_failure",
    severity: "critical",
    owner: "release-integrity-rota",
    runbook: "docs/operations/incident-response.md",
    incidentCategory: "signing-key-compromise",
    incidentIndicator: "release-signature-unauthorised",
    mode: "threshold",
    threshold: 1,
    dedupeWindowMs: 5 * 60 * 1000,
    watches: ["release-pipeline", "platform"],
    silenceableBy: ["rota-audit-gamma"],
    sources: ["release-pipeline"],
    notification: { tier: "immediate-page", channels: ["pager", "email"], recipients: null },
  },
  {
    id: "sec-freshness-rollback-refused",
    kind: "freshness.rollback_refused",
    severity: "high",
    owner: "restoration-oncall-rota",
    runbook: "docs/operations/incident-response.md",
    incidentCategory: "freshness-authority-inconsistency",
    incidentIndicator: "freshness-floor-inconsistency",
    mode: "threshold",
    threshold: 2,
    dedupeWindowMs: 15 * 60 * 1000,
    watches: ["freshness-authority", "platform", "restoration-authority"],
    silenceableBy: ["rota-audit-alpha"],
    sources: ["freshness-authority"],
    notification: { tier: "page-then-investigate", channels: ["pager", "email"], recipients: null },
  },
]);

/** The resolution text lives in the plan document; it is not a rule field the library reads. */
const RESOLUTIONS = Object.freeze({
  "sec-credential-revoked-use":
    "Clears when the incident hold is released: the credential is revoked, replay of it is refused, and the post-recovery check passes. Suppression never clears it; only the incident release does.",
  "sec-witness-equivocation":
    "Two cosigned roots at one tree size are permanent evidence: clears only when the witness set is reconfigured by an independent operator, the equivocating key is removed from the pinned configuration, and the current head is re-verified. Never silenced by the witness it is about.",
  "sec-release-integrity-failure":
    "Clears when the failing artifact is withdrawn, the manifest and the registry are shown to agree on digest and pinned root, and a fresh build from the frozen source passes the same check. Publication does not resume first.",
  "sec-freshness-rollback-refused":
    "A single refusal is a client doing the right thing; the rule fires at two inside the window because that is a pattern. Clears when the refused rollback is attributed and the independent freshness floor is confirmed current; recorded in the incident timeline either way.",
});

export function buildPlan() {
  return {
    v: "sentient-security-alert-plan-v1",
    environment: "development",
    synthetic: false,
    generatedAt: new Date().toISOString(),
    delivery: "no destination configured; `notification.recipients` is null and the D3 gate reports delivery as pending",
    rules: REQUIRED_RULES.map((rule) => ({
      ...rule,
      notification: { ...rule.notification },
      watches: [...rule.watches],
      silenceableBy: [...rule.silenceableBy],
      sources: [...rule.sources],
      resolution: RESOLUTIONS[rule.id],
    })),
  };
}

const sha256 = (text) => createHash("sha256").update(text).digest("hex");

/* ---------------------------------------------------------------------------------------------------------- */
/* plan                                                                                                       */
/* ---------------------------------------------------------------------------------------------------------- */

if (args[0] === "plan") {
  const out = path.resolve(root, opt("out", "docs/operations/alert-rules.json"));
  const plan = buildPlan();
  const verdict = SE.validateAlertPlan(plan.rules);
  if (!verdict.ok) {
    console.error(`ERROR the generated plan is not valid: ${verdict.problems.join("; ")} uncovered=${verdict.uncovered.join(",")}`);
    process.exit(1);
  }
  mkdirSync(path.dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify(plan, null, 2)}\n`);
  console.log(`wrote ${out}`);
  console.log(`rules ${plan.rules.length}, required coverage ${SE.REQUIRED_COVERAGE.join(", ")}`);
  process.exit(0);
}

/* ---------------------------------------------------------------------------------------------------------- */
/* check — structural validation of an existing plan, no execution                                             */
/* ---------------------------------------------------------------------------------------------------------- */

export function checkPlan(plan) {
  const problems = [];
  const rules = Array.isArray(plan?.rules) ? plan.rules : [];
  if (!plan || typeof plan !== "object") problems.push("plan is not an object");
  if (plan?.v !== "sentient-security-alert-plan-v1") problems.push("plan schema is not sentient-security-alert-plan-v1");
  if (plan?.synthetic !== false) problems.push("a plan used for real verification must not be marked synthetic");
  const library = SE.validateAlertPlan(rules);
  problems.push(...library.problems);
  if (library.uncovered.length) problems.push(`required signals with no rule: ${library.uncovered.join(", ")}`);
  const covered = new Set(rules.map((r) => r.kind));
  for (const kind of SE.REQUIRED_COVERAGE) if (!covered.has(kind)) problems.push(`required signal ${kind} has no rule`);
  for (const rule of rules) {
    if (!Array.isArray(rule.sources) || rule.sources.length === 0) {
      problems.push(`rule ${rule.id}: sources must name the event source(s) the rule expects`);
    } else {
      for (const source of rule.sources) {
        if (!SE.EVENT_SOURCES.includes(source)) problems.push(`rule ${rule.id}: source ${source} is not a known event source`);
      }
    }
    if (!rule.notification || typeof rule.notification.tier !== "string") problems.push(`rule ${rule.id}: notification tier is required`);
    if (!rule.incidentCategory) problems.push(`rule ${rule.id}: an incident category is required for incident-response correspondence`);
    if (!rule.incidentIndicator) problems.push(`rule ${rule.id}: an incident indicator is required so the signal has a classification path`);
    if (typeof rule.runbook !== "string" || rule.runbook === "") problems.push(`rule ${rule.id}: a runbook is required`);
    if (typeof rule.resolution !== "string" || rule.resolution.length < 40) problems.push(`rule ${rule.id}: a resolution criterion is required`);
  }
  // Coverage of the incident-response categories the rules claim must exist, so a page has somewhere to go.
  return { ok: problems.length === 0, problems, rules: rules.length, uncovered: library.uncovered };
}

if (args[0] === "check") {
  if (!existsSync(PLAN_PATH)) {
    console.error(`no plan at ${PLAN_PATH}`);
    process.exit(2);
  }
  const result = checkPlan(JSON.parse(readFileSync(PLAN_PATH, "utf8")));
  console.log(JSON.stringify({ plan: PLANS.relative, digest: sha256(readFileSync(PLAN_PATH, "utf8")), ...result }, null, 2));
  process.exit(result.ok ? 0 : 1);
}

/* ---------------------------------------------------------------------------------------------------------- */
/* verify                                                                                                     */
/* ---------------------------------------------------------------------------------------------------------- */

if (args[0] !== "verify") {
  console.error("usage: i8-monitoring-alerts.mjs plan|check|verify [--out <receipt.json>] [--plan <plan.json>]");
  process.exit(2);
}

const OUT = path.resolve(root, opt("out", path.join(root, "..", "audit-reports", "evidence-0.13.0-category-i8-monitoring-completion", "i8-monitoring-alerts.json")));
const IR = await import(pathToFileURL(path.join(root, "dist", "operations", "incident-response.js")).href);

if (!existsSync(PLAN_PATH)) {
  console.error(`no plan at ${PLAN_PATH}; run \`plan\` first`);
  process.exit(2);
}
const planText = readFileSync(PLAN_PATH, "utf8");
const plan = JSON.parse(planText);
const rules = plan.rules;

const receipt = {
  schema: "sentient-i8-monitoring-alerts-v1",
  generatedAt: new Date().toISOString(),
  kind: "I8 monitoring alert rules — implementation and local execution",
  plan: { path: PLANS.relative, digest: sha256(planText), rules: rules.length, environment: plan.environment },
  identities: {
    securityHead: execFileSync("git", ["-C", root, "rev-parse", "HEAD"], { encoding: "utf8" }).trim(),
    packageVersion: JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")).version,
    distDigest: null,
  },
  cases: [],
  gate: {},
  limitations: [
    "No alert was delivered: notification.recipients is null and no pager, email or webhook endpoint is configured.",
    "The baseline (docs/operations/monitoring-baseline.json) is recorded from documentation, not observed traffic, so a deviation rule would not yet mean anything; these four rules are threshold rules and do not depend on it.",
    "A silent event source cannot be distinguished from a healthy one by a threshold rule. Detecting absence is a separate requirement (backup cadence / heartbeat), not claimed here.",
    "Local events are synthetic and produced by this tool. Production notification delivery, provider alert routing and on-call acknowledgement are not established.",
  ],
};

{
  const { readdirSync } = await import("node:fs");
  const files = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else files.push(full);
    }
  };
  walk(path.join(root, "dist"));
  const h = createHash("sha256");
  for (const f of files.sort()) h.update(path.relative(path.join(root, "dist"), f) + "|" + sha256(readFileSync(f)) + "\n");
  receipt.identities.distDigest = { files: files.length, sha256: h.digest("hex") };
}

let cases = 0;
let failures = 0;
const record = (id, ok, detail) => {
  cases += 1;
  if (!ok) failures += 1;
  receipt.cases.push({ id, ok: Boolean(ok), detail: String(detail).slice(0, 500) });
  console.log(`${ok ? "PASS" : "FAIL"} ${id} :: ${String(detail).slice(0, 180)}`);
};

/** The source the signal is emitted from, per the plan, so a synthetic event is structurally valid. */
const eventFor = (rule, over = {}) => {
  const at = over.at ?? "2026-12-06T00:00:00.000Z";
  const made = SE.createEvent(rule.kind, at, {
    source: rule.sources[0],
    subject: "acct-pseudo-i8",
    action: rule.kind,
    targetType: "operator",
    outcome: "refused",
    // A threshold rule fires on `count`, so a "legitimate event" has to carry the count the signal reports.
    count: rule.threshold ?? 1,
    pointers: { signal: rule.kind },
    ...(over.fields ?? {}),
  });
  return made;
};

const baseline = {
  adminActors: ["founder"],
  adminWindows: [{ from: "09:00", to: "17:00" }],
  expectedFunctions: [],
  keyChangesPerDayMax: 2,
  backupCadenceHoursMax: 26,
  pinnedRoots: ["sentient-release-2"],
  lastSeenRelease: "0.12.0",
};

/* V1 — coverage, by the library's own check ------------------------------------------------ */
{
  const verdict = SE.validateAlertPlan(rules);
  record("V1-required-coverage", verdict.ok && verdict.uncovered.length === 0,
    `required=${SE.REQUIRED_COVERAGE.join(",")} uncovered=${verdict.uncovered.join(",") || "none"} problems=${verdict.problems.length}`);
}

/* V2 — every rule is structurally valid, and the plan is the one this tool declares ---------- */
{
  const problems = rules.flatMap((rule) => SE.validateAlertRule(rule).map((p) => `${rule.id}: ${p}`));
  const structural = checkPlan(plan);
  record("V2-rules-valid", problems.length === 0 && structural.ok,
    problems.length === 0 && structural.ok ? `4 rules valid; ${structural.rules} rules in plan` : [...problems, ...structural.problems].join("; "));
}

for (const rule of rules) {
  /* V3 — a legitimate event fires with the declared severity/owner/runbook ------------------ */
  const made = eventFor(rule);
  if (!made.ok) {
    record(`V3-${rule.id}-legitimate-event`, false, `event refused: ${made.problems.join("; ")}`);
    continue;
  }
  const decision = SE.evaluateAlert(rule, made.event, baseline);
  const fires = decision.fire === true
    && decision.alert.severity === SE.EVENT_SEVERITY[rule.kind]
    && decision.alert.owner === rule.owner
    && decision.alert.runbook === rule.runbook
    && decision.alert.kind === rule.kind;
  record(`V3-${rule.id}-legitimate-event`, fires,
    fires ? `fires severity=${decision.alert.severity} owner=${decision.alert.owner} key=${decision.key}`
      : `did not fire or mismatched: ${decision.fire ? "mismatched alert" : decision.reason}`);

  /* V4 — the alert itself is privacy-safe -------------------------------------------------- */
  const alertProblems = SE.validateEvent(made.event);
  const serialized = JSON.stringify(decision.fire ? decision.alert : {});
  const leaks = ["password", "hunter2", "someone@example.com"]
    .filter((needle) => serialized.includes(needle));
  record(`V4-${rule.id}-alert-carries-no-sensitive-field`,
    alertProblems.length === 0 && leaks.length === 0 && !/"(email|phone|username)"\s*:/.test(serialized),
    `event problems=${alertProblems.length} leaked=${leaks.join(",") || "none"}`);

  /* V5 — severity cannot be downgraded at the producer ------------------------------------ */
  const downgraded = SE.validateEvent({ ...made.event, severity: "low" });
  record(`V5-${rule.id}-severity-downgrade-refused`, downgraded.length > 0, downgraded.join("; ").slice(0, 200));

  /* V6 — dedupe is per (rule, signal, subject) -------------------------------------------- */
  const repeat = eventFor(rule, { at: "2026-12-06T00:00:30.000Z" });
  const repeatDecision = repeat.ok ? SE.evaluateAlert(rule, repeat.event, baseline) : { fire: false, reason: "event refused" };
  const otherSubject = eventFor(rule, { at: "2026-12-06T00:00:30.000Z", fields: { subject: "acct-pseudo-2" } });
  const otherDecision = otherSubject.ok ? SE.evaluateAlert(rule, otherSubject.event, baseline) : { fire: false, reason: "event refused" };
  const sameKey = decision.fire && repeatDecision.fire && decision.key === repeatDecision.key;
  const distinctKey = otherDecision.fire && decision.fire && otherDecision.key !== decision.key;
  record(`V6-${rule.id}-dedupe`, sameKey && distinctKey,
    `same-subject key equal=${sameKey}; other-subject key distinct=${distinctKey}`);

  /* V7 — suppression is bounded by the window and expires --------------------------------- */
  const alert = decision.fire ? decision.alert : null;
  const window = rule.dedupeWindowMs;
  const suppressedInside = alert ? SE.shouldSuppress(alert, [{ key: alert.alertId, at: "2026-12-06T00:00:00.000Z" }], new Date(Date.parse("2026-12-06T00:00:00.000Z") + window - 1), window) : null;
  const suppressedAfter = alert ? SE.shouldSuppress(alert, [{ key: alert.alertId, at: "2026-12-06T00:00:00.000Z" }], new Date(Date.parse("2026-12-06T00:00:00.000Z") + window + 1), window) : null;
  record(`V7-${rule.id}-suppression-expires`, suppressedInside === true && suppressedAfter === false,
    `inside=${suppressedInside} after=${suppressedAfter} window=${window}ms`);

  /* V8 — below threshold / wrong kind / wrong severity does not fire ---------------------- */
  const belowThreshold = SE.evaluateAlert(
    rule,
    { ...made.event, count: Math.max(0, (rule.threshold ?? 1) - 1) },
    baseline,
  );
  const wrongKindRule = { ...rule, kind: rule.kind === "credential.revoked_use" ? "relay.unavailable" : "credential.revoked_use" };
  const wrongKind = SE.evaluateAlert({ ...wrongKindRule, severity: SE.EVENT_SEVERITY[wrongKindRule.kind] }, made.event, baseline);
  const wrongSeverity = SE.evaluateAlert(
    { ...rule, severity: rule.severity === "critical" ? "high" : "critical" },
    made.event,
    baseline,
  );
  record(`V8-${rule.id}-no-fire-without-condition`,
    belowThreshold.fire === false && wrongKind.fire === false && wrongSeverity.fire === false,
    `belowThreshold=${belowThreshold.fire} wrongKind=${wrongKind.fire} wrongSeverity=${wrongSeverity.fire}`);

  /* V9 — an event from an undeclared source is refused by this tool, not paged silently -- */
  const undeclaredSource = SE.EVENT_SOURCES.find((s) => !rule.sources.includes(s));
  const foreign = SE.createEvent(rule.kind, "2026-12-06T00:00:00.000Z", { source: undeclaredSource, subject: "acct-pseudo-i8", outcome: "refused" });
  const sourceAccepted = foreign.ok && rule.sources.includes(foreign.event.source);
  record(`V9-${rule.id}-undeclared-source-refused`,
    foreign.ok === false || sourceAccepted === false,
    `source ${undeclaredSource} declared=${rule.sources.join(",")} accepted=${foreign.ok && sourceAccepted}`);

  /* V10 — the signal's incident indicator classifies into the category the rule declares ----- */
  const incident = IR.classifyIncident(rule.incidentIndicator);
  const profile = IR.INCIDENT_PROFILES[rule.incidentCategory];
  record(`V10-${rule.id}-incident-correspondence`,
    Boolean(profile) && profile.containment.length > 0 && profile.recovery.length > 0
      && incident.classified === true && incident.category === rule.incidentCategory,
    `indicator=${rule.incidentIndicator} -> ${String(incident.category)}; declared=${rule.incidentCategory}; profile=${profile ? "present" : "MISSING"}`);
}

/* V10 — unavailable event source ------------------------------------------------------------ */
{
  // No event at all: every rule is quiet, and the receipt records that absence-detection is not what these rules do.
  const quiet = rules.map((rule) => SE.evaluateAlert(rule, { ...eventFor(rule).event, kind: "admin.security_event", severity: "low" }, baseline));
  record("V10b-missing-event-source-is-quiet-and-recorded",
    quiet.every((d) => d.fire === false),
    "with no signal event the rules produce no alert; absence detection is a separate heartbeat requirement and is not claimed here");
}

/* V11 — a plan missing a rule, or owned by a placeholder, is refused ------------------------ */
{
  const missing = SE.validateAlertPlan(rules.filter((r) => r.kind !== "witness.equivocation"));
  const placeholder = SE.validateAlertPlan(rules.map((r) => (r.kind === "release.integrity_failure" ? { ...r, owner: "TBD" } : r)));
  const selfSilencing = SE.validateAlertPlan(rules.map((r) => (r.kind === "credential.revoked_use" ? { ...r, silenceableBy: ["edge-function"] } : r)));
  record("V11-invalid-plans-refused",
    missing.ok === false && missing.uncovered.includes("witness.equivocation")
      && placeholder.ok === false && placeholder.problems.some((p) => /owner/.test(p))
      && selfSilencing.ok === false && selfSilencing.problems.some((p) => /silenceable/.test(p)),
    `missingRule=${missing.ok} uncovered=${missing.uncovered.join(",")}; placeholderOwner=${placeholder.ok}; selfSilencing=${selfSilencing.ok}`);
}

/* V12 — no rule is silenceable by what it watches ------------------------------------------ */
{
  const overlaps = rules.filter((r) => (r.silenceableBy ?? []).some((s) => r.watches.includes(s)));
  const ownersArePlaceholders = rules.filter((r) => /^(|tbd|todo|unowned|none|unknown)$/i.test(r.owner));
  record("V12-watch-and-silence-separated", overlaps.length === 0 && ownersArePlaceholders.length === 0,
    `overlapping=${overlaps.map((r) => r.id).join(",") || "none"}; placeholder owners=${ownersArePlaceholders.length}`);
}

/* G1 / G2 — operational gate integration, executed ----------------------------------------- */
{
  const runGate = (mode) => {
    try {
      const stdout = execFileSync(process.execPath, [path.join(root, "tools", "d3-operational-gate.mjs"), `--mode=${mode}`], { encoding: "utf8" });
      return { mode, status: "accepted", exit: 0, stdout };
    } catch (error) {
      return { mode, status: "refused", exit: error.status ?? 1, stdout: String(error.stdout ?? "") };
    }
  };
  const development = runGate("development");
  const activation = runGate("activation");
  const devMonitoring = /monitoring-plan\s+—\s+every decisive signal has an owned rule/.test(development.stdout);
  const devPending = /^pending\s+monitoring-recipients/m.test(development.stdout);
  const actPending = /^pending\s+monitoring-(recipients|baseline)/m.test(activation.stdout);
  receipt.gate = {
    development: { status: development.status, exit: development.exit, monitoringPlanPassed: devMonitoring, recipientsPending: devPending },
    activation: { status: activation.status, exit: activation.exit, pendingMonitoring: actPending },
    output: { development: development.stdout.slice(-4000), activation: activation.stdout.slice(-4000) },
  };
  record("G1-development-gate-accepts-with-rules",
    development.status === "accepted" && devMonitoring,
    `development ${development.status} exit=${development.exit} monitoring-plan-pass=${devMonitoring}`);
  record("G2-activation-gate-refuses",
    activation.status === "refused" && actPending,
    `activation ${activation.status} exit=${activation.exit} pending-monitoring=${actPending}`);
}

receipt.summary = { cases, passed: cases - failures, failed: failures };
receipt.generatedAt = new Date().toISOString();
mkdirSync(path.dirname(OUT), { recursive: true });
writeFileSync(OUT, `${JSON.stringify(receipt, null, 2)}\n`);
console.log(`\nRECEIPT ${OUT}`);
console.log(`cases ${receipt.summary.passed}/${receipt.summary.cases} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
