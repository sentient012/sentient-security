// Security monitoring and alerting for Sentient 0.13.0 — Category D3 (SMAX-009 monitoring, SMAX-012 evidence).
//
// `docs/operations/monitoring.md` lists thirteen signals and four rules: every alert has an owner and a runbook, an
// alert carries no sensitive field, an alert must not be silenceable by the credential it watches, and a signal
// should be expressed as a deviation from the recorded baseline rather than a bare threshold. Before this module
// those were requirements with no executable form: nothing validated an event, redacted one, evaluated a rule,
// deduplicated an alert or refused a rule that had no owner.
//
// This module is the executable part and it is deliberately pure. `evaluateAlert` returns a decision; it sends
// nothing. There is no provider, no owner assigned by a human and no deployed alert rule today — that deployment
// gap is recorded in the D3 completion report and is not papered over by a green unit test.

export const SECURITY_EVENT_SCHEMA = "sentient-security-event-v1" as const;
export const SECURITY_ALERT_SCHEMA = "sentient-security-alert-v1" as const;

export const EVENT_SOURCES = [
  "application",
  "supabase",
  "edge-function",
  "postgres",
  "directory",
  "witness",
  "relay",
  "freshness-authority",
  "retention-job",
  "franking",
  "admin",
  "release-pipeline",
] as const;
export type EventSource = (typeof EVENT_SOURCES)[number];

export const EVENT_KINDS = [
  "freshness.rollback_refused",
  "freshness.service_failure",
  "freshness.inconsistent_state",
  "witness.equivocation",
  "witness.quorum_failure",
  "witness.invalid_checkpoint",
  "configuration.unauthorized_rollback",
  "relay.authentication_failure",
  "relay.unavailable",
  "retention.job_failure",
  "retention.overdue_deletion",
  "credential.revoked_use",
  "credential.unexpected_rotation",
  "operation.unauthorized_role_request",
  "privilege.unexpected_change",
  "release.integrity_failure",
  "admin.security_event",
] as const;
export type EventKind = (typeof EVENT_KINDS)[number];

export type Severity = "critical" | "high" | "medium" | "low";

/** The severity of each signal. `evaluateAlert` refuses an event whose severity was quietly lowered. */
export const EVENT_SEVERITY: Readonly<Record<EventKind, Severity>> = Object.freeze({
  "credential.revoked_use": "critical",
  "witness.equivocation": "critical",
  "release.integrity_failure": "critical",
  "configuration.unauthorized_rollback": "critical",
  "freshness.rollback_refused": "high",
  "freshness.inconsistent_state": "high",
  "witness.quorum_failure": "high",
  "witness.invalid_checkpoint": "high",
  "privilege.unexpected_change": "high",
  "operation.unauthorized_role_request": "high",
  "freshness.service_failure": "medium",
  "relay.authentication_failure": "medium",
  "relay.unavailable": "medium",
  "retention.job_failure": "medium",
  "retention.overdue_deletion": "medium",
  "credential.unexpected_rotation": "medium",
  "admin.security_event": "low",
});

/**
 * Fields that must never appear in an event, an alert or an incident record. An alert fans out to pagers, email
 * and third parties, so it is the least protected place this data would ever reach.
 */
export const FORBIDDEN_FIELDS: readonly string[] = Object.freeze([
  "plaintext",
  "message",
  "messageText",
  "body",
  "content",
  "privateKey",
  "signingKey",
  "recoveryKey",
  "recoveryShare",
  "passphrase",
  // Category I9 (I8-F2): credential names that were missing. The exact list is kept for the serialized-record checks
  // in incident-response.ts and production-equivalence.ts; validateEvent/redactEvent use isForbiddenField below,
  // which also matches case, separator and suffix variants.
  "password",
  "passwd",
  "pwd",
  "passcode",
  "pin",
  "otp",
  "apiKey",
  "accessToken",
  "refreshToken",
  "idToken",
  "sessionToken",
  "authorization",
  "cookie",
  "jwt",
  "clientSecret",
  "mnemonic",
  "seedPhrase",
  "secret",
  "credentialValue",
  "serviceRoleKey",
  "token",
  "sessionState",
  "rawSession",
  "contacts",
  "contactGraph",
  "biometric",
  "biometricData",
  "abuseReport",
  "abuseReportBody",
  "childContent",
  "childData",
]);

/** A field that identifies a person directly is refused for the same reason a secret is. Case-insensitive. */
const DIRECT_IDENTIFIER = /^(email|emailAddress|phone|phoneNumber|username|fullName|displayName)$/i;

/** Lowercase with `_`, `-`, `.` and spaces removed: `Pass_Word`, `api-key` and `ACCESS_TOKEN` compare as written. */
const normalizeField = (key: string): string => key.toLowerCase().replace(/[\s_.-]/g, "");
const FORBIDDEN_NORMALIZED: ReadonlySet<string> = new Set(FORBIDDEN_FIELDS.map(normalizeField));
/**
 * Credential-bearing name fragments. A key that CONTAINS one of these is a secret by its own label (userPassword,
 * dbPassword, x-api-key, stripeSecretKey, oldPassphrase, setCookie, bearerToken). Chosen so that no operational
 * pointer in use (signal, count, required, reason, detail, mode, environment, component, relayId, sequence,
 * loweredFloor, conflictingSize, honestSize, evidenceKind) matches.
 */
const CREDENTIAL_FRAGMENT = /(password|passwd|passphrase|passcode|secret|privatekey|apikey|accesstoken|refreshtoken|idtoken|sessiontoken|authtoken|bearer|authorization|cookie|mnemonic|seedphrase|servicerolekey|credentialvalue)/;

/**
 * Category I9 (I8-F2): the single decision used by validateEvent and redactEvent. True when the field name is a
 * forbidden content/secret field (any case or separator) or carries a credential fragment, or identifies a person.
 */
export function isForbiddenField(key: string): boolean {
  const n = normalizeField(key);
  return FORBIDDEN_NORMALIZED.has(n) || CREDENTIAL_FRAGMENT.test(n) || DIRECT_IDENTIFIER.test(key) ||
    DIRECT_IDENTIFIER.test(n);
}

export type SecurityEvent = {
  v: typeof SECURITY_EVENT_SCHEMA;
  kind: EventKind;
  at: string;
  source: EventSource;
  severity: Severity;
  /** A pseudonymous account or device id. Never an email address, a phone number or a name. */
  subject?: string;
  actor?: string;
  action?: string;
  targetType?: string;
  outcome?: "allowed" | "refused" | "failed" | "succeeded" | "unknown";
  count?: number;
  pointers?: Record<string, string | number | boolean>;
};

const isTimestamp = (value: unknown): boolean =>
  typeof value === "string" && Number.isFinite(Date.parse(value));

const OUTCOMES = ["allowed", "refused", "failed", "succeeded", "unknown"];

function scan(value: unknown, path: string, problems: string[], depth = 0): void {
  if (depth > 6) {
    problems.push(`${path} is nested too deeply`);
    return;
  }
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    if (value.length > 64) problems.push(`${path} has more than 64 entries`);
    value.forEach((entry, i) => scan(entry, `${path}[${i}]`, problems, depth + 1));
    return;
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length > 64) problems.push(`${path} has more than 64 keys`);
  for (const [key, child] of entries) {
    if (DIRECT_IDENTIFIER.test(key) || DIRECT_IDENTIFIER.test(normalizeField(key))) problems.push(`${path}.${key} identifies a person directly`);
    else if (isForbiddenField(key)) problems.push(`${path}.${key} is a forbidden field`);
    scan(child, `${path}.${key}`, problems, depth + 1);
  }
}

/** Structural and privacy validation of one event. Returns every problem; empty means acceptable. */
export function validateEvent(event: unknown): string[] {
  if (!event || typeof event !== "object" || Array.isArray(event)) return ["event is not an object"];
  const problems: string[] = [];
  const e = event as Record<string, unknown>;
  if (e.v !== SECURITY_EVENT_SCHEMA) problems.push(`v must be ${SECURITY_EVENT_SCHEMA}`);
  const kind = e.kind as EventKind;
  if (!EVENT_KINDS.includes(kind)) problems.push(`kind ${String(e.kind)} is not a known signal`);
  if (!EVENT_SOURCES.includes(e.source as EventSource)) {
    problems.push(`source ${String(e.source)} is not a known source`);
  }
  if (!isTimestamp(e.at)) problems.push("at is not a timestamp");
  if (e.count !== undefined && !(Number.isInteger(e.count) && (e.count as number) >= 0)) {
    problems.push("count is not a non-negative integer");
  }
  if (e.outcome !== undefined && !OUTCOMES.includes(String(e.outcome))) {
    problems.push(`outcome ${String(e.outcome)} is not a known outcome`);
  }
  // A signal cannot be downgraded at the producer: the severity is fixed by the signal definition.
  if (EVENT_SEVERITY[kind] && e.severity !== EVENT_SEVERITY[kind]) {
    problems.push(`severity ${String(e.severity)} does not match the signal's declared ${EVENT_SEVERITY[kind]}`);
  }
  scan(event, "event", problems);
  return problems;
}

export type EventFields = Partial<Omit<SecurityEvent, "v" | "kind" | "at" | "severity">> & { source: EventSource };

export function createEvent(
  kind: EventKind,
  at: string,
  fields: EventFields,
): { ok: true; event: SecurityEvent } | { ok: false; problems: string[] } {
  const event = { v: SECURITY_EVENT_SCHEMA, kind, at, severity: EVENT_SEVERITY[kind], ...fields };
  const problems = validateEvent(event);
  return problems.length ? { ok: false, problems } : { ok: true, event: event as SecurityEvent };
}

/**
 * Remove every forbidden field and report each removed path. Dropping a field silently is how a secret reaches a
 * pager: the caller has to see what was taken out, and the result is still validated afterwards.
 */
export function redactEvent(event: unknown): { event: Record<string, unknown>; removed: string[]; valid: boolean } {
  const removed: string[] = [];
  const walk = (value: unknown, path: string): unknown => {
    if (value === null || typeof value !== "object") return value;
    if (Array.isArray(value)) return value.map((entry, i) => walk(entry, `${path}[${i}]`));
    const out: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (isForbiddenField(key)) {
        removed.push(`${path}.${key}`);
        continue;
      }
      out[key] = walk(child, `${path}.${key}`);
    }
    return out;
  };
  const redacted = walk(event, "event") as Record<string, unknown>;
  return { event: redacted, removed, valid: validateEvent(redacted).length === 0 };
}

export type DeviationKind = "admin_window" | "pinned_root" | "backup_cadence" | "rotation_principal";

/**
 * The recorded baseline. Signals 1, 4, 6 and 9 in `monitoring.md` fire constantly without one and are then
 * turned off, which is how monitoring dies; this record is what makes them meaningful.
 */
export type MonitoringBaseline = {
  adminActors: string[];
  adminWindows: { from: string; to: string }[];
  expectedFunctions: string[];
  keyChangesPerDayMax: number;
  backupCadenceHoursMax: number;
  pinnedRoots: string[];
  lastSeenRelease?: string;
};

export type AlertRule = {
  id: string;
  kind: EventKind;
  severity: Severity;
  /** A person or rota. A rule without one is a log line, so validation refuses an empty or placeholder owner. */
  owner: string;
  runbook: string;
  mode: "threshold" | "deviation";
  threshold?: number;
  deviation?: DeviationKind;
  dedupeWindowMs: number;
  /** The credentials/principals this rule watches. */
  watches: string[];
  /** Everything allowed to silence it. Intersecting `watches` is refused: an intruder's first act is to mute it. */
  silenceableBy?: string[];
};

const PLACEHOLDER_OWNER = /^(|tbd|todo|unowned|none|unknown)$/i;

export function validateAlertRule(rule: unknown): string[] {
  if (!rule || typeof rule !== "object") return ["rule is not an object"];
  const problems: string[] = [];
  const r = rule as Record<string, unknown>;
  if (typeof r.id !== "string" || r.id === "") problems.push("id is required");
  if (!EVENT_KINDS.includes(r.kind as EventKind)) problems.push(`kind ${String(r.kind)} is not a known signal`);
  if (!["critical", "high", "medium", "low"].includes(String(r.severity))) problems.push("severity is invalid");
  if (typeof r.owner !== "string" || PLACEHOLDER_OWNER.test(r.owner)) {
    problems.push("owner is missing: an alert nobody owns is a log line");
  }
  if (typeof r.runbook !== "string" || r.runbook === "") problems.push("runbook link is required");
  if (r.mode !== "threshold" && r.mode !== "deviation") problems.push("mode must be threshold or deviation");
  if (r.mode === "threshold") {
    if (!(Number.isInteger(r.threshold) && (r.threshold as number) > 0)) {
      problems.push("a threshold rule needs a positive integer threshold");
    }
  }
  if (r.mode === "deviation" && !["admin_window", "pinned_root", "backup_cadence", "rotation_principal"].includes(String(r.deviation))) {
    problems.push("a deviation rule needs a known deviation");
  }
  if (!(Number.isInteger(r.dedupeWindowMs) && (r.dedupeWindowMs as number) >= 0)) {
    problems.push("dedupeWindowMs is not a non-negative integer");
  }
  if (!Array.isArray(r.watches) || r.watches.length === 0) problems.push("watches must name what the rule watches");
  if (Array.isArray(r.silenceableBy) && Array.isArray(r.watches)) {
    const overlap = r.silenceableBy.filter((s) => (r.watches as string[]).includes(s));
    if (overlap.length) problems.push(`alert is silenceable by what it watches: ${overlap.join(", ")}`);
  }
  scan(rule, "rule", problems);
  return problems;
}

/** Signals that must have a rule before a plan is usable. */
export const REQUIRED_COVERAGE: readonly EventKind[] = Object.freeze([
  "credential.revoked_use",
  "witness.equivocation",
  "release.integrity_failure",
  "freshness.rollback_refused",
]);

export function validateAlertPlan(rules: unknown[]): { ok: boolean; problems: string[]; uncovered: EventKind[] } {
  const problems: string[] = [];
  const covered = new Set<EventKind>();
  const ids = new Set<string>();
  for (const [i, rule] of rules.entries()) {
    for (const problem of validateAlertRule(rule)) problems.push(`rules[${i}]: ${problem}`);
    const r = rule as Partial<AlertRule>;
    if (typeof r.id === "string") {
      if (ids.has(r.id)) problems.push(`rules[${i}]: id ${r.id} is duplicated`);
      ids.add(r.id);
    }
    if (r.kind && EVENT_KINDS.includes(r.kind)) covered.add(r.kind);
  }
  const uncovered = REQUIRED_COVERAGE.filter((kind) => !covered.has(kind));
  return { ok: problems.length === 0 && uncovered.length === 0, problems, uncovered };
}

const minutes = (hhmm: string): number | null => {
  const match = /^(\d{2}):(\d{2})$/.exec(hhmm);
  if (!match) return null;
  const hours = Number(match[1]);
  const mins = Number(match[2]);
  return hours < 24 && mins < 60 ? hours * 60 + mins : null;
};

/** A deviation is "outside what the baseline recorded", not a threshold an attacker can stay under. */
function deviates(rule: AlertRule, event: SecurityEvent, baseline: MonitoringBaseline): string | null {
  const pointers = event.pointers ?? {};
  if (rule.deviation === "admin_window") {
    if (event.actor && !baseline.adminActors.includes(event.actor)) return `actor ${event.actor} is not a baseline administrator`;
    const at = new Date(event.at);
    const minuteOfDay = at.getUTCHours() * 60 + at.getUTCMinutes();
    const inside = baseline.adminWindows.some((window) => {
      const from = minutes(window.from);
      const to = minutes(window.to);
      return from !== null && to !== null && minuteOfDay >= from && minuteOfDay < to;
    });
    return inside ? null : "operation is outside every declared administrative window";
  }
  if (rule.deviation === "pinned_root") {
    const rootId = pointers.rootId;
    if (typeof rootId === "string" && !baseline.pinnedRoots.includes(rootId)) {
      return `root ${rootId} is outside the pinned configuration`;
    }
    const version = pointers.version;
    if (typeof version === "string" && baseline.lastSeenRelease && version < baseline.lastSeenRelease) {
      return `release ${version} is older than the published floor ${baseline.lastSeenRelease}`;
    }
    return null;
  }
  if (rule.deviation === "backup_cadence") {
    const age = typeof pointers.backupAgeHours === "number" ? pointers.backupAgeHours : null;
    return age !== null && age > baseline.backupCadenceHoursMax
      ? `newest backup is ${age}h old, over the ${baseline.backupCadenceHoursMax}h cadence`
      : null;
  }
  if (rule.deviation === "rotation_principal") {
    return event.actor && !baseline.adminActors.includes(event.actor)
      ? `rotation by unexpected principal ${event.actor}`
      : null;
  }
  return null;
}

export type SecurityAlert = {
  v: typeof SECURITY_ALERT_SCHEMA;
  alertId: string;
  ruleId: string;
  kind: EventKind;
  severity: Severity;
  at: string;
  owner: string;
  runbook: string;
  subject?: string;
  summary: string;
  count?: number;
};

/** Stable per (rule, signal, subject): a repeat inside the window is the same incident, not a new page. */
export function alertKey(ruleId: string, event: SecurityEvent): string {
  return `${ruleId}|${event.kind}|${event.subject ?? event.actor ?? "unattributed"}`;
}

export type AlertDecision =
  | { fire: true; alert: SecurityAlert; key: string }
  | { fire: false; reason: string };

export function evaluateAlert(
  rule: AlertRule,
  event: SecurityEvent,
  baseline: MonitoringBaseline,
): AlertDecision {
  const problems = validateAlertRule(rule) .concat(validateEvent(event));
  if (problems.length) return { fire: false, reason: `invalid input: ${problems[0]}` };
  if (rule.kind !== event.kind) return { fire: false, reason: "kind does not match the rule" };
  if (EVENT_SEVERITY[event.kind] !== rule.severity) {
    return { fire: false, reason: "rule severity does not match the signal" };
  }
  let summary: string | null = null;
  if (rule.mode === "threshold") {
    const observed = event.count ?? 0;
    summary = observed >= (rule.threshold ?? 1) ? `${event.kind}: ${observed} of threshold ${rule.threshold}` : null;
  } else {
    summary = deviates(rule, event, baseline);
  }
  if (!summary) return { fire: false, reason: "inside the recorded baseline" };
  const key = alertKey(rule.id, event);
  return {
    fire: true,
    key,
    alert: {
      v: SECURITY_ALERT_SCHEMA,
      alertId: key,
      ruleId: rule.id,
      kind: event.kind,
      severity: rule.severity,
      at: event.at,
      owner: rule.owner,
      runbook: rule.runbook,
      ...(event.subject ? { subject: event.subject } : {}),
      summary,
      ...(event.count !== undefined ? { count: event.count } : {}),
    },
  };
}

/** Suppression is per key and bounded by the rule's window; there is no global mute. */
export function shouldSuppress(
  alert: SecurityAlert,
  seen: { key: string; at: string }[],
  now: Date,
  windowMs: number,
): boolean {
  return seen.some(
    (entry) =>
      entry.key === alert.alertId &&
      Number.isFinite(Date.parse(entry.at)) &&
      now.getTime() - Date.parse(entry.at) < windowMs,
  );
}
