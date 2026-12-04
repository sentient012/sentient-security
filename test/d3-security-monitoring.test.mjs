// Category D3 — security monitoring and alerting, exercised with synthetic events only.
//
// These tests prove that the executable controls refuse what `docs/operations/monitoring.md` forbids: an event
// carrying message content or a credential value, an alert without an owner, an alert silenceable by the credential
// it watches, a downgraded severity, and an unreported repeat inside the deduplication window.
import test from "node:test";
import assert from "node:assert/strict";
import {
  EVENT_SEVERITY,
  REQUIRED_COVERAGE,
  SECURITY_EVENT_SCHEMA,
  createEvent,
  evaluateAlert,
  redactEvent,
  shouldSuppress,
  validateAlertPlan,
  validateAlertRule,
  validateEvent,
} from "../dist/operations/security-events.js";

const baseline = {
  adminActors: ["founder"],
  adminWindows: [{ from: "09:00", to: "17:00" }],
  expectedFunctions: ["franking-report"],
  keyChangesPerDayMax: 2,
  backupCadenceHoursMax: 26,
  pinnedRoots: ["sentient-release-2"],
  lastSeenRelease: "0.12.0",
};

const rule = (over = {}) => ({
  id: "admin-window",
  kind: "admin.security_event",
  severity: "low",
  owner: "founder-rota",
  runbook: "docs/operations/incident-response.md#ir-6",
  mode: "deviation",
  deviation: "admin_window",
  dedupeWindowMs: 3_600_000,
  watches: ["founder"],
  ...over,
});

test("a bounded event is accepted and its declared severity cannot be lowered", () => {
  const event = {
    v: SECURITY_EVENT_SCHEMA,
    kind: "credential.revoked_use",
    at: "2026-12-04T10:00:00.000Z",
    source: "edge-function",
    severity: "critical",
    subject: "acct-7f3a",
  };
  assert.deepEqual(validateEvent(event), []);
  assert.equal(validateEvent({ ...event, severity: "low" }).length, 1);
});

test("message content, credential values and direct identifiers are refused at any depth", () => {
  const base = {
    v: SECURITY_EVENT_SCHEMA,
    kind: "relay.authentication_failure",
    at: "2026-12-04T10:00:00.000Z",
    source: "relay",
    severity: "medium",
  };
  assert.ok(validateEvent({ ...base, message: "hello" }).length > 0);
  assert.ok(validateEvent({ ...base, pointers: { credentialValue: "x" } }).length > 0);
  assert.ok(validateEvent({ ...base, pointers: { contactGraph: "x" } }).length > 0);
  assert.ok(validateEvent({ ...base, pointers: { email: "a@example.com" } }).length > 0);
});

test("redaction removes a forbidden field and reports its path instead of dropping it silently", () => {
  const { event, removed, valid } = redactEvent({
    v: SECURITY_EVENT_SCHEMA,
    kind: "relay.authentication_failure",
    at: "2026-12-04T10:00:00.000Z",
    source: "relay",
    severity: "medium",
    message: "synthetic body",
    pointers: { relayId: "r1" },
  });
  assert.deepEqual(removed, ["event.message"]);
  assert.equal(event.message, undefined);
  assert.equal(event.pointers.relayId, "r1");
  assert.equal(valid, true);
  const created = createEvent("relay.unavailable", "2026-12-04T10:00:00.000Z", { source: "relay" });
  assert.equal(created.ok, true);
});

test("an alert with no owner, no runbook, or silenceable by what it watches is refused", () => {
  assert.deepEqual(validateAlertRule(rule()), []);
  assert.ok(validateAlertRule(rule({ owner: "unowned" })).length > 0);
  assert.ok(validateAlertRule(rule({ owner: "" })).length > 0);
  assert.ok(validateAlertRule(rule({ runbook: "" })).length > 0);
  assert.ok(validateAlertRule(rule({ silenceableBy: ["founder"] })).length > 0);
  assert.deepEqual(validateAlertRule(rule({ silenceableBy: ["release-manager"] })), []);
});

test("a baseline deviation fires outside the declared window and stays quiet inside it", () => {
  const inside = {
    v: SECURITY_EVENT_SCHEMA,
    kind: "admin.security_event",
    at: "2026-12-04T10:00:00.000Z",
    source: "admin",
    severity: "low",
    actor: "founder",
  };
  const outside = { ...inside, at: "2026-12-04T23:30:00.000Z" };
  const unexpected = { ...inside, actor: "contractor" };
  assert.equal(evaluateAlert(rule(), inside, baseline).fire, false);
  assert.equal(evaluateAlert(rule(), outside, baseline).fire, true);
  assert.equal(evaluateAlert(rule(), unexpected, baseline).fire, true);
});

test("a threshold rule fires at the threshold, and the deduplication key is stable per signal", () => {
  const thresholdRule = {
    id: "relay-failures",
    kind: "relay.authentication_failure",
    severity: "medium",
    owner: "founder-rota",
    runbook: "docs/operations/incident-response.md#ir-6",
    mode: "threshold",
    threshold: 3,
    dedupeWindowMs: 600_000,
    watches: ["relay-r1"],
  };
  const event = {
    v: SECURITY_EVENT_SCHEMA,
    kind: "relay.authentication_failure",
    at: "2026-12-04T10:00:00.000Z",
    source: "relay",
    severity: "medium",
    subject: "relay-r1",
    count: 2,
  };
  const below = evaluateAlert(thresholdRule, event, baseline);
  assert.equal(below.fire, false);
  const at = evaluateAlert(thresholdRule, { ...event, count: 3 }, baseline);
  assert.equal(at.fire, true);
  assert.equal(at.alert.alertId, "relay-failures|relay.authentication_failure|relay-r1");
  assert.equal(at.alert.owner, "founder-rota");
  assert.equal(
    shouldSuppress(at.alert, [{ key: at.key, at: "2026-12-04T10:00:00.000Z" }], new Date("2026-12-04T10:05:00.000Z"), 600_000),
    true,
  );
  assert.equal(
    shouldSuppress(at.alert, [{ key: at.key, at: "2026-12-04T10:00:00.000Z" }], new Date("2026-12-04T10:20:00.000Z"), 600_000),
    false,
  );
});

test("a plan without a rule for each decisive signal is not usable", () => {
  const plan = validateAlertPlan([rule()]);
  assert.equal(plan.ok, false);
  assert.deepEqual(plan.uncovered, REQUIRED_COVERAGE.filter((kind) => kind !== "admin.security_event"));
});
