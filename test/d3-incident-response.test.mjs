// Category D3 — incident response, exercised with synthetic incidents only.
//
// The hold is the executable control: it blocks security-critical operations, allows no destructive automated
// response, and refuses to release until evidence is captured and the current state is re-checked.
import test from "node:test";
import assert from "node:assert/strict";
import {
  IncidentHold,
  INCIDENT_PROTOCOL,
  classifyIncident,
  validateIncidentRecord,
  verifyExercise,
} from "../dist/operations/incident-response.js";

test("a known indicator classifies; an unknown one is refused rather than guessed", () => {
  const known = classifyIncident("witness-disagreement");
  assert.equal(known.classified, true);
  assert.equal(known.category, "witness-compromise");
  const unknown = classifyIncident("something-new");
  assert.equal(unknown.classified, false);
  assert.match(unknown.reason, /does not map/);
});

test("the hold blocks security-critical operations and permits no destructive automation", () => {
  const hold = new IncidentHold("signing-key-compromise", "2026-12-04T10:00:00.000Z");
  assert.equal(hold.blocks("sign-release"), true);
  assert.equal(hold.blocks("revoke-credential"), true);
  assert.equal(hold.blocks("view-dashboard"), false);
  assert.deepEqual(hold.automatedActionsAllowed, []);
  assert.ok(hold.authorizationRequired.length > 0);
});

test("release is refused for every missing precondition, then permitted when all are recorded", () => {
  const hold = new IncidentHold("suspected-server-rollback", "2026-12-04T10:00:00.000Z");
  const refused = hold.release({
    founderAuthorization: null,
    independentApproval: null,
    evidenceCaptured: false,
    evidencePaths: [],
    correctiveActionVerified: false,
    currentStateVerified: false,
  });
  assert.equal(refused.released, false);
  assert.equal(refused.blockers.length, 5);
  assert.equal(hold.held, true);

  const released = hold.release({
    founderAuthorization: "founder-approval-2026-12-04",
    independentApproval: "codex-review-0.13.0-d3",
    evidenceCaptured: true,
    evidencePaths: ["evidence-0.13.0-category-d3/restoration/"],
    correctiveActionVerified: true,
    currentStateVerified: true,
  });
  assert.equal(released.released, true);
  assert.equal(hold.held, false);
  assert.equal(hold.blocks("sign-release"), false);
});

test("an incident record must be synthetic, ordered and free of sensitive material", () => {
  const record = {
    v: INCIDENT_PROTOCOL,
    incidentId: "synth-001",
    category: "freshness-authority-inconsistency",
    synthetic: true,
    severity: "high",
    timeline: [
      { at: "2026-12-04T10:00:00.000Z", step: "contain: refuse the affected send path" },
      { at: "2026-12-04T10:05:00.000Z", step: "preserve: retain the refused scope" },
    ],
    evidencePaths: ["evidence-0.13.0-category-d3/incidents/"],
  };
  assert.deepEqual(validateIncidentRecord(record), []);
  assert.ok(validateIncidentRecord({ ...record, synthetic: false }).length > 0);
  assert.ok(
    validateIncidentRecord({
      ...record,
      timeline: [...record.timeline].reverse(),
    }).length > 0,
  );
  assert.ok(validateIncidentRecord({ ...record, evidencePaths: [] }).length > 0);
  assert.ok(validateIncidentRecord({ ...record, category: "signing-key-compromise", message: "x" }).length > 0);
});

test("a synthetic exercise must contain before it investigates, and deleting is never a fix", () => {
  const good = verifyExercise(
    [
      { at: "2026-12-04T10:00:00.000Z", step: "contained: revoke the synthetic credential" },
      { at: "2026-12-04T10:01:00.000Z", step: "refused: the revoked credential is rejected" },
      { at: "2026-12-04T10:02:00.000Z", step: "recovered: re-authorised after corrective action" },
    ],
    [
      { step: "contain", expect: "contained" },
      { step: "refuse", expect: "refused" },
      { step: "recover", expect: "recovered" },
    ],
  );
  assert.equal(good.ok, true);

  const destructive = verifyExercise([{ at: "2026-12-04T10:00:00.000Z", step: "delete: the synthetic account" }], [
    { step: "delete the account", expect: "contained" },
  ]);
  assert.equal(destructive.ok, false);
  assert.ok(destructive.mismatches.length >= 1);
});
