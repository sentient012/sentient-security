// Category D3 — production-equivalence verification.
//
// D2 ran no production observation, so equivalence was unproven. This suite proves the executable comparison
// refuses to call absent evidence "equivalent", and that a difference in a migration, a grant, an Edge Function
// identity or a security header is reported instead of averaged away. The observations are synthetic.
import test from "node:test";
import assert from "node:assert/strict";
import {
  OBSERVATION_SCHEMA,
  compareProductionState,
  sanitizeObservation,
  summarizeEquivalence,
} from "../dist/operations/production-equivalence.js";

const observation = (over = {}) => ({
  v: OBSERVATION_SCHEMA,
  capturedAt: "2026-12-04T10:00:00.000Z",
  observedBy: "authorized-read-only-operator",
  release: { version: "0.13.0", manifestSha256: "120a".repeat(16), rootId: "sentient-release-2" },
  commits: { security: "f210f62", application: "5eb9bcf", website: "b50c71e" },
  migrations: ["20261212008500", "20261212008600"],
  schema: { "private.franking_role_credentials": "h-1" },
  policies: { "private.franking_role_credentials": "rls-no-policy" },
  grants: { "public.service_franking_role_authorize": "service_role" },
  functions: { "private.franking_role_operation_allowed": "h-2" },
  rls: { "private.franking_role_credentials": "no-policy" },
  edgeFunctions: { "franking-report": "sha-1" },
  headers: { csp: "h-3", trustedTypes: "h-4", referrerPolicy: "no-referrer" },
  flags: { productionFreshnessActivated: false, productionFrankingActivated: false },
  ...over,
});

const expected = () => {
  const { capturedAt, observedBy, v, ...rest } = observation();
  void capturedAt;
  void observedBy;
  void v;
  return rest;
};

test("an exactly corresponding observation is equivalent", () => {
  const verdict = compareProductionState({ expected: expected(), observed: observation() });
  assert.equal(verdict.verdict, "equivalent", JSON.stringify(verdict.findings));
});

test("a missing observation is insufficient evidence, never equivalent", () => {
  const empty = compareProductionState({ expected: expected(), observed: null });
  assert.equal(empty.verdict, "insufficient_evidence");
  const partial = compareProductionState({ expected: expected(), observed: { v: OBSERVATION_SCHEMA } });
  assert.equal(partial.verdict, "insufficient_evidence");
  assert.ok(partial.findings.some((f) => f.detail.includes("not observed")));
  assert.equal(
    summarizeEquivalence(empty, [], ["release", "grants"]).claimsEquivalence,
    false,
  );
});

test("a migration, a grant, an Edge Function identity and a security header are compared, not assumed", () => {
  const extraMigration = compareProductionState({
    expected: expected(),
    observed: observation({ migrations: ["20261212008500", "20261212008600", "20261212008700"] }),
  });
  assert.equal(extraMigration.verdict, "not_equivalent");
  assert.ok(extraMigration.findings.some((f) => f.code === "migrations:unexpected"));

  const widerGrant = compareProductionState({
    expected: expected(),
    observed: observation({ grants: { "public.service_franking_role_authorize": "public" }, policies: {} }),
  });
  assert.equal(widerGrant.verdict, "not_equivalent");

  const wrongEdge = compareProductionState({
    expected: expected(),
    observed: observation({ edgeFunctions: { "franking-report": "sha-other" } }),
  });
  assert.equal(wrongEdge.verdict, "not_equivalent");

  const relaxedHeader = compareProductionState({
    expected: expected(),
    observed: observation({ headers: { csp: "unsafe-inline", trustedTypes: "h-4", referrerPolicy: "no-referrer" } }),
  });
  assert.equal(relaxedHeader.verdict, "not_equivalent");

  const activated = compareProductionState({
    expected: expected(),
    observed: observation({ flags: { productionFreshnessActivated: true, productionFrankingActivated: false } }),
  });
  assert.equal(activated.verdict, "not_equivalent");
});

test("a forbidden field or an unsanctioned observation source is refused", () => {
  const smuggled = sanitizeObservation({ ...observation(), records: [{ email: "a@example.com" }], credentialValue: "x" });
  assert.ok(smuggled.removed.includes("observation.records"));
  assert.ok(smuggled.removed.includes("observation.credentialValue"));

  const unauthorized = compareProductionState({
    expected: expected(),
    observed: observation({ observedBy: "developer-laptop" }),
  });
  assert.equal(unauthorized.verdict, "not_equivalent");
  assert.ok(unauthorized.findings.some((f) => f.code === "observation:authority"));
});

test("a summary may claim equivalence only with no remaining evidence", () => {
  const verdict = compareProductionState({ expected: expected(), observed: observation() });
  assert.equal(summarizeEquivalence(verdict, ["release"], ["provider-IAM"]).claimsEquivalence, false);
  assert.equal(summarizeEquivalence(verdict, ["release"], []).claimsEquivalence, true);
});
