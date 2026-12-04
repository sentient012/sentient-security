// Category D3 — publication credential governance.
//
// The release pipeline may build and assess; it may not publish. These tests prove the separation is enforced in
// executable form: a shared identity, a publication identity that also holds build or sign permissions, an unprotected
// publication environment, a development artefact at the signing stage and an out-of-order sequence are all refused.
import test from "node:test";
import assert from "node:assert/strict";
import {
  PUBLICATION_GOVERNANCE_VERSION,
  PUBLICATION_STAGES,
  sequenceState,
  validatePublicationGovernance,
} from "../dist/operations/publication-governance.js";

const stage = (name, over = {}) => ({
  stage: name,
  identity: `identity:${name}`,
  environment: "release",
  protectedEnvironment: true,
  permissions: [],
  ...over,
});

const governance = (over = {}) => ({
  v: PUBLICATION_GOVERNANCE_VERSION,
  stages: PUBLICATION_STAGES.map((name) =>
    name === "development"
      ? stage(name, { environment: "development", protectedEnvironment: false, permissions: ["npm:build"] })
      : name === "candidate"
        ? stage(name, { environment: "development", protectedEnvironment: false, permissions: ["npm:pack"] })
        : name === "publication"
          ? stage(name, { permissions: ["npm:publish"] })
          : stage(name),
  ),
  approval: { founder: true, independent: true },
  emergency: { disable: true, rotation: true, revocation: true },
  credentialExpiry: "2027-03-01T00:00:00.000Z",
  workflowCanPublish: ["identity:publication"],
  ...over,
});

test("a separated publication governance record is accepted", () => {
  assert.deepEqual(validatePublicationGovernance(governance()), []);
});

test("a shared identity or a publication identity that can build or sign is refused", () => {
  const shared = governance();
  shared.stages = shared.stages.map((s) => (s.stage === "candidate" ? { ...s, identity: "identity:development" } : s));
  assert.ok(validatePublicationGovernance(shared).some((p) => p.includes("acts for")));

  const dualRole = governance();
  dualRole.stages = dualRole.stages.map((s) => (s.stage === "publication" ? { ...s, permissions: ["npm:publish", "npm:build"] } : s));
  assert.ok(validatePublicationGovernance(dualRole).some((p) => p.includes("can act as development")));
});

test("publication without a protected release environment, or without emergency authority, is refused", () => {
  assert.ok(validatePublicationGovernance(governance({ approval: { founder: false, independent: true } })).length > 0);
  const unprotected = governance();
  unprotected.stages = unprotected.stages.map((s) => (s.stage === "publication" ? { ...s, protectedEnvironment: false } : s));
  assert.ok(validatePublicationGovernance(unprotected).length > 0);
  assert.ok(validatePublicationGovernance(governance({ emergency: { disable: true, rotation: false, revocation: true } })).length > 0);
  assert.ok(validatePublicationGovernance(governance({ credentialExpiry: null })).length > 0);
});

const evidence = () => {
  const base = "2026-12-04T";
  const at = (h, m) => `${base}${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:00.000Z`;
  return {
    development: { present: true, at: at(10, 0), mode: "development", commit: "c1" },
    candidate: { present: true, at: at(10, 10), mode: "release", commit: "c2" },
    "independent-assessment": { present: true, at: at(10, 20), mode: "release", commit: "c2" },
    "founder-authorization": { present: true, at: at(10, 30), mode: "release", commit: "c2" },
    signing: { present: true, at: at(10, 40), mode: "release", commit: "c2" },
    "prepublication-verification": { present: true, at: at(10, 50), mode: "release", commit: "c2" },
    publication: { present: true, at: at(11, 0), mode: "release", commit: "c2" },
    "registry-verification": { present: true, at: at(11, 10), mode: "release", commit: "c2" },
    "consumer-adoption": { present: true, at: at(11, 20), mode: "release", commit: "c2" },
    deployment: { present: true, at: at(11, 30), mode: "release", commit: "c2" },
  };
};

test("the sequence is ready for founder authorisation but is never authorised by this package", () => {
  const ready = sequenceState(evidence());
  assert.equal(ready.state, "ready-for-founder-authorisation");
  assert.deepEqual(ready.blockers, []);
});

test("development success, a missing assessment, an out-of-order stage, or a mismatched verification are refused", () => {
  const devAtSigning = evidence();
  devAtSigning.signing = { ...devAtSigning.signing, mode: "development" };
  const withDev = sequenceState(devAtSigning);
  assert.equal(withDev.state, "blocked");
  assert.ok(withDev.blockers.some((b) => b.includes("development mode")));

  const missingAssessment = evidence();
  delete missingAssessment["independent-assessment"];
  assert.equal(sequenceState(missingAssessment).state, "blocked");

  const outOfOrder = evidence();
  outOfOrder.publication = { ...outOfOrder.publication, at: "2026-12-04T09:00:00.000Z" };
  assert.ok(sequenceState(outOfOrder).blockers.some((b) => b.includes("out of order")));

  const mismatched = evidence();
  mismatched["prepublication-verification"] = { ...mismatched["prepublication-verification"], commit: "other" };
  assert.ok(sequenceState(mismatched).blockers.some((b) => b.includes("not bound to the candidate")));
});
