// Category E — the operator tooling as executable assertions.
//
// These tests exercise the Category E tools the same way an operator would, without starting a network service:
// onboarding and independence, alert ownership, backup currentness, the readiness gate, and the authority's
// commitment rules. The network versions of the same properties live in the controlled rehearsals.
import { test } from "node:test";
import { strict as assert } from "node:assert";
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import {
  buildOperatorRecord,
  buildRegistry,
  checkIndependence,
  validateRegistry,
  WITNESS_TOPOLOGY,
} from "../tools/operator-onboarding.mjs";
import { buildPlan, exercise, validatePlan } from "../tools/operator-alerting.mjs";
import { backup, restore, scenarios, verifyArchive } from "../tools/operator-backup-restore.mjs";
import { evaluate as gate } from "../tools/category-e-gate.mjs";
import { emptyState, evaluateCommitment, REFUSALS } from "../tools/restoration-authority-service.mjs";
import { signingKeysFromSeeds } from "../dist/business/core.js";

const b64 = (bytes) => Buffer.from(bytes).toString("base64");

function witnessKeys() {
  const keys = signingKeysFromSeeds({ ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) });
  return {
    keys,
    publicKeys: { ed25519_public_key: b64(keys.ed25519PublicKey), ml_dsa_public_key: b64(keys.mlDsaPublicKey) },
  };
}

/** One operator record with its own keys, organization and endpoint. */
function operatorRecord(role, index, overrides = {}) {
  const { keys, publicKeys } = witnessKeys();
  return buildOperatorRecord({
    operatorId: `synthetic-${role}-${index}`,
    organization: `synthetic-org-${role}-${index}`,
    role,
    environment: "development",
    endpoint: `http://127.0.0.1:${8700 + index}`,
    configIdentity: randomBytes(32).toString("hex"),
    publicKeys,
    ...(role === "gateway" ? { gatewayPublicKey: b64(randomBytes(32)) } : {}),
    ...(role.startsWith("franking-") ? { operationalKeyId: `synthetic-operational-key-${index}` } : {}),
    ...overrides,
  }, keys);
}

/** Four witness records with distinct identities, keys, organizations and endpoints. */
function witnessRecords(count = 4) {
  return Array.from({ length: count }, (_, index) => operatorRecord("witness", index + 1));
}

/** The full role set a validated registry needs: witnesses, relay, gateway, authority, issuer, opener. */
function fullRecords() {
  return [
    ...witnessRecords(),
    operatorRecord("relay", 20),
    operatorRecord("gateway", 21),
    operatorRecord("restoration-authority", 22),
    operatorRecord("franking-issuer", 23),
    operatorRecord("franking-opener", 24),
  ];
}

const registry = (operators = fullRecords(), quorum = WITNESS_TOPOLOGY) => buildRegistry({ operators, environment: "development", quorum });
const codes = (value) => (checkIndependence(value, { allowLocalEndpoints: true }).findings ?? []).map((finding) => finding.code);

test("a complete operator registry is structurally valid and reports no independence findings", () => {
  const value = registry();
  const structural = validateRegistry(value, { allowLocalEndpoints: true });
  assert.deepEqual(structural.problems ?? [], [], JSON.stringify(structural));
  const independence = checkIndependence(value, { allowLocalEndpoints: true });
  assert.deepEqual(independence.findings ?? [], [], JSON.stringify(independence.findings));
  assert.equal(value.quorum.quorum, 3);
  assert.equal(value.quorum.witnesses, 4);
});

test("duplicate id, duplicate signing key and duplicate organization are each detected", () => {
  const base = fullRecords();
  const duplicateId = codes(registry([...base, { ...base[0] }]));
  assert(duplicateId.includes("operator_id_duplicate"), JSON.stringify(duplicateId));
  assert(duplicateId.includes("duplicate_signing_key"), JSON.stringify(duplicateId));

  const sameKey = (() => {
    const { keys } = witnessKeys();
    return buildOperatorRecord({
      operatorId: "synthetic-witness-99",
      organization: "synthetic-org-witness-99",
      role: "witness",
      environment: "development",
      endpoint: "http://127.0.0.1:8799",
      configIdentity: randomBytes(32).toString("hex"),
      publicKeys: { ed25519_public_key: base[0].publicKeys.ed25519_public_key, ml_dsa_public_key: base[0].publicKeys.ml_dsa_public_key },
    }, keys);
  })();
  // A fifth witness with a REAL second key but the first witness's public key is caught by the key reuse check.
  const five = codes(registry([...base, sameKey]));
  assert(five.includes("duplicate_signing_key"), JSON.stringify(five));

  const duplicateOrg = codes(registry(base.map((operator, index) => (index === 3 ? { ...operator, organization: base[0].organization } : operator))));
  assert(duplicateOrg.includes("witness_organization_reused"), JSON.stringify(duplicateOrg));
});

test("a witness the platform operates is refused, and a reduced quorum is refused", () => {
  const base = fullRecords();
  const platformOperated = codes(registry(base.map((operator, index) => (index === 0 ? { ...operator, declaresPlatformOperated: true } : operator))));
  assert(platformOperated.includes("platform_operated_independent_role"), JSON.stringify(platformOperated));

  const reduced = codes(registry(base, { witnesses: 4, quorum: 2, malicious: 1 }));
  assert(reduced.some((code) => /quorum|activation_floor/.test(code)), JSON.stringify(reduced));
});

test("the alert plan covers every event kind and no operator owns its own compromise alert", () => {
  const plan = buildPlan({ environment: "development" });
  const validation = validatePlan(plan);
  assert.equal(validation.ok, true, JSON.stringify(validation.problems));
  assert.equal(validation.rules, 17);
  const dir = mkdtempSync(join(tmpdir(), "sentient-alert-test-"));
  try {
    const delivered = exercise(plan, dir);
    assert.equal(delivered.ok, true, JSON.stringify(delivered.refused));
    assert(delivered.owners.length >= 3);
    assert.equal(delivered.selfSilencingRefusedByLibrary, true);
    // The owner of every delivered alert is an independent audit rota, never the operator the signal is about.
    for (const alert of delivered.delivered) assert(alert.owner.startsWith("rota-audit-"), alert.owner);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an authentic old backup is refused when currentness is required", () => {
  const dir = mkdtempSync(join(tmpdir(), "sentient-backup-test-"));
  try {
    const authorityDir = join(dir, "authority");
    mkdirSync(join(authorityDir, "state"), { recursive: true });
    const state = (sequence, revoked) => ({
      v: "sentient-restoration-authority-state-v1", rootId: "synthetic-test", keyGeneration: 1, revokedAt: null,
      sequence, stateDigest: randomBytes(32).toString("hex"), checkpointId: `rcp-${sequence}`,
      floors: {}, revoked, witness: { size: sequence, root: "a".repeat(64) }, historyLength: sequence + 1, chainHead: `rcp-${sequence}`,
    });
    writeFileSync(join(authorityDir, "state", "state.json"), JSON.stringify(state(1, [])));
    const old = backup(authorityDir, { kind: "authority", out: join(dir, "old.json") });
    writeFileSync(join(authorityDir, "state", "state.json"), JSON.stringify(state(2, ["cred-1"])));
    const current = backup(authorityDir, { kind: "authority", out: join(dir, "current.json") });
    const currentArchive = JSON.parse(readFileSync(current.out, "utf8"));
    const oldArchive = JSON.parse(readFileSync(old.out, "utf8"));

    assert.equal(verifyArchive(currentArchive).ok, true);
    assert.equal(restore(currentArchive, { into: join(dir, "restored"), requireCurrent: currentArchive.currentness.token }).ok, true);
    const refused = restore(oldArchive, { into: join(dir, "old"), requireCurrent: currentArchive.currentness.token });
    assert.equal(refused.ok, false);
    assert.equal(refused.reason, "archive_not_current");
    assert.equal(restore(oldArchive, { into: join(dir, "old2"), requireRevoked: "cred-1" }).ok, false);
    assert.equal(old.includesPrivateMaterial, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the controlled backup scenarios pass", () => {
  const dir = mkdtempSync(join(tmpdir(), "sentient-backup-scenarios-"));
  try {
    const receipt = scenarios(dir);
    assert.equal(receipt.ok, true, JSON.stringify(receipt.steps.filter((step) => !step.ok)));
    assert.equal(receipt.steps.length, 8);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the development gate never authorizes production activation", async () => {
  const development = await gate({ mode: "development" });
  assert.equal(development.readiness.productionActivated, false);
  assert.equal(development.readiness.realOperatorEnrolled, false);
  const activation = await gate({ mode: "activation" });
  assert.equal(activation.ok, false);
  const reasons = (activation.refusal?.reasons ?? []).join(" | ");
  assert(/no real \(non-synthetic\) operator is enrolled/.test(reasons), reasons);
  assert(/independence has no human attestation/.test(reasons), reasons);
  assert(/no founder authorization/.test(reasons), reasons);
});

test("the authority's commitment rules refuse stale, conflicting, replayed and regressed positions", () => {
  const digest = (label) => randomBytes(32).toString("hex");
  const d1 = digest("one");
  const d2 = digest("two");
  const d3 = digest("three");
  const scope = randomBytes(32).toString("hex");
  const state = {
    ...emptyState("synthetic-root"),
    sequence: 3,
    stateDigest: d3,
    floors: { [scope]: 3 },
    revoked: ["cred-x"],
    witness: { size: 20, root: "f".repeat(64), quorumMet: true },
    digestHistory: { [d1]: 1, [d2]: 2, [d3]: 3 },
    historyLength: 4,
    chainHead: "rcp-3-abc",
  };
  const commitment = (overrides = {}) => ({
    v: "sentient-restoration-commit-v1",
    submitter: "synthetic-service",
    at: new Date().toISOString(),
    sequence: 4,
    stateDigest: digest("four"),
    freshnessFloors: { [scope]: 4 },
    revokedCredentials: ["cred-x"],
    witness: { size: 21, root: "f".repeat(64), quorumMet: true },
    ...overrides,
  });

  const advance = evaluateCommitment(state, commitment());
  assert.equal(advance.ok, true, JSON.stringify(advance));
  assert.equal(advance.advance, true);

  assert.equal(evaluateCommitment(state, commitment({ sequence: 2 })).reason, REFUSALS.STALE);
  assert.equal(evaluateCommitment(state, commitment({ sequence: 3 })).reason, REFUSALS.CONFLICT);
  assert.equal(evaluateCommitment(state, commitment({ stateDigest: d1 })).reason, REFUSALS.REPLAY);
  assert.equal(evaluateCommitment(state, commitment({ freshnessFloors: { [scope]: 1 } })).reason, REFUSALS.FLOOR_REGRESSION);
  assert.equal(evaluateCommitment(state, commitment({ revokedCredentials: [] })).reason, REFUSALS.REVOCATION_REGRESSION);
  assert.equal(evaluateCommitment(state, commitment({ witness: { size: 19, root: "f".repeat(64), quorumMet: true } })).reason, REFUSALS.WITNESS_REGRESSION);

  const genesis = emptyState("synthetic-root");
  assert.equal(evaluateCommitment(genesis, commitment({ sequence: 0 })).reason, REFUSALS.BOOTSTRAP_UNAUTHORIZED);
  assert.equal(evaluateCommitment(genesis, commitment({ sequence: 0 }), { bootstrapAuthorized: true }).ok, true);
});
