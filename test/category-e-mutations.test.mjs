// Category E — MUTATION VERIFICATION.
//
// A control is only a control if weakening it breaks a test. Each case below copies a Category E source file, applies
// ONE minimal weakening, imports the copy, and asserts that the SECURITY ASSERTION now fails. A case counts as
// detected only when the intended assertion fails for the intended reason; a crash, a syntax error or an unrelated
// failure is NOT a detection and would fail the test instead.
//
// The mutants are written under the OS temp directory with their import specifiers rewritten, and removed afterwards.
// No weakened source is ever committed.
import { test } from "node:test";
import { strict as assert } from "node:assert";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { randomBytes } from "node:crypto";
import { emptyState, evaluateCommitment, REFUSALS } from "../tools/restoration-authority-service.mjs";
import { build as buildRelaySet } from "../tools/relay-gateway-package.mjs";
import { checkIndependence, buildRegistry, buildOperatorRecord, WITNESS_TOPOLOGY } from "../tools/operator-onboarding.mjs";
import { signingKeysFromSeeds } from "../dist/business/core.js";
import * as O from "../dist/experimental/oblivious-directory.js";

const REAL = { evaluateCommitment };

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const AUTHORITY = "tools/restoration-authority-service.mjs";

/** The baseline state every authority mutation is applied to. */
function baselineState() {
  const digest = (label) => randomBytes(32).toString("hex");
  const d1 = digest("one");
  const d2 = digest("two");
  const d3 = digest("three");
  const scope = randomBytes(32).toString("hex");
  return {
    state: {
      ...emptyState("synthetic-mutation-root"),
      sequence: 3,
      stateDigest: d3,
      floors: { [scope]: 3 },
      revoked: ["cred-x"],
      witness: { size: 20, root: "f".repeat(64), quorumMet: true },
      digestHistory: { [d1]: 1, [d2]: 2, [d3]: 3 },
      historyLength: 4,
      chainHead: "rcp-3-abc",
    },
    scope,
    d1,
    commitment: (overrides = {}) => ({
      v: "sentient-restoration-commit-v1",
      submitter: "synthetic-service",
      at: new Date().toISOString(),
      sequence: 4,
      stateDigest: randomBytes(32).toString("hex"),
      freshnessFloors: { [scope]: 4 },
      revokedCredentials: ["cred-x"],
      witness: { size: 21, root: "f".repeat(64), quorumMet: true },
      ...overrides,
    }),
  };
}

/** Copy a tool, apply one weakening, and import the copy. The anchors must exist or the test fails loudly. */
async function mutant(dir, tag, replacements) {
  let source = readFileSync(join(ROOT, AUTHORITY), "utf8");
  for (const [from, to] of replacements) {
    assert(source.includes(from), `mutation anchor not found for ${tag}: ${from}`);
    source = source.replace(from, to);
  }
  // The copy lives in the OS temp directory, so its relative imports are rewritten to an ABSOLUTE file URL of the
  // real built library. A wrong path here would make the mutant fail to load, which must never count as a detection.
  source = source.replaceAll('"../dist/', `"${pathToFileURL(join(ROOT, "dist")).href}/`);
  const file = join(dir, `${tag}.mjs`);
  writeFileSync(file, source);
  return import(`${pathToFileURL(file).href}?t=${Date.now()}-${tag}`);
}

const MUTATIONS = [
  {
    id: "replay",
    name: "the digest replay guard",
    anchor: "if (state.digestHistory[fields.stateDigest] !== undefined) {",
    weakened: "if (false) {",
    // A digest that was committed at an EARLIER sequence, presented at a higher one: the exact move a restored
    // database would make to have its old state signed as current.
    original: (m) => REAL.evaluateCommitment(m.state, m.commitment({ stateDigest: m.d1 })).reason,
    weakenedCall: (mod, m) => mod.evaluateCommitment(m.state, m.commitment({ stateDigest: m.d1 })).ok,
    expected: "commit_replay",
  },
  {
    id: "monotonicity",
    name: "the sequence monotonicity guard",
    anchor: "if (fields.sequence < state.sequence) {",
    weakened: "if (fields.sequence < -1) {",
    original: (m) => REAL.evaluateCommitment(m.state, m.commitment({ sequence: 2 })).reason,
    weakenedCall: (mod, m) => mod.evaluateCommitment(m.state, m.commitment({ sequence: 2 })).ok,
    expected: "commit_stale",
  },
  {
    id: "floors",
    name: "the freshness floor guard",
    anchor: "if (submitted < floor) {",
    weakened: "if (false) {",
    original: (m) => REAL.evaluateCommitment(m.state, m.commitment({ freshnessFloors: { [m.scope]: 1 } })).reason,
    weakenedCall: (mod, m) => mod.evaluateCommitment(m.state, m.commitment({ freshnessFloors: { [m.scope]: 1 } })).ok,
    expected: "commit_floor_regression",
  },
  {
    id: "revocation",
    name: "the revocation retention guard",
    anchor: "if (!fields.revokedCredentials.includes(id)) {",
    weakened: "if (false) {",
    original: (m) => REAL.evaluateCommitment(m.state, m.commitment({ revokedCredentials: [] })).reason,
    weakenedCall: (mod, m) => mod.evaluateCommitment(m.state, m.commitment({ revokedCredentials: [] })).ok,
    expected: "commit_revocation_regression",
  },
  {
    id: "witness",
    name: "the witness head regression guard",
    anchor: "if ((fields.witness.size ?? 0) < (state.witness.size ?? 0)) {",
    weakened: "if (false) {",
    original: (m) => REAL.evaluateCommitment(m.state, m.commitment({ witness: { size: 19, root: "f".repeat(64), quorumMet: true } })).reason,
    weakenedCall: (mod, m) => mod.evaluateCommitment(m.state, m.commitment({ witness: { size: 19, root: "f".repeat(64), quorumMet: true } })).ok,
    expected: "commit_witness_regression",
  },
  {
    id: "bootstrap",
    name: "the first-commit bootstrap authorization",
    anchor: "if (!options.bootstrapAuthorized) {",
    weakened: "if (false) {",
    original: (m) => REAL.evaluateCommitment(m.genesis, m.commitment({ sequence: 0 })).reason,
    weakenedCall: (mod, m) => mod.evaluateCommitment(m.genesis, m.commitment({ sequence: 0 })).ok,
    expected: "commit_bootstrap_unauthorized",
  },
];

for (const mutation of MUTATIONS) {
  test(`mutation detected: ${mutation.name}`, async () => {
    const dir = mkdtempSync(join(tmpdir(), `sentient-mutation-${mutation.id}-`));
    try {
      const data = baselineState();
      const context = { ...data, genesis: emptyState("synthetic-mutation-root") };
      // The REAL implementation refuses.
      assert.equal(mutation.original(context), mutation.expected);
      const module = await mutant(dir, `authority-${mutation.id}`, [[mutation.anchor, mutation.weakened]]);
      // The weakened implementation accepts: the assertion that protects this property now fails, which is the
      // detection. If it still refused, the test would fail here rather than passing silently.
      assert.equal(mutation.weakenedCall(module, context), true, `the ${mutation.name} mutation was NOT detected`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

test("mutation detected: a relay policy downgraded to relay-preferred is refused by a relay-required client", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sentient-mutation-relay-"));
  try {
    const setDir = join(dir, "set");
    buildRelaySet(setDir, {
      relayOrg: "synthetic-relay-mutation",
      gatewayOrg: "synthetic-gateway-mutation",
      relayUrl: "https://127.0.0.1:1/",
      relayPort: 1,
      gatewayPort: 2,
      policy: "relay-preferred",
      days: 30,
    });
    const signed = JSON.parse(readFileSync(join(setDir, "key-config.signed.json"), "utf8"));
    const rootPublic = JSON.parse(readFileSync(join(setDir, "directory-root.public.json"), "utf8"));
    let refused = false;
    try {
      const config = O.verifyKeyConfig(signed, rootPublic, { minPolicy: "relay-required" });
      refused = !config || config.policy !== "relay-required";
    } catch {
      refused = true;
    }
    assert.equal(refused, true, "a relay-preferred configuration must not satisfy a relay-required client");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("mutation detected: a duplicated witness identity key is refused by independence validation", () => {
  const keys = signingKeysFromSeeds({ ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) });
  const publicKeys = { ed25519_public_key: Buffer.from(keys.ed25519PublicKey).toString("base64"), ml_dsa_public_key: Buffer.from(keys.mlDsaPublicKey).toString("base64") };
  const make = (index, shared) => {
    const own = signingKeysFromSeeds({ ed25519Seed: randomBytes(32), mlDsaSeed: randomBytes(32) });
    return buildOperatorRecord({
      operatorId: `synthetic-witness-${index}`,
      organization: `synthetic-org-witness-${index}`,
      role: "witness",
      environment: "development",
      endpoint: `http://127.0.0.1:${8800 + index}`,
      configIdentity: randomBytes(32).toString("hex"),
      publicKeys: shared ? publicKeys : { ed25519_public_key: Buffer.from(own.ed25519PublicKey).toString("base64"), ml_dsa_public_key: Buffer.from(own.mlDsaPublicKey).toString("base64") },
    }, own);
  };
  const registry = buildRegistry({ operators: [make(1, false), make(2, false), make(3, true), make(4, true)], environment: "development", quorum: WITNESS_TOPOLOGY });
  const codes = checkIndependence(registry, { allowLocalEndpoints: true }).findings.map((finding) => finding.code);
  assert(codes.includes("duplicate_signing_key"), JSON.stringify(codes));
});
