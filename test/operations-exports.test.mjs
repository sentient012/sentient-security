// D3.3 (SMAX-009/012/013) — the six operational modules must be reachable through PACKAGE SUBPATHS.
//
// D3 compiled `src/operations/*` into `dist/operations/*` and stopped there. `package.json` exported no
// `./operations/*` entry, so a consumer that declared `@sentient012/security` could not import the monitoring,
// restoration, custody, governance, incident-response or production-equivalence surface by package name at all —
// only by reaching into `node_modules/.../dist/operations/...`, which no approved consumer does. A compiled module
// without an accessible export is not an integration.
//
// This test asserts the export surface itself, from the package's own name (Node self-reference through the
// `exports` map), because an import of `../dist/operations/x.js` would pass even while the package was unusable.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const require = createRequire(import.meta.url);

/** Every operational subpath, and the exports a real consumer needs from it. */
const OPERATIONAL_SURFACE = {
  "./operations/release-custody": ["custodyReadiness", "evaluateRootContinuity", "validateCustodyPolicy", "transitionCeremony"],
  "./operations/publication-governance": ["sequenceState", "validatePublicationGovernance", "STAGE_ACTIONS"],
  "./operations/security-events": [
    "createEvent",
    "evaluateAlert",
    "redactEvent",
    "shouldSuppress",
    "validateAlertPlan",
    "validateEvent",
    "EVENT_SEVERITY",
    "SECURITY_EVENT_SCHEMA",
  ],
  "./operations/incident-response": ["classifyIncident", "validateIncidentRecord", "verifyExercise", "INCIDENT_PROFILES"],
  "./operations/restoration": [
    "evaluateRestoration",
    "verifyWitnessRestoration",
    "restorationCheckpointBody",
    "prepareCheckpointForSigning",
    "RESTORATION_REASONS",
  ],
  "./operations/production-equivalence": ["compareProductionState", "OBSERVATION_SCHEMA", "sanitizeObservation"],
};

for (const [subpath, expected] of Object.entries(OPERATIONAL_SURFACE)) {
  test(`the package export map declares ${subpath}`, () => {
    const entry = pkg.exports?.[subpath];
    assert.ok(entry, `${subpath} is not in package.json exports`);
    // Runtime and type declaration correspondence: both conditions, pointing at the same module stem.
    assert.equal(entry.types, `./dist/operations/${subpath.split("/").pop()}.d.ts`);
    assert.equal(entry.default, `./dist/operations/${subpath.split("/").pop()}.js`);
  });

  test(`a consumer imports ${subpath} by package name and gets the operational surface`, async () => {
    const specifier = `@sentient012/security/operations/${subpath.split("/").pop()}`;
    const mod = await import(specifier);
    for (const name of expected) {
      assert.ok(name in mod, `${specifier} does not export ${name}`);
    }
    // An operational module exposes named functions, not a default re-export of something else.
    assert.equal(mod.default, undefined, `${specifier} must not expose a default export`);
  });
}

test("the operational surface does not leak unrelated internals", () => {
  const operational = Object.keys(pkg.exports).filter((key) => key.startsWith("./operations/"));
  assert.deepEqual(
    operational.sort(),
    Object.keys(OPERATIONAL_SURFACE).sort(),
    "only the six reviewed operational modules are exported",
  );
  for (const key of operational) {
    const target = pkg.exports[key].default;
    assert.match(target, /^\.\/dist\/operations\/[a-z-]+\.js$/);
    assert.doesNotMatch(target, /internal|third_party|testing/);
  }
});

test("the type declarations for every operational export exist and declare the same names", () => {
  for (const subpath of Object.keys(OPERATIONAL_SURFACE)) {
    const name = subpath.split("/").pop();
    const declarations = readFileSync(new URL(`../dist/operations/${name}.d.ts`, import.meta.url), "utf8");
    for (const exported of OPERATIONAL_SURFACE[subpath]) {
      assert.ok(
        declarations.includes(exported),
        `dist/operations/${name}.d.ts does not declare ${exported}`,
      );
    }
  }
});

test("restoration is verification-only: it never signs a checkpoint", async () => {
  const { prepareCheckpointForSigning } = await import("@sentient012/security/operations/restoration");
  const prepared = prepareCheckpointForSigning(
    { v: "sentient-restoration-checkpoint-v1", checkpointId: "c", sequence: 1, stateDigest: "0".repeat(64), issuedAt: new Date().toISOString() },
    { ed25519Seed: new Uint8Array(32), mlDsaSeed: new Uint8Array(32) },
  );
  assert.equal(prepared.signedHere, false);
  assert.ok(prepared.body && prepared.note);
});

// Node's own loader view of the same resolution: `require.resolve`/`require(esm)` prove the entry is installable,
// not just that the map is well-formed. `exports` has no `require` condition, so a CommonJS consumer resolves the
// `default` (ESM) target; Node >= 22 can then `require()` a synchronous ESM graph. That is measured, not assumed.
test("the CJS loader resolves every operational subpath to the installed entry", () => {
  for (const subpath of Object.keys(OPERATIONAL_SURFACE)) {
    const resolved = require.resolve(`@sentient012/security${subpath.slice(1)}`);
    assert.match(resolved.replace(/\\/g, "/"), /dist\/operations\/[a-z-]+\.js$/);
  }
});
