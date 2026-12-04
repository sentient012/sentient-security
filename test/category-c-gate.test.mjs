// Category C — MUTATION VERIFICATION of the coordinated release gate.
//
// A gate that has never been shown to fail is a checklist with an exit code. `scripts/cross-repo-gate.mjs` had no way
// to be exercised negatively, so "the release gate rejects inconsistent artifacts" was an assertion about code that had
// only ever run against a consistent tree.
//
// Here each of the 28 mandated rejection cases is a controlled negative fixture: a CLEAN claim/measurement pair that
// the gate accepts, mutated in exactly one respect, and the gate must refuse with that specific code. No real archive
// is modified, no signed historical manifest is touched, and no production signing evidence is created — the fixtures
// are synthetic objects in memory.
//
// The clean control is asserted first: a mutation suite whose control already fails proves nothing.
import test from "node:test";
import assert from "node:assert/strict";

import { verifyManifest, manifestDigest, canonicalize, REJECTION_CASES, MODES, MANIFEST_SCHEMA } from "../tools/category-c-gate.mjs";

const NOW = new Date("2026-12-04T12:00:00.000Z");
const CANDIDATE_SHA = "9".repeat(64);
const MEMBERS = ["LICENSE", "NOTICE", "README.md", "dist/encoding/index.js", "dist/encoding/index.d.ts", "package.json"];

/** A complete, internally consistent claim/measurement pair that the gate accepts in `prepublication`. */
function cleanPair() {
  const manifest = {
    schema: MANIFEST_SCHEMA,
    release: "0.13.0",
    payload: {
      security: {
        commit: "a".repeat(40),
        package: { name: "@sentient012/security", version: "0.13.0" },
        archive: { sha256: CANDIDATE_SHA, sha512: "b".repeat(128), size: 712158, members: [...MEMBERS] },
        exports: ["./package.json"],
        requiredExports: [],
        typeDeclarations: {},
      },
      consumers: {
        app: { commit: "c".repeat(40) },
        website: { commit: "d".repeat(40) },
      },
      lockfiles: { security: "1".repeat(64), app: "2".repeat(64), website: "3".repeat(64) },
      native: { hostBundleSha256: "4".repeat(64), bundles: [{ path: "modules/sentient-key-vault/android/src/main/assets/sentient-secret-host.js", sha256: "4".repeat(64) }] },
      browser: { workers: [{ path: "src/terminal/crypto/frameCryptoWorker.js", sha256: "5".repeat(64) }] },
      vendor: { sourceCandidateSha256: CANDIDATE_SHA, entries: [{ path: "deno.json", sha256: "6".repeat(64) }] },
      migrations: { versions: ["20261212008100", "20261212008300"] },
      requiredReceipts: ["security-suite"],
    },
    receipts: [
      {
        id: "security-suite",
        sha256: "7".repeat(64),
        startedAt: "2026-12-04T10:00:00.000Z",
        exitCode: 0,
        complete: true,
        subject: { candidateSha256: CANDIDATE_SHA, commits: { security: "a".repeat(40) } },
        inventory: { total: 3, passed: 3, failed: 0, skipped: 0, skips: [] },
      },
    ],
    approvals: {
      founder: { by: "founder", at: "2026-12-04T11:00:00.000Z" },
      independentAssessment: { by: "codex", at: "2026-12-04T11:30:00.000Z" },
    },
    states: {
      engineeringCandidate: true, locallyVerified: true, independentlyAssessed: true, founderApproved: true,
      signed: true, published: true, registryAdopted: false, deployed: false, physicalDeviceVerified: false,
    },
  };
  const actual = {
    security: { commit: "a".repeat(40), dirty: false },
    app: { commit: "c".repeat(40), dirty: false },
    website: { commit: "d".repeat(40), dirty: false },
    archive: { sha256: CANDIDATE_SHA, sha512: "b".repeat(128), size: 712158, members: [...MEMBERS], version: "0.13.0" },
    exports: ["./package.json"],
    typeDeclarations: {},
    lockfiles: { security: "1".repeat(64), app: "2".repeat(64), website: "3".repeat(64) },
    native: { hostBundleSha256: "4".repeat(64), bundles: [{ path: "modules/sentient-key-vault/android/src/main/assets/sentient-secret-host.js", sha256: "4".repeat(64) }] },
    browser: { workers: [{ path: "src/terminal/crypto/frameCryptoWorker.js", sha256: "5".repeat(64) }] },
    vendor: { entries: [{ path: "deno.json", sha256: "6".repeat(64) }] },
    migrations: { versions: ["20261212008100", "20261212008300"] },
    receipts: [{ id: "security-suite", sha256: "7".repeat(64) }],
    deno: { runs: [{ id: "franking", noCheck: false, noLock: false, frozenLockfile: true }] },
    registry: { publishedVersion: "0.13.0", publishedIntegritySha512: "b".repeat(128) },
    activation: { transparencyMode: "pinned-log", pgmMembershipEnabled: false, pgmIssuerKeyInstalled: false, relayRequired: false, relayOnlyCalling: false },
    consumersResolved: [{ id: "app", resolvedVersion: "0.13.0" }],
  };
  // The signature envelope is over the digest, so it can only be attached once the payload exists.
  manifest.signature = { digest: manifestDigest(manifest), path: "release-manifest-0.13.0.sig.json" };
  return { manifest, actual };
}

const codes = (result) => result.findings.filter((f) => f.level === "fail").map((f) => f.code);

test("gate mutation suite: the clean control is accepted", () => {
  const { manifest, actual } = cleanPair();
  const result = verifyManifest({ manifest, actual, mode: "prepublication", now: NOW });
  assert.deepEqual(codes(result), [], `clean control must produce no failures: ${JSON.stringify(result.findings)}`);
  assert.equal(result.ok, true);
  assert.equal(result.digest, manifestDigest(manifest));
  // Every declared rejection case is implemented by this gate.
  assert.equal(REJECTION_CASES.length, 28);
  for (const mode of MODES) assert.equal(MODES.includes(mode), true);
});

test("gate mutation suite: each mandated rejection case is detected", async (t) => {
  const mutations = [
    ["security-commit", "security-commit", (m, a) => { m.payload.security.commit = "e".repeat(40); }],
    ["application-commit", "application-commit", (m) => { m.payload.consumers.app.commit = "e".repeat(40); }],
    ["website-commit", "website-commit", (m) => { m.payload.consumers.website.commit = "e".repeat(40); }],
    ["dirty-source-tree", "dirty-source-tree", (_m, a) => { a.security.dirty = true; }],
    ["archive-digest", "archive-digest", (m) => { m.payload.security.archive.sha256 = "f".repeat(64); }],
    ["package-version", "package-version", (m) => { m.release = "0.12.0"; }],
    ["missing-package-member", "missing-package-member", (_m, a) => { a.archive.members = MEMBERS.filter((x) => x !== "NOTICE"); }],
    ["prohibited-package-member", "prohibited-package-member", (m, a) => {
      m.payload.security.archive.members.push(".env"); a.archive.members.push(".env");
    }],
    ["missing-export", "missing-export", (m) => { m.payload.security.requiredExports = ["./session/ratchet-state"]; }],
    ["type-declaration", "type-declaration", (m, a) => {
      m.payload.security.typeDeclarations = { "./kem": "0".repeat(64) }; a.typeDeclarations = { "./kem": "1".repeat(64) };
    }],
    ["dependency-lockfile", "dependency-lockfile", (_m, a) => { a.lockfiles.security = "0".repeat(64); }],
    ["native-host-artifact", "native-host-artifact", (_m, a) => { a.native.hostBundleSha256 = "0".repeat(64); }],
    ["browser-worker-artifact", "browser-worker-artifact", (_m, a) => { a.browser.workers[0].sha256 = "0".repeat(64); }],
    ["vendor-artifact", "vendor-artifact", (_m, a) => { a.vendor.entries[0].sha256 = "0".repeat(64); }],
    ["missing-migration", "missing-migration", (_m, a) => { a.migrations.versions = ["20261212008100"]; }],
    ["unexpected-migration", "unexpected-migration", (_m, a) => { a.migrations.versions = ["20261212008100", "20261212008300", "20261212009999"]; }],
    ["missing-receipt", "missing-receipt", (_m, a) => { a.receipts = []; }],
    ["stale-receipt", "stale-receipt", (m) => { m.receipts[0].startedAt = "2026-11-01T10:00:00.000Z"; }],
    ["failed-receipt", "failed-receipt", (m) => { m.receipts[0].exitCode = 1; }],
    ["incomplete-receipt", "incomplete-receipt", (m) => { m.receipts[0].complete = false; }],
    ["unexplained-skip", "unexplained-skip", (m) => {
      m.receipts[0].inventory = { total: 3, passed: 2, failed: 0, skipped: 1, skips: [{ name: "X (skipped)" }] };
    }],
    ["deno-no-check", "deno-no-check", (_m, a) => { a.deno.runs[0].noCheck = true; }],
    ["deno-frozen-lockfile", "deno-frozen-lockfile", (_m, a) => { a.deno.runs[0].frozenLockfile = false; }],
    // A registry mismatch is only meaningful once something is published, so this fixture runs in
    // postpublication mode. Running it in prepublication would test nothing: the gate must NOT fail on a registry
    // it has not started using yet.
    ["registry-mismatch", "registry-mismatch", (_m, a) => { a.registry.publishedVersion = "0.12.0"; }, "postpublication"],
    ["founder-authorization", "founder-authorization", (m) => { m.approvals.founder = null; }],
    ["signing-evidence", "signing-evidence", (m) => {
      delete m.signature;
      m.states = { ...m.states, signed: false, published: false, registryAdopted: false, deployed: false };
    }],
    ["independent-approval", "independent-approval", (m) => { m.approvals.independentAssessment = null; }],
    ["prohibited-activation", "prohibited-activation", (_m, a) => { a.activation.transparencyMode = "witnessed"; }],
  ];

  assert.deepEqual(mutations.map((x) => x[0]), REJECTION_CASES, "the suite covers exactly the 28 mandated cases, in order");

  for (const [name, expected, mutate, mode = "prepublication"] of mutations) {
    await t.test(`rejects ${name}`, () => {
      const { manifest, actual } = cleanPair();
      mutate(manifest, actual);
      // A mutation that moves the payload invalidates the envelope's digest; re-attach it so each fixture isolates
      // exactly ONE defect instead of accidentally also tripping the signature check.
      if (manifest.signature) manifest.signature.digest = manifestDigest(manifest);
      const result = verifyManifest({ manifest, actual, mode, now: NOW });
      assert.equal(result.ok, false, `${name} must be refused`);
      assert.ok(codes(result).includes(expected), `expected code ${expected}, got ${JSON.stringify(codes(result))}`);
    });
  }
});

test("gate modes: development reports external gaps as pending, publication modes refuse them", () => {
  const { manifest, actual } = cleanPair();
  // A development candidate genuinely has no founder approval, no signature and no publication yet.
  const dev = { ...manifest, approvals: {}, states: { ...manifest.states, signed: false, published: false, registryAdopted: false, deployed: false } };
  delete dev.signature;
  const devResult = verifyManifest({ manifest: dev, actual: { ...actual, registry: {} }, mode: "development", now: NOW });
  assert.equal(devResult.ok, true, "development mode must not fail on approvals it cannot have");
  assert.ok(devResult.findings.some((f) => f.code === "founder-authorization" && f.level === "pending"));
  assert.ok(devResult.findings.some((f) => f.code === "signing-evidence" && f.level === "pending"));

  // The SAME state in a publication mode is a failure, not a warning: a development flag is not a publication bypass.
  for (const mode of ["prepublication", "postpublication", "consumer-adoption", "deployment"]) {
    const r = verifyManifest({ manifest: dev, actual: { ...actual, registry: {} }, mode, now: NOW });
    assert.equal(r.ok, false, `${mode} must refuse an unsigned, unapproved manifest`);
    assert.ok(codes(r).includes("founder-authorization"));
    assert.ok(codes(r).includes("signing-evidence"));
  }
});

test("gate modes: development still enforces artifact and evidence integrity", () => {
  const { manifest, actual } = cleanPair();
  const dev = { ...manifest, approvals: {}, states: { ...manifest.states, signed: false, published: false, registryAdopted: false, deployed: false } };
  delete dev.signature;
  // Removing an approval is allowed in development; a wrong archive digest is not.
  const tampered = verifyManifest({ manifest: { ...dev, payload: { ...dev.payload, security: { ...dev.payload.security, archive: { ...dev.payload.security.archive, sha256: "f".repeat(64) } } } }, actual: { ...actual, registry: {} }, mode: "development", now: NOW });
  assert.equal(tampered.ok, false, "a development run that cannot prove its own artifact is still a failure");
  assert.ok(codes(tampered).includes("archive-digest"));
});

test("gate states: a later release state cannot be claimed without the earlier one", () => {
  const { manifest, actual } = cleanPair();
  const forged = { ...manifest, states: { ...manifest.states, signed: false, published: true } };
  const r = verifyManifest({ manifest: forged, actual, mode: "prepublication", now: NOW });
  assert.equal(r.ok, false);
  assert.ok(codes(r).includes("state-coherence"), JSON.stringify(codes(r)));
});

test("gate: a receipt authorizes only the exact source and candidate it was collected against", () => {
  const { manifest, actual } = cleanPair();
  // Same receipt id, same log digest, but collected against a DIFFERENT candidate: it must not authorize this one.
  const moved = JSON.parse(JSON.stringify(manifest));
  moved.receipts[0].subject.candidateSha256 = "0".repeat(64);
  moved.signature.digest = manifestDigest(moved);
  const r = verifyManifest({ manifest: moved, actual, mode: "prepublication", now: NOW });
  assert.equal(r.ok, false);
  assert.ok(codes(r).includes("stale-receipt"));
});

test("gate: canonical serialisation is order-independent, so a digest is reproducible", () => {
  assert.equal(canonicalize({ b: 1, a: 2 }), '{"a":2,"b":1}');
  assert.equal(canonicalize({ a: 2, b: 1 }), canonicalize({ b: 1, a: 2 }));
  const { manifest } = cleanPair();
  const reordered = Object.fromEntries(Object.entries(manifest).reverse());
  assert.equal(manifestDigest(manifest), manifestDigest(reordered), "reordering keys must not change the digest");
  // And the digest does not cover itself or the envelope, so it is not circular.
  assert.equal(manifestDigest({ ...manifest, manifestDigest: "x" }), manifestDigest(manifest));
});

test("gate: an unknown mode authorizes nothing", () => {
  const { manifest, actual } = cleanPair();
  const r = verifyManifest({ manifest, actual, mode: "deploy-now", now: NOW });
  assert.equal(r.ok, false);
  assert.ok(codes(r).includes("mode"));
});
