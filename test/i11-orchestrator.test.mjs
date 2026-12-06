// Category I11 — regression tests for the cross-repository regression orchestrator itself.
//
// The orchestrator's job is to make "a mandatory test did not run" impossible to report as a pass. That property is
// what these tests exercise, with synthetic fixtures only: a throwaway git repository, a throwaway stage manifest, a
// throwaway candidate archive built with tar. No real suite, repository, database or package is touched.
//
// Covered (Part VII §28): successful verification · failed verification · missing receipt · incorrect artifact
// identity · incorrect source identity · skipped/absent mandatory test · interrupted verification · stale evidence ·
// concurrent repository change during the run · reuse of a valid prior receipt.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  evaluateExpectation,
  parseTestCounts,
  substitute,
  verifyIdentities,
} from "../tools/i11-orchestrator.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "..");
const orchestrator = path.join(repo, "tools", "i11-orchestrator.mjs");
const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

const gitInit = (dir) => {
  mkdirSync(dir, { recursive: true });
  execFileSync("git", ["-C", dir, "init", "-q"], { stdio: "ignore" });
  execFileSync("git", ["-C", dir, "config", "user.email", "i11-test@example.invalid"]);
  execFileSync("git", ["-C", dir, "config", "user.name", "I11 test"]);
  execFileSync("git", ["-C", dir, "commit", "--allow-empty", "-q", "-m", "fixture"], { stdio: "ignore" });
  return execFileSync("git", ["-C", dir, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
};

/** A minimal candidate archive: package.json plus the native host member the integrity stage looks for. */
const makeCandidate = (dir) => {
  const staging = path.join(dir, "package");
  mkdirSync(path.join(staging, "dist", "host"), { recursive: true });
  writeFileSync(path.join(staging, "package.json"), JSON.stringify({ name: "@sentient012/security", version: "0.13.0", main: "dist/index.js", exports: { ".": { types: "./dist/index.d.ts", default: "./dist/index.js" } } }));
  writeFileSync(path.join(staging, "dist", "index.js"), "export {};\n");
  writeFileSync(path.join(staging, "dist", "index.d.ts"), "export {};\n");
  writeFileSync(path.join(staging, "dist", "host", "sentient-secret-host.js"), "// host bundle\n");
  const tgz = path.join(dir, "candidate.tgz");
  execFileSync("tar", ["--force-local", "-czf", tgz, "-C", dir, "package"], { stdio: "ignore" });
  return tgz;
};

const makeReceipt = (dir, tgz, securityCommit, over = {}) => {
  const bytes = readFileSync(tgz);
  const receipt = {
    schema: "sentient-i11-candidate-v1",
    source: { requestedCommit: securityCommit, resolvedCommit: securityCommit, head: securityCommit, worktreeClean: true, dirtyEntries: [] },
    build: {
      packageVersion: "0.13.0",
      lockfile: { sha256: sha256("lock"), bytes: 4 },
      buildCommands: ["node tools/clean.mjs"],
      hostBundle: { bytes: 14, sha256: sha256("// host bundle\n") },
      typescript: "Version 5.9.3",
      node: process.version,
      npm: "11.0.0",
    },
    artifact: {
      path: tgz,
      filename: path.basename(tgz),
      bytes: bytes.length,
      sha256: sha256(bytes),
      sha512Integrity: `sha512-${createHash("sha512").update(bytes).digest("base64")}`,
    },
    inventory: { members: 4, digest: sha256("inventory") },
  };
  const merged = { ...receipt, ...over };
  const file = path.join(dir, "RECEIPT.json");
  writeFileSync(file, JSON.stringify(merged, null, 2));
  return file;
};

const writeStages = (dir, stages, name = "stages.json") => {
  const file = path.join(dir, name);
  writeFileSync(file, JSON.stringify({ schema: "sentient-i11-orchestrator-stages-v1", version: 1, stages }, null, 2));
  return file;
};

const run = (args, opts = {}) => {
  try {
    const stdout = execFileSync(process.execPath, [orchestrator, ...args], { encoding: "utf8", env: process.env, timeout: opts.timeout ?? 120000 });
    return { exit: 0, stdout };
  } catch (error) {
    return { exit: typeof error.status === "number" ? error.status : 1, stdout: `${error.stdout ?? ""}${error.stderr ?? ""}` };
  }
};

const fixture = () => {
  const dir = mkdtempSync(path.join(tmpdir(), "i11-orch-"));
  const security = path.join(dir, "security");
  const app = path.join(dir, "app");
  const website = path.join(dir, "website");
  const commits = { security: gitInit(security), app: gitInit(app), website: gitInit(website) };
  const tgz = makeCandidate(dir);
  const receipt = makeReceipt(dir, tgz, commits.security);
  return { dir, security, app, website, commits, tgz, receipt, out: path.join(dir, "out") };
};

const baseArgs = (fx, stagesPath, extra = []) => [
  "--candidate", fx.tgz,
  "--candidate-receipt", fx.receipt,
  "--security", fx.security,
  "--app", fx.app,
  "--website", fx.website,
  "--security-commit", fx.commits.security,
  "--app-commit", fx.commits.app,
  "--website-commit", fx.commits.website,
  "--stages", stagesPath,
  "--out", fx.out,
  ...extra,
];

const readReceipt = (fx) => JSON.parse(readFileSync(path.join(fx.out, "orchestrator-receipt.json"), "utf8"));
const stageOf = (receipt, id) => receipt.stages.find((s) => s.id === id);

/* --- pure helpers ----------------------------------------------------------------------------------------- */

test("parseTestCounts reads both reporter formats and refuses to invent counts", () => {
  assert.deepEqual(parseTestCounts("ℹ tests 12\nℹ pass 10\nℹ fail 1\nℹ skipped 1"), { total: 12, passed: 10, failed: 1, skipped: 1, cancelled: null, todo: null });
  assert.deepEqual(parseTestCounts("# tests 3\n# pass 3\n# fail 0\n# skip 0"), { total: 3, passed: 3, failed: 0, skipped: 0, cancelled: null, todo: null });
  assert.equal(parseTestCounts("no summary here"), null);
});

test("evaluateExpectation distinguishes an expected refusal from a crash", () => {
  assert.equal(evaluateExpectation(0, 0).ok, true);
  assert.equal(evaluateExpectation(1, 0).ok, false);
  assert.equal(evaluateExpectation(1, "nonzero").ok, true);
});

test("an unknown placeholder token is an error, not an empty string", () => {
  assert.equal(substitute("{{candidate}}/x", { candidate: "a" }), "a/x");
  assert.throws(() => substitute("{{nope}}", {}), /unknown token/);
});

test("verifyIdentities refuses a dirty tree, and reports it when explicitly allowed", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "i11-id-"));
  try {
    const head = gitInit(dir);
    writeFileSync(path.join(dir, "untracked.txt"), "x");
    const strict = verifyIdentities({ repos: { app: dir }, claimed: { app: head } });
    assert.equal(strict.ok, false);
    assert.match(strict.problems.join(" "), /uncommitted/);
    const allowed = verifyIdentities({ repos: { app: dir }, claimed: { app: head }, allowDirty: true });
    assert.equal(allowed.ok, true);
    assert.equal(allowed.measured.app.dirty, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/* --- end to end -------------------------------------------------------------------------------------------- */

test("a passing run is reported as passed, with the artifact and sources it verified", () => {
  const fx = fixture();
  try {
    const stages = writeStages(fx.dir, [
      { id: "candidate-integrity", title: "candidate", category: "release-integrity", builtin: "candidate-integrity", mandatory: true },
      { id: "package-exports", title: "exports", category: "release-integrity", builtin: "package-exports", mandatory: true },
      { id: "build-provenance", title: "provenance", category: "supply-chain", builtin: "build-provenance", mandatory: true },
      { id: "synthetic-suite", title: "synthetic", category: "synthetic", repo: "app", steps: [["node", "-e", "console.log('# tests 3');console.log('# pass 3')"]], mandatory: true },
    ]);
    const { exit, stdout } = run(baseArgs(fx, stages));
    assert.equal(exit, 0, stdout);
    const receipt = readReceipt(fx);
    assert.equal(receipt.overallOutcome, "development-verification-passed");
    assert.equal(stageOf(receipt, "synthetic-suite").status, "passed");
    assert.equal(stageOf(receipt, "synthetic-suite").counts.total, 3);
    assert.equal(receipt.artifact.sha256, sha256(readFileSync(fx.tgz)));
    assert.equal(receipt.identities.claimed.security, fx.commits.security);
    assert.equal(receipt.classification.publicationAuthorized, false);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("a failing stage fails the run even when later stages pass", () => {
  const fx = fixture();
  try {
    const stages = writeStages(fx.dir, [
      { id: "cdc-suite", title: "fails", category: "synthetic", repo: "app", steps: [["node", "-e", "console.log('# tests 2');console.log('# fail 2');process.exit(1)"]], mandatory: true },
      { id: "later-suite", title: "passes", category: "synthetic", repo: "app", steps: [["node", "-e", "console.log('# tests 1');console.log('# pass 1')"]], mandatory: true },
    ]);
    const { exit } = run(baseArgs(fx, stages));
    assert.equal(exit, 1);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "cdc-suite").status, "failed");
    assert.equal(stageOf(receipt, "later-suite").status, "passed");
    assert.equal(receipt.overallOutcome, "development-verification-failed");
    assert.deepEqual(receipt.summary.unsatisfiedMandatory.map((s) => s.id), ["cdc-suite"]);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("a missing candidate receipt is blocked-environment, never a pass", () => {
  const fx = fixture();
  try {
    const stages = writeStages(fx.dir, [
      { id: "candidate-integrity", title: "candidate", category: "release-integrity", builtin: "candidate-integrity", mandatory: true },
    ]);
    const args = baseArgs(fx, stages).map((a) => (a === fx.receipt ? path.join(fx.dir, "nope.json") : a));
    const { exit } = run(args);
    assert.equal(exit, 1);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "candidate-integrity").status, "blocked-environment");
    assert.equal(receipt.overallOutcome, "development-verification-incomplete");
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("an artifact that does not match its receipt fails the integrity stage", () => {
  const fx = fixture();
  try {
    const stale = makeReceipt(fx.dir, fx.tgz, fx.commits.security, {
      artifact: { path: fx.tgz, filename: "candidate.tgz", bytes: 999, sha256: "0".repeat(64), sha512Integrity: "sha512-AAAA" },
    });
    const stages = writeStages(fx.dir, [
      { id: "candidate-integrity", title: "candidate", category: "release-integrity", builtin: "candidate-integrity", mandatory: true },
    ]);
    const args = baseArgs(fx, stages).map((a) => (a === fx.receipt ? stale : a));
    const { exit } = run(args);
    assert.equal(exit, 1);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "candidate-integrity").status, "failed");
    assert.match(stageOf(receipt, "candidate-integrity").detail, /sha256|bytes/);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("a claimed source commit that is not the repository HEAD fails the identity stage", () => {
  const fx = fixture();
  try {
    const stages = writeStages(fx.dir, []);
    const args = baseArgs(fx, stages).map((a) => (a === fx.commits.security ? "f".repeat(40) : a));
    const { exit } = run(args);
    assert.equal(exit, 1);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "source-identity").status, "failed");
    assert.match(stageOf(receipt, "source-identity").detail, /not the claimed source/);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("a mandatory suite that cannot run is not-applicable, and that is not a pass", () => {
  const fx = fixture();
  try {
    const stages = writeStages(fx.dir, [
      { id: "absent-mandatory-suite", title: "absent", category: "synthetic", repo: "app", files: { dir: ".", patterns: ["nothing-*.test.mjs"] }, mandatory: true },
    ]);
    const { exit } = run(baseArgs(fx, stages));
    assert.equal(exit, 1);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "absent-mandatory-suite").status, "not-applicable");
    assert.equal(receipt.overallOutcome, "development-verification-incomplete");
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("a stage that exceeds its timeout is interrupted, not failed-or-passed", () => {
  const fx = fixture();
  try {
    const stages = writeStages(fx.dir, [
      { id: "slow-suite", title: "slow", category: "synthetic", repo: "app", timeoutSeconds: 1, steps: [["node", "-e", "setTimeout(() => {}, 8000)"]], mandatory: true },
    ]);
    const { exit } = run(baseArgs(fx, stages));
    assert.equal(exit, 1);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "slow-suite").status, "interrupted");
    assert.equal(receipt.overallOutcome, "development-verification-failed");
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("a prior receipt is reused only while its inputs and artifact are unchanged", () => {
  const fx = fixture();
  try {
    const v1 = writeStages(fx.dir, [
      { id: "synthetic-suite", title: "synthetic", category: "synthetic", repo: "app", steps: [["node", "-e", "console.log('# tests 1');console.log('# pass 1')"]], mandatory: true },
    ], "stages-v1.json");
    assert.equal(run(baseArgs(fx, v1)).exit, 0);
    const prior = path.join(fx.out, "orchestrator-receipt.json");

    // Identical input: the completed stage is reused rather than re-run.
    assert.equal(run(baseArgs(fx, v1, ["--resume", prior])).exit, 0);
    const reused = readReceipt(fx);
    assert.equal(stageOf(reused, "synthetic-suite").reused, true);

    // Changed stage definition under the same sources and artifact: the old result must not be reused.
    const v2 = writeStages(fx.dir, [
      { id: "synthetic-suite", title: "synthetic (changed)", category: "synthetic", repo: "app", steps: [["node", "-e", "console.log('# tests 2');console.log('# pass 2')"]], mandatory: true },
    ], "stages-v2.json");
    assert.equal(run(baseArgs(fx, v2, ["--resume", prior])).exit, 0);
    const rerun = readReceipt(fx);
    assert.notEqual(stageOf(rerun, "synthetic-suite").reused, true);
    assert.match(stageOf(rerun, "synthetic-suite").detail, /invalidated/);
    assert.equal(stageOf(rerun, "synthetic-suite").counts.total, 2);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("a repository that moves during the run is detected and fails the receipt", () => {
  const fx = fixture();
  try {
    const committer = path.join(fx.dir, "commit-during-run.cjs");
    writeFileSync(committer, [
      "const { execFileSync } = require('node:child_process');",
      `execFileSync('git', ['-C', ${JSON.stringify(fx.app)}, 'commit', '--allow-empty', '-q', '-m', 'moved']);`,
      "console.log('# tests 1');console.log('# pass 1');",
    ].join("\n"));
    const stages = writeStages(fx.dir, [
      { id: "moving-suite", title: "moves the repo", category: "synthetic", repo: "app", steps: [["node", committer]], mandatory: true },
    ]);
    const { exit } = run(baseArgs(fx, stages));
    assert.equal(exit, 1);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "moving-suite").status, "passed");
    assert.equal(stageOf(receipt, "source-identity-stability").status, "failed");
    assert.deepEqual(receipt.identities.movedDuringRun, ["app"]);
    assert.equal(receipt.overallOutcome, "development-verification-failed");
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("external stages are blocked-external and count against a mandatory pass", () => {
  const fx = fixture();
  try {
    const stages = writeStages(fx.dir, [
      { id: "physical-device-verification", title: "devices", category: "native", external: true, externalReason: "no hardware", mandatory: true },
    ]);
    const { exit } = run(baseArgs(fx, stages));
    assert.equal(exit, 1);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "physical-device-verification").status, "blocked-external");
    assert.equal(receipt.overallOutcome, "development-verification-incomplete");
    assert.deepEqual(receipt.summary.externalBlocked, ["physical-device-verification"]);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

/* --- Part IV §12/§38: isolated consumer resolution -------------------------------------------------------- */

test("a consumer stage without a candidate fails instead of measuring the installed package", () => {
  const fx = fixture();
  try {
    const stages = writeStages(fx.dir, [
      { id: "consumer-suite", title: "consumer", category: "application", repo: "app", files: { dir: ".", patterns: ["*.test.mjs"] }, consumerPackage: { requireExports: ["./session/checkpoint-state"] }, mandatory: true },
    ]);
    // The harness must exist here, or this test would exercise the missing-harness branch instead.
    mkdirSync(path.join(fx.security, "tools"), { recursive: true });
    writeFileSync(path.join(fx.security, "tools", "i11-consumer-harness.mjs"), "");
    // Everything except --candidate: the point is that the stage cannot silently resolve the consumer's own install.
    const args = baseArgs(fx, stages).filter((a, i, all) => a !== "--candidate" && all[i - 1] !== "--candidate");
    const { exit } = run(args);
    assert.equal(exit, 1);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "consumer-suite").status, "failed");
    assert.match(stageOf(receipt, "consumer-suite").detail, /needs --candidate/);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("a consumer stage with no harness fails rather than falling back to the published install", () => {
  const fx = fixture();
  try {
    writeFileSync(path.join(fx.app, "sample.test.mjs"), "import test from 'node:test';test('x',()=>{});");
    const stages = writeStages(fx.dir, [
      { id: "consumer-suite", title: "consumer", category: "application", repo: "app", files: { dir: ".", patterns: ["*.test.mjs"] }, consumerPackage: {}, mandatory: true },
    ]);
    const args = baseArgs(fx, stages).map((a) => (a === fx.security ? path.join(fx.dir, "no-harness") : a));
    const { exit } = run(args);
    assert.equal(exit, 1);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "consumer-suite").status, "failed");
    assert.match(stageOf(receipt, "consumer-suite").detail, /which does not exist/);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

/* --- Part X §36/§38: snapshot evidence vs final evidence -------------------------------------------------- */

const movementFixture = () => {
  const fx = fixture();
  const committer = path.join(fx.dir, "commit-during-run.cjs");
  writeFileSync(committer, [
    "const { execFileSync } = require('node:child_process');",
    `execFileSync('git', ['-C', ${JSON.stringify(fx.app)}, 'commit', '--allow-empty', '-q', '-m', 'moved']);`,
    "console.log('# tests 1');console.log('# pass 1');",
  ].join(String.fromCharCode(10)));
  const stages = writeStages(fx.dir, [
    { id: "moving-suite", title: "moves the repo", category: "synthetic", repo: "app", steps: [["node", committer]], mandatory: true },
  ]);
  return { fx, stages };
};

test("a declared snapshot stays valid when a repository advances afterwards", () => {
  const { fx, stages } = movementFixture();
  try {
    const { exit } = run(baseArgs(fx, stages, ["--snapshot"]));
    assert.equal(exit, 0);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "source-identity-stability").status, "passed");
    assert.deepEqual(stageOf(receipt, "source-identity-stability").snapshot.advancedAfterRun, ["app"]);
    assert.deepEqual(receipt.identities.movedDuringRun, ["app"]);
    // It is a snapshot, not a final run, and the receipt must not claim otherwise.
    assert.equal(receipt.classification.final, false);
    assert.equal(receipt.overallOutcome, "development-verification-passed");
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("the same movement fails a final run even when a snapshot was declared", () => {
  const { fx, stages } = movementFixture();
  try {
    const { exit } = run(baseArgs(fx, stages, ["--snapshot", "--final"]));
    assert.equal(exit, 1);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "source-identity-stability").status, "failed");
    assert.equal(stageOf(receipt, "source-identity-stability").snapshot.declared, false);
    assert.equal(receipt.classification.final, true);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("the compatibility manifest accepts a short claimed SHA that prefixes the full recorded one", () => {
  const fx = fixture();
  try {
    const manifest = path.join(fx.dir, "manifest.json");
    writeFileSync(manifest, JSON.stringify({
      classification: { final: false },
      payload: {
        security: { archive: { sha256: sha256(readFileSync(fx.tgz)) }, commit: fx.commits.security },
        app: { commit: fx.commits.app },
        website: { commit: fx.commits.website },
      },
    }));
    const stages = writeStages(fx.dir, [
      { id: "compatibility-manifest-verification", title: "manifest", category: "compatibility", builtin: "compatibility-manifest", mandatory: true },
    ]);
    const short = fx.commits.app.slice(0, 12);
    const args = baseArgs(fx, stages, ["--manifest", manifest]).map((a) => (a === fx.commits.app ? short : a));
    const { exit } = run(args);
    assert.equal(exit, 0);
    const receipt = readReceipt(fx);
    assert.equal(stageOf(receipt, "compatibility-manifest-verification").status, "passed");
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});
