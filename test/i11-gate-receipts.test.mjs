// Category I11 — REGRESSION COVERAGE FOR THE RELEASE-GATE RECEIPT MECHANISM.
//
// The defect this file exists for: the Category C gate is satisfied only by durable receipts for the exact artifact and
// sources it is asked about, and that receipt directory used to be produced by an out-of-band copy step in the
// reconciliation procedure. A second verification pass that did not repeat the step handed the gate a directory that
// did not exist, and the gate reported twenty `missing-receipt` failures against a candidate that had actually been
// verified. The orchestrator now materialises its own receipt directory from the stage results of the run; this file
// asserts the properties that make that evidence rather than paperwork:
//
//   * valid receipts are generated and discovered;
//   * a missing mandatory receipt refuses;
//   * an incorrect SOURCE identity refuses;
//   * an incorrect ARTIFACT identity refuses;
//   * stale evidence refuses;
//   * incomplete or interrupted verification cannot satisfy a mandatory requirement;
//   * nothing is fabricated: a stage that did not pass, or a log whose digest moved, produces no receipt at all.
//
// Fixtures are synthetic — temporary directories, tiny invented manifests and stage results. No repository, archive,
// database, device or real suite is touched, and no receipt is ever copied forward from a different configuration.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { gateReceiptContract, materializeGateReceipts } from "../tools/i11-orchestrator.mjs";
import { MANIFEST_SCHEMA, verifyManifest } from "../tools/category-c-gate.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "..");
const orchestrator = path.join(repo, "tools", "i11-orchestrator.mjs");
const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

const NOW = new Date("2026-12-07T12:00:00.000Z");
const COMMITS = { security: "a".repeat(40), app: "b".repeat(40), website: "d".repeat(40) };
const CANDIDATE_SHA = "c".repeat(64);
const MEMBERS = ["LICENSE", "dist/index.js", "package.json"];
const HOST_SHA = "4".repeat(64);
const RECEIPT_LOG_SHA = "7".repeat(64);

/* --- claim / measurement fixtures ------------------------------------------------------------------------- */

/** The claim: a development manifest describing exactly this artifact and these sources. */
function claim({ receipts = [], expectedReceipts = [], payload = {} } = {}) {
  return {
    schema: MANIFEST_SCHEMA,
    release: "0.13.0",
    classification: { development: true, final: false },
    payload: {
      security: {
        commit: COMMITS.security,
        package: { name: "@sentient012/security", version: "0.13.0" },
        archive: { sha256: CANDIDATE_SHA, sha512: "e".repeat(128), size: 842295, members: [...MEMBERS] },
        exports: ["./package.json"],
        requiredExports: [],
        typeDeclarations: {},
      },
      consumers: { app: { commit: COMMITS.app }, website: { commit: COMMITS.website } },
      lockfiles: { security: "1".repeat(64), app: "2".repeat(64), website: "3".repeat(64) },
      native: { hostBundleSha256: HOST_SHA, bundles: [] },
      browser: { workers: [] },
      vendor: { sourceCandidateSha256: CANDIDATE_SHA, entries: [] },
      migrations: { versions: ["20261212008100", "20261212008300"] },
      requiredReceipts: receipts.filter((r) => r.complete && r.exitCode === 0).map((r) => r.id),
      expectedReceipts,
      ...payload,
    },
    receipts,
    approvals: {},
    states: {
      engineeringCandidate: true,
      locallyVerified: true,
      independentlyAssessed: false,
      founderApproved: false,
      signed: false,
      published: false,
      registryAdopted: false,
      deployed: false,
      physicalDeviceVerified: false,
    },
  };
}

/** The measurement: what the gate actually observed on disk. */
function measurement({ receipts = [], receiptIndex = null } = {}) {
  return {
    security: { commit: COMMITS.security, dirty: false },
    app: { commit: COMMITS.app, dirty: false },
    website: { commit: COMMITS.website, dirty: false },
    archive: { sha256: CANDIDATE_SHA, sha512: "e".repeat(128), size: 842295, members: [...MEMBERS], version: "0.13.0" },
    exports: ["./package.json"],
    typeDeclarations: {},
    receipts: receipts.map((r) => ({ id: r.id, sha256: r.sha256 })),
    receiptIndex,
    lockfiles: { security: "1".repeat(64), app: "2".repeat(64), website: "3".repeat(64) },
    native: { hostBundleSha256: HOST_SHA, bundles: [] },
    browser: { workers: [] },
    vendor: { entries: [] },
    migrations: { versions: ["20261212008100", "20261212008300"] },
    activation: { transparencyMode: "pinned-log" },
  };
}

const goodReceipt = (over = {}) => ({
  id: "security-library-regression",
  sha256: RECEIPT_LOG_SHA,
  startedAt: "2026-12-07T11:00:00.000Z",
  exitCode: 0,
  complete: true,
  subject: { candidateSha256: CANDIDATE_SHA, commits: { ...COMMITS } },
  inventory: { total: 3, passed: 3, failed: 0, skipped: 0, skips: [] },
  ...over,
});

const codes = (result) => result.findings.filter((f) => f.level === "fail").map((f) => f.code);
const finding = (result, code) => result.findings.find((f) => f.level === "fail" && f.code === code) ?? null;

/* --- the control ------------------------------------------------------------------------------------------- */

test("gate receipts: the consistent claim/measurement control is accepted", () => {
  const receipts = [goodReceipt()];
  const result = verifyManifest({
    manifest: claim({ receipts, expectedReceipts: [receipts[0].id] }),
    actual: measurement({ receipts }),
    mode: "development",
    now: NOW,
  });
  // A mutation suite whose control already fails proves nothing, so the control is asserted first.
  assert.deepEqual(codes(result), []);
  assert.equal(result.ok, true);
});

/* --- 1. valid receipts are discovered ---------------------------------------------------------------------- */

test("gate receipts: a receipt present on disk is discovered and matched by digest", () => {
  const receipts = [goodReceipt()];
  const result = verifyManifest({
    manifest: claim({ receipts, expectedReceipts: [receipts[0].id] }),
    actual: measurement({ receipts }),
    mode: "development",
    now: NOW,
  });
  assert.equal(result.ok, true);
  const mismatched = verifyManifest({
    manifest: claim({ receipts, expectedReceipts: [receipts[0].id] }),
    actual: measurement({ receipts: [goodReceipt({ sha256: "0".repeat(64) })] }),
    mode: "development",
    now: NOW,
  });
  // The log on disk is not the log the manifest describes: that is an incomplete receipt, not a pass.
  assert.ok(codes(mismatched).includes("incomplete-receipt"));
});

/* --- 2. a missing mandatory receipt refuses ---------------------------------------------------------------- */

test("gate receipts: a required receipt with no durable log refuses", () => {
  const receipts = [goodReceipt()];
  const result = verifyManifest({
    manifest: claim({ receipts, expectedReceipts: [receipts[0].id] }),
    actual: measurement({ receipts: [] }),
    mode: "development",
    now: NOW,
  });
  assert.equal(result.ok, false);
  assert.ok(codes(result).includes("missing-receipt"));
});

test("gate receipts: an expected mandatory stage that produced no receipt at all still refuses", () => {
  // The weakening this closes: derive `requiredReceipts` only from receipts that exist, and a stage that failed or was
  // never run quietly stops being required.
  const result = verifyManifest({
    manifest: claim({ receipts: [], expectedReceipts: ["security-library-regression"] }),
    actual: measurement({ receipts: [] }),
    mode: "development",
    now: NOW,
  });
  assert.equal(result.ok, false);
  const hit = finding(result, "missing-receipt");
  assert.ok(hit);
  assert.match(hit.detail, /mandatory verification stage/);
});

/* --- 3. an incorrect source identity refuses --------------------------------------------------------------- */

test("gate receipts: a receipt collected against a different source commit refuses", () => {
  const stolen = goodReceipt({ subject: { candidateSha256: CANDIDATE_SHA, commits: { ...COMMITS, security: "f".repeat(40) } } });
  const result = verifyManifest({
    manifest: claim({ receipts: [stolen], expectedReceipts: [stolen.id] }),
    actual: measurement({ receipts: [stolen] }),
    mode: "development",
    now: NOW,
  });
  assert.equal(result.ok, false);
  const hit = finding(result, "stale-receipt");
  assert.ok(hit);
  assert.match(hit.detail, /names security/);
});

test("gate receipts: a receipt index naming a different commit refuses", () => {
  const receipts = [goodReceipt()];
  const result = verifyManifest({
    manifest: claim({ receipts, expectedReceipts: [receipts[0].id] }),
    actual: measurement({
      receipts,
      receiptIndex: {
        candidate: { sha256: CANDIDATE_SHA },
        sources: { security: "f".repeat(40), app: COMMITS.app, website: COMMITS.website },
        rows: [{ id: receipts[0].id, expectedReceipt: true, receipt: true }],
      },
    }),
    mode: "development",
    now: NOW,
  });
  assert.equal(result.ok, false);
  assert.ok(codes(result).includes("stale-receipt"));
});

/* --- 4. an incorrect artifact identity refuses ------------------------------------------------------------- */

test("gate receipts: a receipt collected against a different artifact refuses", () => {
  const foreign = goodReceipt({ subject: { candidateSha256: "9".repeat(64), commits: { ...COMMITS } } });
  const result = verifyManifest({
    manifest: claim({ receipts: [foreign], expectedReceipts: [foreign.id] }),
    actual: measurement({ receipts: [foreign] }),
    mode: "development",
    now: NOW,
  });
  assert.equal(result.ok, false);
  assert.ok(codes(result).includes("stale-receipt"));
});

test("gate receipts: a receipt index produced against a different artifact refuses", () => {
  const receipts = [goodReceipt()];
  const result = verifyManifest({
    manifest: claim({ receipts, expectedReceipts: [receipts[0].id] }),
    actual: measurement({
      receipts,
      receiptIndex: {
        candidate: { sha256: "9".repeat(64) },
        sources: { ...COMMITS },
        rows: [{ id: receipts[0].id, expectedReceipt: true, receipt: true }],
      },
    }),
    mode: "development",
    now: NOW,
  });
  assert.equal(result.ok, false);
  assert.ok(codes(result).includes("stale-receipt"));
});

/* --- 5. stale evidence refuses ----------------------------------------------------------------------------- */

test("gate receipts: evidence older than the freshness limit refuses", () => {
  const old = goodReceipt({ startedAt: "2026-12-01T00:00:00.000Z" });
  const result = verifyManifest({
    manifest: claim({ receipts: [old], expectedReceipts: [old.id] }),
    actual: measurement({ receipts: [old] }),
    mode: "development",
    now: NOW,
  });
  assert.equal(result.ok, false);
  const hit = finding(result, "stale-receipt");
  assert.ok(hit);
  assert.match(hit.detail, /h old/);
});

/* --- 6. incomplete or interrupted verification cannot satisfy ---------------------------------------------- */

test("gate receipts: an interrupted run leaves no receipt, and the missing evidence still refuses", () => {
  const out = mkdtempSync(path.join(tmpdir(), "i11-gate-interrupt-"));
  try {
    mkdirSync(path.join(out, "logs"), { recursive: true });
    const text = "$ node --test\n# tests 4\n# pass 1\n";
    writeFileSync(path.join(out, "logs", "slow-suite.log"), text);
    const plan = materializeGateReceipts({
      stageResults: [{ id: "slow-suite", category: "synthetic", mandatory: true, status: "interrupted", exitCode: 1, log: "logs/slow-suite.log", logDigest: sha256(text) }],
      definitions: new Map([["slow-suite", { steps: [["node", "-e", ""]], timeoutSeconds: 1 }]]),
      out,
      candidate: { sha256: CANDIDATE_SHA, bytes: 842295 },
      claimed: COMMITS,
    });
    assert.equal(plan.index.summary.materialized, 0);
    assert.equal(plan.index.rows[0].expectedReceipt, true);
    assert.equal(plan.index.rows[0].receipt, false);
    assert.match(plan.index.rows[0].reason, /interrupted/);
    assert.equal(existsSync(path.join(out, "gate-receipts", "slow-suite.log")), false);
    assert.equal(existsSync(path.join(out, "gate-receipts", "slow-suite.exit")), false);
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

test("gate receipts: an unfinished or failed receipt refuses even when its assertions passed", () => {
  const unfinished = goodReceipt({ complete: false, startedAt: "2026-12-07T11:00:00.000Z" });
  const incomplete = verifyManifest({
    manifest: claim({ receipts: [unfinished], expectedReceipts: [unfinished.id] }),
    actual: measurement({ receipts: [unfinished] }),
    mode: "development",
    now: NOW,
  });
  assert.equal(incomplete.ok, false);
  assert.ok(codes(incomplete).includes("incomplete-receipt"));

  const failed = goodReceipt({ exitCode: 1 });
  const failedResult = verifyManifest({
    manifest: claim({ receipts: [failed], expectedReceipts: [failed.id] }),
    actual: measurement({ receipts: [failed] }),
    mode: "development",
    now: NOW,
  });
  assert.equal(failedResult.ok, false);
  assert.ok(codes(failedResult).includes("failed-receipt"));

  const unexplained = goodReceipt({ inventory: { total: 3, passed: 2, failed: 0, skipped: 1, skips: [{ name: "x" }] } });
  const unexplainedResult = verifyManifest({
    manifest: claim({ receipts: [unexplained], expectedReceipts: [unexplained.id] }),
    actual: measurement({ receipts: [unexplained] }),
    mode: "development",
    now: NOW,
  });
  assert.equal(unexplainedResult.ok, false);
  assert.ok(codes(unexplainedResult).includes("unexplained-skip"));
});

/* --- what may and may not become a receipt ---------------------------------------------------------------- */

test("gate receipts: the materialisation contract excludes refusals, optional stages and non-passes", () => {
  const passed = { id: "s", status: "passed", mandatory: true, log: "logs/s.log", exitCode: 0 };
  const definition = { steps: [["node", "-e", ""]] };
  assert.deepEqual(gateReceiptContract(passed, definition), { expected: true, materialized: true, reason: "mandatory verification stage passed" });
  // A refusal contract exits non-zero when it SUCCEEDS: it is not a test outcome and must not enter the receipt set.
  assert.equal(gateReceiptContract({ ...passed, exitCode: 1 }, { ...definition, expectExit: "nonzero" }).materialized, false);
  // An optional stage is not release evidence.
  assert.equal(gateReceiptContract({ ...passed, mandatory: false }, definition).materialized, false);
  // A mandatory stage that did not pass is still EXPECTED - it simply has no receipt, so the gate refuses.
  const failed = gateReceiptContract({ ...passed, status: "failed", exitCode: 1 }, definition);
  assert.equal(failed.materialized, false);
  assert.equal(failed.expected, true);
  // A builtin or external stage has no log; its evidence is the orchestrator receipt itself.
  assert.equal(gateReceiptContract({ id: "b", status: "passed", mandatory: true }, { builtin: "candidate-integrity" }).expected, false);
  assert.equal(gateReceiptContract({ id: "e", status: "blocked-external", mandatory: true }, { external: true }).expected, false);
});

test("gate receipts: a log whose digest moved is never copied into a receipt", () => {
  const out = mkdtempSync(path.join(tmpdir(), "i11-gate-digest-"));
  try {
    mkdirSync(path.join(out, "logs"), { recursive: true });
    writeFileSync(path.join(out, "logs", "suite.log"), "tampered\n");
    const plan = materializeGateReceipts({
      stageResults: [{ id: "suite", category: "synthetic", mandatory: true, status: "passed", exitCode: 0, log: "logs/suite.log", logDigest: sha256("original\n") }],
      definitions: new Map([["suite", { steps: [["node", "-e", ""]] }]]),
      out,
    });
    assert.equal(plan.index.summary.materialized, 0);
    assert.equal(plan.index.rows[0].expectedReceipt, true);
    assert.match(plan.index.rows[0].reason, /digest/);
    assert.equal(existsSync(path.join(out, "gate-receipts", "suite.log")), false);
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

test("gate receipts: a receipt left by an earlier pass is not left behind for the gate to read", () => {
  const out = mkdtempSync(path.join(tmpdir(), "i11-gate-stale-"));
  try {
    mkdirSync(path.join(out, "logs"), { recursive: true });
    mkdirSync(path.join(out, "gate-receipts"), { recursive: true });
    writeFileSync(path.join(out, "gate-receipts", "previous-run.log"), "old evidence\n");
    writeFileSync(path.join(out, "gate-receipts", "previous-run.exit"), "EXIT=0\n");
    const text = "# tests 1\n# pass 1\n";
    writeFileSync(path.join(out, "logs", "suite.log"), text);
    materializeGateReceipts({
      stageResults: [{ id: "suite", category: "synthetic", mandatory: true, status: "passed", exitCode: 0, log: "logs/suite.log", logDigest: sha256(text) }],
      definitions: new Map([["suite", { steps: [["node", "-e", ""]] }]]),
      out,
    });
    assert.equal(existsSync(path.join(out, "gate-receipts", "previous-run.log")), false);
    assert.equal(existsSync(path.join(out, "gate-receipts", "suite.log")), true);
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

/* --- end to end: the orchestrator materialises the gate's receipts, with no out-of-band step --------------- */

const gitInit = (dir) => {
  mkdirSync(dir, { recursive: true });
  execFileSync("git", ["-C", dir, "init", "-q"], { stdio: "ignore" });
  execFileSync("git", ["-C", dir, "config", "user.email", "i11-gate@example.invalid"]);
  execFileSync("git", ["-C", dir, "config", "user.name", "I11 gate test"]);
  execFileSync("git", ["-C", dir, "commit", "--allow-empty", "-q", "-m", "fixture"], { stdio: "ignore" });
  return execFileSync("git", ["-C", dir, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
};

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

const fixture = () => {
  const dir = mkdtempSync(path.join(tmpdir(), "i11-gate-e2e-"));
  const commits = {
    security: gitInit(path.join(dir, "security")),
    app: gitInit(path.join(dir, "app")),
    website: gitInit(path.join(dir, "website")),
  };
  const tgz = makeCandidate(dir);
  const bytes = readFileSync(tgz);
  const receipt = path.join(dir, "RECEIPT.json");
  writeFileSync(receipt, JSON.stringify({
    schema: "sentient-i11-candidate-v1",
    source: { requestedCommit: commits.security, resolvedCommit: commits.security, head: commits.security, worktreeClean: true, dirtyEntries: [] },
    build: {
      packageVersion: "0.13.0",
      lockfile: { sha256: sha256("lock"), bytes: 4 },
      buildCommands: ["node tools/clean.mjs"],
      hostBundle: { bytes: 14, sha256: sha256("// host bundle\n") },
      typescript: "Version 5.9.3",
      node: process.version,
      npm: "11.0.0",
    },
    artifact: { path: tgz, filename: "candidate.tgz", bytes: bytes.length, sha256: sha256(bytes), sha512Integrity: `sha512-${createHash("sha512").update(bytes).digest("base64")}` },
    inventory: { members: 4, digest: sha256("inventory") },
  }, null, 2));
  return { dir, commits, tgz, receipt, out: path.join(dir, "out") };
};

const writeStages = (fx, stages) => {
  const file = path.join(fx.dir, "stages.json");
  writeFileSync(file, JSON.stringify({ schema: "sentient-i11-orchestrator-stages-v1", version: 1, stages }, null, 2));
  return file;
};

const runOrchestrator = (fx, stagesPath) => {
  const args = [
    orchestrator,
    "--candidate", fx.tgz,
    "--candidate-receipt", fx.receipt,
    "--security", path.join(fx.dir, "security"),
    "--app", path.join(fx.dir, "app"),
    "--website", path.join(fx.dir, "website"),
    "--security-commit", fx.commits.security,
    "--app-commit", fx.commits.app,
    "--website-commit", fx.commits.website,
    "--stages", stagesPath,
    "--out", fx.out,
  ];
  try {
    return { exit: 0, stdout: execFileSync(process.execPath, args, { encoding: "utf8", timeout: 120000 }) };
  } catch (error) {
    return { exit: typeof error.status === "number" ? error.status : 1, stdout: `${error.stdout ?? ""}${error.stderr ?? ""}` };
  }
};

// The stage that failed in the real run because this directory did not exist: it reads the receipt of the stage that
// ran before it, and fails loudly if the orchestrator did not materialise it.
const RECEIPT_READER = [
  "const fs = require('node:fs');",
  "const [log, exit] = [process.argv[1], process.argv[2]];",
  "if (!fs.existsSync(log)) { console.error('no gate receipt was materialised at ' + log); process.exit(1); }",
  "if (!fs.existsSync(exit)) { console.error('no exit code was recorded at ' + exit); process.exit(1); }",
  "if (!fs.readFileSync(log, 'utf8').includes('# pass 2')) { console.error('the receipt is not this stage log'); process.exit(1); }",
  "if (!/^EXIT=0/.test(fs.readFileSync(exit, 'utf8'))) { console.error('the receipt records a non-zero exit'); process.exit(1); }",
  "console.log('# tests 1');console.log('# pass 1');",
].join("\n");

test("gate receipts: the orchestrator materialises the receipt directory the gate stage reads", () => {
  const fx = fixture();
  try {
    const stages = writeStages(fx, [
      { id: "synthetic-suite", title: "synthetic", category: "synthetic", repo: "app", steps: [["node", "-e", "console.log('# tests 2');console.log('# pass 2')"]], mandatory: true },
      { id: "receipt-reader", title: "reads the gate receipts", category: "release-gate", repo: "app", steps: [["node", "-e", RECEIPT_READER, "{{out}}/gate-receipts/synthetic-suite.log", "{{out}}/gate-receipts/synthetic-suite.exit"]], mandatory: true },
    ]);
    const { exit, stdout } = runOrchestrator(fx, stages);
    assert.equal(exit, 0, stdout);
    assert.equal(existsSync(path.join(fx.out, "gate-receipts", "synthetic-suite.log")), true);
    assert.equal(readFileSync(path.join(fx.out, "gate-receipts", "synthetic-suite.exit"), "utf8").trim(), "EXIT=0");
    const receipt = JSON.parse(readFileSync(path.join(fx.out, "orchestrator-receipt.json"), "utf8"));
    assert.equal(receipt.gateReceipts.materialized, 2);
    assert.equal(receipt.gateReceipts.expected, 2);
    const index = JSON.parse(readFileSync(path.join(fx.out, "gate-receipts", "INDEX.json"), "utf8"));
    assert.deepEqual(index.rows.filter((r) => r.receipt).map((r) => r.id), ["synthetic-suite", "receipt-reader"]);
    assert.equal(index.candidate.sha256, receipt.artifact.sha256);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("gate receipts: a deferred stage runs after the evidence stages, whatever order the manifest lists", () => {
  const fx = fixture();
  try {
    const stages = writeStages(fx, [
      // Declared FIRST and required to run LAST. This is the exact shape that failed in the real run: the gate was
      // listed before four stages that produce the receipts it reads, so it refused four receipts that were written
      // immediately afterwards.
      { id: "deferred-reader", title: "reads later evidence", category: "release-gate", deferred: true, repo: "app", steps: [["node", "-e", RECEIPT_READER, "{{out}}/gate-receipts/later-suite.log", "{{out}}/gate-receipts/later-suite.exit"]], mandatory: true },
      { id: "later-suite", title: "evidence", category: "synthetic", repo: "app", steps: [["node", "-e", "console.log('# tests 2');console.log('# pass 2')"]], mandatory: true },
    ]);
    const { exit, stdout } = runOrchestrator(fx, stages);
    assert.equal(exit, 0, stdout);
    const receipt = JSON.parse(readFileSync(path.join(fx.out, "orchestrator-receipt.json"), "utf8"));
    const order = receipt.stages.map((s) => s.id);
    assert.ok(order.indexOf("later-suite") < order.indexOf("deferred-reader"), `deferred stage ran too early: ${order.join(", ")}`);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});

test("gate receipts: a mandatory stage that failed is still expected, and produces no receipt", () => {
  const fx = fixture();
  try {
    const stages = writeStages(fx, [
      { id: "failing-suite", title: "fails", category: "synthetic", repo: "app", steps: [["node", "-e", "console.log('# tests 2');console.log('# fail 2');process.exit(1)"]], mandatory: true },
    ]);
    const { exit } = runOrchestrator(fx, stages);
    assert.equal(exit, 1);
    const index = JSON.parse(readFileSync(path.join(fx.out, "gate-receipts", "INDEX.json"), "utf8"));
    const row = index.rows.find((r) => r.id === "failing-suite");
    assert.equal(row.expectedReceipt, true);
    assert.equal(row.receipt, false);
    assert.equal(existsSync(path.join(fx.out, "gate-receipts", "failing-suite.log")), false);
  } finally {
    rmSync(fx.dir, { recursive: true, force: true });
  }
});
