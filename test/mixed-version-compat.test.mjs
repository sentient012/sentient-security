/*
 * B2 requirement 4 — mixed-version consumer verification, as a test.
 *
 * This suite does not re-implement anything: it executes `tools/mixed-version-compat.mjs` as a SUBPROCESS against the
 * two real archives and asserts on the runner's exit code and on the receipt it wrote. That is deliberate — the claim
 * under test is "an old consumer and a new consumer, actually run", so the evidence has to come from a process that
 * staged and executed them, not from an assertion inside one module.
 *
 * It skips with an explicit reason when either archive is absent, and caches its staging work outside every
 * repository so repeated runs are cheap.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ROOT = path.join(import.meta.dirname, "..");
const RUNNER = path.join(ROOT, "tools", "mixed-version-compat.mjs");

/** The published 0.12.0 archive and the coordinated development candidate, with their recorded digests. */
const OLD = {
  path: "D:/Sentient/npm-release/sentient012-security-0.12.0-final-native-boundary.tgz",
  sha256: "4100cb3f85a6758acdf220ecb1411a3cc5eaa749ffdc91ac14cb05c737f6be0b",
};
const NEW = {
  path: "D:/Sentient/npm-release/candidate-0.13.0-category-c-integration/sentient012-security-0.13.0.tgz",
  sha256: "92658a706dc630b24117f611bf524699abd4731314004c53ab7e8935cd30a948",
};

const missing = [OLD, NEW].filter((a) => !fs.existsSync(a.path)).map((a) => a.path);
const skip = missing.length ? `release archive not present: ${missing.join(", ")}` : false;

const sha256 = (file) => createHash("sha256").update(fs.readFileSync(file)).digest("hex");
const work = process.env.SENTIENT_MIXED_VERSION_WORK || path.join(os.tmpdir(), "sentient-mixed-version-compat");

function run(args) {
  try {
    const stdout = execFileSync(process.execPath, [RUNNER, ...args], { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    return { code: 0, stdout };
  } catch (error) {
    return { code: error.status ?? -1, stdout: `${error.stdout ?? ""}${error.stderr ?? ""}` };
  }
}

test("mixed-version: the two archives are the exact recorded artifacts", { skip }, () => {
  assert.equal(sha256(OLD.path), OLD.sha256, "the published 0.12.0 archive must be the recorded one");
  assert.equal(sha256(NEW.path), NEW.sha256, "the candidate archive must be the recorded one");
});

test("mixed-version: an old and a current consumer are actually executed against each other", { skip, timeout: 600_000 }, (t) => {
  const receiptPath = path.join(work, "receipt.json");
  fs.rmSync(receiptPath, { force: true });
  const result = run([
    "--old", OLD.path, "--new", NEW.path,
    "--expect-old-sha256", OLD.sha256, "--expect-new-sha256", NEW.sha256,
    "--work", work, "--json", receiptPath,
  ]);
  assert.equal(result.code, 0, `the runner must pass every scenario:\n${result.stdout}`);
  const receipt = JSON.parse(fs.readFileSync(receiptPath, "utf8"));
  t.diagnostic(`${receipt.scenarios.filter((s) => s.ok).length}/${receipt.scenarios.length} scenarios passed`);

  for (const scenario of receipt.scenarios) assert.ok(scenario.ok, `${scenario.id}: ${scenario.detail}`);

  // The capability matrix is MEASURED from the installed packages, not declared.
  assert.deepEqual(receipt.capabilities.added, ["./session/checkpoint-state", "./session/ratchet-state", "./session/retention"]);
  assert.deepEqual(receipt.capabilities.removed, [], "0.13.0 must not remove a capability 0.12.0 had");

  // The two wire protocols still interoperate in both directions.
  const interop = receipt.scenarios.find((s) => s.id === "session-cross-version-interop");
  assert.match(interop.detail, /0\.13\.0→0\.12\.0 "from-the-0\.13\.0-side"/);
  assert.match(interop.detail, /0\.12\.0→0\.13\.0 "from-the-0\.12\.0-side"/);

  // THE KEY RESULT: a 0.13.0 versioned session row is refused by 0.12.0, for decrypt AND encrypt, and is not
  // misinterpreted. `accepted: true` here would be a silent-privacy-downgrade defect.
  assert.equal(receipt.mixedVersionRow.oldConsumerDecrypt.accepted, false, "0.12.0 must refuse a newer storage schema");
  assert.equal(receipt.mixedVersionRow.oldConsumerDecrypt.code, "version", "the refusal is the old build's own error code");
  const encryptCase = receipt.scenarios.find((s) => s.id === "versioned-row-old-consumer-encrypt");
  assert.match(encryptCase.detail, /REFUSED/);

  // An old client that is behind must not skip forward, and must not read a newer epoch.
  const ahead = receipt.scenarios.find((s) => s.id === "old-client-refuses-epoch-ahead");
  assert.match(ahead.detail, /wrong_chain/);
  const stale = receipt.scenarios.find((s) => s.id === "offline-old-client-cannot-read-new-epoch");
  assert.match(stale.detail, /wrong_chain/);
});

test("mixed-version: a wrong expected digest is refused before anything is executed", { skip, timeout: 120_000 }, () => {
  const wrong = "0".repeat(64);
  const result = run(["--old", OLD.path, "--new", NEW.path, "--expect-new-sha256", wrong, "--work", work]);
  assert.equal(result.code, 1, "a mismatched archive digest must fail the run");
  assert.match(result.stdout, /SHA-256 .* != expected/, "the failure names the digest mismatch");
});
