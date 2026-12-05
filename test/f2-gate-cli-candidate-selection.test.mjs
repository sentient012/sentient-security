/*
 * F2: the release-gate CLI's candidate selection.
 *
 * Category E found that `--candidate=PATH` did not select anything: `opt()` read only the space-separated form, so the
 * run fell back to the built-in archive and still printed a verdict — a report about a package nobody had named. And a
 * `--candidate` that disagreed with `SENTIENT_CANDIDATE_TGZ` was resolved by precedence rather than refused.
 *
 * These are the CLI's own cases: which archive is measured, and what happens when the request is contradictory or
 * points at nothing. They assert on the archive digest the gate actually measured, not on an exit code alone, because
 * exit 1 is also what a mismatched manifest produces.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

const SECURITY = process.env.SENTIENT_SECURITY_REPO || "D:/Sentient/sentient-security";
const RELEASE = process.env.SENTIENT_RELEASE_DIR || "D:/Sentient/npm-release";
const GATE = path.join(SECURITY, "tools/category-c-gate.mjs");
const CANDIDATE_F = path.join(RELEASE, "candidate-0.13.0-category-f/sentient012-security-0.13.0.tgz");
const MANIFEST = path.join(RELEASE, "release-manifest-0.13.0-category-d3-3.json");
const skip = !existsSync(GATE) || !existsSync(CANDIDATE_F) || !existsSync(MANIFEST);

/** Runs the gate; never throws, so the assertions can look at exit code AND output. */
function run(args, env = {}) {
  const base = { ...process.env, ...env };
  // The environment must not select a candidate unless the case says so.
  if (!("SENTIENT_CANDIDATE_TGZ" in env)) delete base.SENTIENT_CANDIDATE_TGZ;
  try {
    const stdout = execFileSync(process.execPath, [GATE, ...args], { encoding: "utf8", env: base, stdio: ["ignore", "pipe", "pipe"] });
    return { code: 0, out: stdout };
  } catch (error) {
    return { code: error.status ?? -1, out: `${error.stdout ?? ""}${error.stderr ?? ""}` };
  }
}

const sha256 = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");

test("F2 CLI: --candidate=PATH selects exactly that archive", { skip }, () => {
  const digest = sha256(CANDIDATE_F);
  const result = run(["--mode=development", `--manifest=${MANIFEST}`, `--candidate=${CANDIDATE_F}`]);
  assert.notEqual(result.code, 2, "the CLI accepted the archive and reached the manifest");
  assert.ok(!/no candidate archive/.test(result.out), "it is not complaining about a missing archive");
  assert.ok(result.out.includes(digest), `the measured archive is the one named on the command line (${digest.slice(0, 16)}…)`);
});

test("F2 CLI: SENTIENT_CANDIDATE_TGZ alone selects the archive", { skip }, () => {
  const digest = sha256(CANDIDATE_F);
  const result = run(["--mode=development", `--manifest=${MANIFEST}`], { SENTIENT_CANDIDATE_TGZ: CANDIDATE_F });
  assert.notEqual(result.code, 2);
  assert.ok(result.out.includes(digest), "the environment-selected archive is measured");
});

test("F2 CLI: the same archive by flag and environment is accepted", { skip }, () => {
  const digest = sha256(CANDIDATE_F);
  const result = run(["--mode=development", `--manifest=${MANIFEST}`, `--candidate=${CANDIDATE_F}`], { SENTIENT_CANDIDATE_TGZ: CANDIDATE_F });
  assert.notEqual(result.code, 2);
  assert.ok(result.out.includes(digest));
});

test("F2 CLI: CONFLICTING flag and environment are refused, not resolved by precedence", { skip }, () => {
  const other = path.join(RELEASE, "candidate-0.13.0-category-e/sentient012-security-0.13.0.tgz");
  const result = run(["--mode=development", `--manifest=${MANIFEST}`, `--candidate=${CANDIDATE_F}`], { SENTIENT_CANDIDATE_TGZ: other });
  assert.equal(result.code, 2, "contradictory selection is a refusal, not a guess");
  assert.match(result.out, /name different archives/);
});

test("F2 CLI: a missing archive is refused", { skip }, () => {
  const result = run(["--mode=development", `--manifest=${MANIFEST}`, `--candidate=${path.join(RELEASE, "no-such-candidate.tgz")}`]);
  assert.equal(result.code, 2);
  assert.match(result.out, /no candidate archive/);
});

test("F2 CLI: the wrong archive cannot stand in for the manifest's", { skip }, () => {
  const other = path.join(RELEASE, "candidate-0.13.0-category-e/sentient012-security-0.13.0.tgz");
  const digest = sha256(other);
  const result = run(["--mode=development", `--manifest=${MANIFEST}`, `--candidate=${other}`]);
  assert.equal(result.code, 1, "a development run still enforces the artifact it measures");
  assert.ok(result.out.includes(digest), "and it measured the archive that was named");
  assert.match(result.out, /\[archive-digest\]/);
});

test("F2 CLI: a bare --candidate with no value does not silently select the default", { skip }, () => {
  const result = run(["--mode=development", `--manifest=${MANIFEST}`, "--candidate"]);
  // `--candidate` followed by nothing takes the built-in default, which the manifest does not describe: either way the
  // run must not pretend the request named an archive.
  assert.notEqual(result.code, 0);
});
