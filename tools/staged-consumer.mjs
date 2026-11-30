#!/usr/bin/env node
// Staged consumer dependency resolution (sentient-0.12.0 Task 6, Phase 7).
//
// The consumers (`sentient-app`, `sentient-website`) pin the PUBLISHED version in package.json, so their Node tests
// resolve `@sentient012/security` from node_modules — which is 0.11.0 until 0.12.0 is published. Final 0.12.0
// verification must not be a claim about package metadata: it has to execute the 0.12.0 implementation.
//
// This tool installs the staged tarball into a consumer's node_modules WITHOUT touching package.json or the lockfile
// (`npm install --no-save --no-package-lock`), verifies what actually resolved, records an identity receipt, and can
// restore the pinned published state afterwards. Nothing here publishes anything or writes an unpublished version into
// a manifest.
//
//   node tools/staged-consumer.mjs install  --consumer ../sentient-app [--tarball ../npm-release/sentient012-security-0.12.0.tgz]
//   node tools/staged-consumer.mjs identity --consumer ../sentient-app [--expect 0.12.0]
//   node tools/staged-consumer.mjs verify   --consumer ../sentient-app --expect 0.12.0
//   node tools/staged-consumer.mjs restore  --consumer ../sentient-app
//
// `identity` writes (or, with --print, prints) a JSON receipt binding the resolved version, module path, tarball
// digest, implementation-file digests and the consumer's source commit. `verify` fails when the resolved version or an
// implementation digest differs from the staged package, which is what makes a test run provably 0.12.0.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const action = args[0];
const value = (name, fallback = null) => {
  const i = args.indexOf(`--${name}`);
  return i > -1 && args[i + 1] && !args[i + 1].startsWith("--") ? args[i + 1] : fallback;
};
const has = (name) => args.includes(`--${name}`);

if (!["install", "identity", "verify", "restore"].includes(action)) {
  console.error("usage: staged-consumer.mjs <install|identity|verify|restore> --consumer <dir> [--tarball <tgz>] [--expect <version>] [--print]");
  process.exit(2);
}

const consumer = resolve(root, value("consumer", "../sentient-app"));
const tarball = resolve(root, value("tarball", "../npm-release/sentient012-security-0.12.0.tgz"));
const expectedVersion = value("expect", JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version);
const evidenceDir = resolve(root, value("evidence", "../audit-reports/evidence-0.12.0-final-internal-closure"));
const PACKAGE = "@sentient012/security";
/** Implementation files whose digests identify which build is executing (not just the version string). */
const IMPLEMENTATION_FILES = ["dist/experimental/franking.js", "dist/business/core.js", "dist/host/sentient-secret-host.js", "dist/experimental/key-vault.js"];

const sha256 = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
const npm = process.platform === "win32" ? "npm.cmd" : "npm";

function run(command, argv, cwd) {
  const result = spawnSync(command, argv, { cwd, encoding: "utf8", shell: process.platform === "win32" });
  if (result.status !== 0) {
    throw new Error(`${command} ${argv.join(" ")} failed (${result.status})\n${result.stdout || ""}${result.stderr || ""}`);
  }
  return result;
}

function gitCommit(dir) {
  try {
    const result = spawnSync("git", ["-C", dir, "rev-parse", "HEAD"], { encoding: "utf8" });
    return result.status === 0 ? result.stdout.trim() : null;
  } catch {
    return null;
  }
}

function pinnedVersion() {
  const manifest = JSON.parse(readFileSync(join(consumer, "package.json"), "utf8"));
  return manifest.dependencies?.[PACKAGE] ?? null;
}

/** Resolve the package the way the consumer's own code does, then read what is on disk. */
function identity() {
  const resolvedManifest = join(consumer, "node_modules", PACKAGE, "package.json");
  if (!existsSync(resolvedManifest)) throw new Error(`${PACKAGE} is not installed in ${consumer}`);
  const pkg = JSON.parse(readFileSync(resolvedManifest, "utf8"));
  const pkgDir = dirname(resolvedManifest);
  const files = {};
  for (const rel of IMPLEMENTATION_FILES) {
    const path = join(pkgDir, rel);
    files[rel] = existsSync(path) ? sha256(path) : null;
  }
  return {
    package: PACKAGE,
    resolvedVersion: pkg.version,
    resolvedModulePath: pkgDir,
    pinnedInManifest: pinnedVersion(),
    implementation: files,
    tarball: existsSync(tarball) ? { path: tarball, sha256: sha256(tarball) } : null,
    consumer: { path: consumer, commit: gitCommit(consumer) },
    node: process.version,
    recordedAt: new Date().toISOString(),
  };
}

function stagedExpectation() {
  if (!existsSync(tarball)) throw new Error(`staged tarball not found: ${tarball}`);
  return { sha256: sha256(tarball), present: true };
}

/** Minimal ustar reader: enough to read a few known files out of our own npm tarball without a system `tar`. */
function readTarballEntry(rel) {
  const raw = gunzipSync(readFileSync(tarball));
  const name = `package/${rel}`;
  for (let offset = 0; offset + 512 <= raw.length; ) {
    const header = raw.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const field = (from, length) => header.subarray(from, from + length).toString("utf8").replace(/\0.*$/s, "").trim();
    const entryName = field(0, 100) || field(345, 155);
    const size = Number.parseInt(field(124, 12) || "0", 8);
    const body = raw.subarray(offset + 512, offset + 512 + size);
    if (entryName === name) return body;
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return null;
}

function expectedImplementationFromTarball() {
  const out = {};
  for (const rel of IMPLEMENTATION_FILES) {
    const bytes = readTarballEntry(rel);
    out[rel] = bytes ? createHash("sha256").update(bytes).digest("hex") : null;
  }
  return out;
}

if (action === "install") {
  stagedExpectation();
  run(npm, ["install", "--no-save", "--no-package-lock", "--ignore-scripts", tarball], consumer);
  const id = identity();
  if (id.resolvedVersion !== expectedVersion) throw new Error(`installed ${id.resolvedVersion}, expected ${expectedVersion}`);
  console.log(`staged ${PACKAGE}@${id.resolvedVersion} into ${consumer} (pinned ${id.pinnedInManifest} unchanged)`);
  console.log(JSON.stringify(id, null, 2));
} else if (action === "restore") {
  const pinned = pinnedVersion();
  if (!pinned) throw new Error("consumer does not declare the package");
  run(npm, ["install", "--no-save", "--no-package-lock", "--ignore-scripts", `${PACKAGE}@${pinned}`], consumer);
  const id = identity();
  if (id.resolvedVersion !== pinned) throw new Error(`restore produced ${id.resolvedVersion}, expected ${pinned}`);
  console.log(`restored ${PACKAGE}@${pinned} in ${consumer}`);
  console.log(JSON.stringify(id, null, 2));
} else if (action === "identity") {
  const id = identity();
  if (has("print")) {
    console.log(JSON.stringify(id, null, 2));
  } else {
    mkdirSync(evidenceDir, { recursive: true });
    const name = `staged-identity-${value("label", dirname(consumer).length ? consumer.split(/[\\/]/).pop() : "consumer")}.json`;
    writeFileSync(join(evidenceDir, name), JSON.stringify(id, null, 2) + "\n");
    console.log(`wrote ${join(evidenceDir, name)}`);
    console.log(JSON.stringify(id, null, 2));
  }
} else if (action === "verify") {
  const id = identity();
  const expected = expectedImplementationFromTarball();
  const problems = [];
  if (id.resolvedVersion !== expectedVersion) problems.push(`resolved version ${id.resolvedVersion} != staged ${expectedVersion}`);
  if (id.tarball?.sha256 !== stagedExpectation().sha256) problems.push("tarball digest changed during the run");
  for (const [rel, digest] of Object.entries(expected)) {
    if (digest === null) continue;
    if (id.implementation[rel] !== digest) problems.push(`${rel} digest ${id.implementation[rel]} != staged ${digest}`);
  }
  // The consumer's manifest must still pin the published version: staged testing never edits it.
  if (id.pinnedInManifest === expectedVersion) problems.push("consumer manifest was rewritten to the unpublished version");
  if (problems.length) {
    console.error(`staged identity check FAILED for ${consumer}:\n  - ${problems.join("\n  - ")}`);
    process.exit(1);
  }
  console.log(`verified ${PACKAGE}@${id.resolvedVersion} (tarball ${id.tarball.sha256.slice(0, 16)}…) is what ${consumer} resolves`);
  if (!has("quiet")) console.log(JSON.stringify(id, null, 2));
}
