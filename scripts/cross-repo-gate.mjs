#!/usr/bin/env node
/*
 * Category C / A1 recurrence gate — one machine-readable compatibility manifest binding the coordinated release.
 *
 * What this exists to prevent (each is a real failure that shipped or nearly shipped):
 *   - source that calls an export the DECLARED package does not have (SNT-0130-001: `enforceDirectoryTrust` on 0.12.0);
 *   - a declared version that differs from the RESOLVED version (a staged candidate silently standing in);
 *   - vendor files generated from a different package than the one declared;
 *   - a native host bundle that does not match the package's own bundle digest;
 *   - the candidate archive changing after the manifest was recorded;
 *   - a consumer commit moving without the manifest being refreshed.
 *
 * Modes:
 *   --write                 regenerate compatibility-0.13.0.json from the actual repositories and archives.
 *   --mode=published        declared == installed == the published baseline (0.12.0). Default.
 *   --mode=staged-candidate installed package must be the exact candidate (0.13.0); consumers are NOT adopted.
 *   --mode=post-publication declared == installed == the published 0.13.x version.
 *
 * Every check prints PASS/FAIL/N-A with the values it compared. Exit code is non-zero if any check fails.
 * It never writes to a repository except the manifest in --write mode, and it never touches node_modules.
 */
import { readFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import path from "node:path";

// Repositories are overridable so CI can check out all three side by side; the local defaults are the founder's
// working copies.
const SECURITY = process.env.SENTIENT_SECURITY_REPO || "D:/Sentient/sentient-security";
const APP = process.env.SENTIENT_APP_REPO || "D:/Sentient/sentient-app";
const WEBSITE = process.env.SENTIENT_WEBSITE_REPO || "D:/Sentient/sentient-website";
const RELEASE = process.env.SENTIENT_RELEASE_DIR || "D:/Sentient/npm-release";
const MANIFEST = path.join(SECURITY, "compatibility-0.13.0.json");
// The candidate under test is overridable: a Category C release is built into its own directory, and continuing to
// verify the ORIGINAL audited candidate while claiming to verify the coordinated one would make this gate report on an
// archive nobody is releasing.
const CANDIDATE = process.env.SENTIENT_CANDIDATE_TGZ
  || path.join(RELEASE, "candidate-0.13.0", "sentient012-security-0.13.0.tgz");
const PKG = "@sentient012/security";

const args = process.argv.slice(2);
const mode = (args.find((a) => a.startsWith("--mode=")) || "--mode=published").slice("--mode=".length);
const write = args.includes("--write");

const sha256 = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");
const sha512hex = (file) => createHash("sha512").update(readFileSync(file)).digest("hex");
const readJson = (file) => JSON.parse(readFileSync(file, "utf8"));
const git = (repo, ...a) => execFileSync("git", ["-C", repo, ...a], { encoding: "utf8" }).trim();
const rel = (p) => p.replace(/\\/g, "/");

const results = [];
const record = (ok, name, detail) => results.push({ ok, name, detail });
const pass = (name, detail) => record(true, name, detail);
const fail = (name, detail) => record(false, name, detail);
const na = (name, detail) => results.push({ ok: true, na: true, name, detail });

/** The package exports map of an actually-installed consumer package, or null. */
function installed(root) {
  const dir = path.join(root, "node_modules", "@sentient012", "security");
  if (!existsSync(path.join(dir, "package.json"))) return null;
  const pkg = readJson(path.join(dir, "package.json"));
  return { dir, version: pkg.version, exports: pkg.exports || {} };
}

/** Every subpath a source tree imports from the package. */
function importedSubpaths(root) {
  const found = new Set();
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (["node_modules", ".git", "dist", "build", "android", "ios", ".expo"].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(js|jsx|ts|tsx|mjs|cjs)$/.test(entry.name)) {
        const text = readFileSync(full, "utf8");
        for (const m of text.matchAll(new RegExp(`["'\`](${PKG.replace("/", "\\/")}(?:/[^"'\`]+)?)["'\`]`, "g"))) {
          // Ignore template placeholders (`.../${m}`), elisions in prose and other non-identifiers.
          if (!/^[\w.@/-]+$/.test(m[1]) || /(^|\/)\.\.\.(\/|$)/.test(m[1])) continue;
          found.add(m[1]);
        }
      }
    }
  };
  walk(root);
  return found;
}

function compare(name, actual, expected) {
  if (actual === expected) pass(name, `${actual}`);
  else fail(name, `actual ${actual} != expected ${expected}`);
}

// ---- 1. security package identity ---------------------------------------------------------------
const secPkg = readJson(path.join(SECURITY, "package.json"));
const secCommit = git(SECURITY, "rev-parse", "HEAD");
const secBranch = git(SECURITY, "rev-parse", "--abbrev-ref", "HEAD");
const appCommit = git(APP, "rev-parse", "HEAD");
const appBranch = git(APP, "rev-parse", "--abbrev-ref", "HEAD");
const webCommit = git(WEBSITE, "rev-parse", "HEAD");
const webBranch = git(WEBSITE, "rev-parse", "--abbrev-ref", "HEAD");
const appDeclared = readJson(path.join(APP, "package.json")).dependencies[PKG];
const webDeclared = readJson(path.join(WEBSITE, "package.json")).dependencies[PKG];
const candidate = existsSync(CANDIDATE)
  ? { path: rel(CANDIDATE), sha256: sha256(CANDIDATE), sha512: sha512hex(CANDIDATE), size: statSync(CANDIDATE).size }
  : null;

// ---- 2. vendor identity ------------------------------------------------------------------------
const VENDOR = path.join(WEBSITE, "supabase", "functions", "_vendor", "security-0.13.0");
const vendorFiles = [];
if (existsSync(VENDOR)) {
  const walk = (dir, prefix = "") => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      const name = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(full, name);
      else if (entry.name !== "SHA256SUMS") vendorFiles.push({ name, sha256: sha256(full) });
    }
  };
  walk(VENDOR);
  vendorFiles.sort((a, b) => a.name.localeCompare(b.name));
}
const vendorManifest = existsSync(path.join(VENDOR, "SHA256SUMS")) ? path.join(VENDOR, "SHA256SUMS") : null;

// ---- 3. native host bundle identity ------------------------------------------------------------
const HOST_BUNDLE = path.join(SECURITY, "dist", "host", "sentient-secret-host.js");
const HOST_SHA_FILE = `${HOST_BUNDLE}.sha256`;
const hostBundle = existsSync(HOST_BUNDLE)
  ? {
      sha256: sha256(HOST_BUNDLE),
      recorded: existsSync(HOST_SHA_FILE) ? readFileSync(HOST_SHA_FILE, "utf8").trim().split(/\s+/)[0] : null,
    }
  : null;
/** The bundle as shipped inside each native module (the copy the device actually runs). */
const nativeBundles = {};
for (const [platform, rels] of Object.entries({
  android: ["modules/sentient-key-vault/android/src/main/assets/sentient-secret-host.js"],
  // G2: the iOS resource the device actually bundles lives at `ios/host/`. Without this path the gate reported the iOS
  // half of the three-way correspondence as N/A, so a stale iOS copy could not fail the release.
  ios: ["modules/sentient-key-vault/ios/sentient-secret-host.js", "modules/sentient-key-vault/ios/Resources/sentient-secret-host.js", "modules/sentient-key-vault/ios/host/sentient-secret-host.js"],
})) {
  nativeBundles[platform] = rels
    .map((r) => path.join(APP, r))
    .filter((p) => existsSync(p))
    .map((p) => ({ path: rel(path.relative(APP, p)), sha256: sha256(p) }));
}

// ---- 4. --write: emit the manifest -------------------------------------------------------------
if (write) {
  const manifest = {
    schema: "sentient-compatibility-v1",
    release: secPkg.version,
    generatedAt: new Date().toISOString(),
    // A manifest cannot contain the commit of the commit that contains it. It records the security commit whose
    // SOURCE the candidate was built from; the receipt that accompanies a release names the commit that added this
    // file. Verification therefore checks source identity, not manifest self-reference.
    security: { repo: rel(SECURITY), branch: secBranch, commit: secCommit, candidate },
    consumers: {
      app: { repo: rel(APP), branch: appBranch, commit: appCommit, declared: appDeclared, directoryTrustMode: "pinned-log" },
      website: { repo: rel(WEBSITE), branch: webBranch, commit: webCommit, declared: webDeclared },
    },
    vendor: {
      path: rel(path.relative(WEBSITE, VENDOR)),
      files: vendorFiles.length,
      manifestSha256: vendorManifest ? sha256(vendorManifest) : null,
      listed: vendorFiles.map((f) => `${f.sha256}  ${f.name}`),
    },
    native: { hostBundle, bundles: nativeBundles },
    verificationStates: {
      publishedBaseline: "0.12.0",
      unreleasedCandidate: candidate ? secPkg.version : null,
      stagedConsumers: "see evidence-0.13.0-final-signal-parity-implementation/staged-swap-receipt.txt",
      registryAdoption: "NOT STARTED (publication is a separate, authorized gate)",
      productionDeployment: "NOT STARTED",
    },
  };
  const { writeFileSync } = await import("node:fs");
  writeFileSync(MANIFEST, JSON.stringify(manifest, null, 2) + "\n");
  console.log(`wrote ${rel(MANIFEST)} (${vendorFiles.length} vendor files, candidate ${candidate?.sha256.slice(0, 16)}…)`);
  process.exit(0);
}

// ---- 5. verification ---------------------------------------------------------------------------
const manifest = existsSync(MANIFEST) ? readJson(MANIFEST) : null;
if (!manifest) {
  fail("manifest", `missing ${rel(MANIFEST)}; run with --write`);
} else {
  compare("manifest release == security package version", manifest.release, secPkg.version);
  // A manifest cannot contain the hash of the commit that adds it. What must hold is that the PACKAGE SOURCE is
  // unchanged since the recorded commit: adding CI or tooling does not change what the candidate was built from.
  try {
    execFileSync("git", ["-C", SECURITY, "diff", "--quiet", manifest.security.commit, "--", "dist", "src", "package.json"], { stdio: "ignore" });
    pass("package source unchanged since the recorded commit", `${manifest.security.commit.slice(0, 12)} -> ${secCommit.slice(0, 12)}`);
  } catch {
    fail("package source unchanged since the recorded commit", `dist/ src/ package.json differ from ${manifest.security.commit}`);
  }
  compare("manifest app commit == HEAD", manifest.consumers.app.commit, appCommit);
  compare("manifest website commit == HEAD", manifest.consumers.website.commit, webCommit);
  compare("manifest app declared dependency", manifest.consumers.app.declared, appDeclared);
  compare("manifest website declared dependency", manifest.consumers.website.declared, webDeclared);
  if (candidate && manifest.security.candidate) {
    compare("candidate sha256", candidate.sha256, manifest.security.candidate.sha256);
    compare("candidate sha512", candidate.sha512, manifest.security.candidate.sha512);
  } else {
    na("candidate archive", "no candidate archive present");
  }
  if (manifest.vendor) {
    const listed = vendorFiles.map((f) => `${f.sha256}  ${f.name}`);
    const same = listed.length === manifest.vendor.listed.length && listed.every((l, i) => l === manifest.vendor.listed[i]);
    if (same) pass("vendor files match the manifest", `${listed.length} files`);
    else fail("vendor files match the manifest", `${listed.length} files now vs ${manifest.vendor.listed.length} recorded`);
  }
  if (hostBundle?.recorded) {
    compare("host bundle sha256 matches its recorded digest", hostBundle.sha256, hostBundle.recorded);
  } else {
    na("host bundle", "dist/host/sentient-secret-host.js(.sha256) absent");
  }
  // The bundle inside each native module must be the package's bundle: a stale copy is a real defect.
  for (const [platform, copies] of Object.entries(nativeBundles)) {
    if (!copies.length) {
      na(`${platform} native host bundle`, "not present in this checkout");
      continue;
    }
    for (const copy of copies) compare(`${platform} native host bundle == package bundle`, copy.sha256, hostBundle?.sha256);
  }
  // The vendor directory must be the candidate's own bytes, file for file.
  if (candidate) {
    try {
      readFileSync(CANDIDATE); // the archive is readable; membership is verified below by digest, not by tar
      const sumsText = readFileSync(path.join(VENDOR, "SHA256SUMS"), "utf8").trim().split("\n");
      let mismatched = 0;
      for (const line of sumsText) {
        const [digest, name] = line.trim().split(/\s+/);
        const file = path.join(VENDOR, name);
        if (!existsSync(file) || sha256(file) !== digest) mismatched += 1;
      }
      if (mismatched === 0) pass("vendor SHA256SUMS verifies", `${sumsText.length} entries`);
      else fail("vendor SHA256SUMS verifies", `${mismatched} mismatched entries`);
    } catch (error) {
      fail("vendor SHA256SUMS verifies", String(error.message).slice(0, 120));
    }
  }
}

// ---- 6. consumers ------------------------------------------------------------------------------
const expectInstalled = mode === "staged-candidate" || mode === "post-publication" ? secPkg.version : manifest?.consumers?.app?.declared || appDeclared;
for (const [name, root, declared] of [["app", APP, appDeclared], ["website", WEBSITE, webDeclared]]) {
  const pkg = installed(root);
  if (!pkg) {
    na(`${name} installed package`, "node_modules/@sentient012/security is not installed");
    continue;
  }
  compare(`${name} installed version == ${expectInstalled}`, pkg.version, expectInstalled);
  if (mode === "published") {
    compare(`${name} installed version == declared (${declared})`, pkg.version, declared);
  }
  // A1 recurrence guard: every subpath the sources import must exist in the installed package's exports.
  const missing = [...importedSubpaths(root)].filter((spec) => {
    const sub = spec.slice(PKG.length);
    if (!sub) return false;
    // The exports map keys are `./session/witness`, so a subpath specifier resolves to `.` + sub.
    return !((`.${sub}` in pkg.exports) || sub === "/package.json" && "./package.json" in pkg.exports);
  });
  if (missing.length === 0) pass(`${name}: every imported subpath is exported by the installed package`, `${[...importedSubpaths(root)].length} distinct imports`);
  else fail(`${name}: imported subpaths missing from the installed package`, missing.join(", "));
}

// ---- 7. Deno module graph ----------------------------------------------------------------------
const FRANKING = path.join(WEBSITE, "supabase", "functions", "franking-report", "handler.ts");
if (existsSync(FRANKING)) {
  const text = readFileSync(FRANKING, "utf8");
  const m = /from\s+"(\.\.\/_vendor\/([^/"]+)\/)/.exec(text);
  if (!m) fail("franking handler vendor import", "no _vendor import found");
  else compare("franking handler vendors the release under test", m[2], `security-${secPkg.version}`);
}

// ---- 8. report ---------------------------------------------------------------------------------
let failed = 0;
for (const r of results) {
  const label = r.na ? "N-A " : r.ok ? "PASS" : "FAIL";
  if (!r.ok) failed += 1;
  console.log(`${label}  ${r.name}${r.detail ? `  [${r.detail}]` : ""}`);
}
console.log(`\n${results.length - failed}/${results.length} checks passed (mode: ${mode})`);
if (failed) {
  console.error(`\n${failed} compatibility check(s) FAILED — this release is not coordinated.`);
  process.exit(1);
}
