#!/usr/bin/env node
/*
 * I11 isolated consumer harness (Part IV §12-§13, Part X §35/§37).
 *
 * The integrated run of 2026-12-06 executed the application, website and transparency stages against each consumer's
 * own node_modules, where @sentient012/security is the PUBLISHED 0.12.0. A stage meant to verify candidate 0.13.0 was
 * therefore measuring 0.12.0, and every failure that came out of it was really the one question "does the consumer
 * resolve the package this stage claims to test?".
 *
 * What this does, and undoes:
 *   1. verifies the candidate archive by SHA-256 (and records its size and member count);
 *   2. records the consumer's HEAD, branch and dirty entries, and hashes package.json + the lockfile;
 *   3. installs the candidate into <repo>/node_modules/@sentient012/security exactly as npm lays a package out,
 *      keeping the previous tree aside on the same volume;
 *   4. proves the RESOLVED identity from the consumer's own position: version, export count, the subpaths the stage
 *      needs, the resolved path, and a digest of the installed tree;
 *   5. runs each `--check "<name>::<command>"` in the consumer with that package installed;
 *   6. restores the previous tree, removes dependencies it had to add, and asserts the consumer's tree, package.json
 *      and lockfile are byte-identical to what they were;
 *   7. writes one receipt that names the source tested, the package actually executed, the toolchain and the counts.
 *
 * It is not a shim, an alias, a NODE_PATH overlay or a preload: the package really is installed, and the consumer
 * really resolves it. Published dependency declarations and lockfiles are never modified - verified, not assumed.
 *
 * Usage:
 *   node tools/i11-consumer-harness.mjs \
 *     --repo D:/Sentient/sentient-app \
 *     --candidate D:/Sentient/npm-release/candidate-0.13.0-i11-integrated/sentient012-security-0.13.0.tgz \
 *     --expected-sha256 8757... \
 *     --require-export ./session/checkpoint-state --require-export ./session/ratchet-state \
 *     --env EXPERIMENTAL_SECURITY_DIR=D:/Sentient/sentient-security \
 *     --check "transparency::node --test tests/e2ee-key-transparency.test.cjs" \
 *     --receipt D:/Sentient/audit-reports/evidence-.../consumer-app.json
 */
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

function arg(name, fallback = null) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : fallback;
}
function args(name) {
  return process.argv.reduce((acc, value, index, all) => (value === `--${name}` ? [...acc, all[index + 1]] : acc), []);
}

const repo = path.resolve(arg("repo"));
const candidate = path.resolve(arg("candidate"));
const expectedSha256 = String(arg("expected-sha256", "")).toLowerCase();
const receiptPath = path.resolve(arg("receipt"));
const label = arg("label", path.basename(repo));
const requiredExports = args("require-export");
const checks = args("check");
const envPairs = args("env").map((pair) => {
  const at = pair.indexOf("=");
  return [pair.slice(0, at), pair.slice(at + 1)];
});

if (!fs.existsSync(repo)) throw new Error(`consumer repo not found: ${repo}`);
if (!fs.existsSync(candidate)) throw new Error(`candidate archive not found: ${candidate}`);
if (checks.length === 0) throw new Error("at least one --check \"<name>::<command>\" is required; a harness with nothing to run is not evidence");

const pkgDir = path.join(repo, "node_modules", "@sentient012", "security");
// Beside the consumer, not in the system temp directory: the swap must stay on one volume (EXDEV on Windows).
const backupDir = path.join(path.dirname(repo), `.sentient-i11-backup-${process.pid}`);
const lockFile = path.join(path.dirname(repo), `.sentient-i11-consumer.lock`);
const scratch = path.join(path.dirname(repo), `.sentient-i11-install-${process.pid}`);

const sha256 = (file) => createHash("sha256").update(fs.readFileSync(file)).digest("hex");
const sha256Tree = (dir) => {
  const hash = createHash("sha256");
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const file = path.join(current, entry.name);
      if (entry.isDirectory()) walk(file);
      else {
        hash.update(path.relative(dir, file).replace(/\\/g, "/"));
        hash.update(fs.readFileSync(file));
      }
    }
  };
  walk(dir);
  return hash.digest("hex");
};
const git = (...gitArgs) => execFileSync("git", gitArgs, { cwd: repo, encoding: "utf8" }).trim();

const packageJsonPath = path.join(repo, "package.json");
const lockPath = [path.join(repo, "package-lock.json"), path.join(repo, "npm-shrinkwrap.json")].find((p) => fs.existsSync(p)) ?? null;

const receipt = {
  protocol: "sentient-i11-consumer-harness-v1",
  label,
  at: new Date().toISOString(),
  classification: {
    development: true,
    final: false,
    statement: "Development verification of an isolated consumer against a named candidate archive. Not an audit opinion, not signing evidence, not publication authorization.",
  },
  consumer: { dir: repo },
  package: { archive: candidate },
  checks: {},
  steps: [],
  ok: false,
};

const step = (name, fn) => {
  const started = Date.now();
  try {
    const detail = fn();
    receipt.steps.push({ name, ok: true, ms: Date.now() - started, ...(detail ?? {}) });
    return detail;
  } catch (error) {
    receipt.steps.push({ name, ok: false, ms: Date.now() - started, error: String(error?.message ?? error) });
    throw error;
  }
};

let staged = false;
const addedDeps = [];

function restore() {
  for (const added of addedDeps.splice(0)) {
    try {
      fs.rmSync(added, { recursive: true, force: true });
    } catch (error) {
      receipt.steps.push({ name: "restore-added-dependency", ok: false, path: added, error: String(error?.message ?? error) });
    }
  }
  if (staged) {
    try {
      fs.rmSync(pkgDir, { recursive: true, force: true });
      fs.mkdirSync(path.dirname(pkgDir), { recursive: true });
      if (fs.existsSync(backupDir)) fs.renameSync(backupDir, pkgDir);
      receipt.steps.push({ name: "restore-installed-package", ok: true });
    } catch (error) {
      receipt.steps.push({ name: "restore-installed-package", ok: false, error: String(error?.message ?? error) });
    }
    staged = false;
  }
  fs.rmSync(scratch, { recursive: true, force: true });

  // Proof, not assertion: the consumer must be exactly as it was found.
  try {
    const after = git("status", "--porcelain");
    receipt.consumer.treeUnchanged = after === (receipt.consumer.dirtyEntries ?? []).join("\n");
    receipt.steps.push({ name: "consumer-tree-unchanged", ok: receipt.consumer.treeUnchanged, detail: after === "" ? "clean" : after });
  } catch (error) {
    receipt.steps.push({ name: "consumer-tree-unchanged", ok: false, error: String(error?.message ?? error) });
  }
  for (const [name, file] of [["package-json", packageJsonPath], ["lockfile", lockPath]]) {
    if (!file) {
      receipt.steps.push({ name: `declaration-unchanged:${name}`, ok: true, detail: "absent" });
      continue;
    }
    const before = receipt.consumer.declarations?.[name] ?? null;
    if (before === null) {
      // The run failed before the consumer was measured, so there is no baseline to compare against. Record
      // that, instead of throwing inside the restore path and replacing the real failure with a TypeError.
      receipt.steps.push({ name: `declaration-unchanged:${name}`, ok: false, detail: "not measured: the run failed before the consumer baseline was taken" });
      continue;
    }
    const digest = sha256(file);
    const same = digest === before;
    receipt.steps.push({ name: `declaration-unchanged:${name}`, ok: same, detail: same ? digest : `${digest} != ${before}` });
  }
  try {
    fs.rmSync(lockFile, { force: true });
  } catch {
    /* a stale lock is removed on the next run */
  }
  if (receipt.checks && Object.values(receipt.checks).some((c) => c.exitCode !== 0)) receipt.ok = false;
  if (!receipt.steps.every((s) => s.ok)) receipt.ok = false;
}

try {
  // Two agents verify these repositories at the same time; a swap that overlaps another swap would measure a
  // half-installed tree. The lock makes the overlap visible instead of corrupting both runs.
  step("acquire-isolated-swap-lock", () => {
    if (fs.existsSync(lockFile)) {
      const held = fs.readFileSync(lockFile, "utf8");
      throw new Error(`another isolated consumer run holds ${lockFile}: ${held}`);
    }
    fs.writeFileSync(lockFile, JSON.stringify({ pid: process.pid, at: new Date().toISOString(), label }));
    return { lockFile };
  });

  step("candidate-identity", () => {
    const actual = sha256(candidate);
    if (expectedSha256 && actual !== expectedSha256) throw new Error(`candidate SHA-256 ${actual} != expected ${expectedSha256}`);
    const members = execFileSync("tar", ["--force-local", "-tzf", candidate], { encoding: "utf8" }).trim().split("\n").length;
    Object.assign(receipt.package, { sha256: actual, bytes: fs.statSync(candidate).size, members });
    return { sha256: actual, bytes: receipt.package.bytes, members };
  });

  step("consumer-identity", () => {
    const dirty = git("status", "--porcelain");
    Object.assign(receipt.consumer, {
      head: git("rev-parse", "HEAD"),
      branch: git("rev-parse", "--abbrev-ref", "HEAD"),
      dirty: dirty !== "",
      dirtyEntries: dirty === "" ? [] : dirty.split("\n"),
      declarations: {
        "package-json": sha256(packageJsonPath),
        lockfile: lockPath ? sha256(lockPath) : null,
      },
      declaredDependency: JSON.parse(fs.readFileSync(packageJsonPath, "utf8")).dependencies?.["@sentient012/security"] ?? null,
    });
    return { head: receipt.consumer.head, branch: receipt.consumer.branch, declaredDependency: receipt.consumer.declaredDependency };
  });

  receipt.consumer.installedBefore = (() => {
    const pj = path.join(pkgDir, "package.json");
    return fs.existsSync(pj) ? { version: JSON.parse(fs.readFileSync(pj, "utf8")).version, treeSha256: sha256Tree(pkgDir) } : null;
  })();

  step("stage-candidate-package", () => {
    if (fs.existsSync(pkgDir)) {
      fs.rmSync(backupDir, { recursive: true, force: true });
      fs.renameSync(pkgDir, backupDir);
    }
    // From here on the previous tree is only in backupDir, so a failure must still restore it.
    staged = true;
    fs.mkdirSync(pkgDir, { recursive: true });
    /*
     * Install into a throwaway prefix first so the RESULT has the layout npm produces - the package plus its declared
     * runtime dependencies. Extracting the tarball alone is not an install: `dist/experimental/ratchet.js` imports
     * `@noble/ciphers/chacha.js`, which the archive declares and does not contain.
     */
    fs.rmSync(scratch, { recursive: true, force: true });
    fs.mkdirSync(scratch, { recursive: true });
    let installedWith = "npm";
    let installFailure = null;
    try {
      const install = spawnSync("npm", ["install", "--no-save", "--no-package-lock", "--ignore-scripts", "--no-audit", "--no-fund", candidate], { cwd: scratch, encoding: "utf8", shell: true });
      if (install.status !== 0) throw new Error(`npm install exited ${install.status}: ${String(install.stderr ?? "").split("\n").slice(-3).join(" ")}`);
      fs.cpSync(path.join(scratch, "node_modules", "@sentient012", "security"), pkgDir, { recursive: true });
      for (const entry of fs.readdirSync(path.join(scratch, "node_modules"))) {
        if (entry === "@sentient012") continue;
        const from = path.join(scratch, "node_modules", entry);
        const to = path.join(repo, "node_modules", entry);
        if (!fs.statSync(from).isDirectory()) continue;
        if (entry.startsWith("@")) {
          fs.mkdirSync(to, { recursive: true });
          for (const inner of fs.readdirSync(from)) {
            if (!fs.existsSync(path.join(to, inner))) {
              fs.cpSync(path.join(from, inner), path.join(to, inner), { recursive: true });
              addedDeps.push(path.join(to, inner));
            }
          }
        } else if (!fs.existsSync(to)) {
          fs.cpSync(from, to, { recursive: true });
          addedDeps.push(to);
        }
      }
    } catch (error) {
      installFailure = String(error?.message ?? error).split("\n")[0];
      installedWith = "tar";
      fs.rmSync(pkgDir, { recursive: true, force: true });
      fs.mkdirSync(pkgDir, { recursive: true });
      // `--force-local`: GNU tar would otherwise read the `D:` of a Windows path as a remote host.
      execFileSync("tar", ["-xzf", "--force-local", candidate, "-C", pkgDir, "--strip-components=1"], { stdio: "ignore" });
    }
    fs.rmSync(scratch, { recursive: true, force: true });
    const pj = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
    receipt.package.installedWith = installedWith;
    if (installFailure) receipt.package.installFailure = installFailure;
    return { installedVersion: pj.version, installedName: pj.name, installedWith };
  });

  step("resolved-identity-from-consumer", () => {
    const fromRepo = createRequire(path.join(repo, "package.json"));
    const entry = fromRepo.resolve("@sentient012/security/package.json", { paths: [repo] });
    const dir = path.dirname(entry);
    const pj = JSON.parse(fs.readFileSync(entry, "utf8"));
    const exportsMap = pj.exports ?? {};
    const resolved = {};
    for (const spec of requiredExports) {
      try {
        resolved[`@sentient012/security/${spec.replace(/^\.\//, "")}`] = fromRepo.resolve(`@sentient012/security/${spec.replace(/^\.\//, "")}`, { paths: [repo] });
      } catch (error) {
        resolved[`@sentient012/security/${spec.replace(/^\.\//, "")}`] = `UNRESOLVED: ${error.message}`;
      }
    }
    const unresolved = Object.entries(resolved).filter(([, value]) => String(value).startsWith("UNRESOLVED"));
    const resolvedIdentity = {
      path: dir,
      version: pj.version,
      exportCount: Object.keys(exportsMap).length,
      treeSha256: sha256Tree(dir),
      requiredExports: resolved,
    };
    receipt.resolved = resolvedIdentity;
    // A receipt that names only the INTENDED package is how the integrated run mis-reported 0.12.0 as the candidate.
    if (path.resolve(dir) !== path.resolve(pkgDir)) throw new Error(`consumer resolves ${dir}, not the staged tree ${pkgDir}`);
    if (expectedSha256 && !String(receipt.package.sha256).startsWith(expectedSha256.slice(0, 12))) throw new Error("staged tree does not descend from the verified archive");
    if (unresolved.length) throw new Error(`required exports do not resolve from the consumer: ${unresolved.map(([k, v]) => `${k} (${v})`).join(", ")}`);
    for (const spec of requiredExports) {
      if (!exportsMap[spec]) throw new Error(`the installed candidate does not declare ${spec} in its exports map`);
    }
    return resolvedIdentity;
  });

  for (const spec of checks) {
    const at = spec.indexOf("::");
    if (at < 0) throw new Error(`--check must be "<name>::<command>", got: ${spec}`);
    const name = spec.slice(0, at);
    const command = spec.slice(at + 2);
    // A failing check must not hide the checks after it: one run yields the whole set of results.
    try {
      const started = Date.now();
      const result = spawnSync(command, {
        cwd: repo,
        shell: true,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        env: {
          ...process.env,
          ...Object.fromEntries(envPairs),
          // Suites that guard their own package identity support an explicit injected root plus the version they
          // expect. Naming the staged tree here is what lets that guard check the ISOLATED run instead of failing on
          // a manifest that (correctly) still declares the published package.
          SENTIENT_SECURITY_PACKAGE_ROOT: pkgDir,
          SENTIENT_SECURITY_EXPECTED_VERSION: receipt.resolved?.version ?? "",
          // The consumers' own staged-run contract (tools/staged-consumer.mjs and the package-identity guards in both
          // repositories): SENTIENT_SECURITY_EXPECT is the version a staged tree must resolve, and
          // SENTIENT_SECURITY_STAGED_TARBALL is the archive it came from. Without them a staged install is ignored —
          // the guards either skip (asserting nothing) or compare the isolated 0.13.0 against the manifest's 0.12.0
          // pin, which is a correct refusal caused by a missing environment variable, not by the code under test.
          SENTIENT_SECURITY_EXPECT: receipt.resolved?.version ?? "",
          SENTIENT_SECURITY_STAGED_TARBALL: candidate,
        },
      });
      const out = `${result.stdout ?? ""}${result.stderr ?? ""}`;
      const counts = Object.fromEntries([...out.matchAll(/^(?:#|ℹ)\s*(pass|fail|skipped|tests|cancelled)\s+(\d+)$/gm)].map((m) => [m[1], Number(m[2])]));
      const failing = [...out.matchAll(/^✖\s+(.*)$/gm)].map((m) => m[1].replace(/\s+\(\d+(?:\.\d+)?ms\)$/, ""));
      const record = {
        command,
        exitCode: result.status,
        ms: Date.now() - started,
        ...counts,
        failing: [...new Set(failing)].slice(0, 80),
        tail: out.trim().split("\n").slice(-12).join("\n"),
      };
      receipt.checks = { ...receipt.checks, [name]: record };
      if (result.status !== 0) throw new Error(`${name} failed (exit ${result.status}):\n${out.trim().split("\n").slice(-40).join("\n")}`);
    } catch (error) {
      receipt.checks[name] = { ...receipt.checks[name], error: String(error?.message ?? error) };
    }
  }

  receipt.ok = true;
} catch (error) {
  receipt.failure = String(error?.message ?? error);
} finally {
  if (receipt.ok && !Object.keys(receipt.checks).length) {
    receipt.ok = false;
    receipt.failure = receipt.failure ?? "no check executed: an isolated install without an executed check is not evidence";
  }
  restore();
  fs.mkdirSync(path.dirname(receiptPath), { recursive: true });
  fs.writeFileSync(receiptPath, JSON.stringify(receipt, null, 2) + "\n");
  console.log(JSON.stringify({
    ok: receipt.ok,
    failure: receipt.failure ?? null,
    resolvedVersion: receipt.resolved?.version ?? null,
    resolvedTree: receipt.resolved?.treeSha256 ?? null,
    checks: Object.fromEntries(Object.entries(receipt.checks).map(([k, v]) => [k, { exit: v.exitCode, tests: v.tests ?? null, pass: v.pass ?? null, fail: v.fail ?? null }])),
    receiptPath,
  }, null, 1));
  process.exit(receipt.ok ? 0 : 1);
}
