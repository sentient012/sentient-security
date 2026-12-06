#!/usr/bin/env node
/*
 * Category I11 — ISOLATED CANDIDATE GENERATION.
 *
 * Produces a candidate package from an EXPLICITLY IDENTIFIED COMMITTED source revision, in an isolated directory,
 * and writes a receipt binding the artifact to its inputs. It never publishes, signs, deploys or tags anything, and it
 * refuses to run against a dirty worktree so another agent's uncommitted engineering cannot be packaged silently.
 *
 *   node tools/i11-candidate.mjs --commit <sha> --out <dir> [--allow-dirty]
 *
 * Steps (each recorded in the receipt):
 *   1. resolve the commit; refuse unless it is the exact object asked for
 *   2. `git archive <sha>` into a private temp directory (no working-tree files, no untracked files)
 *   3. npm ci (lockfile-only) inside the archive, then the package's own build (`tsc` + host bundle)
 *   4. structural checks: dist present, host bundle present, package.json version, file count
 *   5. `npm pack` into <out>; SHA-256 and SHA-512 (npm integrity) of the tarball
 *   6. inventory: every file in the tarball with its SHA-256 and size
 *   7. receipt: source commit, build config digests, dependency lockfile digest, toolchain versions, artifact digests
 *
 * Classification written into the receipt: UNPUBLISHED, UNSIGNED, NON-FINAL, NOT APPROVED FOR PRODUCTION.
 * The receipt also records that it is NOT the eventual final I11 candidate: the final candidate is built after Claude's
 * I9 and I10 work and the founder's source freeze.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const args = process.argv.slice(2);
const opt = (name, dflt) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : dflt; };
const flag = (name) => args.includes(`--${name}`);

const COMMIT = opt("commit", null);
const OUT = opt("out", null);
const ALLOW_DIRTY = flag("allow-dirty");
if (!COMMIT || !OUT) {
  console.error("usage: node tools/i11-candidate.mjs --commit <sha> --out <dir> [--allow-dirty]");
  process.exit(2);
}

const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const sha512b64 = (b) => createHash("sha512").update(b).digest("base64");
/*
 * No shell. On Windows a shell (`cmd.exe`) would interpret `^{commit}` as an escape and silently mangle a git
 * revision argument; npm/npx are resolved to their .cmd shims instead, which is the only place a shim is needed.
 */
/*
 * npm/npx on Windows are .cmd shims, which Node refuses to spawn without a shell (EINVAL); everything else is spawned
 * directly, because a shell would interpret `^{commit}` and silently mangle a git revision argument.
 */
const NODE_TOOL = (cmd) => cmd === "npm" || cmd === "npx";
const sh = (cmd, cmdArgs, cwd, env) => execFileSync(cmd, cmdArgs, {
  cwd,
  encoding: "utf8",
  env: { ...process.env, ...env },
  shell: process.platform === "win32" && NODE_TOOL(cmd),
});

const receipt = {
  schema: "sentient-i11-candidate-v1",
  generatedAt: new Date().toISOString(),
  classification: {
    published: false,
    signed: false,
    final: false,
    approvedForProduction: false,
    eventualFinalCandidate: false,
    statement:
      "Isolated dry-run candidate: unpublished, unsigned, non-final, not approved for production, and NOT the eventual final I11 candidate. The final candidate is generated from the frozen combined source after Claude's I9/I10 work and must be independently audited before publication.",
  },
  source: {},
  build: {},
  artifact: {},
  inventory: {},
  checks: [],
};

const check = (id, ok, detail) => {
  receipt.checks.push({ id, ok: Boolean(ok), detail: String(detail).slice(0, 400) });
  console.log(`${ok ? "PASS" : "FAIL"} ${id} :: ${String(detail).slice(0, 160)}`);
  return ok;
};

const dir = mkdtempSync(path.join(tmpdir(), "sentient-i11-candidate-"));
try {
  /* 1. exact source identity */
  const head = sh("git", ["rev-parse", "HEAD"], root).trim();
  const resolved = sh("git", ["rev-parse", `${COMMIT}^{commit}`], root).trim();
  const dirty = sh("git", ["status", "--porcelain"], root).trim();
  receipt.source = {
    requestedCommit: COMMIT,
    resolvedCommit: resolved,
    head,
    headIsRequestedCommit: head === resolved,
    worktreeClean: dirty === "",
    dirtyEntries: dirty ? dirty.split("\n").slice(0, 20) : [],
    subject: sh("git", ["log", "-1", "--pretty=%s"], root).trim(),
    committedAt: sh("git", ["log", "-1", "--pretty=%cI"], root).trim(),
  };
  check("source.commit_resolved", /^[0-9a-f]{40}$/.test(resolved), resolved);
  check("source.worktree_clean_or_explicitly_allowed", dirty === "" || ALLOW_DIRTY,
    dirty === "" ? "clean" : "dirty worktree; the package is built from the COMMIT, not the worktree");
  if (dirty !== "" && !ALLOW_DIRTY) throw new Error("refusing to run against a dirty worktree without --allow-dirty");

  /* 2. archive the commit (no worktree, no untracked files) */
  const src = path.join(dir, "src");
  mkdirSync(src, { recursive: true });
  execFileSync("git", ["-C", root, "archive", "--format=tar", "-o", path.join(dir, "src.tar"), resolved]);
  // Relative names with an explicit cwd: a Windows absolute path (C:\…) is read by tar as a remote host.
  execFileSync("tar", ["-xf", "src.tar", "-C", "src"], { cwd: dir });
  const archivedFiles = (() => { const out = []; const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) { const f = path.join(d, e.name); if (e.isDirectory()) walk(f); else out.push(f); } }; walk(src); return out; })();
  receipt.source.archivedFiles = archivedFiles.length;
  check("source.archive_extracted", archivedFiles.length > 50, `${archivedFiles.length} files from git archive ${resolved.slice(0, 12)}`);
  check("source.archive_has_no_untracked", !archivedFiles.some((f) => /node_modules|\.i7-build-tmp|mutations\/out/.test(f)),
    "git archive cannot contain untracked or ignored paths");

  /* 3. dependency install from the lockfile only, then the package's own build */
  const lockPath = path.join(src, "package-lock.json");
  check("build.lockfile_present", existsSync(lockPath), "package-lock.json in the archived source");
  const lockDigest = sha256(readFileSync(lockPath));
  receipt.build.lockfile = { sha256: lockDigest, bytes: statSync(lockPath).size, path: "package-lock.json" };

  sh("npm", ["ci", "--ignore-scripts", "--no-audit", "--no-fund"], src);
  sh("node", ["tools/clean.mjs"], src);
  sh("npx", ["tsc", "-p", "tsconfig.build.json"], src);
  sh("node", ["tools/build-host-bundle.mjs"], src);

  const distHost = path.join(src, "dist", "host", "sentient-secret-host.js");
  const pkg = JSON.parse(readFileSync(path.join(src, "package.json"), "utf8"));
  receipt.build.packageVersion = pkg.version;
  receipt.build.typescript = sh("npx", ["tsc", "--version"], src).trim();
  receipt.build.node = process.version;
  receipt.build.npm = sh("npm", ["--version"], src).trim();
  receipt.build.buildCommands = ["node tools/clean.mjs", "npx tsc -p tsconfig.build.json", "node tools/build-host-bundle.mjs", "npm pack"];
  check("build.dist_present", existsSync(path.join(src, "dist", "index.js")) || existsSync(path.join(src, "dist", "business")), "dist/ produced by tsc");
  check("build.host_bundle_present", existsSync(distHost), distHost.endsWith("sentient-secret-host.js") ? `host bundle built (${statSync(distHost).size} bytes)` : "missing");
  if (existsSync(distHost)) {
    const hostBytes = readFileSync(distHost);
    receipt.build.hostBundle = { bytes: hostBytes.length, sha256: sha256(hostBytes) };
  }

  /* 4. pack */
  mkdirSync(OUT, { recursive: true });
  const packOut = sh("npm", ["pack", "--pack-destination", OUT, "--json"], src);
  const parsed = JSON.parse(packOut.trim());
  const packInfo = Array.isArray(parsed) ? parsed[0] : parsed;
  const tgzName = packInfo.filename;
  const tgzPath = path.join(OUT, path.basename(tgzName));
  if (!existsSync(tgzPath)) copyFileSync(path.join(OUT, tgzName), tgzPath);
  const tgz = readFileSync(tgzPath);
  receipt.artifact = {
    path: tgzPath,
    filename: path.basename(tgzPath),
    bytes: tgz.length,
    sha256: sha256(tgz),
    sha512Integrity: `sha512-${sha512b64(tgz)}`,
    members: packInfo.entryCount ?? packInfo.files?.length ?? null,
  };
  check("artifact.packed", tgz.length > 100000, `${path.basename(tgzPath)} ${tgz.length} bytes`);
  check("artifact.version_matches_source", packInfo.version === pkg.version, `pack version ${packInfo.version} vs source ${pkg.version}`);

  /* 5. inventory from the tarball itself */
  const listDir = path.join(dir, "list");
  mkdirSync(listDir, { recursive: true });
  copyFileSync(tgzPath, path.join(dir, path.basename(tgzPath)));
  execFileSync("tar", ["-xzf", path.basename(tgzPath), "-C", "list"], { cwd: dir });
  const pkgDir = path.join(listDir, "package");
  const members = [];
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else {
        const rel = path.relative(pkgDir, full).split(path.sep).join("/");
        const bytes = readFileSync(full);
        members.push({ path: rel, bytes: bytes.length, sha256: sha256(bytes) });
      }
    }
  };
  walk(pkgDir);
  members.sort((a, b) => a.path.localeCompare(b.path));
  const inventoryHash = createHash("sha256");
  for (const m of members) inventoryHash.update(`${m.path}|${m.sha256}\n`);
  receipt.inventory = {
    members: members.length,
    digest: inventoryHash.digest("hex"),
    requiredEntries: {
      "package.json": members.some((m) => m.path === "package.json"),
      "dist/host/sentient-secret-host.js": members.some((m) => m.path === "dist/host/sentient-secret-host.js"),
    },
    bytes: members.reduce((n, m) => n + m.bytes, 0),
  };
  check("inventory.required_entries", Object.values(receipt.inventory.requiredEntries).every(Boolean),
    JSON.stringify(receipt.inventory.requiredEntries));
  check("inventory.no_unintended_paths",
    !members.some((m) => /(^|\/)(node_modules|\.git|\.i7-build-tmp|formal\/.*\/out)(\/|$)/.test(m.path)),
    "no node_modules, .git or build temp directories inside the package");

  // The exported surface the consumers rely on must actually be in the package.
  const pkgJsonInTarball = JSON.parse(readFileSync(path.join(pkgDir, "package.json"), "utf8"));
  receipt.inventory.exports = Object.keys(pkgJsonInTarball.exports ?? {});

  /*
   * Every path the package's own `exports` map points at must actually be inside the tarball. This is the check that
   * catches "the build emitted a different layout than the manifest promises" — a consumer import that resolves in the
   * repository but not in the installed package.
   */
  const memberPaths = new Set(members.map((m) => m.path));
  const exportTargets = new Set();
  const collect = (value) => {
    if (typeof value === "string") { if (value.startsWith("./")) exportTargets.add(value.slice(2)); return; }
    if (Array.isArray(value)) { value.forEach(collect); return; }
    if (value && typeof value === "object") Object.values(value).forEach(collect);
  };
  collect(pkgJsonInTarball.exports ?? {});
  const missingTargets = [...exportTargets].filter((t) => !memberPaths.has(t));
  receipt.inventory.exportTargets = { declared: exportTargets.size, missing: missingTargets.slice(0, 20) };
  check("inventory.export_targets_present", exportTargets.size > 0 && missingTargets.length === 0,
    `${exportTargets.size} export target paths, ${missingTargets.length} missing${missingTargets.length ? ": " + missingTargets.slice(0, 6).join(", ") : ""}`);
  check("inventory.exports_declared", receipt.inventory.exports.length > 0,
    `${receipt.inventory.exports.length} export entries`);

  writeFileSync(path.join(OUT, "RECEIPT.json"), JSON.stringify(receipt, null, 2));
  const failed = receipt.checks.filter((c) => !c.ok).length;
  console.log(`\nRECEIPT ${path.join(OUT, "RECEIPT.json")}`);
  console.log(`candidate sha256 ${receipt.artifact.sha256}`);
  console.log(`checks ${receipt.checks.length - failed}/${receipt.checks.length}`);
  process.exit(failed === 0 ? 0 : 1);
} finally {
  try { rmSync(dir, { recursive: true, force: true }); } catch {}
}
