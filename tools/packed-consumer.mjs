// Packs the package, installs the TARBALL into a fresh temporary project and runs
// the suite against the installed copy (not the source tree).
//
// SMAX-007 — why this file is named `packed-consumer.mjs` and no longer builds in place.
//
// `npm run build` runs tools/clean.mjs, which deletes `dist/`, and the unit suite imports `dist/`
// through the package export map. Node's default test discovery (`**/*.test.mjs`, `**/test-*.mjs`,
// `**/*-test.mjs`, `**/test/**`) used to run this tool as part of a bare `node --test`, so the tool
// rebuilt `dist/` underneath tests that were importing it and produced transient
// ERR_MODULE_NOT_FOUND. Retrying imports would hide that; the fault is structural, so the fix is:
//
//   1. this filename matches no discovery pattern, so only `npm run test:packed` executes it, and
//      the documented serial order is `npm run test:all` (unit gate first, this second);
//   2. it builds a COPY of the sources in a temporary directory and packs from that copy, so even
//      an explicit run cannot delete or rewrite the checkout's `dist/` while anything imports it.
//
// The receipt below is deleted before any work starts and written only after the packed suite has
// actually passed, so an interrupted or failed run cannot leave behind a file that reads as success.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const receipt = join(repo, ".packed-consumer-receipt.json");
const sh = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, stdio: "inherit", shell: process.platform === "win32" });
const temp = (prefix) => mkdtempSync(join(tmpdir(), prefix));

// A receipt from an earlier run must never be mistaken for this run's result.
rmSync(receipt, { force: true });

/** Copied into the isolated build tree. `dist` is excluded so the build starts from nothing. */
const NOT_COPIED = new Set(["node_modules", "dist", ".git"]);

const buildDir = temp("sentient-security-build-");
const packDir = temp("sentient-security-pack-");
let consumer = null;

try {
  // 1. An isolated copy of the sources.
  for (const entry of readdirSync(repo)) {
    if (NOT_COPIED.has(entry)) continue;
    cpSync(join(repo, entry), join(buildDir, entry), { recursive: true });
  }
  // The copy shares this checkout's dependency tree (one install, no supply-chain surprise).
  symlinkSync(join(repo, "node_modules"), join(buildDir, "node_modules"), process.platform === "win32" ? "junction" : "dir");

  // 2. Build and pack where nothing else imports the output. The checkout's `dist/` is untouched.
  sh("npm", ["run", "build"], buildDir);
  sh("npm", ["pack", "--ignore-scripts", "--pack-destination", packDir], buildDir);
  const tarball = join(packDir, readdirSync(packDir).find((f) => f.endsWith(".tgz")));

  // 3. A clean consumer: only the installed package, the public test fixtures and the two suites.
  consumer = temp("sentient-security-consumer-");
  writeFileSync(join(consumer, "package.json"), JSON.stringify({ name: "consumer", private: true, type: "module" }));
  sh("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", tarball], consumer);
  mkdirSync(join(consumer, "test"));
  for (const f of ["legacy-parity.test.mjs", "negative.test.mjs", "scenarios.mjs"]) cpSync(join(repo, "test", f), join(consumer, "test", f));
  cpSync(join(repo, "test", "vectors"), join(consumer, "test", "vectors"), { recursive: true });
  // negative.test.mjs reaches into dist/internal for one helper; map it to the installed package.
  mkdirSync(join(consumer, "dist", "internal"), { recursive: true });
  writeFileSync(join(consumer, "dist", "internal", "time.js"), 'export * from "../../node_modules/@sentient012/security/dist/internal/time.js";\n');
  // legacy-parity.test.mjs and scenarios.mjs import the test-vector helpers from dist/testing (shipped in the package).
  mkdirSync(join(consumer, "dist", "testing"), { recursive: true });
  writeFileSync(join(consumer, "dist", "testing", "index.js"), 'export * from "../../node_modules/@sentient012/security/dist/testing/index.js";\n');

  sh("node", ["--test", "test/legacy-parity.test.mjs", "test/negative.test.mjs"], consumer);

  // Only a run that reached this point leaves a receipt.
  const digest = createHash("sha256").update(readFileSync(tarball)).digest("hex");
  writeFileSync(
    receipt,
    JSON.stringify(
      { ok: true, archive: tarball.replace(/^.*[\\/]/, ""), sha256: digest, node: process.version, at: new Date().toISOString() },
      null,
      2,
    ) + "\n",
  );
  console.log(`packed-package tests passed against ${tarball} (sha256 ${digest})`);
} finally {
  rmSync(buildDir, { recursive: true, force: true });
  rmSync(packDir, { recursive: true, force: true });
  if (consumer) rmSync(consumer, { recursive: true, force: true });
}
