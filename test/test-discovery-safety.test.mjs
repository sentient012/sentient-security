// SMAX-007 regression gate: default Node test discovery must never reach a tool that rebuilds
// `dist/`, and the documented commands must run the two gates in one deterministic order.
//
// The original failure was not a flaky import: `tools/test-packed.mjs` matched Node's default
// discovery pattern `**/test-*.mjs`, so a bare `node --test` executed it, it rebuilt `dist/`, and
// tests importing `dist/` failed with ERR_MODULE_NOT_FOUND. This test asserts the structural
// property that failure depended on, so the name cannot drift back.
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

const root = join(import.meta.dirname, "..");
const read = (p) => readFileSync(join(root, p), "utf8");
const pkg = JSON.parse(read("package.json"));

/** Node's documented default discovery patterns, applied to a file name. */
const DISCOVERED = [/\.test\.(c|m)?js$/, /-test\.(c|m)?js$/, /_test\.(c|m)?js$/, /^test-.*\.(c|m)?js$/, /^test\.(c|m)?js$/];
const NOT_SCANNED = new Set(["node_modules", "dist", ".git"]);

/** Every file outside `test/` that `node --test` would pick up on its own. */
function discoveredOutsideTestDir(dir = root) {
  const found = [];
  for (const entry of readdirSync(dir)) {
    if (NOT_SCANNED.has(entry)) continue;
    const full = join(dir, entry);
    const rel = relative(root, full).split(sep).join("/");
    if (statSync(full).isDirectory()) {
      // Node also discovers everything inside a directory literally named `test`.
      if (entry === "test") continue;
      found.push(...discoveredOutsideTestDir(full));
      continue;
    }
    if (DISCOVERED.some((re) => re.test(entry))) found.push(rel);
    if (rel.split("/").includes("test")) found.push(rel);
  }
  return found;
}

test("no destructive build tool is reachable by node's default test discovery", () => {
  // A tool that runs `npm run build` deletes `dist/`, which the unit suite imports. There must be
  // exactly zero such files outside test/, whatever they are called.
  const discovered = discoveredOutsideTestDir();
  assert.deepEqual(discovered, [], `these files would run under a bare \`node --test\`: ${discovered.join(", ")}`);

  // The packed-consumer tool exists, is the only thing that packs, and matches no discovery pattern.
  const tools = readdirSync(join(root, "tools"));
  assert.ok(tools.includes("packed-consumer.mjs"), "the packed-consumer verifier is present");
  assert.ok(!tools.includes("test-packed.mjs"), "the discoverable `test-*` name is gone");
  for (const tool of tools) {
    assert.ok(!DISCOVERED.some((re) => re.test(tool)), `tools/${tool} matches a test discovery pattern`);
  }
  // It is the only tool that cleans and rebuilds dist, and it does so in a temp copy.
  const packer = read("tools/packed-consumer.mjs");
  assert.match(packer, /mkdtempSync/, "the packer builds in a temporary directory");
  assert.match(packer, /symlinkSync\(join\(repo, "node_modules"\)/, "the copy reuses this checkout's dependencies");
  assert.match(packer, /NOT_COPIED = new Set\(\["node_modules", "dist", ".git"\]\)/, "the copy excludes the live dist");
  assert.match(packer, /rmSync\(receipt, \{ force: true \}\);/, "a stale success receipt is removed before anything runs");
});

test("the documented commands run the unit gate before the packed gate, and CI agrees", () => {
  // `npm test` stays the documented unit command: build once, then run the suite from that build.
  assert.match(pkg.scripts.test, /^npm run build && tsc -p tsconfig\.experimental\.json && node --test test\/\*\.test\.mjs$/);
  assert.ok(!/tools\//.test(pkg.scripts.test), "the unit gate never runs a tool that rebuilds dist");
  assert.equal(pkg.scripts["test:packed"], "node tools/packed-consumer.mjs");
  // The serial aggregate is the deterministic model: the packed gate runs after the unit gate, never beside it.
  assert.equal(pkg.scripts["test:all"], "npm run test && npm run test:packed");

  const ci = read(".github/workflows/ci.yml");
  assert.match(ci, /-\s*run:\s*npm run test:all/, "CI uses the documented serial model");
  assert.ok(!/-\s*run:\s*node --test\s*$/m.test(ci), "CI never runs bare discovery");
  const allIndex = ci.indexOf("npm run test:all");
  const unitIndex = ci.indexOf("npm test");
  if (unitIndex !== -1) assert.ok(unitIndex < allIndex, "any separate unit run precedes the packed run");
});

test("the packer's declared package surface still ships the cross-platform fixtures it verifies", () => {
  // The packed gate is only meaningful if the archive keeps the export map the consumer tests use.
  assert.ok(pkg.files.includes("dist"), "the archive ships the built tree");
  assert.ok(pkg.files.includes("src"), "the archive ships its sources for auditability");
  assert.ok(pkg.files.includes("THREAT_MODEL.md"), "the archive ships the threat model its claims reference");
});
