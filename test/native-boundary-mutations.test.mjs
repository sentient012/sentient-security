// Native-boundary mutation verification (O-4, second half).
//
// native-bundle-surface.test.mjs pins the realm surface the native host installs. A pinned surface is only evidence if
// the pin FAILS when the surface changes, so each prohibited change below is applied to a copy of the real bundle and
// the committed surface suite is run against it; it must fail on an assertion, not on a load error.
//
// Covered here: an unauthorised added symbol, a missing required symbol, a weakened lifecycle authorisation, and an
// unbound vault reply channel. Capability enforcement (provider ownership, attachment authorisation, release) is
// native-side and is covered by call-webrtc-native-boundary.test.mjs against the real host bundle.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = new URL("..", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const BUNDLE = join(ROOT, "dist", "host", "sentient-secret-host.js");
const SUITE = join(ROOT, "test", "native-bundle-surface.test.mjs");

const MUTATIONS = [
  {
    id: "unauthorised-added-symbol",
    boundary: "added symbol",
    disclosure: "a raw-key export helper installed on the realm's global object",
    replacements: [[
      "  g3.__sentientHostDestroy = () => {",
      "  g3.__sentientExportRawKey = (handle) => String(handle);\n  g3.__sentientHostDestroy = () => {",
    ]],
  },
  {
    id: "missing-required-symbol",
    boundary: "missing symbol",
    disclosure: "the destroy entry point renamed, leaving the host with no teardown contract",
    replacements: [
      ["  g3.__sentientHostDestroy = () => {", "  g3.__sentientHostDispose = () => {"],
    ],
  },
  {
    id: "weakened-lifecycle-authorisation",
    boundary: "lifecycle",
    disclosure: "destroy no longer invalidates the host, so a torn-down realm keeps answering requests",
    replacements: [["    host = null;\n    registerKeyVault(null);", "    registerKeyVault(null);"]],
  },
  {
    id: "pre-init-requests-served",
    boundary: "lifecycle",
    disclosure: "requests answered before any init, so an uninitialised (entropy-less) realm serves calls",
    replacements: [[
      '    if (!host)\n      return Promise.resolve(JSON.stringify({ ok: false, code: "host_not_initialized" }));',
      '    if (!host)\n      return Promise.resolve(JSON.stringify({ ok: true }));',
    ]],
  },
  {
    id: "unbound-vault-reply",
    boundary: "vault reply channel",
    disclosure: "a vault reply for an id the host never issued is accepted, letting the bridge inject state",
    replacements: [['    if (!p)\n      return "unknown";', '    if (!p)\n      return "ok";']],
  },
];

function applyMutation(entry, source) {
  let text = source.replace(/\r\n/g, "\n");
  for (const [from, to] of entry.replacements) {
    const at = text.indexOf(from);
    if (at === -1) throw new Error(`${entry.id}: anchor not found`);
    if (text.indexOf(from, at + 1) !== -1) throw new Error(`${entry.id}: anchor is ambiguous`);
    text = text.slice(0, at) + to + text.slice(at + from.length);
  }
  return text;
}

function runSuite(bundlePath) {
  const env = { ...process.env, SENTIENT_HOST_BUNDLE: bundlePath };
  delete env.NODE_TEST_CONTEXT;
  delete env.NODE_OPTIONS;
  const result = spawnSync(process.execPath, ["--test", SUITE], { encoding: "utf8", env, timeout: 180000 });
  return { status: result.status, output: `${result.stdout || ""}${result.stderr || ""}` };
}

const INFRASTRUCTURE = /anchor not found|anchor is ambiguous|Cannot find module|SyntaxError|Unexpected end of input/;
// Node's test runner prints TAP ("not ok") or the spec reporter ("ℹ fail N", "✖ test") depending on the host, so a
// real assertion failure is recognised in either form. An infrastructure/load error is never counted as a catch.
const assertionFailure = (output) => /ℹ fail [1-9]/.test(output) || /\bnot ok\b/.test(output) || /✖ /.test(output);

test("the surface contract rejects every prohibited change to the native boundary", () => {
  const source = readFileSync(BUNDLE, "utf8");
  const dir = mkdtempSync(join(tmpdir(), "sentient-native-surface-"));
  try {
    // Control: the unmutated bundle must pass the same suite in the same way the mutants are measured.
    const control = runSuite(BUNDLE);
    assert.equal(control.status, 0, `control bundle failed the surface suite:\n${control.output.slice(-2000)}`);

    const results = [];
    for (const entry of MUTATIONS) {
      const mutated = applyMutation(entry, source);
      assert.notEqual(mutated, source.replace(/\r\n/g, "\n"), `${entry.id}: produced no change`);
      const path = join(dir, `${entry.id}.js`);
      writeFileSync(path, mutated);
      const result = runSuite(path);
      const caught = result.status !== 0 && !INFRASTRUCTURE.test(result.output) && assertionFailure(result.output);
      results.push({ id: entry.id, boundary: entry.boundary, caught, status: result.status });
      assert.ok(caught, `${entry.id} was not caught by the surface contract:\n${result.output.slice(-1500)}`);
    }
    assert.equal(results.filter((r) => r.caught).length, MUTATIONS.length);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
