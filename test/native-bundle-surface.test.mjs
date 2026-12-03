// Native host boundary: the realm surface contract, and the mutation proof that this contract is what enforces it.
//
// dist/host/sentient-secret-host.js is loaded by native code into its own JavaScript realm (iOS JSContext on a private
// JSVirtualMachine, Android androidx.javascriptengine isolate). Whatever it installs on `globalThis` IS the attack
// surface an app-realm compromise can reach, so the surface is pinned to an exact allowlist and every prohibited change
// to it is reintroduced in tests/native-boundary-mutations.test.mjs, which requires THIS file to fail.
//
// What this file fixes:
//   * exactly four contract globals, all functions, nothing else (an added raw-key export or any other helper fails);
//   * no request is served before init and none after destroy (lifecycle authorization);
//   * an operation the host does not declare is refused - including plausible raw-key export names - so there is no
//     handle-to-secret path on the bridge;
//   * a vault reply naming an id the host never issued is refused, so the reply channel cannot be used to inject state.
//
// The provider capability boundary (ownership, attachment, release) is enforced natively and covered by
// call-webrtc-native-boundary.test.mjs; this file covers the realm surface those capabilities are reached through.
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";

const DEFAULT_BUNDLE = new URL("../dist/host/sentient-secret-host.js", import.meta.url);

// The four globals the native contract in src/host/entry.ts declares, and nothing else.
const REQUIRED_GLOBALS = ["__sentientVaultReply", "__sentientHostInit", "__sentientHostCall", "__sentientHostDestroy"];
// Globals the bundle legitimately installs in its own realm to be able to run the library (no secret material).
const REALM_POLYFILLS = ["TextEncoder", "TextDecoder", "crypto"];

function bundleText() {
  // The mutation harness points this at a mutated copy; the repository build is the default.
  return process.env.SENTIENT_HOST_BUNDLE ? readFileSync(process.env.SENTIENT_HOST_BUNDLE, "utf8") : readFileSync(DEFAULT_BUNDLE, "utf8");
}

/** A fresh, sealed realm with only the native stand-ins a device provides. */
function realm({ entropy = true, sealKey = randomBytes(32) } = {}) {
  const sandbox = { console: { info() {}, log() {}, warn() {}, error() {} } };
  if (entropy) sandbox.__native = { random: (n) => Buffer.from(randomBytes(n)).toString("base64") };
  const ctx = vm.createContext(sandbox);
  const before = new Set(Object.keys(sandbox));
  vm.runInContext(bundleText(), ctx);
  return { sandbox, ctx, added: () => Object.keys(sandbox).filter((key) => !before.has(key)), sealKey };
}

test("the bundle installs exactly the four contract globals plus its own realm polyfills", () => {
  const { added } = realm();
  const installed = added();
  const unexpected = installed.filter((key) => !REQUIRED_GLOBALS.includes(key) && !REALM_POLYFILLS.includes(key));
  assert.deepEqual(unexpected, [], "the realm must not gain any global beyond the native contract");
  for (const name of REQUIRED_GLOBALS) assert.ok(installed.includes(name), `missing required global ${name}`);
});

test("every contract global is a function (no key material is exposed as data)", () => {
  const { ctx } = realm();
  for (const name of REQUIRED_GLOBALS) assert.equal(typeof ctx[name], "function", name);
  // A raw-key export would have to be a function that takes a vault handle; there is none outside the vault bridge.
  for (const key of Object.keys(ctx)) {
    if (!key.startsWith("__sentient")) continue;
    assert.ok(!/export|raw|secret|key/i.test(key.replace(/^__sentient/, "")), `unexpected surface ${key}`);
  }
});

test("before init every request is refused with host_not_initialized", async () => {
  const { ctx } = realm();
  const response = JSON.parse(await ctx.__sentientHostCall(JSON.stringify({ op: "nope" })));
  assert.deepEqual(response, { ok: false, code: "host_not_initialized" });
});

test("the host refuses every operation it does not declare, including raw-key export names", async () => {
  const { ctx, sealKey } = realm();
  assert.equal(ctx.__sentientHostInit(JSON.stringify({ sealKey: sealKey.toString("base64") })), "ok");
  const refused = [];
  for (const op of ["exportRawKey", "rawKey", "readSecret", "releaseVaultKeys", "handleToBytes", "", "__proto__"]) {
    const raw = await ctx.__sentientHostCall(JSON.stringify({ op }));
    const response = JSON.parse(raw);
    assert.notEqual(response.ok, true, `${op || "(empty)"} must not be allowed`);
    assert.equal(response.code, "op", `${op || "(empty)"} is refused as an undeclared operation`);
    refused.push(op);
  }
  assert.equal(refused.length, 7);
});

test("destroy invalidates the host synchronously and a later request is refused", async () => {
  const { ctx, sealKey } = realm();
  ctx.__sentientHostInit(JSON.stringify({ sealKey: sealKey.toString("base64") }));
  assert.equal(await ctx.__sentientHostDestroy(), "ok");
  const response = JSON.parse(await ctx.__sentientHostCall(JSON.stringify({ op: "nope" })));
  assert.deepEqual(response, { ok: false, code: "host_not_initialized" });
});

test("a vault reply naming an id the host never issued cannot inject state", () => {
  const { ctx } = realm();
  assert.equal(ctx.__sentientVaultReply("v999999", true, JSON.stringify({ result: { handle: "forged", publicKey: "AA==" } })), "unknown");
  assert.equal(ctx.__sentientVaultReply("", true, "{}"), "unknown");
});

test("the bundle refuses to start without native entropy (no silently weak generator)", () => {
  assert.throws(() => realm({ entropy: false }), /host_entropy_unavailable/);
});
