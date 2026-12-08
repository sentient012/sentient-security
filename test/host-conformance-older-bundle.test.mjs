// Category J / CRV-02-O1 — the conformance check must not stop at a missing optional operation.
//
// `checkSecretOpsHost` asks the host to maintain a sealed session row. A bundle that predates that operation answers
// `op`. That answer is NOT a failure (the app keeps the row untouched and never rewrites it in the clear), but the
// original implementation returned success at that point, so every check after it - the plaintext-export API
// assertion, the retired-encrypt-API assertion and the historical-decrypt kind check - was skipped for exactly the
// bundle most likely to be older and least likely to have been reviewed.
//
// What this proves:
//   - the shipped bundle reports `maintenance: "available"` and still passes;
//   - a bundle without the operation passes too, and REPORTS the absence instead of leaving it implicit;
//   - a bundle without the operation that also exposes a plaintext-returning operation is refused with
//     `export_api` (it passed before this correction);
//   - a bundle without the operation whose historical decrypt returns a value instead of refusing is refused with
//     `hist_kind` (it passed before this correction);
//   - a bundle without the operation that answers `op` for historical decrypt too still passes, and still reports the
//     missing maintenance operation.
//
// What it does NOT prove: anything about a real older native binary. These are the shipped bundle plus the two host
// surfaces the check inspects, simulated in this realm.
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as SO from "../dist/experimental/secret-ops.js";

const BUNDLE = readFileSync(new URL("../dist/host/sentient-secret-host.js", import.meta.url), "utf8");
const b64 = (u) => Buffer.from(u).toString("base64");

/** The shipped host bundle in its own realm (the way native code loads it), with a committed-generation store. */
function currentHost() {
  const counters = new Map();
  const ctx = vm.createContext({
    console: { info() {}, log() {}, warn() {} },
    __native: { random: (n) => b64(randomBytes(n)), vault: null, kv: () => null },
  });
  vm.runInContext(BUNDLE, ctx);
  assert.equal(ctx.__sentientHostInit(JSON.stringify({ sealKey: b64(randomBytes(32)), vault: null })), "ok");
  return SO.hostSecretOps(
    async (json) => {
      const req = JSON.parse(json);
      req.counters = Object.fromEntries((req.scopes || []).map((s) => [s, counters.get(s) ?? 0]));
      req.entropy = b64(randomBytes(32));
      return ctx.__sentientHostCall(JSON.stringify(req));
    },
    {
      commit: async (scopes) => {
        for (const { s, g } of scopes) counters.set(s, Math.max(counters.get(s) ?? 0, g));
      },
    }
  );
}

/** A pre-CRV-02 host: the same surface, minus the retention operation, which answers `op` like an unknown command. */
function olderHost(extra = {}) {
  const ops = currentHost();
  const withoutMaintenance = {
    ...ops,
    maintainSession: async () => {
      throw Object.assign(new Error("op"), { code: "op" });
    },
    ...extra,
  };
  return withoutMaintenance;
}

test("CRV-02-O1: the shipped bundle reports that maintenance is available", async () => {
  const report = {};
  assert.equal(await SO.checkSecretOpsHost(currentHost(), report), null);
  assert.equal(report.maintenance, "available", "the shipped host answers the maintenance operation");
});

test("CRV-02-O1: an older bundle passes but the missing operation is reported, not assumed", async () => {
  const report = {};
  assert.equal(await SO.checkSecretOpsHost(olderHost(), report), null, "an older bundle stays activatable");
  assert.equal(report.maintenance, "unavailable", "its absence is recorded instead of inferred from silence");
});

test("CRV-02-O1: an older bundle that also exposes a plaintext export is refused (it passed before)", async () => {
  // The premature return meant an older bundle never reached this assertion.
  const ops = olderHost({ unseal: async () => "plaintext" });
  assert.equal(await SO.checkSecretOpsHost(ops), "export_api");
});

test("CRV-02-O1: an older bundle whose historical decrypt returns plaintext is refused (it passed before)", async () => {
  // The kind check on the historical-decrypt operation is the last assertion; before this correction an older bundle
  // returned success at the maintenance step and never reached it.
  const ops = olderHost({ hybridV1Decrypt: async () => ({ plaintext: "historical" }) });
  assert.equal(await SO.checkSecretOpsHost(ops), "hist_kind");
});

test("CRV-02-O1: an older bundle without historical decrypt still passes (documented older-bundle path)", async () => {
  const ops = olderHost({
    hybridV1Decrypt: async () => {
      throw Object.assign(new Error("op"), { code: "op" });
    },
  });
  const report = {};
  assert.equal(await SO.checkSecretOpsHost(ops, report), null);
  assert.equal(report.maintenance, "unavailable");
});

test("CRV-02-O1: the export-API assertion is unchanged for the shipped bundle", async () => {
  // No weakening: the same forbidden surface fails on a current bundle, where the operation is present.
  const ops = { ...currentHost(), dump: async () => "plaintext" };
  assert.equal(await SO.checkSecretOpsHost(ops), "export_api");
});
