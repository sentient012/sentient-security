// Category I10 (I13-AUD-11) — the host-side census of key-vault handles referenced by SEALED stores.
//
// The native vault can list its records, but sessions, prekeys, identity and other stores live sealed under the
// isolated host's key, so only the host can say which vault handles they still reference. These cases run the real
// isolated host (createIsolatedHost) with synthetic handles: the census returns handles only, refuses a rolled-back
// or foreign store (making the census incomplete, so the planner stays blocked), and never returns store contents.
import test from "node:test";
import assert from "node:assert/strict";
import { createIsolatedHost, collectVaultHandles, SECRET_OPS } from "../dist/experimental/secret-ops.js";

const h = (n) => n.toString(16).padStart(32, "0");
const key = () => new Uint8Array(32).fill(7);

async function call(host, op, args, counters) {
  const res = JSON.parse(await host.handle(JSON.stringify({ id: "1", op, args, ...(counters ? { counters } : {}) })));
  if (!res.ok) throw Object.assign(new Error(res.code), { code: res.code });
  return res.result;
}

test("the census op is part of the host protocol surface", () => {
  assert.ok(SECRET_OPS.includes("vaultReferenceCensus"));
});

test("sealed stores: every referenced vault handle, and nothing else, leaves the host", async () => {
  const host = createIsolatedHost({ sealKey: key() });
  const session = await call(host, "adoptPlain", ["session", { v: 1, rk: "AAAA", ephemeral: `vault:${h(1)}`, nested: [{ k: `vault:${h(2)}` }] }]);
  const prekeys = await call(host, "adoptPlain", ["prekeys", { spk: { priv: `vault:${h(3)}` }, opks: [{ priv: `vault:${h(4)}` }, { priv: "not-a-ref" }], pqspk: { seed: `vault:${h(3)}` } }]);
  const census = await call(host, "vaultReferenceCensus", [[session, prekeys]]);
  assert.deepEqual(census, { name: "host-sealed-stores", complete: true, handles: [h(1), h(2), h(3), h(4)], stores: 2, refused: 0 });
  const text = JSON.stringify(census);
  assert.ok(!text.includes("AAAA") && !text.includes("not-a-ref"), "no store content leaves the host");
});

test("a rolled-back store is refused and the census is incomplete", async () => {
  const host = createIsolatedHost({ sealKey: key() });
  const store = await call(host, "adoptPlain", ["prekeys", { spk: { priv: `vault:${h(9)}` } }]);
  const census = await call(host, "vaultReferenceCensus", [[store]], { [store.s]: store.g + 1 });
  assert.equal(census.complete, false);
  assert.equal(census.refused, 1);
  assert.deepEqual(census.handles, []);
});

test("a store sealed by another installation, an unknown kind or a plain object makes the census incomplete", async () => {
  const other = createIsolatedHost({ sealKey: new Uint8Array(32).fill(9) });
  const foreign = await call(other, "adoptPlain", ["session", { x: `vault:${h(5)}` }]);
  const host = createIsolatedHost({ sealKey: key() });
  const census = await call(host, "vaultReferenceCensus", [[foreign, { ...foreign, k: "invented" }, { plain: `vault:${h(6)}` }]]);
  assert.deepEqual({ complete: census.complete, refused: census.refused, handles: census.handles }, { complete: false, refused: 3, handles: [] });
});

test("malformed input is refused outright", async () => {
  const host = createIsolatedHost({ sealKey: key() });
  await assert.rejects(call(host, "vaultReferenceCensus", ["not-an-array"]), (e) => e.code === "census_input");
});

test("collectVaultHandles accepts only exact vault references and bounds depth", () => {
  const found = collectVaultHandles({ a: `vault:${h(1)}`, b: `vault:${h(1)}x`, c: `vault:${"A".repeat(32)}`, d: [`vault:${h(2)}`] });
  assert.deepEqual([...found].sort(), [h(1), h(2)]);
  let deep = {};
  for (let i = 0; i < 40; i++) deep = { deep };
  assert.throws(() => collectVaultHandles(deep), (e) => e.code === "census_depth");
});
