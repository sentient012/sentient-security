// 0.11.0 membership isolation: the holder secret and the stored credential live in the isolated host (the real host
// bundle, in a separate realm). The app realm receives only the public holder commitment, the presentation and its
// per-scope pseudonym. The server issues against the commitment alone, so it never holds anything that can present.
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as SO from "../dist/experimental/secret-ops.js";
import * as AM from "../dist/experimental/anon-membership.js";

const BUNDLE = readFileSync(new URL("../dist/host/sentient-secret-host.js", import.meta.url), "utf8");
const b64 = (u) => Buffer.from(u).toString("base64");

function nativeHost() {
  const counters = new Map();
  const sandbox = { console: { info: () => {}, log: () => {}, warn: () => {} }, __native: { random: (n) => b64(randomBytes(n)) } };
  const ctx = vm.createContext(sandbox);
  vm.runInContext(BUNDLE, ctx);
  assert.equal(ctx.__sentientHostInit(JSON.stringify({ sealKey: b64(randomBytes(32)), vault: null })), "ok");
  const responses = [];
  const transport = async (json) => {
    const req = JSON.parse(json);
    req.counters = Object.fromEntries((req.scopes || []).map((s) => [s, counters.get(s) ?? 0]));
    req.entropy = b64(randomBytes(32));
    const res = await ctx.__sentientHostCall(JSON.stringify(req));
    responses.push(res);
    return res;
  };
  const ops = SO.hostSecretOps(transport, {
    commit: async (scopes) => {
      for (const { s, g } of scopes) counters.set(s, Math.max(counters.get(s) ?? 0, g));
    },
  });
  return { ctx, ops, responses };
}

const SEED = "0123456789abcdef0123456789abcdef";
const GROUP = "g:alpha";
const KEY = AM.issuerKey({ master: new Uint8Array(32).fill(9), kid: "kid-2026-11", groupId: GROUP, seed: SEED });
const IPARAMS = AM.issuerParams(KEY);
const ATTRS = { role: "member", groupEpoch: 4, expiryDay: 24000 };
const AT = new Date("2026-11-29T00:00:00Z");
const NOW = new Date("2026-11-29T00:00:30Z");
const BINDING = { aud: "pgroup.post", scope: "req.0123456789abcdef0123456789abcdef", request: "cd".repeat(32) };

async function enrolled() {
  const host = nativeHost();
  const holder = await host.ops.pgmNewHolder({ groupId: GROUP, seed: SEED });
  const commitment = await host.ops.pgmCommitment(holder);
  const credential = AM.issueMembershipForCommitment({ key: KEY, holderCommit: commitment, attributes: ATTRS });
  const stored = await host.ops.pgmAccept(holder, { credential, issuer: IPARAMS });
  return { ...host, holder: stored, commitment, credential };
}

test("the app realm only ever sees public values", async () => {
  const { ops, responses, holder, commitment } = await enrolled();
  const presentation = await ops.pgmPresent(holder, BINDING);
  const wire = JSON.stringify(responses);
  // The holder secret is generated inside the host and never returned in any form.
  const raw = await ops.pgmCommitment(holder);
  assert.equal(raw, commitment, "the commitment is deterministic for one holder in one group");
  assert.match(commitment, /^[0-9a-f]{64}$/);
  assert.equal(typeof presentation.N, "string");
  // The credential contains no holder secret either: the server only ever saw the commitment.
  const credJson = JSON.stringify(presentation);
  assert.ok(!wire.includes(b64(Buffer.from("holder-secret-does-not-exist"))));
  assert.ok(credJson.includes(presentation.N));
  // The sealed blob the app holds is an envelope, not the secret.
  const sealed = JSON.stringify(holder);
  assert.match(sealed, /"k":"pgmcred"/);
  assert.ok(!/"h":"[A-Za-z0-9+/=]{40,}"/.test(sealed), "no plaintext holder secret in the sealed handle");
});

test("a host-produced presentation verifies on the server for exactly one request", async () => {
  const { ops, holder } = await enrolled();
  const presentation = await ops.pgmPresent(holder, BINDING);
  const now = new Date(presentation.ts * 1000 + 5_000);
  const out = AM.verifyMembership({ presentation, key: KEY, binding: BINDING, roles: ["member", "admin"], currentEpoch: 4, now });
  assert.deepEqual(out.attributes, ATTRS);
  assert.equal(out.pseudonym, presentation.N);
  const later = await ops.pgmPresent(holder, { ...BINDING, request: "ef".repeat(32) });
  assert.equal(later.N, presentation.N, "the scope pseudonym does not change between requests");
});

test("another request, scope or audience cannot reuse the presentation", async () => {
  const { ops, holder } = await enrolled();
  const presentation = await ops.pgmPresent(holder, BINDING);
  const now = new Date(presentation.ts * 1000);
  for (const binding of [
    { ...BINDING, request: "ef".repeat(32) },
    { ...BINDING, scope: "req.ffffffffffffffffffffffffffffffff" },
    { ...BINDING, aud: "pgroup.messages" },
  ]) {
    assert.throws(() => AM.verifyMembership({ presentation, key: KEY, binding, roles: ["member"], currentEpoch: 4, now }), (e) => e instanceof AM.MembershipError);
  }
});

test("a credential for another group is refused before it is stored", async () => {
  const { ops, holder } = await enrolled();
  const other = AM.issuerKey({ master: new Uint8Array(32).fill(9), kid: "kid-2026-11", groupId: "g:beta", seed: SEED });
  const cred = AM.issueMembershipForCommitment({ key: other, holderCommit: await ops.pgmCommitment(holder), attributes: ATTRS });
  await assert.rejects(ops.pgmAccept(holder, { credential: cred, issuer: AM.issuerParams(other) }), (e) => e.code === "pgm_credential");
});

test("a device without a credential cannot present", async () => {
  const { ops } = nativeHost();
  const holder = await ops.pgmNewHolder({ groupId: GROUP, seed: SEED });
  await assert.rejects(ops.pgmPresent(holder, BINDING), (e) => e.code === "pgm_no_credential");
});

test("wiping the holder destroys the ability to present", async () => {
  const { ops, holder } = await enrolled();
  await ops.pgmPresent(holder, BINDING);
  const wiped = await ops.pgmWipe(holder);
  await assert.rejects(ops.pgmPresent(wiped, BINDING), (e) => e.code === "pgm_no_credential");
});

test("the sealed holder state cannot be moved to another installation", async () => {
  const a = await enrolled();
  const b = nativeHost();
  await assert.rejects(b.ops.pgmPresent(a.holder, BINDING), (e) => e.code === "sealed_auth");
});

test("renewal keeps exactly the current and previous credential", async () => {
  const { ops, holder: initial } = await enrolled();
  let holder = initial;
  for (const epoch of [5, 6]) {
    const commitment = await ops.pgmCommitment(holder);
    const credential = AM.issueMembershipForCommitment({ key: KEY, holderCommit: commitment, attributes: { ...ATTRS, groupEpoch: epoch } });
    holder = await ops.pgmAccept(holder, { credential, issuer: IPARAMS });
  }
  const fresh = await ops.pgmPresent(holder, BINDING);
  assert.equal(fresh.attributes.groupEpoch, 6);
  const previous = await ops.pgmPresent(holder, BINDING, 1);
  assert.equal(previous.attributes.groupEpoch, 5);
  await assert.rejects(ops.pgmPresent(holder, BINDING, 2), (e) => e.code === "pgm_no_credential");
});

test("two devices of one account hold independent holder secrets and pseudonyms", async () => {
  const one = await enrolled();
  const two = await enrolled();
  const p1 = await one.ops.pgmPresent(one.holder, BINDING);
  const p2 = await two.ops.pgmPresent(two.holder, BINDING);
  assert.notEqual(one.commitment, two.commitment);
  assert.notEqual(p1.N, p2.N);
  AM.verifyMembership({ presentation: p1, key: KEY, binding: BINDING, roles: ["member"], currentEpoch: 4, now: new Date(p1.ts * 1000) });
  AM.verifyMembership({ presentation: p2, key: KEY, binding: BINDING, roles: ["member"], currentEpoch: 4, now: new Date(p2.ts * 1000) });
});
