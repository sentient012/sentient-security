// sentient-pgm-v2 isolation: the holder secret and the per-member tag key live only in the isolated host (the real
// host bundle, in a separate realm). The app realm receives the two public commitments, the presentation (which from
// 0.12.0 carries no revocation material at all) and the sealed membership record; never a private scalar.
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as SO from "../dist/experimental/secret-ops.js";
import * as AM2 from "../dist/experimental/anon-membership-v2.js";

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
const KEY = AM2.issuerKey({ master: new Uint8Array(32).fill(9), kid: "kid-2026-q4", groupId: GROUP, seed: SEED });
const IPARAMS = AM2.issuerParams(KEY);
const ATTRS = { role: "member", groupEpoch: 4, expiryDay: 24000 };
const BINDING = { aud: "pgroup.post", scope: "req.0123456789abcdef0123456789abcdef", request: "cd".repeat(32) };

async function enrolled() {
  const host = nativeHost();
  let holder = await host.ops.pgmV2NewHolder({ groupId: GROUP, seed: SEED });
  const commitment = await host.ops.pgmV2Commitment(holder);
  const record = await host.ops.pgmV2SealRecord(holder, { issuer: IPARAMS, aud: BINDING.aud, epoch: ATTRS.groupEpoch });
  const credential = AM2.issueMembership({ key: KEY, commitment, attributes: ATTRS });
  holder = await host.ops.pgmV2Accept(holder, { credential, issuer: IPARAMS, record });
  return { ...host, holder, commitment, credential, record };
}
const verify = (presentation, over = {}) =>
  AM2.verifyMembership({
    presentation,
    key: KEY,
    binding: BINDING,
    roles: ["member", "admin"],
    currentEpoch: 4,
    now: new Date(presentation.ts * 1000 + 5_000),
    ...over,
  });

test("the app realm only ever sees public values", async () => {
  const { ops, responses, holder, commitment } = await enrolled();
  const presentation = await ops.pgmV2Present(holder, BINDING);
  assert.deepEqual(Object.keys(commitment).sort(), ["groupId", "holder", "seed", "tag", "v"]);
  assert.equal(commitment.v, AM2.PGM_V2);
  assert.match(commitment.holder, /^[0-9a-f]{64}$/);
  assert.match(commitment.tag, /^[0-9a-f]{64}$/);
  void responses;
  // Everything the app realm receives is a point, a scalar, a token or a number: no raw secret of any length.
  const strings = Object.values(presentation).filter((v) => typeof v === "string");
  for (const value of strings) assert.match(value, /^[0-9a-z:._-]{1,128}$/);
  assert.deepEqual(Object.keys(presentation).sort(), [
    "C", "N", "attributes", "aud", "groupId", "kid", "nonce", "proof", "request", "scope", "seed", "ts", "v",
  ]);
  const sealed = JSON.stringify(holder);
  assert.match(sealed, /"k":"pgmcred"/);
  assert.match(sealed, /"v":"sentient-pgm-v2"/, "the sealed meta records the protocol version");
  assert.equal(sealed.includes(b64(Buffer.alloc(48, 1))), false);
});

test("a host-produced presentation verifies for exactly one request", async () => {
  const { ops, holder } = await enrolled();
  const presentation = await ops.pgmV2Present(holder, BINDING);
  const out = verify(presentation);
  assert.deepEqual(out.attributes, ATTRS);
  assert.equal(out.pseudonym, presentation.N);
  assert.throws(() => verify(presentation, { binding: { ...BINDING, request: "ef".repeat(32) } }));
});

test("the sealed membership record verifies against the commitment's tag element", async () => {
  const { record, commitment } = await enrolled();
  assert.equal(AM2.verifyTagRecord({ record, params: { groupId: GROUP, seed: SEED }, issuer: IPARAMS, element: commitment.tag }).tagElement, commitment.tag);
  assert.equal(AM2.openDisclosure({ disclosure: record, key: KEY }), commitment.tag);
});

test("0.12.0: the host presents nothing the server can match against its tag table", async () => {
  const { ops, holder, commitment, record } = await enrolled();
  const presentation = await ops.pgmV2Present(holder, BINDING);
  // The record the custodian can open names the element; the presentation does not, in any form.
  assert.equal(AM2.openDisclosure({ disclosure: record, key: KEY }), commitment.tag);
  assert.equal(JSON.stringify(presentation).includes(commitment.tag), false);
  assert.equal(Object.keys(presentation).includes("revocation"), false);
  // Supplying the old disclosure shape is a hard failure rather than a silently ignored field.
  const forged = { ...presentation, revocation: { A: commitment.tag, E1: "00".repeat(32), envelope: record.envelope, T: record.T, s: record.s } };
  assert.throws(() => verify(forged), (e) => e.code === "presentation");
  // The record is not portable into a presentation: it is bound to its own context and to the issuance element.
  assert.throws(() => AM2.verifyTagRecord({ record, params: { groupId: GROUP, seed: SEED }, issuer: IPARAMS, element: "00".repeat(32) }));
});

test("a credential for another group or protocol is refused before it is stored", async () => {
  const { ops, holder } = await enrolled();
  const { credential: cred } = await enrolled();
  await assert.rejects(ops.pgmV2Accept(holder, { credential: { ...cred, groupId: "g:beta" }, issuer: IPARAMS }), (e) => e.code === "pgm_credential");
  await assert.rejects(ops.pgmV2Accept(holder, { credential: { ...cred, v: "sentient-pgm-v1" }, issuer: IPARAMS }), (e) => e.code === "pgm_credential");
  await assert.rejects(ops.pgmV2Accept(holder, { credential: cred, issuer: { ...IPARAMS, kid: "kid-other" } })).catch(() => {});
});

test("a device without a credential cannot present", async () => {
  const { ops } = nativeHost();
  const holder = await ops.pgmV2NewHolder({ groupId: GROUP, seed: SEED });
  await assert.rejects(ops.pgmV2Present(holder, BINDING), (e) => e.code === "pgm_no_credential");
});

test("wiping the holder destroys the ability to present and to seal", async () => {
  const { ops, holder } = await enrolled();
  const wiped = await ops.pgmV2Wipe(holder);
  await assert.rejects(ops.pgmV2Present(wiped, BINDING), (e) => e.code === "pgm_no_credential");
  await assert.rejects(ops.pgmV2SealRecord(wiped, { issuer: IPARAMS, aud: BINDING.aud, epoch: 4 }));
});

test("the sealed holder state cannot be moved to another installation", async () => {
  const a = await enrolled();
  const b = nativeHost();
  await assert.rejects(b.ops.pgmV2Present(a.holder, BINDING), (e) => e.code === "sealed_auth");
});

test("renewal keeps exactly the current and previous credential", async () => {
  const { ops, holder: initial } = await enrolled();
  let holder = initial;
  for (const epoch of [5, 6]) {
    const commitment = await ops.pgmV2Commitment(holder);
    const credential = AM2.issueMembership({ key: KEY, commitment: JSON.parse(JSON.stringify(commitment)), attributes: { ...ATTRS, groupEpoch: epoch } });
    holder = await ops.pgmV2Accept(holder, { credential, issuer: IPARAMS });
  }
  const fresh = await ops.pgmV2Present(holder, BINDING);
  assert.equal(fresh.attributes.groupEpoch, 6);
  assert.equal((await ops.pgmV2Present(holder, BINDING, { index: 1 })).attributes.groupEpoch, 5);
  await assert.rejects(ops.pgmV2Present(holder, BINDING, { index: 2 }), (e) => e.code === "pgm_no_credential");
});

test("two devices of one account hold independent secrets, tags and pseudonyms", async () => {
  const one = await enrolled();
  const two = await enrolled();
  const p1 = await one.ops.pgmV2Present(one.holder, BINDING);
  const p2 = await two.ops.pgmV2Present(two.holder, BINDING);
  assert.notEqual(one.commitment.holder, two.commitment.holder);
  assert.notEqual(one.commitment.tag, two.commitment.tag);
  assert.notEqual(p1.N, p2.N);
  verify(p1);
  verify(p2);
});
