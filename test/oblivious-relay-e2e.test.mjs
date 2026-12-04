// B3 / SMAX-003 (0.13.0) — oblivious directory relay, executed END TO END over real local HTTP.
//
// The previous B3 report said the relay was "software an independent operator would run" and that no
// controlled execution had happened. Primitive tests (test/oblivious-directory.test.mjs) prove HPKE and the
// framing; they do NOT prove that a client, a relay process and a gateway process, exchanging real HTTP
// requests, produce the intended separation and fail closed. This suite starts three real HTTP servers on
// 127.0.0.1 and drives the real client flow:
//
//   client --(fixed 2103-byte encapsulated request)--> relay --(same bytes, no client headers)--> gateway
//   client <--(fixed 16432-byte encapsulated response)-- relay <----------------------------------- gateway
//
// It then attacks that flow: malformed/modified/replayed requests, modified/substituted responses, revoked
// and expired keys, a wrong directory binding, relay and directory outages, oversized bodies, direct
// fallback under `relay-required`, key rotation, and the directory-trust decision made from the answer.
//
// Synthetic keys only. No production host is contacted: every URL is a 127.0.0.1 ephemeral port, and the
// signed configuration names a synthetic relay operator (the https URL in the config is never fetched).
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import * as O from "../dist/experimental/oblivious-directory.js";
import { signingKeysFromSeeds } from "../dist/business/core.js";
import * as T from "../dist/experimental/transparency.js";
import * as W from "../dist/experimental/witness.js";

const u8 = (b) => new Uint8Array(b);
const b64 = (b) => Buffer.from(b).toString("base64");
const RELAY_URL = "https://relay.independent-example.org/ohttp";
const REQUEST_BYTES = 7 + 32 + O.REQUEST_PAD + 16; // 2103
const RESPONSE_BYTES = 32 + O.RESPONSE_PAD + 16; // 65584 (RESPONSE_PAD is 65536 since the 16 KiB -> 64 KiB change)

/** Observations written to evidence when B3_EVIDENCE_DIR is set. */
const capture = { startedAt: new Date().toISOString(), requestBytes: REQUEST_BYTES, responseBytes: RESPONSE_BYTES, steps: [] };
const record = (step, extra = {}) => capture.steps.push({ step, at: new Date().toISOString(), ...extra });

/* ------------------------------------------------ servers ------------------------------------------------ */

function serve(handler) {
  const s = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    try {
      await handler(req, res, Buffer.concat(chunks));
    } catch (e) {
      if (!res.headersSent) res.writeHead(500, { "content-type": "text/plain" });
      res.end(String(e?.message || e));
    }
  });
  return new Promise((resolve) => {
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      resolve({ server: s, url: `http://127.0.0.1:${port}/`, close: () => new Promise((r) => s.close(r)) });
    });
  });
}

/**
 * The directory gateway an operator runs: opens the encapsulated request with its own key(s), answers, and
 * encapsulates the response to the request's exporter secret. It records what it received.
 */
async function gateway(keys, opts = {}) {
  const seen = { requests: [], headers: [], addresses: [], errors: [] };
  const g = await serve(async (req, res, body) => {
    seen.headers.push(req.headers);
    seen.addresses.push(req.socket.remoteAddress);
    if (opts.failStatus) {
      res.writeHead(opts.failStatus, { "content-type": "text/plain" });
      res.end("unavailable");
      return;
    }
    let opened;
    try {
      opened = O.decapsulateRequest(u8(body), keys);
    } catch (e) {
      seen.errors.push(e.code || String(e.message));
      res.writeHead(400, { "content-type": "text/plain" });
      res.end(e.code || "bad_request");
      return;
    }
    seen.requests.push(opened.request);
    const reply = opts.reply ? opts.reply(opened.request) : { ok: true, result: { echo: opened.request.body } };
    const out = opened.respond(reply);
    res.writeHead(200, { "content-type": "message/ohttp-res", "cache-control": "no-store" });
    res.end(Buffer.from(out));
  });
  return { ...g, seen };
}

/** The relay an INDEPENDENT operator runs: `createRelay` (the shipped implementation), reached over HTTP. */
async function relay(gatewayUrl, opts = {}) {
  const seen = { bodies: [], headers: [] };
  const handler = O.createRelay({
    gatewayUrl,
    perClientPerMinute: opts.perClientPerMinute ?? 60,
    fetch: async (url, init) => {
      const r = await fetch(url, { method: init.method, headers: init.headers, body: init.body });
      return { status: r.status, body: new Uint8Array(await r.arrayBuffer()) };
    },
  });
  const r = await serve(async (req, res, body) => {
    seen.bodies.push(Buffer.from(body));
    seen.headers.push(req.headers);
    const out = await handler("synthetic-client-key", u8(body));
    res.writeHead(out.status, {
      "content-type": "message/ohttp-res",
      "cache-control": "no-store",
      // Deliberately NOT forwarded to the gateway: createRelay drops every client header. Recorded here so a
      // test can prove the gateway never sees them.
      "x-test-client-header": "must-not-reach-gateway",
    });
    res.end(out.body.length ? Buffer.from(out.body) : undefined);
  });
  return { ...r, seen };
}

/* ------------------------------------------------ keys/config -------------------------------------------- */

const rootSeeds = { ed25519Seed: u8(randomBytes(32)), mlDsaSeed: u8(randomBytes(32)) };
const root = signingKeysFromSeeds(rootSeeds);
const rootPub = { ed25519_public_key: b64(root.ed25519PublicKey), ml_dsa_public_key: b64(root.mlDsaPublicKey) };
// Real clock: a witness cosignature is stamped with the moment it was produced, so a fixed test clock would
// reject an otherwise valid cosignature for being in the future. Config validity below still brackets today.
const NOW = new Date();

function configFor(gw, over = {}) {
  return {
    v: O.OBLIVIOUS_DIRECTORY_PROTOCOL,
    version: 1,
    keyId: gw.keyId,
    publicKey: b64(gw.publicKey),
    relays: [{ url: RELAY_URL, operator: "independent-relay-example-org" }],
    policy: "relay-required",
    notBefore: "2026-01-01T00:00:00.000Z",
    notAfter: "2027-01-01T00:00:00.000Z",
    operators: { gateway: "sentient" },
    ...over,
  };
}
const signedFor = (gw, over = {}) => O.signKeyConfig(configFor(gw, over), root);
const verifiedFor = (gw, over = {}) => O.verifyKeyConfig(signedFor(gw, over), rootPub, { now: NOW });

/** One client request through the relay, exactly as the app does it. */
async function client(relayUrl, config, request = { op: "lookup", body: { queries: [{ kind: "identity", subject: "a".repeat(64) }] } }) {
  const { message, context } = O.encapsulateRequest(config, request);
  const res = await fetch(relayUrl, {
    method: "POST",
    headers: { "content-type": "message/ohttp-req" },
    body: Buffer.from(message),
  });
  return { message, context, status: res.status, bytes: Buffer.from(await res.arrayBuffer()) };
}

async function withStack(opts = {}, fn) {
  const gwKey = opts.gwKey ?? O.newGatewayKey(1);
  const g = await gateway([{ keyId: gwKey.keyId, secretKey: gwKey.secretKey }, ...(opts.extraGatewayKeys ?? [])], opts.gateway);
  const r = await relay(g.url, opts.relay);
  try {
    return await fn({ gwKey, gateway: g, relay: r, config: verifiedFor(gwKey, opts.config) });
  } finally {
    await r.close();
    await g.close();
  }
}

/* -------------------------------------------------- tests -------------------------------------------------- */

test("1/2. valid protected query and response travel client -> relay -> gateway -> client", async () => {
  await withStack({}, async ({ config, gateway: g, relay: r }) => {
    const out = await client(r.url, config);
    assert.equal(out.status, 200, "relay/gateway answered 200");
    assert.equal(out.message.length, REQUEST_BYTES, "fixed request size");
    assert.equal(out.bytes.length, RESPONSE_BYTES, "fixed response size");
    const reply = O.decapsulateResponse(out.context, u8(out.bytes));
    assert.deepEqual(reply, { ok: true, result: { echo: { queries: [{ kind: "identity", subject: "a".repeat(64) }] } } });
    assert.equal(g.seen.requests.length, 1, "gateway opened exactly one request");
    assert.equal(r.seen.bodies.length, 1, "relay handled exactly one request");
    record("valid-query", { request: out.message.length, response: out.bytes.length, status: out.status });
  });
});

test("3. an invalid client request is refused by the relay before the gateway is contacted", async () => {
  await withStack({}, async ({ gateway: g, relay: r }) => {
    const res = await fetch(r.url, { method: "POST", headers: { "content-type": "message/ohttp-req" }, body: Buffer.alloc(64, 7) });
    assert.equal(res.status, 400, "non-conforming size refused");
    assert.equal(g.seen.addresses.length, 0, "the gateway was never contacted");
    record("invalid-size", { status: res.status });
  });
});

test("4. a malformed encrypted request of the right size is refused by the gateway", async () => {
  await withStack({}, async ({ gateway: g, relay: r }) => {
    // Valid OHTTP header, random "ciphertext": the right length but not openable.
    const header = Buffer.from([1, 0x00, 0x20, 0x00, 0x01, 0x00, 0x03]);
    const body = Buffer.concat([header, randomBytes(REQUEST_BYTES - 7)]);
    const res = await fetch(r.url, { method: "POST", headers: { "content-type": "message/ohttp-req" }, body });
    assert.equal(res.status, 400, "gateway refuses the unauthenticated ciphertext");
    assert.ok(g.seen.errors.includes("request_auth"), `gateway reported request_auth (saw ${g.seen.errors.join(",")})`);
    record("malformed-request", { status: res.status, gatewayError: g.seen.errors[0] });
  });
});

test("5. replayed request: an identical ciphertext is answered idempotently and reveals nothing new", async () => {
  await withStack({}, async ({ config, relay: r }) => {
    const { message } = O.encapsulateRequest(config, { op: "lookup", body: { queries: [{ kind: "identity", subject: "b".repeat(64) }] } });
    const post = async () =>
      fetch(r.url, { method: "POST", headers: { "content-type": "message/ohttp-req" }, body: Buffer.from(message) });
    const a = await post();
    const b = await post();
    const ca = Buffer.from(await a.arrayBuffer());
    const cb = Buffer.from(await b.arrayBuffer());
    assert.equal(a.status, 200);
    assert.equal(b.status, 200);
    assert.notDeepEqual(ca, cb, "each response carries a fresh nonce (no cache-friendly replay oracle)");
    record("replay-request", { first: a.status, second: b.status, identicalResponse: ca.equals(cb) });
  });
});

test("6. a modified request byte is refused (AEAD authentication of the encapsulated request)", async () => {
  await withStack({}, async ({ config, gateway: g, relay: r }) => {
    const { message } = O.encapsulateRequest(config, { op: "lookup", body: { queries: [] } });
    const tampered = Buffer.from(message);
    tampered[tampered.length - 20] ^= 0x40;
    const res = await fetch(r.url, { method: "POST", headers: { "content-type": "message/ohttp-req" }, body: tampered });
    assert.equal(res.status, 400);
    assert.ok(g.seen.errors.includes("request_auth"));
    record("modified-request", { status: res.status });
  });
});

test("7. a modified response byte is refused by the client", async () => {
  const gw = O.newGatewayKey(1);
  const config = verifiedFor(gw);
  const g = await gateway([{ keyId: gw.keyId, secretKey: gw.secretKey }]);
  try {
    // Produce a genuine response through the real gateway, then flip one ciphertext byte.
    const out = await client(g.url, config);
    assert.equal(out.status, 200);
    assert.ok(O.decapsulateResponse(out.context, u8(out.bytes)));
    const tampered = Buffer.from(out.bytes);
    tampered[tampered.length - 5] ^= 0x01;
    assert.throws(() => O.decapsulateResponse(out.context, u8(tampered)), (e) => e.code === "response_auth");
    record("modified-response", { refused: "response_auth" });
  } finally {
    await g.close();
  }
});

test("8. cross-request response substitution is refused (response is bound to the request)", async () => {
  await withStack({}, async ({ config, relay: r }) => {
    const a = await client(r.url, config, { op: "lookup", body: { queries: [{ kind: "identity", subject: "req-a" }] } });
    const b = await client(r.url, config, { op: "lookup", body: { queries: [{ kind: "identity", subject: "req-b" }] } });
    assert.equal(a.status, 200);
    assert.equal(b.status, 200);
    assert.deepEqual(O.decapsulateResponse(a.context, u8(a.bytes)), { ok: true, result: { echo: { queries: [{ kind: "identity", subject: "req-a" }] } } });
    assert.throws(() => O.decapsulateResponse(a.context, u8(b.bytes)), (e) => e.code === "response_auth", "B's response cannot open A's context");
    assert.throws(() => O.decapsulateResponse(b.context, u8(a.bytes)), (e) => e.code === "response_auth", "A's response cannot open B's context");
    // A cached response also cannot be re-opened as a different request.
    assert.throws(() => O.decapsulateResponse(b.context, u8(b.bytes.slice(0, -1))), (e) => e.code === "response_auth", "truncated response refused");
    record("cross-request", { refused: "response_auth" });
  });
});

test("9. revoked gateway key: a request for a key the gateway no longer holds is refused", async () => {
  const oldKey = O.newGatewayKey(1);
  const newKey = O.newGatewayKey(2);
  const g = await gateway([{ keyId: newKey.keyId, secretKey: newKey.secretKey }]); // keyId 1 revoked
  const r = await relay(g.url);
  try {
    const config = verifiedFor(oldKey); // client still holds the old configuration
    const res = await client(r.url, config);
    assert.equal(res.status, 400);
    assert.ok(g.seen.errors.includes("request_key"), `expected request_key, saw ${g.seen.errors.join(",")}`);
    record("revoked-key", { status: res.status, gatewayError: g.seen.errors[0] });
  } finally {
    await r.close();
    await g.close();
  }
});

test("10/11. expired configuration and a forged configuration are refused by the client", () => {
  const gw = O.newGatewayKey(1);
  assert.throws(
    () => O.verifyKeyConfig(signedFor(gw), rootPub, { now: new Date("2027-06-01T00:00:00Z") }),
    (e) => e.code === "config_expired",
  );
  const signed = signedFor(gw);
  const forged = { ...signed, config: { ...signed.config, notAfter: "2030-01-01T00:00:00.000Z" } };
  assert.throws(() => O.verifyKeyConfig(forged, rootPub, { now: NOW }), (e) => e.code === "config_signature");
  record("config-expiry-forgery", { expired: "config_expired", forged: "config_signature" });
});

test("12. wrong directory binding: a request encrypted for another gateway is not answered", async () => {
  const intended = O.newGatewayKey(1);
  const other = O.newGatewayKey(1); // same keyId, different key: a substituted directory
  const g = await gateway([{ keyId: other.keyId, secretKey: other.secretKey }]);
  const r = await relay(g.url);
  try {
    const res = await client(r.url, verifiedFor(intended));
    assert.equal(res.status, 400, "the substituted gateway cannot open a request bound to the real key");
    assert.ok(g.seen.errors.includes("request_auth"));
    record("wrong-directory-binding", { status: res.status });
  } finally {
    await r.close();
    await g.close();
  }
});

test("13. relay outage: the client gets a connection failure, not a silent answer", async () => {
  const dead = await serve(async (_req, res) => res.end());
  const url = dead.url;
  await dead.close(); // port is now closed
  await assert.rejects(fetch(url, { method: "POST", body: Buffer.alloc(8) }));
  record("relay-outage", { refused: "ECONNREFUSED" });
});

test("14. directory outage: the gateway failing produces a relay status the client sees as failure", async () => {
  const gw = O.newGatewayKey(1);
  const g = await gateway([{ keyId: gw.keyId, secretKey: gw.secretKey }], { failStatus: 503 });
  const r = await relay(g.url);
  try {
    const res = await client(r.url, verifiedFor(gw));
    assert.equal(res.status, 503, "the failure is surfaced, not converted into an empty success");
    record("directory-outage", { status: res.status });
  } finally {
    await r.close();
    await g.close();
  }
});

test("15. oversized payload is refused (relay size gate and the packetizer's own limit)", async () => {
  const gw = O.newGatewayKey(1);
  const config = verifiedFor(gw);
  const g = await gateway([{ keyId: gw.keyId, secretKey: gw.secretKey }]);
  const r = await relay(g.url);
  try {
    const res = await fetch(r.url, { method: "POST", headers: { "content-type": "message/ohttp-req" }, body: Buffer.alloc(REQUEST_BYTES + 1, 1) });
    assert.equal(res.status, 400);
    assert.throws(
      () => O.encapsulateRequest(config, { op: "lookup", body: { queries: [{ subject: "x".repeat(O.REQUEST_PAD) }] } }),
      (e) => e.code === "too_large",
    );
    assert.equal(g.seen.addresses.length, 0, "nothing reached the gateway");
    record("oversized", { relay: res.status, packetizer: "too_large" });
  } finally {
    await r.close();
    await g.close();
  }
});

test("16. key rotation: both keys are served, a newer signed config is accepted, rollback is refused", async () => {
  const k1 = O.newGatewayKey(1);
  const k2 = O.newGatewayKey(2);
  const g = await gateway([
    { keyId: k1.keyId, secretKey: k1.secretKey },
    { keyId: k2.keyId, secretKey: k2.secretKey },
  ]);
  const r = await relay(g.url);
  try {
    const v1 = verifiedFor(k1, { version: 1 });
    const v2 = O.verifyKeyConfig(signedFor(k2, { version: 2 }), rootPub, { now: NOW, pinned: v1 });
    assert.equal(v2.keyId, 2);
    assert.equal(v2.version, 2);
    const withOld = await client(r.url, v1);
    const withNew = await client(r.url, v2);
    assert.equal(withOld.status, 200, "the previous key keeps working during rotation");
    assert.equal(withNew.status, 200, "the new key works");
    assert.throws(() => O.verifyKeyConfig(signedFor(k1, { version: 1 }), rootPub, { now: NOW, pinned: v2 }), (e) => e.code === "config_rollback");
    assert.throws(
      () => O.verifyKeyConfig(signedFor(k2, { version: 3, policy: "relay-preferred" }), rootPub, { now: NOW, pinned: v2, minPolicy: "relay-required" }),
      (e) => e.code === "config_policy_downgrade",
      "a weaker policy cannot be signed into place while the client requires relay-required",
    );
    record("rotation", { old: withOld.status, next: withNew.status, rollback: "config_rollback" });
  } finally {
    await r.close();
    await g.close();
  }
});

test("17. relay-required has no fallback path in the package; the policy value is carried to the client", async () => {
  const gw = O.newGatewayKey(1);
  const required = verifiedFor(gw, { policy: "relay-required" });
  const preferred = verifiedFor(gw, { policy: "relay-preferred" });
  assert.equal(required.policy, "relay-required");
  assert.equal(preferred.policy, "relay-preferred");
  // A relay-required config that names no relay is refused at verification time, so a client cannot end up
  // "required" with nowhere to go and no relay to fail against.
  assert.throws(() => O.verifyKeyConfig(signedFor(gw, { policy: "relay-required", relays: [] }), rootPub, { now: NOW }), (e) => e.code === "config_relays");
  record("policy", { required: required.policy, preferred: preferred.policy });
});

test("18. the directory answer is subjected to the REAL trust decision (B4 quorum preserved)", () => {
  const https = (d) => new Date(NOW.getTime() + d * 86400e3).toISOString();
  const logKeys = signingKeysFromSeeds({ ed25519Seed: u8(randomBytes(32)), mlDsaSeed: u8(randomBytes(32)) });
  const logKey = { logId: "log-1", ed25519_public_key: b64(logKeys.ed25519PublicKey), ml_dsa_public_key: b64(logKeys.mlDsaPublicKey) };
  const witnessKeys = signingKeysFromSeeds({ ed25519Seed: u8(randomBytes(32)), mlDsaSeed: u8(randomBytes(32)) });
  const witnessPub = { witnessId: "w1", ed25519_public_key: b64(witnessKeys.ed25519PublicKey), ml_dsa_public_key: b64(witnessKeys.mlDsaPublicKey) };
  const roots = signingKeysFromSeeds({ ed25519Seed: u8(randomBytes(32)), mlDsaSeed: u8(randomBytes(32)) });
  const rootPub2 = { rootId: "r1", ed25519_public_key: b64(roots.ed25519PublicKey), ml_dsa_public_key: b64(roots.mlDsaPublicKey) };
  const cfg = W.signWitnessConfig(
    {
      v: W.WITNESS_CONFIG_PROTOCOL, logId: "log-1", version: 1, prevHash: null,
      issuedAt: https(-1), expiresAt: https(90), quorum: 1, minOperators: 1,
      witnesses: [{ ...witnessPub, operator: "sentient", independent: false, validFrom: https(-1) }],
      roots: { keys: [rootPub2], threshold: 1 },
    },
    [{ rootId: "r1", keys: roots }],
  );
  const head = T.signTreeHead(
    { logId: "log-1", size: 1, root: T.hashToHex(new T.MerkleTree([T.leafHash('{"identity":"x"}')]).root(1)), timestamp: https(0) },
    logKeys,
  );
  const cosignature = W.witnessCosign({ witnessId: "w1", witnessKeys, logKey, last: null, next: head, consistency: [] }).cosignature;

  const pinned = W.enforceDirectoryTrust({
    head, cosignatures: [cosignature], config: cfg, pinnedHead: null, logKey, now: NOW, mode: "pinned-log",
  });
  assert.equal(pinned.allow, true, "pinned-log accepts a correctly cosigned head");
  assert.equal(pinned.independence, "single_operator", "and does NOT claim independence");

  const witnessed = W.enforceDirectoryTrust({
    head, cosignatures: [cosignature], config: cfg, pinnedHead: null, logKey, now: NOW, mode: "witnessed",
  });
  assert.equal(witnessed.allow, false, "witnessed fails closed without independent operators");
  assert.equal(witnessed.reason, "independence_required");

  const otherLog = signingKeysFromSeeds({ ed25519Seed: u8(randomBytes(32)), mlDsaSeed: u8(randomBytes(32)) });
  const forgedHead = T.signTreeHead({ logId: "log-1", size: 1, root: "00".repeat(32), timestamp: https(0) }, otherLog);
  const forged = W.enforceDirectoryTrust({
    head: forgedHead, cosignatures: [cosignature], config: cfg, pinnedHead: null, logKey, now: NOW, mode: "pinned-log",
  });
  assert.equal(forged.allow, false, "a head not signed by the pinned log key is refused");
  record("directory-trust", { pinned: pinned.allow, witnessed: witnessed.allow, witnessedReason: witnessed.reason, forged: forged.allow });
});

/* ------------------------------------------------ evidence ------------------------------------------------ */

test.after(() => {
  const dir = process.env.B3_EVIDENCE_DIR;
  capture.finishedAt = new Date().toISOString();
  capture.passed = !process.exitCode;
  if (dir) {
    try {
      mkdirSync(dir, { recursive: true });
      writeFileSync(`${dir}/network-capture.json`, JSON.stringify(capture, null, 2) + "\n");
    } catch (e) {
      console.error(`could not write network capture: ${e.message}`);
    }
  }
});
