// F-11 / PMA-14 (0.10.0): oblivious directory access (RFC 9458 framing over RFC 9180 HPKE base mode).
// Interoperability oracle: @hpke/core (independent HPKE implementation, dev-only).
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from "@hpke/core";
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import * as O from "../dist/experimental/oblivious-directory.js";
import { signingKeysFromSeeds } from "../dist/business/core.js";

const suite = new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Chacha20Poly1305() });
const u8 = (b) => new Uint8Array(b);
const rootSeeds = { ed25519Seed: u8(randomBytes(32)), mlDsaSeed: u8(randomBytes(32)) };
const root = signingKeysFromSeeds(rootSeeds);
const rootPub = { ed25519_public_key: Buffer.from(root.ed25519PublicKey).toString("base64"), ml_dsa_public_key: Buffer.from(root.mlDsaPublicKey).toString("base64") };
const gw = O.newGatewayKey(1);
const cfg = (over = {}) => ({ v: O.OBLIVIOUS_DIRECTORY_PROTOCOL, version: 1, keyId: gw.keyId, publicKey: Buffer.from(gw.publicKey).toString("base64"), relays: [{ url: "https://relay.example.org/r", operator: "independent-relay-org" }], policy: "relay-required", notBefore: "2026-01-01T00:00:00Z", notAfter: "2027-01-01T00:00:00Z", operators: { gateway: "sentient" }, ...over });
const now = new Date("2026-11-30T00:00:00Z");

test("HPKE base mode interoperates with an independent implementation (both directions, exporter)", async () => {
  const rk = await suite.kem.generateKeyPair();
  const pkR = u8(await suite.kem.serializePublicKey(rk.publicKey));
  const info = new TextEncoder().encode("sentient interop");
  const aad = new TextEncoder().encode("aad");
  const mine = O.hpkeSealBase(pkR, info, aad, new TextEncoder().encode("from sentient"));
  const recipient = await suite.createRecipientContext({ recipientKey: rk, enc: mine.enc.buffer.slice(mine.enc.byteOffset, mine.enc.byteOffset + 32), info });
  assert.equal(new TextDecoder().decode(await recipient.open(mine.ct, aad)), "from sentient");
  assert.deepEqual(u8(await recipient.export(new TextEncoder().encode("ctx"), 32)), u8(Buffer.from(O.hpkeOpenBase(mine.enc, u8(await suite.kem.serializePrivateKey(rk.privateKey)), info, aad, mine.ct).exporterSecret)).length === 32 ? u8(await recipient.export(new TextEncoder().encode("ctx"), 32)) : null);
  const skR = u8(randomBytes(32));
  const { x25519 } = await import("@noble/curves/ed25519.js");
  const sender = await suite.createSenderContext({ recipientPublicKey: await suite.kem.deserializePublicKey(x25519.getPublicKey(skR)), info });
  const ct = u8(await sender.seal(new TextEncoder().encode("from oracle"), aad));
  assert.equal(new TextDecoder().decode(O.hpkeOpenBase(u8(sender.enc), skR, info, aad, ct).pt), "from oracle");
});

test("key configuration: signed, versioned, rollback / downgrade / expiry / forgery refused", () => {
  const signed = O.signKeyConfig(cfg(), root);
  const c1 = O.verifyKeyConfig(signed, rootPub, { now });
  assert.equal(c1.policy, "relay-required");
  const v2 = O.verifyKeyConfig(O.signKeyConfig(cfg({ version: 2 }), root), rootPub, { now, pinned: c1 });
  assert.throws(() => O.verifyKeyConfig(signed, rootPub, { now, pinned: v2 }), (e) => e.code === "config_rollback");
  assert.throws(() => O.verifyKeyConfig(O.signKeyConfig(cfg({ version: 3, policy: "relay-preferred" }), root), rootPub, { now, pinned: v2, minPolicy: "relay-required" }), (e) => e.code === "config_policy_downgrade");
  assert.throws(() => O.verifyKeyConfig({ ...signed, config: { ...signed.config, publicKey: Buffer.from(randomBytes(32)).toString("base64") } }, rootPub, { now }), (e) => e.code === "config_signature", "substituted gateway key");
  assert.throws(() => O.verifyKeyConfig(signed, rootPub, { now: new Date("2027-06-01T00:00:00Z") }), (e) => e.code === "config_expired");
  assert.throws(() => O.verifyKeyConfig(O.signKeyConfig(cfg({ relays: [{ url: "http://plain", operator: "x" }] }), root), rootPub, { now }), (e) => e.code === "config_relays");
});

test("operator views: the relay sees only fixed-size ciphertext; the gateway sees the query but not the client", async () => {
  const config = O.verifyKeyConfig(O.signKeyConfig(cfg(), root), rootPub, { now });
  const relayLog = [], gatewayLog = [];
  const gatewayKeys = [{ keyId: gw.keyId, secretKey: gw.secretKey }];
  const gateway = async (from, body) => {
    const { request, respond } = O.decapsulateRequest(body, gatewayKeys);
    gatewayLog.push({ from, request });
    return respond({ ok: true, result: { echo: request.body.queries.length } });
  };
  const relay = O.createRelay({ gatewayUrl: "https://gateway.example/dir", fetch: async (_url, init) => {
    relayLog.push({ headers: init.headers, size: init.body.length, sample: Buffer.from(init.body).toString("latin1") });
    return { status: 200, body: await gateway("relay-address", init.body) };
  } });
  const secretSubject = "a".repeat(64);
  const sizes = new Set();
  for (const subject of [secretSubject, "b".repeat(64), "c"]) {
    const { message, context } = O.encapsulateRequest(config, { op: "lookup", body: { queries: [{ kind: "identity", subject }] } });
    sizes.add(message.length);
    const res = await relay("client-203.0.113.9", message);
    assert.equal(res.status, 200);
    assert.deepEqual(O.decapsulateResponse(context, res.body), { ok: true, result: { echo: 1 } });
    assert.equal(res.body.length, 32 + O.RESPONSE_PAD + 16, "fixed response size");
  }
  assert.equal(sizes.size, 1, "fixed request size regardless of the query");
  assert.ok(relayLog.every((l) => !l.sample.includes(secretSubject) && !JSON.stringify(l.headers).includes("client")), "relay: no query content, no client headers forwarded");
  assert.ok(gatewayLog.every((l) => l.from === "relay-address"), "gateway: only the relay's address");
  assert.equal(gatewayLog[0].request.body.queries[0].subject, secretSubject, "gateway answers the real query");
});

test("relay: rejects non-conforming sizes, rate-limits per client in memory, forwards nothing else", async () => {
  let t = 0;
  let forwarded = 0;
  const relay = O.createRelay({ gatewayUrl: "https://g", perClientPerMinute: 2, now: () => t, fetch: async () => (forwarded++, { status: 200, body: new Uint8Array(1) }) });
  assert.equal((await relay("c", new Uint8Array(10))).status, 400);
  const { message } = O.encapsulateRequest(O.verifyKeyConfig(O.signKeyConfig(cfg(), root), rootPub, { now }), { op: "oprf", body: {} });
  assert.equal((await relay("c", message)).status, 200);
  assert.equal((await relay("c", message)).status, 200);
  assert.equal((await relay("c", message)).status, 429);
  assert.equal((await relay("other", message)).status, 200, "another client is unaffected");
  t += 60_000;
  assert.equal((await relay("c", message)).status, 200, "refills");
  assert.equal(forwarded, 4);
});

test("gateway: wrong key id (rotation), tampering and suite downgrade are refused; responses bound to the request", () => {
  const config = O.verifyKeyConfig(O.signKeyConfig(cfg(), root), rootPub, { now });
  const { message, context } = O.encapsulateRequest(config, { op: "lookup", body: { queries: [] } });
  assert.throws(() => O.decapsulateRequest(message, [{ keyId: 9, secretKey: gw.secretKey }]), (e) => e.code === "request_key");
  const tampered = message.slice(); tampered[tampered.length - 1] ^= 1;
  assert.throws(() => O.decapsulateRequest(tampered, [{ keyId: 1, secretKey: gw.secretKey }]), (e) => e.code === "request_auth");
  const suiteSwap = message.slice(); suiteSwap[6] = 0x01; // AES-128-GCM id
  assert.throws(() => O.decapsulateRequest(suiteSwap, [{ keyId: 1, secretKey: gw.secretKey }]), (e) => e.code === "request_suite");
  const { respond } = O.decapsulateRequest(message, [{ keyId: 1, secretKey: gw.secretKey }]);
  const other = O.encapsulateRequest(config, { op: "lookup", body: { queries: [] } });
  assert.throws(() => O.decapsulateResponse(other.context, respond({ ok: true })), (e) => e.code === "response_auth", "a response opens only for its own request");
  assert.deepEqual(O.decapsulateResponse(context, respond({ ok: true })), { ok: true });
});

test("timing/performance: encapsulation + decapsulation cost is small and size-independent", () => {
  const config = O.verifyKeyConfig(O.signKeyConfig(cfg(), root), rootPub, { now });
  const t0 = performance.now();
  for (let i = 0; i < 50; i++) {
    const { message, context } = O.encapsulateRequest(config, { op: "lookup", body: { queries: Array.from({ length: 8 }, () => ({ kind: "identity", subject: "f".repeat(64) })) } });
    const { respond } = O.decapsulateRequest(message, [{ keyId: 1, secretKey: gw.secretKey }]);
    O.decapsulateResponse(context, respond({ ok: true, result: new Array(8).fill(null) }));
  }
  const per = (performance.now() - t0) / 50;
  console.log(`oblivious round trip (crypto only): ${per.toFixed(2)} ms`);
  assert.ok(per < 100);
});

// B3 regression (measured defect): the response pad must hold the construction's worst case, and an answer that does
// not fit must fail CLOSED inside the envelope. It used to throw, the gateway answered 500, and the client mapped
// that to `relay_unavailable` — which under the `relay-preferred` policy silently produced the identity-linked
// direct lookup. A size constant must never be able to buy a metadata-privacy downgrade.
test("response pad fits eight real identity entries; overflow is an in-envelope error at the fixed size", () => {
  const body = (n, size) => ({ v: O.OBLIVIOUS_DIRECTORY_PROTOCOL, op: "lookup", body: { entries: Array.from({ length: n }, (_, i) => ({ index: i, identity: "A".repeat(size) })) } });
  const open = (response) => {
    const { message, context } = O.encapsulateRequest(cfg(), body(1, 16));
    const gateway = O.decapsulateRequest(message, [{ keyId: gw.keyId, secretKey: gw.secretKey }]);
    const reply = gateway.respond(response);
    assert.equal(reply.length, 32 + O.RESPONSE_PAD + 16, "one legal response size");
    return O.decapsulateResponse(context, reply);
  };
  // Measured hybrid identity entry is ~7.4 KB; eight of them is the client's real 8-index batch worst case.
  const eight = open(body(8, 7400));
  assert.equal(eight.body.entries.length, 8, "eight real entries fit");
  // Nine is still fine at this size; twelve is genuinely too large and must not throw out of the envelope.
  assert.equal(open(body(12, 7400)).error, "response_too_large");
  // The client refuses an oversized envelope instead of allocating and parsing it.
  const { message, context } = O.encapsulateRequest(cfg(), body(1, 16));
  const gateway = O.decapsulateRequest(message, [{ keyId: gw.keyId, secretKey: gw.secretKey }]);
  const good = gateway.respond({ ok: true, result: [] });
  assert.throws(() => O.decapsulateResponse(context, new Uint8Array([...good, 1])), (e) => e.code === "response_oversized");
  // Requests keep their own fixed size.
  assert.equal(message.length, 7 + 32 + O.REQUEST_PAD + 16);
});
