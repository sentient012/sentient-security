/*
 * SMAX-011 — sentient-hybrid-v1 is retired for sending and stays strictly DECRYPT-ONLY.
 *
 * These are invariants, not opinions. They fail if a future change gives the retired protocol a producer, makes a
 * compatibility fallback reachable, activates a weaker mode silently, or drops the ability to read ciphertext that real
 * users already hold. The last test decrypts ciphertext captured from the DEPLOYED client, so "retired" can never quietly
 * turn into "unreadable".
 *
 * What is NOT claimed here: re-encrypting old ciphertext does not give it retroactive forward secrecy, and an attacker
 * who already holds an old ciphertext is not helped or hurt by this test passing.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

import * as hybridV1 from "@sentient012/security/hybrid-v1";
import * as testing from "@sentient012/security/testing";
import * as negotiation from "@sentient012/security/session/negotiation";
import { RATCHET_PROTOCOL } from "@sentient012/security/session/ratchet";

const root = join(import.meta.dirname, "..");
const legacy = JSON.parse(readFileSync(join(root, "test/vectors/legacy-vectors.json"), "utf8"));

/**
 * The approved public surface of the retired protocol. Frozen deliberately: `sealAttachment` / `openAttachment` are
 * attachment-BYTES helpers (a caller supplies the 32-byte key) and do not build a sentient-hybrid-v1 message envelope;
 * everything else decrypts, parses, classifies or counts.
 */
const APPROVED_HYBRID_V1_EXPORTS = [
  "ALGORITHM",
  "ATTACHMENT_ENCRYPTION_VERSION",
  "ATTACHMENT_MESSAGE_MARKER",
  "DEVICE_KEY_SUFFIX",
  "HybridV1Error",
  "PROTOCOL_VERSION",
  "attachmentAad",
  "bindingMismatch",
  "buildTranscript",
  "classifyPayload",
  "countClassifiedLegacyRows",
  "decryptEnvelope",
  "deriveMessageKey",
  "deviceKeyIdFor",
  "deviceKeysFromSecrets",
  "inventoryLegacyCiphertext",
  "newDeviceSecrets",
  "openAttachment",
  "parsePayload",
  "sealAttachment",
];

const b64d = (s) => Uint8Array.from(Buffer.from(s, "base64"));

function walkJs(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...walkJs(full));
    else if (entry.endsWith(".js")) out.push(full);
  }
  return out;
}

test("the retired protocol exposes exactly the approved decrypt/classify surface", () => {
  assert.deepEqual(Object.keys(hybridV1).sort(), APPROVED_HYBRID_V1_EXPORTS);
  // No message encryptor, under any name, in any spelling.
  for (const name of Object.keys(hybridV1)) {
    assert.doesNotMatch(name, /^(encrypt|seal)(Envelope|Payload|Message)/i, `${name} would be a message producer`);
  }
  assert.equal(hybridV1.PROTOCOL_VERSION, "sentient-hybrid-v1");
});

test("the attachment helpers seal BYTES, not a sentient-hybrid-v1 message", () => {
  // This is the one public encrypt-shaped operation, so its shape is pinned: a caller-supplied key, ciphertext bytes
  // back, and no payload/envelope/recipient structure that a sender could hand to a server as a message.
  const key = new Uint8Array(32).fill(7);
  const nonce = new Uint8Array(24).fill(9);
  const sealed = hybridV1.sealAttachment({
    plaintext: new TextEncoder().encode("fixture"),
    key,
    nonce,
    attachmentId: "a1",
    threadId: "t1",
    senderUserId: "s",
    receiverUserId: "r",
  });
  assert.ok(sealed instanceof Uint8Array);
  assert.equal(sealed.length, "fixture".length + 16, "ciphertext || 16-byte tag, not a JSON envelope");
  assert.equal(hybridV1.PROTOCOL_VERSION in sealed, false);
});

test("only the test-only fixtures module can produce a sentient-hybrid-v1 message", () => {
  // The two producers exist, they are reachable ONLY from @sentient012/security/testing, and their names say so.
  assert.equal(typeof testing.legacyEncryptPayloadForTests, "function");
  assert.equal(typeof testing.legacyEncryptEnvelopeForTests, "function");
  assert.equal(testing.TEST_ONLY, true);
  // And no other built file defines an envelope/payload producer.
  const producers = walkJs(join(root, "dist"))
    .filter((file) => /export function (encryptEnvelope|encryptPayload)\b/.test(readFileSync(file, "utf8")))
    .map((file) => relative(root, file).split(sep).join("/"));
  assert.deepEqual(producers, ["dist/testing/hybrid-v1-fixtures.js"]);
});

test("protocol selection never falls back to the retired protocol for an upgraded pair", () => {
  const suite = [negotiation.SESSION_KEY_AGREEMENT];
  const upgraded = { peerUserId: "peer", upgraded: true };
  // Upgraded pairs: the ratchet or an explicit block. Never the retired protocol, whatever the server returns.
  assert.equal(negotiation.selectProtocol({ localEnabled: true, peerSignedProtocols: suite, pin: upgraded }), RATCHET_PROTOCOL);
  // An upgraded pin outranks the local feature flag: the pair is already on the suite, so a locally disabled client
  // still sends with it rather than falling back.
  assert.equal(negotiation.selectProtocol({ localEnabled: false, peerSignedProtocols: suite, pin: upgraded }), RATCHET_PROTOCOL);
  assert.equal(negotiation.selectProtocol({ localEnabled: false, peerSignedProtocols: null, pin: upgraded }), "blocked", "a stripped bundle blocks, it does not downgrade");
  assert.equal(negotiation.selectProtocol({ localEnabled: true, peerSignedProtocols: null, pin: upgraded }), "blocked");
  // An enabled local client with an offering peer always takes the suite.
  assert.equal(negotiation.selectProtocol({ localEnabled: true, peerSignedProtocols: suite }), RATCHET_PROTOCOL);
  // The retired id is still the identifier for a pair that has not been upgraded and does not offer the suite.
  assert.equal(negotiation.LEGACY_PROTOCOL, hybridV1.PROTOCOL_VERSION);
  assert.equal(negotiation.selectProtocol({ localEnabled: false, peerSignedProtocols: null }), hybridV1.PROTOCOL_VERSION);
});

test("the retired selection value carries no producer in this package", () => {
  // Documented edge, asserted rather than assumed: `selectProtocol` can still RETURN the legacy id (an unchanged
  // version-negotiation contract with deployed clients), but nothing in this package can act on it by encrypting a
  // message, so the value is a compatibility verdict, not a sending capability.
  const selection = negotiation.selectProtocol({ localEnabled: false, peerSignedProtocols: null });
  assert.equal(selection, negotiation.LEGACY_PROTOCOL);
  assert.equal(typeof hybridV1.encryptPayload, "undefined");
  assert.equal(typeof hybridV1.encryptEnvelope, "undefined");
  // The app that receives this value cannot reach a hybrid-v1 producer through the package export map either.
  assert.ok(!Object.keys(testing).some((k) => /^legacy.*ForTests$/.test(k) === false && /encrypt/i.test(k)));
});

test("an incoming legacy message from an upgraded pair is refused as a downgrade", () => {
  assert.deepEqual(negotiation.classifyIncoming({ peerUserId: "p", upgraded: true }, hybridV1.PROTOCOL_VERSION), {
    accept: false,
    reason: "downgrade",
  });
  assert.deepEqual(negotiation.classifyIncoming(null, hybridV1.PROTOCOL_VERSION), { accept: true, label: "legacy" });
  assert.deepEqual(negotiation.classifyIncoming(null, RATCHET_PROTOCOL), { accept: true, label: "ratchet_authenticated" });
  assert.deepEqual(negotiation.classifyIncoming(null, "sentient-hybrid-v0"), { accept: false, reason: "unknown_protocol" });
});

test("ciphertext captured from the DEPLOYED client still decrypts, so history is not stranded", () => {
  const history = legacy.vectors.hybrid.value;
  assert.equal(history.messages.length, 6, "the fixture set is the deployed capture");
  let opened = 0;
  for (const message of history.messages) {
    assert.equal(hybridV1.classifyPayload(message.payload).kind, "hybrid-v1");
    for (const [credentialId, device] of Object.entries(history.devices)) {
      const x25519PrivateKey = b64d(device.x25519PrivateKey);
      const derived = hybridV1.deviceKeysFromSecrets(x25519PrivateKey, b64d(device.mlKemSeed));
      const envelope = message.payload.envelopes.find((e) => e.deviceKeyId === device.bundle.id);
      assert.ok(envelope, `${credentialId} has an envelope in every captured message`);
      const plaintext = hybridV1.decryptEnvelope(message.payload, envelope, {
        deviceKeyId: envelope.deviceKeyId,
        x25519PrivateKey,
        mlKemSecretKey: derived.mlKemSecretKey,
      });
      assert.equal(plaintext, message.decrypted[credentialId], "the deployed plaintext is still what this reader returns");
      opened += 1;
    }
  }
  assert.equal(opened, 18, "6 messages x 3 recipient devices");
});

test("the decrypt path still enforces the stored-context binding (audit P-1)", () => {
  const history = legacy.vectors.hybrid.value;
  const message = history.messages[0];
  const device = history.devices.cred_bob_1;
  const x25519PrivateKey = b64d(device.x25519PrivateKey);
  const envelope = message.payload.envelopes.find((e) => e.deviceKeyId === device.bundle.id);
  const keys = { deviceKeyId: envelope.deviceKeyId, x25519PrivateKey, mlKemSecretKey: hybridV1.deviceKeysFromSecrets(x25519PrivateKey, b64d(device.mlKemSeed)).mlKemSecretKey };
  // A payload displayed as coming from a different account than the one it authenticates is refused BEFORE any
  // decryption: the claim (expected) is what the caller read from the row, the payload is what the ciphertext binds.
  assert.throws(
    () => hybridV1.decryptEnvelope(message.payload, envelope, keys, {
      threadId: message.payload.threadId,
      senderUserId: "someone-else",
      receiverUserId: message.payload.receiverUserId,
      recipientUserId: message.payload.receiverUserId,
    }),
    (e) => e.code === "binding",
  );
  // The genuine context still opens, so the guard is not simply refusing everything.
  assert.equal(
    hybridV1.decryptEnvelope(message.payload, envelope, keys, {
      threadId: message.payload.threadId,
      senderUserId: message.payload.senderUserId,
      receiverUserId: message.payload.receiverUserId,
      recipientUserId: message.payload.receiverUserId,
    }),
    message.decrypted.cred_bob_1,
  );
});

test("the inventory counts retained ciphertext without touching content", () => {
  const history = legacy.vectors.hybrid.value;
  const now = new Date("2026-12-02T00:00:00.000Z");
  const entries = [
    { payload: history.messages[0].payload, storedAt: "2026-11-30T00:00:00.000Z", keyHeld: true },
    { payload: history.messages[1].payload, storedAt: "2026-09-01T00:00:00.000Z", keyHeld: false },
    { payload: history.messages[2].payload, storedAt: "2025-06-01T00:00:00.000Z" },
    { payload: { version: "sentient-hybrid-v9", threadId: "t" }, storedAt: "2026-12-01T00:00:00.000Z", keyHeld: true },
    { payload: { version: "sentient-hybrid-v1", threadId: "t" }, storedAt: "not-a-date", keyHeld: false },
    { payload: null, storedAt: "2026-12-01T00:00:00.000Z", keyHeld: true },
  ];
  const inventory = hybridV1.inventoryLegacyCiphertext(entries, now);
  assert.equal(inventory.protocol, "sentient-hybrid-v1");
  assert.equal(inventory.total, 6);
  assert.equal(inventory.byFormat["sentient-hybrid-v1"], 3);
  assert.equal(inventory.byFormat.unknown_version, 1);
  assert.equal(inventory.byFormat.malformed, 1);
  assert.equal(inventory.byFormat.absent, 1);
  assert.equal(inventory.undecryptableShape, 1, "only the structurally broken payload is unrecoverable");
  // 2026-11-30 and both 2026-12-01 rows are recent; 2026-09-01 is 92 days old; 2025-06-01 is over a year; one row has
  // an unusable timestamp, which is reported as unknown rather than being folded into a bucket.
  assert.deepEqual(inventory.byAgeDays, { "0-30d": 3, "31-90d": 0, "91-365d": 1, "366d+": 1, unknown: 1 });
  assert.deepEqual(inventory.byKeyAvailability, { held: 3, missing: 2, unknown: 1 });
  assert.equal(inventory.byEnvelopeCount["3-5"], 3, "each captured payload carries three recipient envelopes");

  // The result is counts and nothing else: no identifier, no thread, no plaintext can appear in it.
  const serialized = JSON.stringify(inventory);
  for (const secretish of [message0Id(history), history.messages[0].plaintext, "cred_bob_1"]) {
    if (secretish) assert.ok(!serialized.includes(secretish), "the inventory must not carry content or identifiers");
  }
  function message0Id(h) {
    return h.messages[0].payload.envelopes[0].credentialId;
  }
});

test("the pre-classified counter agrees with the raw classifier", () => {
  const history = legacy.vectors.hybrid.value;
  const now = new Date("2026-12-02T00:00:00.000Z");
  const raw = [
    { payload: history.messages[0].payload, storedAt: "2026-11-30T00:00:00.000Z", keyHeld: true },
    { payload: { version: "sentient-hybrid-v1" }, storedAt: "2026-09-01T00:00:00.000Z", keyHeld: false },
  ];
  const classified = [
    { kind: "hybrid-v1", envelopes: history.messages[0].payload.envelopes.length, storedAt: "2026-11-30T00:00:00.000Z", keyHeld: true },
    { kind: "malformed", storedAt: "2026-09-01T00:00:00.000Z", keyHeld: false },
  ];
  assert.deepEqual(hybridV1.countClassifiedLegacyRows(classified, now), hybridV1.inventoryLegacyCiphertext(raw, now));
});

test("format classification distinguishes absent, malformed and unknown without throwing", () => {
  // The inventory is an operator tool: a junk row must be counted, never crash the run and never echo the junk back.
  assert.deepEqual(hybridV1.classifyPayload(undefined), { kind: "absent" });
  assert.deepEqual(hybridV1.classifyPayload(""), { kind: "absent" });
  assert.deepEqual(hybridV1.classifyPayload("{not json"), { kind: "malformed", reason: "json" });
  assert.deepEqual(hybridV1.classifyPayload([]), { kind: "malformed", reason: "shape" });
  assert.deepEqual(hybridV1.classifyPayload({ version: "other" }), { kind: "unknown_version", version: "other" });
  const inventory = hybridV1.inventoryLegacyCiphertext([{ payload: "{secret-plaintext-in-a-column" }]);
  assert.equal(inventory.total, 1);
  assert.ok(!JSON.stringify(inventory).includes("secret-plaintext"));
});
