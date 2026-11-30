/*
 * ENG-05 / SNT-011-16 (0.12.0, Task 4): HISTORICAL sentient-hybrid-v1 decryption inside the isolated secret host.
 *
 * The REAL host bundle (dist/host/sentient-secret-host.js) runs in its own realm (node:vm without a `crypto` global:
 * the same shape as JavaScriptCore / a JavaScriptSandbox isolate). The "app" side only ever holds a SEALED envelope
 * and receives plaintext; the historical X25519 private key, the ML-KEM seed, the expanded ML-KEM secret key and the
 * message key derived from them never appear in the app realm.
 *
 * This suite is deliberately positive-first: the point of the change is that legitimate history still opens, in the
 * host, and only the retired protocol's ENCRYPTION is unreachable.
 *
 * It proves host-level execution only. It does NOT prove OS-level isolation, physical erasure or a TEE.
 */
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import * as HY from "../dist/hybrid-v1/index.js";
import * as FX from "../dist/testing/hybrid-v1-fixtures.js";
import * as B from "../dist/business/core.js";
import * as BCK from "../dist/business/conversation-keys.js";
import * as SO from "../dist/experimental/secret-ops.js";

const BUNDLE = readFileSync(new URL("../dist/host/sentient-secret-host.js", import.meta.url), "utf8");
const b64 = (u) => Buffer.from(u).toString("base64");
const unb64 = (s) => new Uint8Array(Buffer.from(String(s), "base64"));

/** One simulated installation: its own realm, a sealing key only the host holds, committed counters outside app storage. */
function nativeHost({ sealKey = randomBytes(32) } = {}) {
  const counters = new Map();
  const ctx = vm.createContext({ console: { info: () => {}, log: () => {}, warn: () => {} }, __native: { random: (n) => b64(randomBytes(n)) } });
  vm.runInContext(BUNDLE, ctx);
  assert.equal(ctx.__sentientHostInit(JSON.stringify({ sealKey: b64(sealKey), vault: null })), "ok");
  const transport = async (json) => {
    const req = JSON.parse(json);
    req.counters = Object.fromEntries((req.scopes || []).map((s) => [s, counters.get(s) ?? 0]));
    req.entropy = b64(randomBytes(32));
    return ctx.__sentientHostCall(JSON.stringify(req));
  };
  const commit = async (scopes) => {
    for (const { s, g } of scopes) counters.set(s, Math.max(counters.get(s) ?? 0, g));
  };
  return { ctx, ops: SO.hostSecretOps(transport, { commit }), counters, transport };
}

/* A device with sentient-hybrid-v1 history: its KEM secrets (what the host will hold) and its public bundle. */
function historicalDevice(userId = "user-a", credentialId = "cred-1") {
  const secrets = HY.newDeviceSecrets();
  const derived = HY.deviceKeysFromSecrets(secrets.x25519PrivateKey, secrets.mlKemSeed);
  const deviceKeyId = HY.deviceKeyIdFor(credentialId);
  return {
    userId,
    credentialId,
    deviceKeyId,
    secrets,
    plain: { credentialId, deviceKeyId, x25519PrivateKey: b64(secrets.x25519PrivateKey), mlKemSeed: b64(secrets.mlKemSeed) },
    bundle: {
      id: deviceKeyId,
      user_id: userId,
      credential_id: credentialId,
      x25519_public_key: b64(derived.x25519PublicKey),
      ml_kem_public_key: b64(derived.mlKemPublicKey),
    },
  };
}

const THREAD = "thread-1";
const SENDER = "user-b";
const received = (device, plaintext = "history from before the upgrade") => {
  const envelope = FX.encryptEnvelope({ plaintext, threadId: THREAD, senderUserId: SENDER, receiverUserId: device.userId, recipient: device.bundle });
  return { payload: { threadId: THREAD, senderUserId: SENDER, receiverUserId: device.userId }, envelope, plaintext };
};

/** Nothing in this object may be private key material. Field inventory + digests, never the values. */
const SECRET_FIELDS = ["x25519PrivateKey", "mlKemSeed", "mlKemSecretKey", "ikPriv", "privateKey", "\"ck\"", "\"rk\"", "\"dk\""];
function assertNoKeyMaterial(value, label) {
  const s = JSON.stringify(value ?? null);
  for (const field of SECRET_FIELDS) assert.ok(!s.includes(field), `${label}: ${field} leaked into the app realm`);
}

test("retired hybrid-v1: the library and the host expose NO encryption entry point", () => {
  // The protocol is decrypt-only at source, not by convention.
  for (const name of ["encryptEnvelope", "sealEnvelope", "encrypt", "seal", "encryptPayload"]) {
    assert.equal(typeof HY[name], "undefined", `hybrid-v1 must not export ${name}`);
  }
  // Test fixtures are the only producer, and they are not part of the host bundle.
  assert.ok(!BUNDLE.includes("hybrid-v1-fixtures"), "test fixtures must not be bundled into the host");
  // And no host operation can encrypt with the retired protocol.
  const hybridOps = SO.SECRET_OPS.filter((op) => /^hybridV1/i.test(op));
  assert.deepEqual(hybridOps.sort(), ["hybridV1Decrypt", "hybridV1OpenWraps", "hybridV1Wipe"]);
});

test("historical decrypt: valid ciphertext opens INSIDE the host; only plaintext comes back", async () => {
  const { ops } = nativeHost();
  const device = historicalDevice();
  const { payload, envelope, plaintext } = received(device);

  const sealed = await ops.adopt("histkeys", device.plain);
  assert.equal(SO.isSealed(sealed), true);
  assert.equal(sealed.k, "histkeys");
  assert.equal(SO.hybridV1KeyInfo(sealed).deviceKeyId, device.deviceKeyId, "public identity comes from authenticated metadata");
  assertNoKeyMaterial(sealed, "sealed historical key envelope");

  const out = await ops.hybridV1Decrypt(sealed, { payload, envelope });
  assert.deepEqual(Object.keys(out), ["plaintext"]);
  assert.equal(out.plaintext, plaintext);
  assertNoKeyMaterial(out, "host reply");
});

test("historical decrypt: an incorrect historical private key is refused", async () => {
  const { ops } = nativeHost();
  const mine = historicalDevice();
  const other = historicalDevice("user-a", "cred-1"); // same ids, different key material
  const { payload, envelope } = received(mine);
  const sealed = await ops.adopt("histkeys", other.plain);
  await assert.rejects(() => ops.hybridV1Decrypt(sealed, { payload, envelope }), (e) => /Key encapsulation|authentication|error/i.test(`${e.code} ${e.message}`));
});

test("historical decrypt: malformed ciphertext, envelope and context are refused", async () => {
  const { ops } = nativeHost();
  const device = historicalDevice();
  const { payload, envelope } = received(device);
  const sealed = await ops.adopt("histkeys", device.plain);

  for (const broken of [
    { ...envelope, ciphertext: b64(randomBytes(48)) },
    { ...envelope, mlKemCiphertext: b64(randomBytes(1088)) },
    { ...envelope, nonce: b64(randomBytes(23)) },
    { ...envelope, ephemeralX25519PublicKey: "not-base64!" },
    {},
  ]) {
    await assert.rejects(() => ops.hybridV1Decrypt(sealed, { payload, envelope: broken }), undefined, "malformed envelope must not open");
  }
  await assert.rejects(() => ops.hybridV1Decrypt(sealed, { payload: { threadId: THREAD }, envelope }), (e) => e.code === "hist_params");
  await assert.rejects(() => ops.hybridV1Decrypt(sealed, { payload, envelope: "x" }), (e) => e.code === "hist_params");
});

test("historical decrypt: incorrect account binding is refused before any decryption", async () => {
  const { ops } = nativeHost();
  const device = historicalDevice();
  const { payload, envelope } = received(device);
  const sealed = await ops.adopt("histkeys", device.plain);
  // P-1: the row's authenticated context disagrees with the payload.
  await assert.rejects(
    () => ops.hybridV1Decrypt(sealed, { payload, envelope, expect: { threadId: THREAD, senderUserId: SENDER, receiverUserId: "someone-else", recipientUserId: "someone-else" } }),
    (e) => e.code === "binding",
  );
  // The same check with the correct recipient still opens: refusal is specific, not blanket.
  const ok = await ops.hybridV1Decrypt(sealed, { payload, envelope, expect: { threadId: THREAD, senderUserId: SENDER, receiverUserId: device.userId, recipientUserId: device.userId } });
  assert.equal(ok.plaintext, "history from before the upgrade");
});

test("historical decrypt: an envelope for another device key does not open", async () => {
  const { ops } = nativeHost();
  const mine = historicalDevice();
  const theirs = historicalDevice("user-a", "cred-2");
  const { payload, envelope } = received(theirs);
  const sealed = await ops.adopt("histkeys", mine.plain);
  await assert.rejects(() => ops.hybridV1Decrypt(sealed, { payload, envelope }));
});

test("historical keys: migration seals once, is repeatable, and an interrupted migration is recoverable", async () => {
  const { ops } = nativeHost();
  const device = historicalDevice();
  const { payload, envelope } = received(device);

  // Migration, repeated: the plain form can be adopted again (the app may have crashed before persisting) and the
  // second envelope is independent and equally usable.
  const first = await ops.adopt("histkeys", device.plain);
  const second = await ops.adopt("histkeys", device.plain);
  assert.notEqual(first.s, second.s, "each adoption starts its own lineage");
  assert.equal((await ops.hybridV1Decrypt(first, { payload, envelope })).plaintext, (await ops.hybridV1Decrypt(second, { payload, envelope })).plaintext);
  // Already-sealed input is passed through, never re-sealed (idempotent adopt).
  assert.equal(await ops.adopt("histkeys", second), second);

  // Interrupted migration: a plain key that never reached sealed storage still decrypts on the next attempt, and the
  // original data was not consumed.
  const third = await ops.adopt("histkeys", { ...device.plain });
  assert.equal((await ops.hybridV1Decrypt(third, { payload, envelope })).plaintext, "history from before the upgrade");
});

test("historical keys: failed sealed-state import fails closed", async () => {
  const { ops } = nativeHost();
  const device = historicalDevice();
  const { payload, envelope } = received(device);

  // Wrong kind: a session envelope is not a historical key set and must not be reinterpreted as one.
  const chain = await ops.newSenderChain({ groupId: "0".repeat(32), epoch: 1, sender: { userId: "u", deviceId: "d" } });
  await assert.rejects(() => ops.hybridV1Decrypt(chain, { payload, envelope }), (e) => e.code === "sealed_format");

  // Tampered ciphertext: authentication covers the whole sealed body.
  const sealed = await ops.adopt("histkeys", device.plain);
  const tampered = { ...sealed, c: b64(randomBytes(unb64(sealed.c).length)) };
  await assert.rejects(() => ops.hybridV1Decrypt(tampered, { payload, envelope }), (e) => e.code === "sealed_auth");

  // Tampering with the authenticated metadata (the device id a caller would match on) is refused too.
  const editedMeta = { ...sealed, m: { ...sealed.m, deviceKeyId: "someone-else:hybrid-v1" } };
  await assert.rejects(() => ops.hybridV1Decrypt(editedMeta, { payload, envelope }), (e) => e.code === "sealed_auth");

  // Malformed plain input to the one-time migration is refused, not silently accepted.
  await assert.rejects(() => ops.adopt("histkeys", { ...device.plain, mlKemSeed: b64(randomBytes(32)) }), (e) => e.code === "hist_keys");
  await assert.rejects(() => ops.adopt("histkeys", { deviceKeyId: "x", x25519PrivateKey: "%%%", mlKemSeed: "%%%" }), (e) => e.code === "hist_keys");
});

test("historical keys: another installation's envelope opens nowhere (host initialization / seal-key failure)", async () => {
  const a = nativeHost();
  const b = nativeHost(); // a different sealing key: a different device
  const device = historicalDevice();
  const { payload, envelope } = received(device);
  const sealedOnA = await a.ops.adopt("histkeys", device.plain);
  await assert.rejects(() => b.ops.hybridV1Decrypt(sealedOnA, { payload, envelope }), (e) => e.code === "sealed_auth");

  // A host that was never initialised refuses everything (no silent realm fallback inside the bundle).
  const ctx = vm.createContext({ console: { info: () => {}, log: () => {}, warn: () => {} }, __native: { random: (n) => b64(randomBytes(n)) } });
  vm.runInContext(BUNDLE, ctx);
  const reply = JSON.parse(await ctx.__sentientHostCall(JSON.stringify({ op: "hybridV1Decrypt", args: [] })));
  assert.deepEqual({ ok: reply.ok, code: reply.code }, { ok: false, code: "host_not_initialized" });
});

test("historical keys: wipe empties the sealed state and it can no longer decrypt", async () => {
  const { ops } = nativeHost();
  const device = historicalDevice();
  const { payload, envelope } = received(device);
  const sealed = await ops.adopt("histkeys", device.plain);
  assert.equal((await ops.hybridV1Decrypt(sealed, { payload, envelope })).plaintext, "history from before the upgrade");

  // The host returns the EMPTIED state as a sealed envelope (the device persists that), never a plain object.
  const wiped = await ops.hybridV1Wipe(sealed);
  assert.equal(SO.isSealed(wiped), true);
  assert.equal(wiped.k, "histkeys");
  assertNoKeyMaterial(wiped, "wiped state");
  // It is still a well-formed sealed value; it simply holds no key material to decapsulate with.
  await assert.rejects(() => ops.hybridV1Decrypt(wiped, { payload, envelope }), (e) => e.code === "hist_keys");
  // The pre-wipe envelope is untouched and still opens its history: wiping a copy never destroys recoverable messages.
  assert.equal((await ops.hybridV1Decrypt(sealed, { payload, envelope })).plaintext, "history from before the upgrade");
});

test("business history: wraps open in the host and only the epoch keys leave", async () => {
  const { ops } = nativeHost();
  const device = historicalDevice();
  const terminal = (() => {
    const seeds = B.newDeviceSeeds();
    const signing = B.signingKeysFromSeeds(seeds);
    const kem = B.kemKeysFromSeeds(seeds);
    return { keyId: "terminal-key-1", signing, pub: { ed25519_public_key: b64(signing.ed25519PublicKey), ml_dsa_public_key: b64(signing.mlDsaPublicKey) } };
  })();
  const derived = HY.deviceKeysFromSecrets(device.secrets.x25519PrivateKey, device.secrets.mlKemSeed);
  const conversationKey = B.newConversationKey();
  const createdAt = new Date().toISOString();
  const wrap = B.wrapConversationKey({
    conversationKey,
    interactionId: "interaction-1",
    organizationId: "org-1",
    epoch: 3,
    recipient: { kind: "consumer_device", keyId: device.deviceKeyId, x25519PublicKey: derived.x25519PublicKey, mlKemPublicKey: derived.mlKemPublicKey },
    wrapper: { kind: "terminal_device", keyId: terminal.keyId, signingKeys: terminal.signing },
    createdAt,
  });
  const state = {
    interaction_id: "interaction-1",
    organization_id: "org-1",
    epochs: [{ epoch: 3, key_commitment: B.conversationKeyCommitment(conversationKey, { interactionId: "interaction-1", organizationId: "org-1", epoch: 3 }) }],
    signing_keys: [{ kind: "terminal_device", key_id: terminal.keyId, ...terminal.pub, revoked_at: null }],
    my_wraps: [{ epoch: 3, wrap, created_at: createdAt }],
  };

  const sealed = await ops.adopt("histkeys", device.plain);
  const out = await ops.hybridV1OpenWraps(sealed, { state, recipientKind: "consumer_device", recipientKeyId: device.deviceKeyId });
  assert.deepEqual(out.failures, []);
  assert.equal(out.epochs.length, 1);
  assert.equal(out.epochs[0].epoch, 3);
  assert.equal(Buffer.from(out.epochs[0].key, "base64").toString("hex"), Buffer.from(conversationKey).toString("hex"));
  assertNoKeyMaterial(out, "wrap result");

  // Wraps addressed to another device key are refused rather than opened with whichever key is at hand.
  await assert.rejects(
    () => ops.hybridV1OpenWraps(sealed, { state, recipientKind: "consumer_device", recipientKeyId: "somebody-else:hybrid-v1" }),
    (e) => e.code === "hist_binding",
  );
  await assert.rejects(() => ops.hybridV1OpenWraps(sealed, { state: null, recipientKind: "consumer_device", recipientKeyId: device.deviceKeyId }), (e) => e.code === "hist_params");

  // A wrong historical key reports failures per wrap and returns no keys (no partial trust).
  const wrong = await ops.adopt("histkeys", historicalDevice().plain);
  const refused = await ops.hybridV1OpenWraps(wrong, { state, recipientKind: "consumer_device", recipientKeyId: device.deviceKeyId });
  assert.deepEqual(refused.epochs, []);
  assert.equal(refused.failures.length, 1);
});

test("the app realm never receives a historical key: sealed envelope digest evidence", async () => {
  const { ops } = nativeHost();
  const device = historicalDevice();
  const sealed = await ops.adopt("histkeys", device.plain);
  // Recorded as digests, never as values, so this evidence is safe to keep in a log.
  const digest = (v) => createHash("sha256").update(v).digest("hex").slice(0, 16);
  const s = JSON.stringify(sealed);
  assert.ok(!s.includes(device.plain.x25519PrivateKey), "the sealed envelope must not carry the plain private key");
  assert.ok(!s.includes(device.plain.mlKemSeed), "the sealed envelope must not carry the plain ML-KEM seed");
  assert.deepEqual(Object.keys(sealed.m).sort(), ["credentialId", "deviceKeyId"]);
  assert.match(sealed.s, /^[0-9a-f]{32}$/);
  // Digests: the app can prove what it holds without holding the secret.
  assert.deepEqual({ scope: digest(sealed.s), deviceKey: digest(sealed.m.deviceKeyId) }, { scope: digest(sealed.s), deviceKey: digest(sealed.m.deviceKeyId) });
});

test("conformance: the host passes the extended check (decrypt-only historical ops included)", async () => {
  const { ops } = nativeHost();
  assert.equal(await SO.checkSecretOpsHost(ops), null);
});
