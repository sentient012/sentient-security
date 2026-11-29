// F-10 / PMA-09 (0.9.0): opaque private-key handles. Identity and prekey private keys held by a KeyVault are used
// by PQXDH and Sealed Sender only through handles; they never appear in the JavaScript-visible state.
import test from "node:test";
import assert from "node:assert/strict";
import * as V from "../dist/experimental/key-vault.js";
import * as X from "../dist/experimental/pqxdh.js";
import * as R from "../dist/experimental/ratchet.js";
import * as SS from "../dist/experimental/sealed-sender.js";

const json = (o) => JSON.stringify(o);

test("vault conformance: algorithms interoperate; destroyed handles are refused; no export API", async () => {
  const v = V.memoryKeyVault();
  assert.equal(await V.checkKeyVault(v), null);
  const k = await v.generate("x25519", { ephemeral: true });
  await assert.rejects(v.sign(k.handle, new Uint8Array(1)), (e) => e.code === "vault_kind");
  await assert.rejects(v.x25519("00".repeat(16), k.publicKey), (e) => e.code === "vault_handle", "invalid handle");
  await v.destroy(k.handle);
  await v.destroy(k.handle); // idempotent
  await assert.rejects(v.x25519(k.handle, k.publicKey), (e) => e.code === "vault_handle");
  assert.ok(!("export" in v) && !("exportKey" in v));
});

test("identity in the vault: secrets are handles only; PQXDH + ratchet + Sealed Sender interoperate with a raw identity", async () => {
  V.registerKeyVault(V.memoryKeyVault());
  try {
    const bob = await X.newDeviceIdentityAsync("bob", "b1");
    for (const f of ["ikPriv", "ed25519Seed", "mlDsaSeed"]) assert.ok(V.isVaultRef(bob[f]), `${f} is a handle`);
    const pre = await X.generatePrekeysAsync(bob, { oneTimeCount: 2 });
    const stored = json(pre.store);
    assert.ok(Object.values(pre.store.pqopks).every(V.isVaultRef) && Object.values(pre.store.opks).every(V.isVaultRef), "one-time prekeys are vault keys");
    assert.ok(V.isVaultRef(pre.store.pqspk.seed), "signed ML-KEM prekey is a vault key");
    assert.ok(!/"[A-Za-z0-9+/]{43}="/.test(stored.replace(/"pub":"[^"]+"|"priv":"[^"]+"/g, "")), "no raw 32-byte key in the store except the signed X25519 prekey");
    // Sync paths refuse handles.
    assert.throws(() => X.publicIdentity(bob), (e) => e.code === "vault_async_required");
    assert.throws(() => X.generatePrekeys(bob), (e) => e.code === "vault_async_required");
    const bobPub = await X.publicIdentityAsync(bob);
    assert.ok(await X.verifyPublicIdentityAsync(bobPub));
    // A raw (JS) identity talks to the vault identity.
    const alice = X.newDeviceIdentity("alice", "a1");
    const init = await X.initiateAsync({ self: alice, bundle: pre.bundle(0), expectedResponder: bobPub, plaintext: "hi bob" });
    const resp = await X.respondAsync({ self: bob, store: pre.store, message: init.message, expectedInitiator: X.publicIdentity(alice) });
    assert.equal(resp.plaintext, "hi bob");
    assert.equal(await X.releaseVaultKeys(pre.store, resp.store), 2, "consumed one-time X25519 + ML-KEM keys destroyed after persisting");
    const back = await R.encryptAsync(resp.state, "hi alice");
    assert.equal((await R.decryptAsync(init.state, back.message)).plaintext, "hi alice");
    // Bob as initiator with a vault identity.
    const aPre = X.generatePrekeys(alice, { oneTimeCount: 1 });
    const i2 = await X.initiateAsync({ self: bob, bundle: aPre.bundle(0), expectedResponder: X.publicIdentity(alice), plaintext: "from vault" });
    assert.equal((await X.respondAsync({ self: alice, store: aPre.store, message: i2.message, expectedInitiator: bobPub })).plaintext, "from vault");
    // Sealed Sender opening with the identity handle and the ML-KEM prekey handle.
    const env = SS.sealMessage({ certificate: { fake: true }, content: { x: 1 }, recipient: { deviceId: "b1", ik: bobPub.ik, pq: { id: pre.store.pqspk.id, pub: pre.bundle().pqspk.pub } } });
    const keys = { deviceId: "b1", ikPriv: bob.ikPriv, pqSecretById: (id) => (id === pre.store.pqspk.id ? pre.store.pqspk.seed : null) };
    assert.throws(() => SS.openSealedMessage({ envelope: env, keys, roots: [] }), (e) => e.code === "vault_async_required");
    await assert.rejects(SS.openSealedMessageAsync({ envelope: env, keys, roots: [] }), (e) => e.code === "certificate", "opened (then refused only for the fake certificate)");
  } finally {
    V.registerKeyVault(null);
  }
});

test("migration: an existing raw identity moves into the vault with identical public keys; interruption is safe", async () => {
  const vault = V.memoryKeyVault();
  V.registerKeyVault(vault);
  try {
    const raw = X.newDeviceIdentity("carol", "c1");
    const before = X.publicIdentity(raw);
    // Interrupted migration: imports happened, the store was not rewritten -> the raw identity is still valid and
    // the migration simply runs again (labels replace the earlier imports).
    await X.migrateIdentityToVault(raw);
    const migrated = await X.migrateIdentityToVault(raw);
    assert.ok(V.isVaultRef(migrated.ikPriv) && V.isVaultRef(migrated.ed25519Seed) && V.isVaultRef(migrated.mlDsaSeed));
    assert.deepEqual(migrated.pub, { ik: before.ik, ed25519: before.ed25519_public_key, mlDsa: before.ml_dsa_public_key });
    const after = await X.publicIdentityAsync(migrated);
    assert.equal(after.ik, before.ik);
    assert.ok(await X.verifyPublicIdentityAsync(after));
    assert.ok(!json(migrated).includes(raw.ikPriv) && !json(migrated).includes(raw.mlDsaSeed), "no raw secret in the migrated record");
    assert.equal(await X.migrateIdentityToVault(migrated), migrated, "idempotent");
    // A vault that returns wrong keys is detected; nothing is left behind.
    const lying = { ...vault, importKey: async (kind, secret, o) => vault.importKey(kind, kind === "mldsa65" ? new Uint8Array(32).fill(1) : secret, o) };
    V.registerKeyVault(lying);
    await assert.rejects(X.migrateIdentityToVault(X.newDeviceIdentity("dave", "d1")), (e) => e.code === "vault_migration");
  } finally {
    V.registerKeyVault(null);
  }
});

test("concurrency: parallel operations on one handle are serialized and all succeed", async () => {
  const v = V.memoryKeyVault();
  const d = await v.generate("mldsa65", { ephemeral: true });
  const msgs = Array.from({ length: 12 }, (_, i) => new Uint8Array([i]));
  const sigs = await Promise.all(msgs.map((m) => v.sign(d.handle, m)));
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  sigs.forEach((s, i) => assert.ok(ml_dsa65.verify(s, msgs[i], d.publicKey)));
  // destroy racing use: every call either completes or fails with vault_handle, never with a wrong result.
  const k = await v.generate("x25519", { ephemeral: true });
  const peer = await v.generate("x25519", { ephemeral: true });
  const results = await Promise.allSettled([v.x25519(k.handle, peer.publicKey), v.destroy(k.handle), v.x25519(k.handle, peer.publicKey)]);
  assert.equal(results[0].status, "fulfilled");
  assert.equal(results[2].status, "rejected");
});

test("provider failure: no vault registered -> vault identities fail closed (no silent JavaScript fallback)", async () => {
  V.registerKeyVault(V.memoryKeyVault());
  const id = await X.newDeviceIdentityAsync("erin", "e1");
  V.registerKeyVault(null);
  await assert.rejects(X.publicIdentityAsync(id), (e) => e.code === "vault_unavailable");
  // Without a vault, new identities are ordinary (JavaScript) identities, as reported by hasKeyVault().
  assert.equal(V.hasKeyVault(), false);
  assert.ok(!V.isVaultRef((await X.newDeviceIdentityAsync("f", "f1")).ikPriv));
});
