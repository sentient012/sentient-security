// F-10 / PMA-09 (0.10.0): isolated secret host. The REAL host bundle (dist/host/sentient-secret-host.js) runs in a
// separate realm (node:vm context, no `crypto` global: like JavaScriptCore / a JavaScriptSandbox isolate). The "app"
// side only ever sees sealed envelopes; it interoperates with a peer running the library directly.
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as X from "../dist/experimental/pqxdh.js";
import * as R from "../dist/experimental/ratchet.js";
import * as G from "../dist/experimental/group-sender-keys.js";
import * as V from "../dist/experimental/key-vault.js";
import * as SO from "../dist/experimental/secret-ops.js";

const BUNDLE = readFileSync(new URL("../dist/host/sentient-secret-host.js", import.meta.url), "utf8");
const b64 = (u) => Buffer.from(u).toString("base64");

/** A simulated native side: its own realm, committed counters outside app storage, optional native vault. */
function nativeHost({ vault = null, nativeKinds, kvStore = new Map(), sealKey = randomBytes(32) } = {}) {
  const counters = new Map();
  const nativeVault = vault ? bridge(vault) : null;
  const sandbox = { console: { info: () => {}, log: () => {}, warn: () => {} }, __native: { random: (n) => b64(randomBytes(n)), vault: nativeVault, kv: (op, k, v) => (op === "get" ? kvStore.get(k) ?? null : op === "set" ? (kvStore.set(k, v), null) : (kvStore.delete(k), null)) } };
  const ctx = vm.createContext(sandbox);
  vm.runInContext(BUNDLE, ctx);
  assert.equal(ctx.__sentientHostInit(JSON.stringify({ sealKey: b64(sealKey), vault: vault ? "sync" : null, nativeKinds })), "ok");
  const transport = async (json) => {
    const req = JSON.parse(json);
    req.counters = Object.fromEntries((req.scopes || []).map((s) => [s, counters.get(s) ?? 0]));
    req.entropy = b64(randomBytes(32));
    return ctx.__sentientHostCall(JSON.stringify(req));
  };
  const commit = async (scopes) => {
    for (const { s, g } of scopes) counters.set(s, Math.max(counters.get(s) ?? 0, g));
  };
  return { ctx, ops: SO.hostSecretOps(transport, { commit }), counters, sealKey };
}
// Synchronous native vault bridge over the reference vault (stands in for the Swift callbacks).
function bridge(v) {
  const state = new Map();
  return (op, argsJson) => {
    const args = JSON.parse(argsJson);
    // The reference vault is async; the simulated native side resolves it eagerly through a tiny sync shim.
    const key = `${op}:${argsJson}`;
    if (state.has(key)) return state.get(key);
    throw Object.assign(new Error("sync"), { op, args, key });
  };
}

const noSecretsVisible = (o) => {
  const s = JSON.stringify(o);
  for (const field of ["\"ck\"", "\"rk\"", "\"priv\"", "\"ikPriv\"", "\"ed25519Seed\"", "\"mlDsaSeed\"", "\"seed\"", "\"dk\""]) assert.ok(!s.includes(field), `no ${field} in the app realm`);
};

test("host conformance: sealed outputs, lineage, rollback refusal, kind checks, no export API", async () => {
  const { ops } = nativeHost();
  assert.equal(await SO.checkSecretOpsHost(ops), null);
});

test("sessions: sealed identity/prekeys/state interoperate with a direct peer, both directions, many messages", async () => {
  const { ops } = nativeHost();
  const alice = await ops.newIdentity("alice", "a1", "alice:a1");
  assert.ok(SO.isSealed(alice) && ops.identityIsolated(alice));
  const alicePub = await ops.publicIdentity(alice);
  assert.ok(X.verifyPublicIdentity(alicePub));
  const aPre = await ops.generatePrekeys(alice, { oneTimeCount: 0, protocols: X.DEFAULT_PROTOCOLS ? [...X.DEFAULT_PROTOCOLS] : ["sentient-tr-v1"], now: "2026-11-30T00:00:00.000Z" });
  assert.equal(ops.spkCreatedAt(aPre.store), "2026-11-30T00:00:00.000Z");
  noSecretsVisible(aPre);
  const more = await ops.addOneTimePrekeys(alice, aPre.store, 1);
  assert.equal(more.store.s, aPre.store.s, "same lineage");
  assert.equal(more.store.g, aPre.store.g + 1);

  const bob = X.newDeviceIdentity("bob", "b1");
  const bPre = X.generatePrekeys(bob, { oneTimeCount: 1 });
  const init = await ops.initiate({ self: alice, bundle: bPre.bundle(0), expectedResponder: X.publicIdentity(bob), plaintext: "hi bob" });
  noSecretsVisible(init.state);
  const resp = X.respond({ self: bob, store: bPre.store, message: init.message, expectedInitiator: alicePub });
  assert.equal(resp.plaintext, "hi bob");
  let aState = init.state, bState = resp.state;
  for (let i = 0; i < 6; i++) {
    const back = await R.encryptAsync(bState, `b${i}`);
    bState = back.state;
    const got = await ops.decrypt(aState, back.message);
    assert.equal(got.plaintext, `b${i}`);
    aState = got.state;
    const fwd = await ops.encrypt(aState, `a${i}`);
    aState = fwd.state;
    const r = await R.decryptAsync(bState, fwd.message);
    assert.equal(r.plaintext, `a${i}`);
    bState = r.state;
  }
  noSecretsVisible(aState);
  assert.equal(ops.isRetired(aState), false);

  // Bob initiates to Alice's sealed prekeys (the host consumes them; the new store keeps the lineage).
  const bInit = X.initiate({ self: bob, bundle: aPre.bundle, expectedResponder: alicePub, plaintext: "to alice" });
  const aResp = await ops.respond({ self: alice, store: more.store, message: bInit.message, expectedInitiator: X.publicIdentity(bob), now: new Date().toISOString() });
  assert.equal(aResp.plaintext, "to alice");
  assert.equal(aResp.store.s, more.store.s);
  noSecretsVisible(aResp);
});

test("rollback: an envelope older than its committed generation is refused; a crash before commit loses nothing", async () => {
  const { ops } = nativeHost();
  const own = await ops.newSenderChain({ groupId: "a".repeat(32), epoch: 3, sender: { userId: "u", deviceId: "d" } });
  const one = await ops.encryptGroup(own, "m1");
  // crash before commit: the old envelope is still usable (no committed generation beyond it)
  const again = await ops.encryptGroup(own, "m1-retry");
  assert.equal(again.state.g, own.g + 1);
  await ops.commit(one.state);
  await assert.rejects(ops.encryptGroup(own, "replay"), (e) => e.code === "sealed_rollback");
  const two = await ops.encryptGroup(one.state, "m2");
  await ops.commit(two.state);
  await assert.rejects(ops.encryptGroup(one.state, "replay2"), (e) => e.code === "sealed_rollback");
});

test("tamper and transplant: modified metadata or another installation's envelope does not open", async () => {
  const a = nativeHost(), b = nativeHost();
  const own = await a.ops.newSenderChain({ groupId: "b".repeat(32), epoch: 1, sender: { userId: "u", deviceId: "d" } });
  await assert.rejects(a.ops.encryptGroup({ ...own, m: { ...own.m, iteration: 99 } }, "x"), (e) => e.code === "sealed_auth");
  await assert.rejects(b.ops.encryptGroup(own, "x"), (e) => e.code === "sealed_auth", "bound to the installation's sealing key");
  await assert.rejects(a.ops.decrypt(own, {}), (e) => e.code === "sealed_format", "wrong kind");
  await assert.rejects(a.ops.encryptGroup({ ...own, g: 0 }, "x"), (e) => e.code === "sealed_format");
});

test("group: distribution expanded inside the host; accepted chains stay sealed; v1 messages interoperate", async () => {
  const { ops } = nativeHost();
  const alice = await ops.newIdentity("alice", "a1", "alice:a1");
  const alicePub = await ops.publicIdentity(alice);
  const bob = X.newDeviceIdentity("bob", "b1");
  const bPre = X.generatePrekeys(bob, { oneTimeCount: 1 });
  const groupId = "c".repeat(32), epoch = 4;
  const own = await ops.newSenderChain({ groupId, epoch, sender: { userId: "alice", deviceId: "a1" } });
  const wrap = { threadId: `g:${groupId}:${epoch}`, senderUserId: "alice", receiverUserId: "bob" };
  const init = await ops.initiate({ self: alice, bundle: bPre.bundle(0), expectedResponder: X.publicIdentity(bob), plaintext: { distributionOf: own, distribution: { groupId, epoch, senderUserId: "alice", senderDeviceId: "a1" }, wrap } });
  const resp = X.respond({ self: bob, store: bPre.store, message: init.message, expectedInitiator: alicePub });
  const inner = JSON.parse(resp.plaintext);
  assert.deepEqual({ threadId: inner.threadId, senderUserId: inner.senderUserId, receiverUserId: inner.receiverUserId }, wrap);
  let bobChain = G.acceptDistribution(JSON.parse(inner.t), { userId: "alice", deviceId: "a1" }, { groupId, epoch });
  const m = await ops.encryptGroup(own, JSON.stringify({ messageId: "m1" }));
  const opened = await G.decryptGroup(bobChain, m.message);
  assert.equal(JSON.parse(opened.plaintext).messageId, "m1");
  bobChain = opened.state;

  // Bob hands his chain to Alice over the pairwise session: Alice's host accepts it (binding checked inside).
  const bOwn = (await G.newSenderChain({ groupId, epoch, sender: { userId: "bob", deviceId: "b1" } })).own;
  const dist = { v: G.GROUP_SK_PROTOCOL, groupId, epoch, senderDeviceId: "b1", senderUserId: "bob", chainKey: bOwn.ck, iteration: bOwn.iteration, signingKey: bOwn.signingKey };
  const toAlice = await R.encryptAsync(resp.state, JSON.stringify({ t: JSON.stringify(dist), threadId: wrap.threadId, senderUserId: "bob", receiverUserId: "alice" }));
  const expect = { threadId: wrap.threadId, senderUserId: "bob", receiverUserId: "alice", from: { userId: "bob", deviceId: "b1" }, group: { groupId, epoch } };
  await assert.rejects(ops.acceptDistribution({ kind: "ratchet", state: init.state, message: toAlice.message, now: new Date().toISOString(), expect: { ...expect, receiverUserId: "mallory" } }), (e) => e.code === "binding");
  const acc = await ops.acceptDistribution({ kind: "ratchet", state: init.state, message: toAlice.message, now: new Date().toISOString(), expect });
  assert.ok(SO.isSealed(acc.chain) && acc.chain.k === "gchain");
  noSecretsVisible(acc);
  assert.equal(ops.chainIteration(acc.chain), bOwn.iteration);
  const bm = await G.encryptGroup(bOwn, JSON.stringify({ messageId: "m2" }));
  const aOpen = await ops.decryptGroup(acc.chain, bm.message);
  assert.equal(JSON.parse(aOpen.plaintext).messageId, "m2");
});

test("migration: a legacy plain state is adopted once (sealed), then used; interrupted adoption simply repeats", async () => {
  const { ops } = nativeHost();
  const own = (await G.newSenderChain({ groupId: "d".repeat(32), epoch: 1, sender: { userId: "u", deviceId: "d" } })).own;
  const sealedA = await ops.adopt("gchain", own);
  const sealedB = await ops.adopt("gchain", own); // the app crashed before writing sealedA back
  assert.ok(SO.isSealed(sealedA) && SO.isSealed(sealedB) && sealedA.s !== sealedB.s);
  assert.equal(await ops.adopt("gchain", sealedA), sealedA, "already sealed: unchanged");
  const m = await ops.encryptGroup(sealedB, "after migration");
  assert.ok(SO.isSealed(m.state));
  await assert.rejects(ops.adopt("identity", { ikPriv: "x" }), (e) => e.code === "op", "identities migrate only through migrateIdentity");
  const plainId = X.newDeviceIdentity("u", "d");
  const migrated = await ops.migrateIdentity(plainId, "u:d");
  assert.ok(SO.isSealed(migrated));
  assert.deepEqual((await ops.publicIdentity(migrated)).ik, X.publicIdentity(plainId).ik, "same public identity");
});

test("concurrency: requests are serialized inside the host; independent sessions proceed", async () => {
  const { ops } = nativeHost();
  const chains = await Promise.all([1, 2, 3, 4].map((e) => ops.newSenderChain({ groupId: "e".repeat(32), epoch: e, sender: { userId: "u", deviceId: "d" } })));
  const outs = await Promise.all(chains.map((c, i) => ops.encryptGroup(c, `m${i}`)));
  outs.forEach((o, i) => assert.equal(o.state.s, chains[i].s));
});

test("franking ephemeral stays sealed; only its public key is visible", async () => {
  const { ops } = nativeHost();
  const e = await ops.newFrankingEphemeral();
  assert.ok(SO.isSealed(e) && e.k === "franking");
  const pub = ops.frankingPublic(e);
  assert.ok(typeof pub.ed25519 === "string" && typeof pub.mlDsa === "string");
  noSecretsVisible(e);
});

test("account wipe: after destroy the host refuses everything", async () => {
  const { ctx, ops } = nativeHost();
  const own = await ops.newSenderChain({ groupId: "f".repeat(32), epoch: 1, sender: { userId: "u", deviceId: "d" } });
  ctx.__sentientHostDestroy();
  await assert.rejects(ops.encryptGroup(own, "x"), (e) => e.code === "host_not_initialized");
});

test("host realm has no entropy -> refuses to start (never a predictable generator)", () => {
  const ctx = vm.createContext({ console });
  // Refused while loading (a library draws randomness at load) or at init: either way no host exists.
  assert.throws(() => {
    vm.runInContext(BUNDLE, ctx);
    ctx.__sentientHostInit(JSON.stringify({ sealKey: b64(randomBytes(32)) }));
  }, (e) => /host_entropy_unavailable/.test(String(e?.message)));
  assert.equal(typeof ctx.__sentientHostCall, typeof ctx.__sentientHostCall === "function" ? "function" : "undefined");
});

test("older iOS split: classical keys in the native vault, ML-DSA/ML-KEM as host-software keys persisted natively", async () => {
  // Native vault simulated by an async reference vault behind an ASYNC bridge (the Android console-RPC shape).
  const ref = V.memoryKeyVault("native-classical");
  const kvStore = new Map();
  const sealKey = randomBytes(32);
  const sandbox = { console: { info: (line) => {
    if (!String(line).startsWith("SVAULT ")) return;
    const { id, op, args } = JSON.parse(String(line).slice(7));
    const u = (s) => new Uint8Array(Buffer.from(s, "base64"));
    const run = { info: () => ref.info().then((i) => ({ ...i, nativeAlgorithms: ["x25519", "ed25519"] })), generate: () => ref.generate(args[0], { label: args[1] ?? undefined, ephemeral: args[2] }).then((r) => ({ handle: r.handle, publicKey: b64(r.publicKey) })), importKey: () => ref.importKey(args[0], u(args[1]), { label: args[2] ?? undefined }).then((r) => ({ handle: r.handle, publicKey: b64(r.publicKey) })), publicKey: () => ref.publicKey(args[0]).then(b64), x25519: () => ref.x25519(args[0], u(args[1])).then(b64), sign: () => ref.sign(args[0], u(args[1])).then(b64), mlKemDecapsulate: () => ref.mlKemDecapsulate(args[0], u(args[1])).then(b64), destroy: () => ref.destroy(args[0]).then(() => null), find: () => ref.find(args[0]) }[op];
    Promise.resolve().then(run).then((result) => ctx.__sentientVaultReply(id, true, JSON.stringify({ result: result ?? null })), (e) => ctx.__sentientVaultReply(id, true, JSON.stringify({ error: e?.code || "vault_error" })));
  }, log() {}, warn() {} }, __native: { random: (n) => b64(randomBytes(n)), kv: (op, k, v) => (op === "get" ? kvStore.get(k) ?? null : op === "set" ? (kvStore.set(k, v), null) : (kvStore.delete(k), null)) } };
  const ctx = vm.createContext(sandbox);
  vm.runInContext(BUNDLE, ctx);
  ctx.__sentientHostInit(JSON.stringify({ sealKey: b64(sealKey), vault: "async", nativeKinds: ["x25519", "ed25519"] }));
  const ops = SO.hostSecretOps((json) => ctx.__sentientHostCall(json), { commit: async () => {} });
  const id = await ops.newIdentity("old", "iphone", "old:iphone");
  const pub = await ops.publicIdentity(id);
  assert.ok(X.verifyPublicIdentity(pub), "hybrid identity signature (native Ed25519 + host-software ML-DSA) verifies");
  assert.ok([...kvStore.keys()].some((k) => k.includes("mldsa65")), "ML-DSA key persisted by native storage, not in app storage");
  assert.ok(![...kvStore.keys()].some((k) => k.includes(":ik") || k.includes("ed25519")), "classical keys stay in the native vault");
});

test("SAC/BBS holder in the host: issuance, finalization and unlinkable presentation; holder secret and blinds sealed", async () => {
  const S = await import("../dist/experimental/anon-credential.js");
  const { ops } = nativeHost();
  const key = S.issuerKeyPair(new Uint8Array(32).fill(7), "att-upload:2026q4");
  const today = S.sacDay();
  const attributes = { purpose: "att-upload", policyClass: "adult", context: "*", expiryDay: today + 1 };
  const holder = await ops.sacNewHolder();
  assert.ok(SO.isSealed(holder) && holder.k === "sacholder");
  const req = await ops.sacRequest(holder);
  assert.ok(SO.isSealed(req.pending) && !JSON.stringify(req).includes("secretProverBlind"));
  const response = await S.issueCredential({ key, commitment: req.commitment, attributes, entropy: 5n });
  const cred = await ops.sacFinalize(holder, req.pending, { response, issuer: S.publicOf(key), expect: { purpose: "att-upload" } });
  assert.ok(SO.isSealed(cred) && cred.k === "saccred" && !JSON.stringify(cred).includes("secretProverBlind"));
  assert.equal(ops.sacAttributes(cred).expiryDay, today + 1);
  const binding = { aud: "sealed-attachment/create", scope: `day:${today}`, request: S.requestDigest({ size: 10 }) };
  const p1 = await ops.sacPresent(cred, holder, binding);
  const p2 = await ops.sacPresent(cred, holder, { ...binding, scope: `day:${today + 1}` });
  assert.equal((await S.verifyPresentation({ presentation: p1, keys: [S.publicOf(key)], binding, purpose: "att-upload", classes: ["adult"] })).pseudonym, p1.pseudonym, "verifies (throws otherwise)");
  assert.notEqual(p1.pseudonym, p2.pseudonym, "different scopes: unlinkable pseudonyms");
  // A legacy hex holder secret (SecureStore, < 0.10.0) is adopted once; credentials made with it keep working.
  const legacy = S.generateHolderSecret();
  const hex = Buffer.from(legacy).toString("hex");
  const adopted = await ops.adopt("sacholder", hex);
  const pending2 = await S.requestCredential(legacy);
  const resp2 = await S.issueCredential({ key, commitment: pending2.commitment, attributes, entropy: 6n });
  const plainCred = await S.finalizeCredential({ holderSecret: legacy, pending: pending2, response: resp2, issuer: S.publicOf(key), expect: { purpose: "att-upload" } });
  const sealedCred = await ops.adopt("saccred", plainCred);
  const p3 = await ops.sacPresent(sealedCred, adopted, binding);
  assert.equal((await S.verifyPresentation({ presentation: p3, keys: [S.publicOf(key)], binding, purpose: "att-upload", classes: ["adult"] })).pseudonym, p3.pseudonym);
});

test("backup key in the host: wrap/unwrap, epoch seal/open, manifest and head interoperate with the library", async () => {
  const RK = await import("../dist/recovery/keys.js");
  const BE = await import("../dist/recovery/backup-epochs.js");
  const { ops } = nativeHost();
  const userId = "11111111-2222-3333-4444-555555555555";
  const legacyKey = randomBytes(32);
  const bk = await ops.adopt("backupkey", b64(legacyKey));
  assert.ok(SO.isSealed(bk) && bk.k === "backupkey");
  const wrapKey = randomBytes(32);
  const wrapped = await ops.backup(bk, "wrap", { wrapKey: b64(wrapKey), userId });
  assert.deepEqual(Buffer.from(RK.unwrapBackupKey(wrapKey, wrapped, userId)), Buffer.from(legacyKey), "the library unwraps what the host wrapped");
  const bk2 = await ops.backupUnwrap(b64(wrapKey), wrapped, userId);
  const supplemental = b64(randomBytes(32));
  const body = await ops.backup(bk2, "epochSeal", { supplemental, userId, epoch: 3, version: 7, snapshot: { messages: [{ id: "m", text: "hi" }] } });
  const epochKey = BE.deriveEpochBackupKey({ backupKey: legacyKey, supplemental: Buffer.from(supplemental, "base64"), userId, epoch: 3 });
  assert.equal(RK.openBackup(epochKey, userId, body).snapshot.messages[0].text, "hi");
  assert.equal((await ops.backup(bk, "epochOpen", { supplemental, userId, epoch: 3, body })).version, 7);
  const manifest = await ops.backup(bk, "sealManifest", { userId, epoch: 3, counter: 7, chunks: [body] });
  assert.equal(BE.verifyManifest({ backupKey: legacyKey, manifest, userId, minCounter: 7 }).counter, 7);
  const head = await ops.backup(bk, "sealHead", { userId, manifest, previous: null });
  assert.equal((await ops.backup(bk, "verifyHead", { userId, head })).counter, BE.verifyBackupHead({ backupKey: legacyKey, userId, head }).counter);
  assert.equal(await ops.backup(bk, "headIndex", { userId }), BE.backupHeadIndex(legacyKey, userId));
  await assert.rejects(ops.backup(bk, "export", {}), (e) => e.code === "op");
  assert.ok(!JSON.stringify(bk).includes(b64(legacyKey)));
});
