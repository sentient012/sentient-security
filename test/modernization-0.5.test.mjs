/*
 * 0.5.0 modules: sealed sender + private profiles, KT witnesses + oblivious index,
 * private group state, rotating backup epochs, call rekey + Terminal key ring.
 * Run: npm test (builds dist and build-experimental first).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

import * as S from "../dist/experimental/sealed-sender.js";
import * as W from "../dist/experimental/witness.js";
import * as G from "../dist/experimental/private-group.js";
import * as B from "../dist/recovery/backup-epochs.js";
import * as R from "../dist/call/rekey.js";
import * as F from "../dist/call/frame-web.js";
import * as T from "../dist/experimental/transparency.js";
import * as X from "../dist/experimental/pqxdh.js";
import { signingKeysFromSeeds, toB64 } from "../dist/business/core.js";

const rnd = (n) => new Uint8Array(randomBytes(n));
const keys = () => signingKeysFromSeeds({ ed25519Seed: rnd(32), mlDsaSeed: rnd(32) });
const pubOf = (k, extra = {}) => ({ ...extra, ed25519_public_key: toB64(k.ed25519PublicKey), ml_dsa_public_key: toB64(k.mlDsaPublicKey) });

// ---------------------------------------------------------------- sealed sender
function device(userId, deviceId) {
  const id = X.newDeviceIdentity(userId, deviceId);
  const { store, bundle } = X.generatePrekeys(id, { oneTimeCount: 0 });
  const b = bundle();
  return { id, store, pub: X.publicIdentity(id), pq: { id: b.pqspk.id, pub: b.pqspk.pub } };
}
const issuer = keys();
const roots = [pubOf(issuer, { keyId: "cert-2026-11" })];
const certFor = (d, now) => S.issueSenderCertificate({ userId: d.id.userId, deviceId: d.id.deviceId, identity: d.pub, issuerKeyId: "cert-2026-11", issuerKeys: issuer, now });
const openKeys = (d) => ({ deviceId: d.id.deviceId, ikPriv: d.id.ikPriv, pqSecretById: (pid) => (pid === d.store.pqspk.id ? d.store.pqspk.dk : null) });

test("sealed sender: the recipient learns and authenticates the sender; the envelope names no sender", () => {
  const alice = device("alice", "a1"), bob = device("bob", "b1");
  const env = S.sealMessage({ certificate: certFor(alice), content: { kind: "ratchet", body: "opaque" }, recipient: { userId: "bob", deviceId: "b1", ik: bob.pub.ik, pq: bob.pq } });
  const visible = JSON.stringify(env);
  assert.ok(!visible.includes("alice") && !visible.includes('"a1"'), "nothing in the envelope names the sender");
  const out = S.openSealedMessage({ envelope: env, keys: openKeys(bob), roots });
  assert.equal(out.certificate.userId, "alice");
  assert.deepEqual(out.content, { kind: "ratchet", body: "opaque" });
  S.assertSenderMatches(out.certificate, alice.pub);
  const mallory = device("mallory", "m1");
  assert.throws(() => S.assertSenderMatches(out.certificate, mallory.pub), /sender_mismatch/);
});

test("sealed sender: forged, expired or foreign-issuer certificates, other devices and tampering are refused", () => {
  const alice = device("alice", "a1"), bob = device("bob", "b1"), carol = device("carol", "c1");
  const to = { userId: "bob", deviceId: "b1", ik: bob.pub.ik, pq: bob.pq };
  const expired = certFor(alice, new Date(Date.now() - 2 * S.SENDER_CERTIFICATE_TTL_MS));
  assert.throws(() => S.openSealedMessage({ envelope: S.sealMessage({ certificate: expired, content: 1, recipient: to }), keys: openKeys(bob), roots }), /certificate/);
  const rogue = keys();
  const forged = S.issueSenderCertificate({ userId: "alice", deviceId: "a1", identity: alice.pub, issuerKeyId: "cert-2026-11", issuerKeys: rogue });
  assert.throws(() => S.openSealedMessage({ envelope: S.sealMessage({ certificate: forged, content: 1, recipient: to }), keys: openKeys(bob), roots }), /certificate/);
  const tampered = { ...certFor(alice), userId: "carol" };
  assert.throws(() => S.openSealedMessage({ envelope: S.sealMessage({ certificate: tampered, content: 1, recipient: to }), keys: openKeys(bob), roots }), /certificate/);
  const env = S.sealMessage({ certificate: certFor(alice), content: 1, recipient: to });
  assert.throws(() => S.openSealedMessage({ envelope: env, keys: openKeys(carol), roots }), /not_for_this_device/);
  assert.throws(() => S.openSealedMessage({ envelope: { ...env, to: "c1" }, keys: { ...openKeys(carol), pqSecretById: () => carol.store.pqspk.dk }, roots }));
  const flipped = { ...env, sealed: env.sealed.slice(0, -4) + (env.sealed.endsWith("AAAA") ? "BBBB" : "AAAA") };
  assert.throws(() => S.openSealedMessage({ envelope: flipped, keys: openKeys(bob), roots }), /seal_aead/);
  assert.equal(S.envelopeTag(env).length, 32);
});

test("unidentified access: only holders of the current profile key pass; rotation revokes", () => {
  const pk1 = S.newProfileKey(), pk2 = S.newProfileKey();
  const verifier = S.accessKeyVerifier(S.deriveAccessKey(pk1));
  assert.equal(S.accessKeyMatches(S.deriveAccessKey(pk1), verifier), true);
  assert.equal(S.accessKeyMatches(S.deriveAccessKey(pk2), verifier), false, "a rotated key (block/unpair) is refused");
  assert.equal(S.accessKeyMatches("garbage", verifier), false);
  const name = S.encryptProfileField({ profileKey: pk1, userId: "u1", field: "name", value: "Ada Lovelace" });
  assert.doesNotMatch(name, /Ada/);
  assert.equal(S.decryptProfileField({ profileKey: pk1, userId: "u1", field: "name", ciphertext: name }), "Ada Lovelace");
  assert.throws(() => S.decryptProfileField({ profileKey: pk2, userId: "u1", field: "name", ciphertext: name }), /profile_auth/);
  assert.throws(() => S.decryptProfileField({ profileKey: pk1, userId: "u2", field: "name", ciphertext: name }), /profile_auth/, "bound to the account");
  assert.throws(() => S.decryptProfileField({ profileKey: pk1, userId: "u1", field: "about", ciphertext: name }), /profile_auth/, "bound to the field");
});

// ---------------------------------------------------------------- witnesses
const logKeys = keys();
const logKey = pubOf(logKeys, { logId: "kt-1" });
const entries = (n) => Array.from({ length: n }, (_, i) => `e${i}`);
function head(n, list = entries(n)) {
  const t = new T.MerkleTree(list.map((e) => T.leafHash(e)));
  return { sth: T.signTreeHead({ logId: "kt-1", size: n, root: T.hashToHex(t.root()), timestamp: new Date().toISOString() }, logKeys), tree: t };
}
const witnesses = [1, 2, 3].map((i) => ({ id: `w${i}`, k: keys() }));
const witnessPubs = witnesses.map((w) => pubOf(w.k, { witnessId: w.id }));

test("witnesses cosign append-only growth; a quorum of distinct pinned witnesses is required", () => {
  const h5 = head(5), h9 = head(9);
  const cos = witnesses.map((w) => {
    const first = W.witnessCosign({ witnessId: w.id, witnessKeys: w.k, logKey, last: null, next: h5.sth, consistency: [] });
    assert.equal(first.status, "cosigned");
    const next = W.witnessCosign({ witnessId: w.id, witnessKeys: w.k, logKey, last: first.checkpoint, next: h9.sth, consistency: h9.tree.consistencyProof(5) });
    assert.equal(next.status, "cosigned");
    return next.cosignature;
  });
  const cp = { logId: "kt-1", size: 9, root: h9.sth.root };
  assert.equal(W.verifyCosignedHead({ head: cp, cosignatures: cos, witnesses: witnessPubs, quorum: 2 }).ok, true);
  assert.equal(W.verifyCosignedHead({ head: cp, cosignatures: [cos[0], cos[0], cos[0]], witnesses: witnessPubs, quorum: 2 }).ok, false, "duplicates do not count twice");
  assert.equal(W.verifyCosignedHead({ head: { ...cp, root: h5.sth.root }, cosignatures: cos, witnesses: witnessPubs, quorum: 1 }).ok, false, "bound to the exact root");
  const stranger = keys();
  const fake = W.witnessCosign({ witnessId: "w1", witnessKeys: stranger, logKey, last: null, next: h9.sth, consistency: [] }).cosignature;
  assert.equal(W.verifyCosignedHead({ head: cp, cosignatures: [fake], witnesses: witnessPubs, quorum: 1 }).ok, false, "unpinned key");
});

test("witnesses produce verifiable evidence for a split view or a rollback", () => {
  const w = witnesses[0];
  const h6 = head(6);
  const fork = head(6, ["x0", ...entries(6).slice(1)]);
  const first = W.witnessCosign({ witnessId: w.id, witnessKeys: w.k, logKey, last: null, next: h6.sth, consistency: [] });
  const split = W.witnessCosign({ witnessId: w.id, witnessKeys: w.k, logKey, last: first.checkpoint, next: fork.sth, consistency: [] });
  assert.equal(split.status, "evidence");
  assert.equal(W.verifyEquivocationEvidence(split.evidence, logKey, witnessPubs[0]), true);
  assert.equal(W.detectSplitView(h6.sth, fork.sth, logKey), "split_view");
  const back = W.witnessCosign({ witnessId: w.id, witnessKeys: w.k, logKey, last: first.checkpoint, next: head(4).sth, consistency: [] });
  assert.equal(back.status, "evidence");
  assert.equal(back.evidence.kind, "rollback");
  const h10 = head(10, ["y", ...entries(9)]);
  const rewrite = W.witnessCosign({ witnessId: w.id, witnessKeys: w.k, logKey, last: first.checkpoint, next: h10.sth, consistency: h10.tree.consistencyProof(6) });
  assert.equal(rewrite.status, "evidence", "growth that rewrote history fails consistency");
  const unsigned = { ...h6.sth, root: fork.sth.root };
  assert.equal(W.witnessCosign({ witnessId: w.id, witnessKeys: w.k, logKey, last: null, next: unsigned, consistency: [] }).status, "rejected");
});

test("oblivious directory index: the client gets the same index the directory writes, verified against the pinned key", () => {
  const dir = W.newDirectoryOprfKeys();
  const req = W.blindIndexRequest("account-123");
  const res = W.evaluateIndexRequest(dir, req.blinded);
  const idx = W.finalizeIndex({ accountId: "account-123", ...req, ...res, pinnedPublicKey: dir.publicKey });
  assert.equal(idx, W.directoryIndex(dir, "account-123"));
  assert.notEqual(idx, W.directoryIndex(dir, "account-124"));
  assert.doesNotMatch(req.blinded, /account/);
  const other = W.newDirectoryOprfKeys();
  assert.throws(() => W.finalizeIndex({ accountId: "account-123", ...req, ...res, pinnedPublicKey: other.publicKey }), /index_proof/);
});

// ---------------------------------------------------------------- private groups
test("private groups: opaque roster, encrypted attributes, signed transitions only by admins", () => {
  const master = G.newGroupMasterKey();
  const admin = X.newDeviceIdentity("admin", "ad1"), bob = X.newDeviceIdentity("bob", "b1");
  const adminPub = X.publicIdentity(admin), bobPub = X.publicIdentity(bob);
  let s = G.genesisState(master, "admin");
  assert.ok(!Object.keys(s.members).some((k) => /admin|bob/.test(k)) && !JSON.stringify(s).includes('"admin":'), "the stored roster names nobody");
  const add = G.signChange({ master, state: s, actorUserId: "admin", actorDeviceId: "ad1", ops: [{ op: "add", member: G.memberCiphertext(master, "bob"), role: "member" }], keys: X.signingKeysOf(admin) });
  s = G.applyChange({ master, state: s, change: add, actorIdentity: adminPub });
  assert.deepEqual(G.openRoster(master, s).map((m) => m.userId).sort(), ["admin", "bob"]);
  // A member cannot add someone; the server cannot forge or replay.
  const sneaky = G.signChange({ master, state: s, actorUserId: "bob", actorDeviceId: "b1", ops: [{ op: "add", member: G.memberCiphertext(master, "eve"), role: "admin" }], keys: X.signingKeysOf(bob) });
  assert.throws(() => G.applyChange({ master, state: s, change: sneaky, actorIdentity: bobPub }), /not_admin/);
  assert.throws(() => G.applyChange({ master, state: s, change: add, actorIdentity: adminPub }), /replay_or_rollback/);
  const forged = { ...G.signChange({ master, state: s, actorUserId: "admin", actorDeviceId: "ad1", ops: [{ op: "remove", member: G.memberCiphertext(master, "bob") }], keys: X.signingKeysOf(bob) }) };
  assert.throws(() => G.applyChange({ master, state: s, change: forged, actorIdentity: adminPub }), /signature/);
  const remove = G.signChange({ master, state: s, actorUserId: "admin", actorDeviceId: "ad1", ops: [{ op: "remove", member: G.memberCiphertext(master, "bob") }], keys: X.signingKeysOf(admin) });
  assert.equal(G.requiresKeyRotation(remove), true);
  s = G.applyChange({ master, state: s, change: remove, actorIdentity: adminPub });
  assert.deepEqual(G.openRoster(master, s).map((m) => m.userId), ["admin"]);
  const title = G.encryptGroupAttribute(master, "name", "Book club");
  assert.equal(G.decryptGroupAttribute(master, "name", title), "Book club");
  assert.throws(() => G.decryptGroupAttribute(G.newGroupMasterKey(), "name", title), /attribute/);
  assert.notEqual(G.memberCiphertext(master, "bob"), G.memberCiphertext(G.newGroupMasterKey(), "bob"), "unlinkable across groups");
});

// ---------------------------------------------------------------- backup epochs
test("backup epochs: erasing the supplemental secret makes an old snapshot undecryptable; manifests stop rollback", () => {
  const kb = rnd(32), s1 = rnd(32), s2 = rnd(32);
  const k1 = B.deriveEpochBackupKey({ backupKey: kb, supplemental: s1, userId: "u", epoch: 1 });
  const k2 = B.deriveEpochBackupKey({ backupKey: kb, supplemental: s2, userId: "u", epoch: 2 });
  assert.notDeepEqual(k1, k2);
  assert.notDeepEqual(k1, B.deriveEpochBackupKey({ backupKey: kb, supplemental: rnd(32), userId: "u", epoch: 1 }), "without the erased S1, K1 cannot be recomputed");
  const chunks = ["c0", "c1"];
  const m = B.sealManifest({ backupKey: kb, userId: "u", epoch: 2, counter: 7, chunks });
  assert.equal(B.verifyManifest({ backupKey: kb, manifest: m, userId: "u", minCounter: 7 }).counter, 7);
  assert.throws(() => B.verifyManifest({ backupKey: kb, manifest: m, userId: "u", minCounter: 8 }), /rollback/);
  assert.throws(() => B.verifyManifest({ backupKey: kb, manifest: { ...m, counter: 99 }, userId: "u", minCounter: 0 }), /manifest_auth/);
  assert.throws(() => B.verifyManifest({ backupKey: rnd(32), manifest: m, userId: "u", minCounter: 0 }), /manifest_auth/);
  B.verifyChunk(m, 1, "c1");
  assert.throws(() => B.verifyChunk(m, 1, "evil"), /chunk/);
});

// ---------------------------------------------------------------- call rekey + Terminal ring
test("call rekey lives in the library; Terminal key ring decrypts both epochs during a switch", async () => {
  assert.equal(typeof R.CallRekeyer, "function");
  const base = rnd(32);
  const k0 = await F.deriveFrameKey(base);
  const k1raw = R.nextEpochKey(base, "call-1", 1);
  const k1 = await F.deriveFrameKey(k1raw);
  const sender = F.createFrameCryptoSession(), receiver = F.createFrameCryptoSession();
  for (const s of [sender, receiver]) { s.key = k0; s.encrypting = true; F.installRingKey(s, 0, k0); }
  F.installRingKey(receiver, R.keyIndexForEpoch(1), k1);
  F.installRingKey(sender, R.keyIndexForEpoch(1), k1);
  const run = async (op, s, bytes) => {
    const out = [];
    await F.createSessionFrameTransformer(op, s)({ data: bytes.buffer }, { enqueue: (f) => out.push(new Uint8Array(f.data)) });
    return out[0];
  };
  const frame = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  const old = await run("encrypt", sender, frame);
  F.useSendIndex(sender, 1);
  const fresh = await run("encrypt", sender, frame);
  assert.equal(old[old.length - 1], 0);
  assert.equal(fresh[fresh.length - 1], 1);
  assert.deepEqual(await run("decrypt", receiver, old), frame, "a late epoch-0 frame still decrypts");
  assert.deepEqual(await run("decrypt", receiver, fresh), frame);
  const stranger = F.createFrameCryptoSession(); stranger.key = k0;
  assert.equal(await run("decrypt", stranger, fresh), undefined, "no key for index 1: dropped, never passed through");
});

test("async provider: prekeys made through the provider verify exactly like synchronous ones; a bad provider is refused", async () => {
  const P = await import("../dist/experimental/crypto-provider.js");
  const id = X.newDeviceIdentity("u", "d");
  const { store } = X.generatePrekeys(id, { oneTimeCount: 0 });
  const out = await X.addOneTimePrekeysAsync(id, store, 2);
  assert.equal(out.opks.length, 2);
  // A peer verifies them with the normal synchronous code: claim a bundle and initiate.
  const b = X.buildBundle({ identity: X.publicIdentity(id), capabilities: X.signCapabilities(id), ...X.publicSignedPrekeys(id, out.store), opk: out.opks[0], pqopk: out.pqopks[0] });
  const alice = X.newDeviceIdentity("a", "a1");
  const init = X.initiate({ self: alice, bundle: b, expectedResponder: X.publicIdentity(id), plaintext: "hi" });
  const resp = X.respond({ self: id, store: out.store, message: init.message, expectedInitiator: X.publicIdentity(alice) });
  assert.equal(resp.plaintext, "hi");
  assert.equal(await X.verifyPublicIdentityAsync(X.publicIdentity(id)), true);
  const broken = { ...P.noblePqProvider, name: "broken", mlKem768Keygen: async (seed) => ({ ...(await P.noblePqProvider.mlKem768Keygen(seed)), publicKey: new Uint8Array(1184) }) };
  const r = await P.registerPqProvider(broken);
  assert.equal(r.active, "noble");
  assert.equal(r.rejected, "ml_kem_public_key_mismatch");
  assert.equal((await P.registerPqProvider({ ...P.noblePqProvider, name: "native-sim" })).active, "native-sim");
  P.resetPqProvider();
});

test("WebCrypto provider (OpenSSL in Node 24, quick-crypto on phones) is byte-compatible with Noble and drives real prekeys", async () => {
  const P = await import("../dist/experimental/crypto-provider.js");
  const r = await P.registerPqProvider(P.webCryptoPqProvider(globalThis.crypto.subtle, "node-openssl"));
  assert.equal(r.rejected, undefined, `provider refused: ${r.rejected}`);
  assert.equal(r.active, "node-openssl");
  const id = X.newDeviceIdentity("u", "d");
  const { store } = X.generatePrekeys(id, { oneTimeCount: 0 });
  const out = await X.addOneTimePrekeysAsync(id, store, 1);
  const b = X.buildBundle({ identity: X.publicIdentity(id), capabilities: X.signCapabilities(id), ...X.publicSignedPrekeys(id, out.store), opk: out.opks[0], pqopk: out.pqopks[0] });
  const alice = X.newDeviceIdentity("a", "a1");
  const init = X.initiate({ self: alice, bundle: b, expectedResponder: X.publicIdentity(id), plaintext: "native-signed prekeys" });
  assert.equal(X.respond({ self: id, store: out.store, message: init.message, expectedInitiator: X.publicIdentity(alice) }).plaintext, "native-signed prekeys");
  assert.equal(await X.verifyPublicIdentityAsync(X.publicIdentity(id)), true, "Noble-signed identity verified by OpenSSL");
  P.resetPqProvider();
});
