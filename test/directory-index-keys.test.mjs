// TASK F1 — directory (VOPRF lookup) key lifecycle: provisioning, versioning, activation, planned and emergency
// rotation, expiration, revocation, retirement, freshness and rollback.
//
// Every fixture is real cryptography: index keys come from newDirectoryOprfKeys(), configurations are signed by a
// hybrid (Ed25519 + ML-DSA-65) root through signDirectoryIndexKeyConfig, and the indexes/proofs are the actual
// ristretto255 OPRF outputs. Nothing here asserts on source text.
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import * as K from "../dist/experimental/directory-index-keys.js";
import * as W from "../dist/experimental/witness.js";
import { signingKeysFromSeeds } from "../dist/business/core.js";

const u8 = (b) => new Uint8Array(b);
const rootKeys = signingKeysFromSeeds({ ed25519Seed: u8(randomBytes(32)), mlDsaSeed: u8(randomBytes(32)) });
const root = { rootId: "directory-root-1", ed25519_public_key: Buffer.from(rootKeys.ed25519PublicKey).toString("base64"), ml_dsa_public_key: Buffer.from(rootKeys.mlDsaPublicKey).toString("base64") };
const signers = [{ rootId: "directory-root-1", keys: rootKeys }];

const base = new Date("2026-12-07T12:00:00Z");
const later = (hours) => new Date(base.getTime() + hours * 3600e3);
const iso = (d) => d.toISOString();
const key = (over = {}) => ({ keyId: 1, indexVersion: 1, publicKey: "a".repeat(64), state: "active", notBefore: iso(new Date(base.getTime() - 3600e3)), notAfter: iso(new Date(base.getTime() + 365 * 86400e3)), revokedAt: null, revokedReason: null, ...over });
const v1body = (k = key()) => ({
  v: K.DIRECTORY_INDEX_KEYS_PROTOCOL, directoryId: "sentient-directory", version: 1, prevHash: null, rotation: "planned",
  compromisedKeyId: null, activeKeyId: k.keyId, legacyKeyId: null, keys: [k],
  issuedAt: iso(new Date(base.getTime() - 3600e3)), expiresAt: iso(new Date(base.getTime() + 30 * 86400e3)),
});

// Real key material. k1 is the deployed generation; k2 and k3 are rotations.
const k1 = { ...W.newDirectoryOprfKeys(), keyId: 1, indexVersion: 1 };
const k2 = { ...W.newDirectoryOprfKeys(), keyId: 2, indexVersion: 2 };
const k3 = { ...W.newDirectoryOprfKeys(), keyId: 3, indexVersion: 3 };

/** v1 with the real first key, signed and verified against the pinned root. */
function initial() {
  return K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(v1body(key({ keyId: 1, indexVersion: 1, publicKey: k1.publicKey })), signers), root, { now: base });
}

function planned(pinned, { overlapHours = 14 * 24, legacy = true, indexVersion = 2, next = k2 } = {}) {
  const previousActive = pinned.keys.find((k) => k.keyId === pinned.activeKeyId);
  const body = {
    ...pinned, version: pinned.version + 1, prevHash: K.indexKeyConfigHash(pinned), rotation: "planned", compromisedKeyId: null,
    activeKeyId: next.keyId, legacyKeyId: legacy ? previousActive.keyId : null,
    keys: [
      { ...previousActive, state: "overlap", notAfter: iso(later(overlapHours)) },
      { keyId: next.keyId, indexVersion, publicKey: next.publicKey, state: "active", notBefore: iso(base), notAfter: iso(later(365 * 24)), revokedAt: null, revokedReason: null },
    ],
    issuedAt: iso(base), expiresAt: iso(later(30 * 24)),
  };
  return K.signDirectoryIndexKeyConfig(body, signers);
}

function emergency(pinned, { next = k3, compromised = null } = {}) {
  const previousActive = pinned.keys.find((k) => k.keyId === pinned.activeKeyId);
  const body = {
    ...pinned, version: pinned.version + 1, prevHash: K.indexKeyConfigHash(pinned), rotation: "emergency",
    compromisedKeyId: compromised ?? previousActive.keyId, activeKeyId: next.keyId, legacyKeyId: null,
    keys: [
      { ...previousActive, state: "revoked", revokedAt: iso(base), revokedReason: "compromise" },
      { keyId: next.keyId, indexVersion: next.indexVersion, publicKey: next.publicKey, state: "active", notBefore: iso(base), notAfter: iso(later(365 * 24)), revokedAt: null, revokedReason: null },
    ],
    issuedAt: iso(base), expiresAt: iso(later(30 * 24)),
  };
  return K.signDirectoryIndexKeyConfig(body, signers);
}

test("planned rotation: the new key is active at a higher index version, the old one overlaps with a finite deadline", () => {
  const v1 = initial();
  const v2 = K.verifyDirectoryIndexKeyConfig(planned(v1), root, { pinned: v1, now: later(1) });
  assert.equal(v2.version, 2);
  assert.equal(v2.prevHash, K.indexKeyConfigHash(v1));
  const active = K.activeIndexKey(v2, later(1));
  assert.equal(active.keyId, k2.keyId);
  assert.equal(active.indexVersion, 2);
  const legacy = K.legacyIndexKey(v2, later(1));
  assert.equal(legacy.keyId, k1.keyId, "unnamed requests keep the previous generation during the overlap");
  assert.equal(legacy.state, "overlap");
  assert.ok(Date.parse(legacy.notAfter) - later(1).getTime() <= K.MAX_INDEX_KEY_OVERLAP_MS);
  // Writes only ever use the active key.
  assert.throws(() => K.resolveIndexKey(v2, k1.keyId, { now: later(1), use: "write" }), (e) => e.code === "key_not_active");
});

test("index rotation: both generations evaluate and prove for their own key; a key never produces the other's index", () => {
  const v1 = initial();
  const v2 = K.verifyDirectoryIndexKeyConfig(planned(v1), root, { pinned: v1, now: later(1) });
  const first = v1.keys[0];
  const second = v2.keys.find((k) => k.keyId === k2.keyId);

  // The lifecycle module computes exactly the construction witness.ts already deploys.
  assert.equal(K.indexForAccountKey(k1.secretKey, "alice"), W.directoryIndex({ secretKey: k1.secretKey, publicKey: k1.publicKey }, "alice"));
  assert.notEqual(K.indexForAccountKey(k1.secretKey, "alice"), K.indexForAccountKey(k2.secretKey, "alice"));

  const roundTrip = (keyEntry, secretKey) => {
    const { blind, blinded } = W.blindIndexRequest("alice");
    const out = K.evaluateBlindedForKey(keyEntry, secretKey, blinded);
    return K.finalizeIndexForKey({ key: keyEntry, accountId: "alice", blind, blinded, ...out, config: v2, now: later(1) });
  };
  const a = roundTrip(first, k1.secretKey);
  const b = roundTrip(second, k2.secretKey);
  assert.deepEqual(a, { index: K.indexForAccountKey(k1.secretKey, "alice"), keyId: 1, indexVersion: 1 });
  assert.deepEqual(b, { index: K.indexForAccountKey(k2.secretKey, "alice"), keyId: 2, indexVersion: 2 });
  assert.notEqual(a.index, b.index, "a rotation changes the directory index: entries must be republished");

  // A proof for one generation cannot be accepted as the other: the client pins the key it asked for.
  const { blind, blinded } = W.blindIndexRequest("alice");
  const out1 = K.evaluateBlindedForKey(first, k1.secretKey, blinded);
  assert.throws(() => K.finalizeIndexForKey({ key: second, accountId: "alice", blind, blinded, ...out1 }), (e) => e.code === "index_proof");
  // ... and a request that pairs a key with another key's index version is refused before any crypto.
  assert.throws(() => K.resolveIndexKey(v2, k1.keyId, { now: later(1), indexVersion: 2 }), (e) => e.code === "index_version_mismatch");
});

test("rotation state: a new generation is served only when the directory migrated every account", () => {
  const v1 = initial();
  const v2 = K.verifyDirectoryIndexKeyConfig(planned(v1), root, { pinned: v1, now: later(1) });
  const complete = { activeVersion: 2, accounts: 40, indexedActive: 40, pending: 0, publishedActive: 40, retiredVersions: [] };
  assert.deepEqual(K.verifyIndexRotationState(v2, complete, later(1)), { ok: true });
  for (const partial of [
    { activeVersion: 1, accounts: 40, indexedActive: 12, pending: 3, publishedActive: 12, retiredVersions: [] },
    { activeVersion: 1, accounts: 40, indexedActive: 40, pending: 1, publishedActive: 40, retiredVersions: [] },
    { activeVersion: 1, accounts: 40, indexedActive: 40, pending: 0, publishedActive: 39, retiredVersions: [] },
  ]) {
    const r = K.verifyIndexRotationState(v2, partial, later(1));
    assert.equal(r.ok, false);
    assert.equal(r.reason, "index_rotation_incomplete");
  }
  // Interrupted rotation: the previous generation still answers (overlap), the new one never pretends to.
  assert.equal(K.resolveIndexKey(v2, k1.keyId, { now: later(1) }).indexVersion, 1);
  // The database may not move backwards relative to the signed configuration.
  assert.equal(K.verifyIndexRotationState(v2, { ...complete, activeVersion: 3 }, later(1)).reason, "index_state_rollback");
  // A generation the database has retired cannot still be advertised as usable (the configuration must revoke it first).
  assert.equal(K.verifyIndexRotationState(v2, { ...complete, retiredVersions: [1] }, later(1)).reason, "index_version_retired");
});

test("unauthorized substitution: a foreign root, a re-used key id and an index-version change are all refused", () => {
  const v1 = initial();
  const v2 = planned(v1);
  // 1. Signed by a root the client does not pin.
  const other = signingKeysFromSeeds({ ed25519Seed: u8(randomBytes(32)), mlDsaSeed: u8(randomBytes(32)) });
  const forged = K.signDirectoryIndexKeyConfig(K.indexKeyConfigBody(v2), [{ rootId: "directory-root-1", keys: other }]);
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(forged, root, { pinned: v1, now: later(1) }), (e) => e.code === "config_signature");
  // 2. Same key id, different public key, validly re-signed by the real root: still refused against the pin.
  const swappedBody = { ...K.indexKeyConfigBody(v2) };
  swappedBody.keys = swappedBody.keys.map((k) => (k.keyId === k1.keyId ? { ...k, publicKey: k3.publicKey } : k));
  const swapped = K.signDirectoryIndexKeyConfig(swappedBody, signers);
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(swapped, root, { pinned: v1, now: later(1) }), (e) => e.code === "key_substituted");
  // 3. A key id is one index generation for its whole life: v3 renumbers the ACTIVE key it inherited from v2.
  const pinned2 = K.verifyDirectoryIndexKeyConfig(v2, root, { pinned: v1, now: later(1) });
  const renumberedBody = { ...K.indexKeyConfigBody(pinned2), version: 3, prevHash: K.indexKeyConfigHash(pinned2) };
  renumberedBody.keys = renumberedBody.keys.map((k) => (k.keyId === k2.keyId ? { ...k, indexVersion: 3 } : k));
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(renumberedBody, signers), root, { pinned: pinned2, now: later(2) }), (e) => e.code === "key_version_changed");
});

test("revoked keys: immediate refusal, no unnamed fallback, permanent and not droppable", () => {
  const v1 = initial();
  const v2 = K.verifyDirectoryIndexKeyConfig(emergency(v1), root, { pinned: v1, now: later(1) });
  assert.equal(v2.rotation, "emergency");
  assert.equal(K.legacyIndexKey(v2, later(1)), null, "an emergency rotation leaves no unnamed fallback");
  assert.throws(() => K.resolveIndexKey(v2, k1.keyId, { now: later(1) }), (e) => e.code === "key_revoked");
  assert.throws(() => K.resolveIndexKey(v2, k1.keyId, { now: later(1), use: "write" }), (e) => e.code === "key_revoked");
  assert.deepEqual(K.retirableIndexVersions(v2, later(1)), [1]);
  // Permanent: a later configuration may not restore it.
  const revive = { ...K.indexKeyConfigBody(v2), version: 3, prevHash: K.indexKeyConfigHash(v2), legacyKeyId: null };
  revive.keys = revive.keys.map((k) => (k.keyId === k1.keyId ? { ...k, state: "overlap", revokedAt: null, revokedReason: null } : k));
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(revive, signers), root, { pinned: v2, now: later(2) }), (e) => e.code === "key_unrevoked");
  // ... and it may not be dropped from the history either.
  const dropped = { ...K.indexKeyConfigBody(v2), version: 3, prevHash: K.indexKeyConfigHash(v2) };
  dropped.keys = dropped.keys.filter((k) => k.keyId !== k1.keyId);
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(dropped, signers), root, { pinned: v2, now: later(2) }), (e) => e.code === "key_history_dropped");
});

test("emergency rules: the compromise must be withdrawn in the same document and cannot be the fallback", () => {
  const v1 = initial();
  // The compromised key is demoted to an overlap (still usable) instead of being revoked: exactly the fallback an
  // emergency rotation must not allow.
  const notRevoked = { ...K.indexKeyConfigBody(v1), version: 2, prevHash: K.indexKeyConfigHash(v1), rotation: "emergency", compromisedKeyId: 1, activeKeyId: 2, legacyKeyId: 1 };
  notRevoked.keys = [
    { ...v1.keys[0], state: "overlap", notAfter: iso(later(24 * 14)) },
    { keyId: 2, indexVersion: 2, publicKey: k2.publicKey, state: "active", notBefore: iso(base), notAfter: iso(later(365 * 24)), revokedAt: null, revokedReason: null },
  ];
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(notRevoked, signers), root, { pinned: v1, now: later(1) }), (e) => e.code === "key_emergency_revocation");
  // A compromised key may not answer unnamed requests. Two rules refuse it (a revoked key cannot be the legacy key at
  // all, and an emergency rotation may not name it as the fallback); either refusal is fail-closed.
  const fallback = { ...K.indexKeyConfigBody(emergency(v1)), legacyKeyId: 1 };
  assert.throws(
    () => K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(fallback, signers), root, { pinned: v1, now: later(1) }),
    (e) => ["config_legacy_key", "key_emergency_fallback"].includes(e.code),
  );
  // A key that was never in use cannot be "the compromised one".
  const stranger = { ...K.indexKeyConfigBody(v1), version: 2, prevHash: K.indexKeyConfigHash(v1), rotation: "emergency", compromisedKeyId: 9 };
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(stranger, signers), root, { pinned: v1, now: later(1) }), (e) => e.code === "key_emergency_scope");
});

test("configuration rollback, fork and freshness are refused", () => {
  const v1 = initial();
  const v2 = K.verifyDirectoryIndexKeyConfig(planned(v1), root, { pinned: v1, now: later(1) });
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(K.indexKeyConfigBody(v1), signers), root, { pinned: v2, now: later(1) }), (e) => e.code === "config_rollback");
  // A second, differently-chained v2 is a fork: it is not newer than the pin.
  const fork = planned(v1, { next: k3, indexVersion: 3 });
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(fork, root, { pinned: v2, now: later(1) }), (e) => e.code === "config_rollback");
  // A v3 that does not chain from the pinned v2 is refused.
  const badChain = { ...K.indexKeyConfigBody(v2), version: 3, prevHash: "f".repeat(64) };
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(badChain, signers), root, { pinned: v2, now: later(1) }), (e) => e.code === "config_chain");
  // Freshness: a withdrawn/expired configuration stops being accepted.
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(planned(v1), root, { pinned: v1, now: later(30 * 24 + 1) }), (e) => e.code === "config_expired");
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(planned(v1), root, { pinned: v1, now: new Date(base.getTime() - 7200e3) }), (e) => e.code === "config_not_yet_valid");
  // A version floor compiled into the client is never undercut.
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(planned(v1), root, { now: later(1), minimumVersion: 3 }), (e) => e.code === "config_version_floor");
});

test("overlap is bounded and can never be extended", () => {
  const v1 = initial();
  const tooLong = { ...K.indexKeyConfigBody(planned(v1, { overlapHours: 24 * 200 })) };
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(tooLong, signers), root, { pinned: v1, now: later(1) }), (e) => e.code === "key_overlap_too_long");
  const v2 = K.verifyDirectoryIndexKeyConfig(planned(v1), root, { pinned: v1, now: later(1) });
  const extended = { ...K.indexKeyConfigBody(v2), version: 3, prevHash: K.indexKeyConfigHash(v2) };
  extended.keys = extended.keys.map((k) => (k.state === "overlap" ? { ...k, notAfter: iso(later(60 * 24)) } : k));
  assert.throws(() => K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(extended, signers), root, { pinned: v2, now: later(2) }), (e) => e.code === "overlap_extension");
  // Retirement ends the overlap: the key is revoked for retirement and unnamed requests stop.
  const retired = { ...K.indexKeyConfigBody(v2), version: 3, prevHash: K.indexKeyConfigHash(v2), legacyKeyId: null };
  retired.keys = retired.keys.map((k) => (k.state === "overlap" ? { ...k, state: "revoked", revokedAt: iso(later(2)), revokedReason: "retirement" } : k));
  const v3 = K.verifyDirectoryIndexKeyConfig(K.signDirectoryIndexKeyConfig(retired, signers), root, { pinned: v2, now: later(3) });
  assert.equal(K.legacyIndexKey(v3, later(3)), null);
  assert.throws(() => K.resolveIndexKey(v3, k1.keyId, { now: later(3) }), (e) => e.code === "key_revoked");
  assert.equal(K.resolveIndexKey(v3, k2.keyId, { now: later(3) }).indexVersion, 2);
});

test("expired and not-yet-valid keys refuse; the client adoption path keeps only a newer configuration", () => {
  const v1 = initial();
  const v2 = K.verifyDirectoryIndexKeyConfig(planned(v1), root, { pinned: v1, now: later(1) });
  assert.throws(() => K.resolveIndexKey(v2, k1.keyId, { now: later(15 * 24) }), (e) => e.code === "key_expired");
  const adopted = K.adoptDirectoryIndexKeyConfig({ signed: planned(v1), roots: root, pinned: v1, now: later(1) });
  assert.equal(adopted.changed, true);
  assert.equal(adopted.key.keyId, k2.keyId);
  // A replayed configuration is a rollback, never a second adoption: the client keeps what it already has.
  assert.throws(() => K.adoptDirectoryIndexKeyConfig({ signed: planned(v1), roots: root, pinned: adopted.config, now: later(2) }), (e) => e.code === "config_rollback");
  const describe = K.describeIndexKeyConfig(v2);
  assert.equal(describe.activeIndexVersion, 2);
  assert.deepEqual(describe.keys.map((k) => k.state), ["overlap", "active"]);
});
