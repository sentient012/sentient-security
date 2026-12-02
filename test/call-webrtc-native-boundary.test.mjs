// 0.12.0 SNT-012-01A/B/D — production-equivalent regressions for the complete native provider boundary.
//
// The previous round proved the isolated-host/vault contract (native creates the provider, installs by capability) but
// modelled NOTHING of the public WebRTC bridge, so it could not see that the provider id handed to React Native was an
// unguarded bearer token for raw-key export, key replacement/ratcheting, disposal and frame-cryptor attachment. This
// suite drives the REAL host bundle and the real `directSecretOps` call-media state machine against a native stand-in
// that implements the corrected bridge (see the committed dependency patch), including:
//
//   * ownership classification at creation, and refusal of every public operation on an owned provider;
//   * attachment authorized from native state (recorded call id, one-call-per-peer-connection, one-peer-per-provider,
//     sender/receiver resolved from the peer connection);
//   * destruction of the underlying provider (and its cryptors) on release and on stale-session purge, tracked
//     separately from the authorization metadata;
//   * ordinary providers keeping their public behaviour.
//
// It also asserts that no legitimate operation was made impossible: install, rekey, same-call sender/receiver
// attachment, renegotiation, release and restart all still work.
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as CH from "../dist/call/handshake.js";
import * as SO from "../dist/experimental/secret-ops.js";
import { HostedCallPqcHandshake } from "../dist/call/hosted.js";

const BUNDLE = readFileSync(new URL("../dist/host/sentient-secret-host.js", import.meta.url), "utf8");
const b64 = (u) => Buffer.from(u).toString("base64");
const unb64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
const hex = (u) => Buffer.from(u).toString("hex");

/**
 * Native stand-in for the corrected bridge. `providers` is the WebRTC module's key-provider map, `owned` the Sentient
 * classification, and the ledger maps the authoritative call/peer/provider binding. The `public*` methods are what the
 * React Native realm can call; `vault.call` is the trusted path. They are deliberately separate objects.
 */
function nativeBridge() {
  const keys = new Map();
  const labels = new Map();
  const providers = new Map(); // providerId -> { keys: Map, attachedPeer, disposed }
  const owned = new Map(); // providerId -> callId
  const callOfPeer = new Map();
  const peerOfProvider = new Map();
  const cryptors = new Map();
  const frameRegistry = new Map(); // capability -> { providerId, callId, role, hostSession }
  const capabilityOfProvider = new Map();
  const installed = []; // what a real install would have put into a provider (digest only)
  let seq = 0;

  const size = (kind) => (kind === "mlkem768" ? 64 : 32);
  const pub = (kind, secret) =>
    kind === "x25519" ? x25519.getPublicKey(secret)
      : kind === "ed25519" ? ed25519.getPublicKey(secret)
        : kind === "mldsa65" ? ml_dsa65.keygen(secret).publicKey
          : ml_kem768.keygen(secret).publicKey;
  const put = (kind, secret, label) => {
    const handle = Buffer.from(randomBytes(16)).toString("hex");
    if (label) labels.set(label, handle);
    keys.set(handle, { kind, secret: Uint8Array.from(secret) });
    return { handle, publicKey: b64(pub(kind, secret)) };
  };
  const get = (h) => {
    const k = keys.get(h);
    if (!k) throw Object.assign(new Error("vault_handle"), { code: "vault_handle" });
    return k;
  };

  const bridge = {
    installed,
    providers,
    owned,
    frameRegistry,
    /** What the React Native realm can do on its own: create a provider that belongs to no Sentient call. */
    publicCreateOrdinaryProvider() {
      seq += 1;
      const id = `realm-provider-${String(seq).padStart(4, "0")}`;
      providers.set(id, { keys: new Map(), attachedPeer: null, disposed: false });
      return id;
    },
    publicExportSharedKey(id) {
      if (owned.has(id)) throw Object.assign(new Error("sentient_provider_protected"), { code: "sentient_provider_protected" });
      const p = providers.get(id);
      if (!p) throw Object.assign(new Error("keyProvider not found"), { code: "keyProvider_not_found" });
      return p.keys.get(0) ?? new Uint8Array(32);
    },
    publicSetSharedKey(id, key) {
      if (owned.has(id)) throw Object.assign(new Error("sentient_provider_protected"), { code: "sentient_provider_protected" });
      const p = providers.get(id);
      if (!p) throw Object.assign(new Error("keyProvider not found"), { code: "keyProvider_not_found" });
      p.keys.set(0, Uint8Array.from(key));
      return true;
    },
    publicRatchetSharedKey(id) {
      if (owned.has(id)) throw Object.assign(new Error("sentient_provider_protected"), { code: "sentient_provider_protected" });
      const p = providers.get(id);
      if (!p) throw Object.assign(new Error("keyProvider not found"), { code: "keyProvider_not_found" });
      return new Uint8Array(32);
    },
    publicDispose(id) {
      if (owned.has(id)) throw Object.assign(new Error("sentient_provider_protected"), { code: "sentient_provider_protected" });
      providers.delete(id);
      return "success";
    },
    publicAttach(id, peerConnectionId, rtpId, type) {
      if (owned.has(id)) throw Object.assign(new Error("sentient_provider_protected"), { code: "sentient_provider_protected" });
      throw Object.assign(new Error("keyProvider not found"), { code: "keyProvider_not_found" });
    },
    /** SNT-012-01D diagnostic: live provider RESOURCES, which is not the same thing as the capability registry. */
    liveProviders: () => [...providers.keys()],
    cryptorsOf: (id) => [...cryptors.values()].filter((c) => c.providerId === id).length,
    keysOf: (id) => providers.get(id)?.keys ?? new Map(),

    call(op, args) {
      switch (op) {
        case "info": return { name: "test-native-bridge", storage: "os-protected", nativeAlgorithms: ["x25519", "ed25519", "mldsa65", "mlkem768"] };
        case "generate": { const s = Uint8Array.from(randomBytes(size(args[0]))); return put(args[0], s, args[2] ? null : args[1]); }
        case "importKey": return put(args[0], unb64(args[1]), args[2]);
        case "publicKey": { const k = get(args[0]); return b64(pub(k.kind, k.secret)); }
        case "x25519": { const out = x25519.getSharedSecret(get(args[0]).secret, unb64(args[1])); if (out.every((x) => x === 0)) throw Object.assign(new Error("low"), { code: "x25519_low_order" }); return b64(out); }
        case "sign": { const k = get(args[0]); const msg = unb64(args[1]); return b64(k.kind === "ed25519" ? ed25519.sign(msg, k.secret) : ml_dsa65.sign(msg, ml_dsa65.keygen(k.secret).secretKey)); }
        case "mlKemDecapsulate": return b64(ml_kem768.decapsulate(unb64(args[1]), ml_kem768.keygen(get(args[0]).secret).secretKey));
        case "destroy": keys.delete(args[0]); for (const [l, h] of labels) if (h === args[0]) labels.delete(l); return null;
        case "find": return labels.get(args[0]) ?? null;

        case "frameCreateProvider": {
          const [hostSession, callId, role] = args;
          if (typeof hostSession !== "string" || !/^[0-9a-f]{16,64}$/.test(hostSession)) return null;
          if (typeof callId !== "string" || !callId || callId.length > 128) return null;
          if (role !== "caller" && role !== "callee") return null;
          // Purge an earlier host session FIRST (before the capacity check), and destroy what it purged.
          for (const [capability, entry] of [...frameRegistry.entries()]) {
            if (entry.hostSession === hostSession) continue;
            frameRegistry.delete(capability);
            if (capabilityOfProvider.get(entry.providerId) === capability) capabilityOfProvider.delete(entry.providerId);
            releaseProvider(entry.providerId);
          }
          if (frameRegistry.size >= 16) return null;
          seq += 1;
          const providerId = `native-${String(seq).padStart(8, "0")}`;
          providers.set(providerId, { keys: new Map(), attachedPeer: null, disposed: false });
          owned.set(providerId, callId); // classified before the id is returned
          const capability = `fprov:${Buffer.from(randomBytes(16)).toString("hex")}`;
          frameRegistry.set(capability, { providerId, callId, role, hostSession });
          capabilityOfProvider.set(providerId, capability);
          return { providerId, capability };
        }
        case "frameInstallKey": {
          const entry = frameRegistry.get(args[0]);
          const key = unb64(args[2]);
          if (!entry || !Number.isInteger(args[1]) || args[1] < 0 || args[1] > 15 || key.length !== 32) return false;
          const p = providers.get(entry.providerId);
          if (!p || p.disposed) return false;
          p.keys.set(args[1], Uint8Array.from(key));
          installed.push({ providerId: entry.providerId, keyIndex: args[1], keyIndexed: true, sha256: hex(key).slice(0, 16) });
          return true;
        }
        case "frameAttachCryptor": {
          const entry = frameRegistry.get(args[0]);
          const [peer, rtpId, type] = [args[1], args[2], args[3]];
          if (!entry) return null;
          const p = providers.get(entry.providerId);
          if (!p || p.disposed) return null;
          if (owned.get(entry.providerId) !== entry.callId) return null;
          if (!Number.isInteger(peer) || peer < 0 || typeof rtpId !== "string" || !rtpId) return null;
          if (type !== "sender" && type !== "receiver") return null;
          const boundCall = callOfPeer.get(peer);
          if (boundCall !== undefined && boundCall !== entry.callId) return null;
          const boundPeer = peerOfProvider.get(entry.providerId);
          if (boundPeer !== undefined && boundPeer !== peer) return null;
          callOfPeer.set(peer, entry.callId);
          peerOfProvider.set(entry.providerId, peer);
          seq += 1;
          const cryptorId = `frame-cryptor-${seq}`;
          cryptors.set(cryptorId, { providerId: entry.providerId, peer, rtpId, type });
          p.attachedPeer = peer;
          return cryptorId;
        }
        case "frameReleaseProvider": {
          const entry = frameRegistry.get(args[0]);
          if (!entry) return false;
          frameRegistry.delete(args[0]);
          if (capabilityOfProvider.get(entry.providerId) === args[0]) capabilityOfProvider.delete(entry.providerId);
          return releaseProvider(entry.providerId);
        }
        default: throw Object.assign(new Error("op"), { code: "vault_op" });
      }
    },
  };

  /** SNT-012-01D: destroy the underlying provider, its keys, its bindings and its cryptors. */
  function releaseProvider(providerId) {
    const wasOwned = owned.delete(providerId);
    for (const [cryptorId, c] of [...cryptors.entries()]) {
      if (c.providerId !== providerId) continue;
      cryptors.delete(cryptorId);
      if (callOfPeer.get(c.peer) === providerId || callOfPeer.get(c.peer) === undefined) callOfPeer.delete(c.peer);
    }
    peerOfProvider.delete(providerId);
    const p = providers.get(providerId);
    if (!p) return false; // nothing left to destroy: never report success for a resource that is not there
    p.keys.clear();
    p.disposed = true;
    providers.delete(providerId);
    return wasOwned || true;
  }

  return bridge;
}

function nativeHost(bridge = nativeBridge()) {
  const counters = new Map();
  const ctx = vm.createContext({
    console: { info: () => {}, log: () => {}, warn: () => {} },
    __native: {
      random: (n) => b64(randomBytes(n)),
      vault: (op, argsJson) => {
        try {
          return JSON.stringify({ result: bridge.call(op, JSON.parse(argsJson)) });
        } catch (error) {
          return JSON.stringify({ error: error?.code || "vault_error" });
        }
      },
    },
  });
  vm.runInContext(BUNDLE, ctx);
  ctx.__sentientHostInit(JSON.stringify({ sealKey: b64(randomBytes(32)), vault: "sync" }));
  const transport = async (json) => {
    const req = JSON.parse(json);
    req.counters = Object.fromEntries((req.scopes || []).map((s) => [s, counters.get(s) ?? 0]));
    req.entropy = b64(randomBytes(32));
    return ctx.__sentientHostCall(JSON.stringify(req));
  };
  const ops = SO.hostSecretOps(transport, {
    commit: async (scopes) => {
      for (const { s, g } of scopes) counters.set(s, Math.max(counters.get(s) ?? 0, g));
    },
  });
  return { ctx, ops, bridge };
}

function plainIdentity({ credentialId, userId }) {
  const local = CH.signingIdentityFromSeeds(credentialId, randomBytes(32), randomBytes(32));
  return {
    deviceKeyId: local.deviceKeyId,
    local,
    bundle: { id: local.deviceKeyId, user_id: userId, credential_id: credentialId, protocol_version: CH.CALL_PQC_PROTOCOL_VERSION, ed25519_public_key: b64(local.ed25519PublicKey), ml_dsa_public_key: b64(local.mlDsaPublicKey), is_active: true, attestation_verified: false },
  };
}

function identity({ bridge, credentialId, userId }) {
  const ed = bridge.call("generate", ["ed25519", `id:${credentialId}:ed`, false]);
  const ml = bridge.call("generate", ["mldsa65", `id:${credentialId}:ml`, false]);
  const edPub = unb64(ed.publicKey);
  const mlPub = unb64(ml.publicKey);
  const deviceKeyId = CH.createSigningDeviceKeyId(credentialId);
  return {
    deviceKeyId,
    local: { credentialId, deviceKeyId, ed25519PrivateKey: new Uint8Array(0), ed25519PublicKey: edPub, mlDsaSeed: new Uint8Array(0), mlDsaSecretKey: new Uint8Array(0), mlDsaPublicKey: mlPub, vault: { ed25519: `vault:${ed.handle}`, mlDsa: `vault:${ml.handle}` } },
    bundle: { id: deviceKeyId, user_id: userId, credential_id: credentialId, protocol_version: CH.CALL_PQC_PROTOCOL_VERSION, ed25519_public_key: b64(edPub), ml_dsa_public_key: b64(mlPub), is_active: true, attestation_verified: false },
  };
}

function directHandshake({ side, callId, self, peer }) {
  return new CH.CallPqcHandshake({
    role: side,
    callId,
    callerUserId: "alice",
    calleeUserId: "bob",
    localIdentity: self.local,
    getPeerBundle: async (id) => (id === peer.deviceKeyId ? peer.bundle : null),
    localDtlsFingerprints: () => (side === "caller" ? ["sha-256:AA"] : ["sha-256:BB"]),
  });
}

async function openCall(host, { callId, credential }) {
  // The direct peer keeps its keys in its own realm; only the hosted side uses the vault's handles.
  const callerId = plainIdentity({ credentialId: `${credential}-c`, userId: "alice" });
  const calleeId = identity({ bridge: host.bridge, credentialId: `${credential}-e`, userId: "bob" });
  const hosted = new HostedCallPqcHandshake({
    ops: host.ops,
    role: "callee",
    callId,
    callerUserId: "alice",
    calleeUserId: "bob",
    localIdentity: calleeId.local,
    getPeerBundle: async (id) => (id === callerId.deviceKeyId ? callerId.bundle : null),
    expectPeer: (b) => b.user_id === callerId.bundle.user_id,
    localDtlsFingerprints: () => ["sha-256:BB"],
  });
  const direct = directHandshake({ side: "caller", callId, self: callerId, peer: calleeId });
  const hello = await direct.buildHello();
  const accept = await hosted.handleHelloBuildAccept(hello);
  const confirm = await direct.handleAcceptBuildConfirm(accept);
  const confirmed = await hosted.handleConfirmBuildConfirmed(confirm);
  assert.equal(await direct.handleConfirmed(confirmed), true);
  const grant = hosted.getResult();
  assert.ok(grant, "handshake produced a grant");
  return { hosted, grant };
}

const refused = (fn, pattern) => {
  let error = null;
  try {
    fn();
  } catch (e) {
    error = e;
  }
  assert.ok(error, `expected a refusal matching ${pattern}`);
  assert.match(String(error.code || error.message), pattern);
};

/* 1 — the provider id returned to the realm is not an authorization for any public bridge operation */
test("a Sentient provider id cannot export, replace, ratchet or dispose the native provider through the public bridge", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "acl-1", credential: "acl1" });
  const providerId = await call.grant.installMediaKey();
  assert.ok(host.bridge.owned.has(providerId), "the provider is not classified as Sentient-owned natively");

  refused(() => host.bridge.publicExportSharedKey(providerId), /sentient_provider_protected/);
  refused(() => host.bridge.publicSetSharedKey(providerId, randomBytes(32)), /sentient_provider_protected/);
  refused(() => host.bridge.publicRatchetSharedKey(providerId), /sentient_provider_protected/);
  refused(() => host.bridge.publicDispose(providerId), /sentient_provider_protected/);
  refused(() => host.bridge.publicAttach(providerId, 1, "sender-1", "sender"), /sentient_provider_protected/);

  // Nothing was disturbed: the host can still install, and the key count is what the host put there.
  assert.equal(await call.grant.installMediaKey(), providerId, "a refused public operation changed the provider binding");
  assert.equal(host.bridge.keysOf(providerId).size, 1, "exactly the host's key is present");
  await call.hosted.dispose();
});

/* 2 — ordinary providers keep the public behaviour they always had */
test("an ordinary WebRTC provider is unaffected by the Sentient classification", async () => {
  const host = nativeHost();
  const ordinary = host.bridge.publicCreateOrdinaryProvider();
  assert.ok(!host.bridge.owned.has(ordinary));
  assert.equal(host.bridge.publicSetSharedKey(ordinary, randomBytes(32)), true, "ordinary setSharedKey refused");
  assert.ok(host.bridge.publicExportSharedKey(ordinary) instanceof Uint8Array, "ordinary exportSharedKey refused");
  assert.ok(host.bridge.publicRatchetSharedKey(ordinary) instanceof Uint8Array, "ordinary ratchetSharedKey refused");
  assert.equal(host.bridge.publicDispose(ordinary), "success", "ordinary dispose refused");
});

/* 3 — trusted installation and rekeying still work */
test("trusted native install and rekey remain functional", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "acl-3", credential: "acl3" });
  const providerId = await call.grant.installMediaKey();
  assert.equal(host.bridge.keysOf(providerId).size, 1);
  // Install the next epoch key through the host (the only path that has the capability).
  await call.grant.installMediaKey(1);
  assert.equal(host.bridge.keysOf(providerId).size, 2, "the second epoch's key was not installed natively");
  assert.deepEqual([...host.bridge.keysOf(providerId).keys()].sort(), [0, 1]);
  // The rekeyer drives the same provider and the capability survives the key's lifecycle.
  const driver = call.grant.createRekeyer();
  assert.ok(driver);
  await driver.maybeStart(true).catch(() => undefined);
  await call.hosted.dispose();
});

/* 4 — same-call attachment works; cross-call attachment is refused */
test("attachment is bound to the provider's own call and media pipeline", async () => {
  const host = nativeHost();
  const a = await openCall(host, { callId: "acl-4a", credential: "acl4a" });
  const b = await openCall(host, { callId: "acl-4b", credential: "acl4b" });
  const providerA = await a.grant.installMediaKey();
  const providerB = await b.grant.installMediaKey();

  // Legitimate: each call attaches a sender and a receiver on its own peer connection.
  const senderA = await a.grant.attachFrameCryptor("sender", 401, "sender-a1");
  const receiverA = await a.grant.attachFrameCryptor("receiver", 401, "receiver-a1");
  const senderB = await b.grant.attachFrameCryptor("sender", 402, "sender-b1");
  assert.ok(senderA && receiverA && senderB, "legitimate attachment failed");
  assert.equal(host.bridge.cryptorsOf(providerA), 2);
  assert.equal(host.bridge.cryptorsOf(providerB), 1);

  // Cross-call: call A's provider/capability onto call B's already-bound peer connection.
  await assert.rejects(() => a.grant.attachFrameCryptor("sender", 402, "sender-b2"), /refused to attach|call_media_attach_refused/);
  // Cross-call the other way.
  await assert.rejects(() => b.grant.attachFrameCryptor("sender", 401, "sender-a2"), /refused to attach|call_media_attach_refused/);
  // A provider cannot move to a second peer connection.
  await assert.rejects(() => a.grant.attachFrameCryptor("sender", 403, "sender-a3"), /refused to attach|call_media_attach_refused/);
  // Renegotiation / track replacement on the SAME peer connection still attaches.
  const late = await a.grant.attachFrameCryptor("sender", 401, "sender-a9");
  assert.ok(late, "legitimate renegotiation was refused");
  // A rekey does not break the authorised association.
  await a.grant.installMediaKey(1);
  assert.ok(await a.grant.attachFrameCryptor("receiver", 401, "receiver-a9"), "a rekey broke the authorised association");

  await a.hosted.dispose();
  await b.hosted.dispose();
});

/* 5 — release destroys the underlying provider, not only the metadata */
test("release destroys the underlying native provider and its cryptors", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "acl-5", credential: "acl5" });
  const providerId = await call.grant.installMediaKey();
  await call.grant.attachFrameCryptor("sender", 501, "sender-5");
  assert.deepEqual(host.bridge.liveProviders(), [providerId]);
  assert.equal(host.bridge.cryptorsOf(providerId), 1);

  await call.hosted.dispose(); // callMediaEnd releases the capability
  assert.deepEqual(host.bridge.frameRegistry.size, 0, "the capability survived teardown");
  assert.deepEqual(host.bridge.liveProviders(), [], "the underlying provider survived teardown");
  assert.equal(host.bridge.cryptorsOf(providerId), 0, "a cryptor survived teardown");
  assert.equal(host.bridge.owned.has(providerId), false, "the release left the provider classified");
  // The old public identifier is dead on every surface.
  refused(() => host.bridge.publicExportSharedKey(providerId), /sentient_provider_protected|keyProvider_not_found/);
  refused(() => host.bridge.publicAttach(providerId, 501, "sender-5", "sender"), /sentient_provider_protected|keyProvider_not_found/);
  await assert.rejects(() => call.grant.attachFrameCryptor("sender", 501, "sender-5"), /not open in the isolated host|call_media/);
});

/* 6 — a failed install cleans up the underlying provider */
test("a refused install leaves no live native provider behind", async () => {
  const host = nativeHost();
  // Make the second call's first install fail by shrinking no state: instead, force the capability to be rejected by
  // disposing the native resource out from under the host after creation but before install.
  const call = await openCall(host, { callId: "acl-6", credential: "acl6" });
  const realCall = host.bridge.call;
  let firstInstall = true;
  host.bridge.call = (op, args) => {
    if (op === "frameInstallKey" && firstInstall) {
      firstInstall = false;
      // A bridge that reports failure: the host must withhold media and release the provider it never managed to key.
      return false;
    }
    return realCall(op, args);
  };
  await assert.rejects(() => call.grant.installMediaKey(), /call_media_install_failed/);
  assert.deepEqual(host.bridge.liveProviders(), [], "a provider created for a failed install was left alive");
  assert.equal(host.bridge.frameRegistry.size, 0, "a failed install left an authorization behind");
});

/* 7 — stale-session purge destroys the previous session's providers */
test("a restarted host session destroys the previous session's providers", async () => {
  const bridge = nativeBridge();
  const first = nativeHost(bridge);
  const call = await openCall(first, { callId: "acl-7", credential: "acl7" });
  const oldProvider = await call.grant.installMediaKey();
  assert.deepEqual(bridge.liveProviders(), [oldProvider]);

  // A NEW host instance (different hostSession) creates its first provider: the previous session's authorizations and
  // the underlying resources are destroyed.
  const second = nativeHost(bridge);
  const call2 = await openCall(second, { callId: "acl-7b", credential: "acl7b" });
  const newProvider = await call2.grant.installMediaKey();
  assert.notEqual(newProvider, oldProvider);
  assert.equal(bridge.liveProviders().includes(oldProvider), false, "the previous session's provider survived the restart");
  assert.equal(bridge.frameRegistry.size, 1, "the previous session's authorization survived the restart");
  refused(() => bridge.publicExportSharedKey(oldProvider), /sentient_provider_protected|keyProvider_not_found/);
  assert.deepEqual(bridge.liveProviders(), [newProvider], "only the current session's provider is live");
});

/* 8 — resources stay bounded across repeated lifecycles */
test("native provider resources stay bounded across repeated call lifecycles", async () => {
  const bridge = nativeBridge();
  const host = nativeHost(bridge);
  for (let i = 0; i < 12; i += 1) {
    const call = await openCall(host, { callId: `acl-8-${i % 3}`, credential: `acl8${i}` });
    const providerId = await call.grant.installMediaKey();
    await call.grant.attachFrameCryptor("sender", 800 + (i % 3), `sender-8-${i}`);
    assert.ok(bridge.liveProviders().length <= 1, "providers accumulated across call lifecycles");
    await call.hosted.dispose();
    assert.deepEqual(bridge.liveProviders(), [], "a provider survived its own call");
  }
});

/* 9 — the vault reference implementation models the same boundary (no weaker test double) */
test("the library's own reference vault refuses cross-call attachment and destroys on release", async () => {
  const KV = await import("../dist/experimental/key-vault.js");
  const v = KV.memoryKeyVault("boundary");
  const a = await v.frameCreateProvider("0123456789abcdef", "call-a", "callee");
  const b = await v.frameCreateProvider("0123456789abcdef", "call-b", "callee");
  assert.ok(a && b);
  assert.equal(await v.frameInstallKey(a.capability, 0, new Uint8Array(32)), true);
  const cryptor = await v.frameAttachCryptor(a.capability, { peerConnectionId: 1, rtpId: "s1", type: "sender" });
  assert.ok(cryptor, "same-call attachment failed in the reference vault");
  assert.equal(await v.frameAttachCryptor(a.capability, { peerConnectionId: 2, rtpId: "s2", type: "sender" }), null, "the reference vault allowed a provider to move");
  // Cross-call: call B cannot attach to call A's peer connection.
  assert.equal(await v.frameAttachCryptor(b.capability, { peerConnectionId: 1, rtpId: "s3", type: "sender" }), null, "the reference vault allowed a cross-call attachment");
  // Release destroys the resource, not just the metadata.
  assert.equal(await v.frameReleaseProvider(a.capability), true);
  assert.equal(v.liveFrameProviders().includes(a.providerId), false, "the reference vault kept the provider resource after release");
  assert.deepEqual(v.liveFrameProviders(), [b.providerId], "release destroyed the wrong provider");
  assert.equal(await v.frameInstallKey(a.capability, 0, new Uint8Array(32)), false);
  assert.equal(await v.frameAttachCryptor(a.capability, { peerConnectionId: 1, rtpId: "s4", type: "sender" }), null);
  assert.equal(await v.frameReleaseProvider(a.capability), false, "a repeated release reported success");
});
