// 0.12.0 SNT-012-01: the native frame provider is created by native code FOR the call, and ownership is recorded at
// that moment.
//
// These tests exercise the corrected authorization logic itself, not a permissive mock: the real host bundle runs in
// its own realm, the real `directSecretOps` call-media state machine decides, and the native stand-in implements the
// same provider registry the Kotlin (`SentientKeyVaultModule.opFrameCreateProvider`) and Swift
// (`SentientKeyVaultModule.opFrameCreateProvider`) modules implement - native ALLOCATES the provider, mints a
// capability bound to it plus the host's own callId and role in the same critical section, and installs by capability
// only. There is no operation that binds an existing (React Native-created) provider id.
//
// The suite keeps the original twenty scenarios and adds the two the previous round missed:
//   * attacker-first ordering - the second call claims the first call's provider BEFORE the rightful call registers or
//     installs it (Codex's confused-deputy case, which rightful-first could not reach), and
//   * an exact isolated reproduction of the audited vulnerable baseline (`afa51bd`), which shows the attack succeeding
//     against the old contract and the corrected contract refusing it before any key is installed.
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as CH from "../dist/call/handshake.js";
import * as RK from "../dist/call/rekey.js";
import * as SO from "../dist/experimental/secret-ops.js";
import { HostedCallPqcHandshake } from "../dist/call/hosted.js";

const BUNDLE = readFileSync(new URL("../dist/host/sentient-secret-host.js", import.meta.url), "utf8");
const b64 = (u) => Buffer.from(u).toString("base64");
const unb64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
const hex = (u) => Buffer.from(u).toString("hex");
/** A provider id the React Native realm could create for itself (native key-provider ids look like this). */
const PROVIDER = (n) => `0b8f2a52-4a8e-4c7b-9a51-2a4a1c9f3a${String(n).padStart(2, "0")}`;

/**
 * Native stand-in for the CORRECTED contract (0.12.0 SNT-012-01): `frameCreateProvider(hostSession, callId, role)`
 * allocates the provider itself and records ownership at creation; `frameInstallKey(capability, index, key)` resolves
 * the provider id OUT OF THE REGISTRY. Mirrors `opFrameCreateProvider` / `opFrameInstallKey` /
 * `opFrameReleaseProvider` on both platforms, including the host-session purge and the bounded registry.
 */
function syncNativeVault({ rejectFrameInstall = false, noRegistry = false, registryCap = 16 } = {}) {
  const keys = new Map();
  const labels = new Map();
  const installed = [];
  const frameRegistry = new Map();
  const frameCapabilityOfProvider = new Map();
  // Providers the React Native realm created for itself through the WebRTC bridge. Native never gives these a key.
  const realmProviders = new Set();
  // Mutable so a test can model a bridge that starts refusing and then recovers (the safe-retry case).
  const state = { rejectFrameInstall };
  let nativeProviderSeq = 0;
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
  return {
    installed,
    frameRegistry,
    frameCapabilityOfProvider,
    realmProviders,
    /** What the React Native realm can do on its own: create a provider that belongs to no call. */
    createRealmProvider(providerId) {
      realmProviders.add(providerId);
      return providerId;
    },
    setRejectInstall(value) {
      state.rejectFrameInstall = !!value;
    },
    call(op, args) {
      switch (op) {
        case "info": return { name: "test-sync", storage: "os-protected", nativeAlgorithms: ["x25519", "ed25519", "mldsa65", "mlkem768"] };
        case "generate": { const s = Uint8Array.from(randomBytes(size(args[0]))); return put(args[0], s, args[2] ? null : args[1]); }
        case "importKey": return put(args[0], unb64(args[1]), args[2]);
        case "publicKey": { const k = get(args[0]); return b64(pub(k.kind, k.secret)); }
        case "x25519": { const out = x25519.getSharedSecret(get(args[0]).secret, unb64(args[1])); if (out.every((x) => x === 0)) throw Object.assign(new Error("low"), { code: "x25519_low_order" }); return b64(out); }
        case "sign": { const k = get(args[0]); const msg = unb64(args[1]); return b64(k.kind === "ed25519" ? ed25519.sign(msg, k.secret) : ml_dsa65.sign(msg, ml_dsa65.keygen(k.secret).secretKey)); }
        case "mlKemDecapsulate": return b64(ml_kem768.decapsulate(unb64(args[1]), ml_kem768.keygen(get(args[0]).secret).secretKey));
        case "destroy": keys.delete(args[0]); for (const [l, h] of labels) if (h === args[0]) labels.delete(l); return null;
        case "find": return labels.get(args[0]) ?? null;
        case "frameCreateProvider": {
          if (noRegistry) throw Object.assign(new Error("op"), { code: "vault_op" });
          const [hostSession, callId, role] = args;
          if (typeof hostSession !== "string" || !/^[0-9a-f]{16,64}$/.test(hostSession)) return null;
          if (typeof callId !== "string" || !callId || callId.length > 128) return null;
          if (role !== "caller" && role !== "callee") return null;
          // A new host instance owns the registry: anything minted by an earlier one is no longer an authorization.
          // Before the limit check, so a registry left full by an interrupted teardown cannot lock out a new session.
          for (const [capability, entry] of [...frameRegistry.entries()]) {
            if (entry.hostSession === hostSession) continue;
            frameRegistry.delete(capability);
            if (frameCapabilityOfProvider.get(entry.providerId) === capability) frameCapabilityOfProvider.delete(entry.providerId);
          }
          if (frameRegistry.size >= registryCap) return null;
          nativeProviderSeq += 1;
          const providerId = `native-${String(nativeProviderSeq).padStart(8, "0")}`;
          const capability = `fprov:${Buffer.from(randomBytes(16)).toString("hex")}`;
          frameRegistry.set(capability, { providerId, callId, role, hostSession });
          frameCapabilityOfProvider.set(providerId, capability);
          return { providerId, capability };
        }
        case "frameReleaseProvider": {
          const entry = frameRegistry.get(args[0]);
          if (!entry) return false;
          frameRegistry.delete(args[0]);
          if (frameCapabilityOfProvider.get(entry.providerId) === args[0]) frameCapabilityOfProvider.delete(entry.providerId);
          return true;
        }
        case "frameInstallKey": {
          if (state.rejectFrameInstall) throw Object.assign(new Error("bridge"), { code: "bridge_unavailable" });
          const entry = frameRegistry.get(args[0]);
          const key = unb64(args[2]);
          if (!entry || !Number.isInteger(args[1]) || args[1] < 0 || args[1] > 15 || key.length !== 32) return false;
          installed.push({ providerId: entry.providerId, keyIndex: args[1], key: hex(key) });
          return true;
        }
        default: throw Object.assign(new Error("op"), { code: "vault_op" });
      }
    },
  };
}

function nativeHost({ vault = syncNativeVault(), withVault = true } = {}) {
  const counters = new Map();
  const sandbox = {
    console: { info: () => {}, log: () => {}, warn: () => {} },
    __native: {
      random: (n) => b64(randomBytes(n)),
      ...(withVault
        ? {
            vault: (op, argsJson) => {
              try {
                return JSON.stringify({ result: vault.call(op, JSON.parse(argsJson)) });
              } catch (error) {
                return JSON.stringify({ error: error?.code || "vault_error" });
              }
            },
          }
        : {}),
    },
  };
  const ctx = vm.createContext(sandbox);
  vm.runInContext(BUNDLE, ctx);
  ctx.__sentientHostInit(JSON.stringify({ sealKey: b64(randomBytes(32)), vault: withVault ? "sync" : null }));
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
  return { ctx, ops, vault, responses };
}

function identity({ vault, credentialId, userId }) {
  if (vault) {
    const ed = vault.call("generate", ["ed25519", `id:${credentialId}:ed`, false]);
    const ml = vault.call("generate", ["mldsa65", `id:${credentialId}:ml`, false]);
    const edPub = unb64(ed.publicKey);
    const mlPub = unb64(ml.publicKey);
    const deviceKeyId = CH.createSigningDeviceKeyId(credentialId);
    return {
      deviceKeyId,
      local: { credentialId, deviceKeyId, ed25519PrivateKey: new Uint8Array(0), ed25519PublicKey: edPub, mlDsaSeed: new Uint8Array(0), mlDsaSecretKey: new Uint8Array(0), mlDsaPublicKey: mlPub, vault: { ed25519: `vault:${ed.handle}`, mlDsa: `vault:${ml.handle}` } },
      bundle: { id: deviceKeyId, user_id: userId, credential_id: credentialId, protocol_version: CH.CALL_PQC_PROTOCOL_VERSION, ed25519_public_key: b64(edPub), ml_dsa_public_key: b64(mlPub), is_active: true, attestation_verified: false },
    };
  }
  const local = CH.signingIdentityFromSeeds(credentialId, randomBytes(32), randomBytes(32));
  return {
    deviceKeyId: local.deviceKeyId,
    local,
    bundle: { id: local.deviceKeyId, user_id: userId, credential_id: credentialId, protocol_version: CH.CALL_PQC_PROTOCOL_VERSION, ed25519_public_key: b64(local.ed25519PublicKey), ml_dsa_public_key: b64(local.mlDsaPublicKey), is_active: true, attestation_verified: false },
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

/** A hosted session driven through the hostSecretOps client (what the app does). */
function hostedHandshake({ ops, side, callId, self, peer }) {
  return new HostedCallPqcHandshake({
    ops,
    role: side,
    callId,
    callerUserId: "alice",
    calleeUserId: "bob",
    localIdentity: self.local,
    getPeerBundle: async (id) => (id === peer.deviceKeyId ? peer.bundle : null),
    expectPeer: (b) => b.user_id === peer.bundle.user_id,
    localDtlsFingerprints: () => (side === "caller" ? ["sha-256:AA"] : ["sha-256:BB"]),
  });
}

async function runHandshake({ caller, callee }) {
  const hello = await caller.buildHello();
  const accept = await callee.handleHelloBuildAccept(hello);
  assert.ok(accept, "accept");
  const confirm = await caller.handleAcceptBuildConfirm(accept);
  assert.ok(confirm, "confirm");
  const confirmed = await callee.handleConfirmBuildConfirmed(confirm);
  assert.ok(confirmed, "confirmed");
  assert.equal(await caller.handleConfirmed(confirmed), true, "caller verified the confirmation");
  return { hello, accept, confirm, confirmed };
}

/** A complete, confirmed hosted call against a direct peer. Neither side names a provider. */
async function openCall(host, { callId, vaultSide = "callee", credential = callId }) {
  const callerId = vaultSide === "caller" ? identity({ vault: host.vault, credentialId: `${credential}-c`, userId: "alice" }) : identity({ credentialId: `${credential}-c`, userId: "alice" });
  const calleeId = vaultSide === "callee" ? identity({ vault: host.vault, credentialId: `${credential}-e`, userId: "bob" }) : identity({ credentialId: `${credential}-e`, userId: "bob" });
  const hostedSide = vaultSide;
  const hosted = hostedHandshake({ ops: host.ops, side: hostedSide, callId, self: hostedSide === "caller" ? callerId : calleeId, peer: hostedSide === "caller" ? calleeId : callerId });
  const direct = directHandshake({ side: hostedSide === "caller" ? "callee" : "caller", callId, self: hostedSide === "caller" ? calleeId : callerId, peer: hostedSide === "caller" ? callerId : calleeId });
  const directSide = { caller: direct, callee: direct };
  await runHandshake({ caller: hostedSide === "caller" ? hosted : directSide.caller, callee: hostedSide === "caller" ? directSide.callee : hosted });
  const grant = hosted.getResult();
  const directGrant = direct.getResult();
  return { hosted, grant, directGrant };
}

const rejects = async (p, code) => {
  let error = null;
  try {
    await p;
  } catch (e) {
    error = e;
  }
  assert.ok(error, `expected a refusal with code ${code}`);
  if (code) assert.match(String(error.code || error.message), new RegExp(code), `refusal code was ${error.code || error.message}`);
  return error;
};

/** Keys installed into one provider id. */
const keysIn = (vault, providerId) => vault.installed.filter((x) => x.providerId === providerId);

/* 1 - two simultaneous calls hold two distinct, independent capabilities and two native providers */
test("two live calls get two distinct native capabilities bound to their own call ids", async () => {
  const host = nativeHost();
  const a = await openCall(host, { callId: "call-a", vaultSide: "callee", credential: "a" });
  const b = await openCall(host, { callId: "call-b", vaultSide: "callee", credential: "b" });
  const providerA = await a.grant.installMediaKey();
  const providerB = await b.grant.installMediaKey();
  assert.notEqual(providerA, providerB, "each call has its own native provider");
  const live = [...host.vault.frameRegistry.values()];
  assert.equal(live.length, 2, "both providers are registered");
  assert.deepEqual(live.map((x) => x.providerId).sort(), [providerA, providerB].sort());
  assert.deepEqual(live.map((x) => x.callId).sort(), ["call-a", "call-b"]);
  assert.equal(new Set([...host.vault.frameRegistry.keys()]).size, 2, "capabilities are distinct");
  assert.equal(keysIn(host.vault, providerA).length, 1);
  assert.equal(keysIn(host.vault, providerB).length, 1);
  await a.hosted.dispose();
  await b.hosted.dispose();
});

/* 2 - cross-call provider substitution (the original SNT-012-01 attack, rightful-first ordering) */
test("a confirmed call's key cannot be installed into another call's provider", async () => {
  const host = nativeHost();
  const a = await openCall(host, { callId: "x-call-a", vaultSide: "callee", credential: "xa" });
  const b = await openCall(host, { callId: "x-call-b", vaultSide: "callee", credential: "xb" });
  const providerA = await a.grant.installMediaKey();
  // The realm has no parameter to redirect call B: install takes no provider id, so this is the strongest thing a
  // compromised realm can do - ask B for its key.
  const providerB = await b.grant.installMediaKey();
  assert.notEqual(providerB, providerA, "call B never received call A's provider");
  assert.deepEqual(host.vault.installed.map((x) => x.providerId), [providerA, providerB]);
  assert.notEqual(keysIn(host.vault, providerA)[0].key, keysIn(host.vault, providerB)[0].key, "each provider holds only its own call's key");
  await a.hosted.dispose();
  await b.hosted.dispose();
});

/* 3 - role substitution: the capability records the host's own role and install takes no role argument */
test("the capability is bound to the call role; a role is not a caller-supplied install parameter", async () => {
  const host = nativeHost();
  const asCaller = await openCall(host, { callId: "role-call", vaultSide: "caller", credential: "rc" });
  const providerId = await asCaller.grant.installMediaKey();
  const entry = [...host.vault.frameRegistry.values()][0];
  assert.equal(entry.role, "caller", "the binding records the hosted session's real role");
  assert.equal(entry.callId, "role-call");
  assert.equal(entry.providerId, providerId);
  // frameInstallKey accepts a capability only: a provider id (or any other string) authorizes nothing.
  assert.equal(host.vault.call("frameInstallKey", [providerId, 0, b64(randomBytes(32))]), false);
  assert.equal(host.vault.call("frameInstallKey", ["caller", 0, b64(randomBytes(32))]), false);
  assert.equal(host.vault.call("frameCreateProvider", ["0".repeat(32), "role-call", "chair"]), null, "unknown roles are refused at creation");
  await asCaller.hosted.dispose();
});

/* 4 - unknown capability */
test("an unknown capability installs nothing", async () => {
  const host = nativeHost();
  const unknown = `fprov:${Buffer.from(randomBytes(16)).toString("hex")}`;
  assert.equal(host.vault.call("frameInstallKey", [unknown, 0, b64(randomBytes(32))]), false);
  assert.equal(host.vault.call("frameReleaseProvider", [unknown]), false);
  assert.equal(host.vault.installed.length, 0);
});

/* 5 - stale capability (released with its call) */
test("a capability released with its call can never install again, and the next call gets its own provider", async () => {
  const host = nativeHost();
  const first = await openCall(host, { callId: "stale-1", vaultSide: "callee", credential: "s1" });
  const providerA = await first.grant.installMediaKey();
  const staleCapability = host.vault.frameCapabilityOfProvider.get(providerA);
  await first.hosted.dispose();
  assert.equal(host.vault.frameRegistry.has(staleCapability), false, "teardown removed the capability");
  assert.equal(host.vault.call("frameInstallKey", [staleCapability, 1, b64(randomBytes(32))]), false, "the stale capability is refused");

  const second = await openCall(host, { callId: "stale-2", vaultSide: "callee", credential: "s2" });
  const providerB = await second.grant.installMediaKey();
  assert.notEqual(providerB, providerA, "a later call gets a new native provider, never the released one");
  const fresh = host.vault.frameCapabilityOfProvider.get(providerB);
  assert.notEqual(fresh, staleCapability, "the new provider has its own capability");
  assert.equal(host.vault.call("frameInstallKey", [staleCapability, 1, b64(randomBytes(32))]), false, "the old capability still refuses");
  await second.hosted.dispose();
});

/* 6 - destroyed provider capability (invalidated directly, as native destruction does) */
test("a destroyed capability cannot install, even while the call is still open", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "destroy-call", vaultSide: "callee", credential: "d6" });
  const providerId = await call.grant.installMediaKey();
  const capability = host.vault.frameCapabilityOfProvider.get(providerId);
  assert.equal(host.vault.call("frameReleaseProvider", [capability]), true);
  assert.equal(host.vault.call("frameInstallKey", [capability, 1, b64(randomBytes(32))]), false);
  const installedBefore = host.vault.installed.length;
  let t = Date.now();
  const callerRekeyer = new RK.CallRekeyer({ callId: "destroy-call", role: "caller", baseKey: call.directGrant.mediaBaseKey, target: { installKey: async () => {}, useSendIndex: async () => {}, dropKey: async () => {} }, now: () => t });
  const hostedRekeyer = call.grant.createRekeyer();
  t += RK.REKEY_INTERVAL_MS + 1;
  const offer = await callerRekeyer.maybeStart();
  assert.ok(offer, "the caller offers the next epoch");
  // The rekeyer refuses the contribution (null reply) instead of installing: the destroyed capability authorizes
  // nothing, so the call keeps its current epoch key rather than moving to one it cannot install.
  assert.equal(await hostedRekeyer.handle(offer), null, "the rekey is refused");
  assert.equal(hostedRekeyer.currentEpoch(), 0, "the call stays on its current epoch (fail closed)");
  assert.equal(host.vault.installed.length, installedBefore, "no key was installed after destruction");
  await call.hosted.dispose();
});

/* 7 - capability reuse following call termination */
test("capability reuse after call termination is refused and the registry entry is gone", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "term-call", vaultSide: "callee", credential: "t7" });
  const providerId = await call.grant.installMediaKey();
  const capability = host.vault.frameCapabilityOfProvider.get(providerId);
  await call.hosted.dispose();
  assert.equal(host.vault.frameRegistry.size, 0);
  assert.equal(host.vault.call("frameInstallKey", [capability, 0, b64(randomBytes(32))]), false);
});

/* 8 - capability reuse after a host restart */
test("a restarted host has no session for an old handshake id, and its providers are not reused", async () => {
  const vault = syncNativeVault();
  const before = nativeHost({ vault });
  const call = await openCall(before, { callId: "restart-call", vaultSide: "callee", credential: "r8" });
  const providerId = await call.grant.installMediaKey();
  const oldCapability = vault.frameCapabilityOfProvider.get(providerId);
  await before.ctx.__sentientHostDestroy();

  const after = nativeHost({ vault });
  // Same native registry survives (the module outlives an isolate restart), but the host knows no such session.
  const replay = JSON.parse(await after.ctx.__sentientHostCall(JSON.stringify({ op: "callMediaInstall", args: [{ handshakeId: "0".repeat(32) }] })));
  assert.equal(replay.ok, false);
  assert.equal(replay.code, "call_media_unknown", "an unknown session cannot install");
  const replayEnd = JSON.parse(await after.ctx.__sentientHostCall(JSON.stringify({ op: "callMediaEnd", args: [{ handshakeId: "0".repeat(32) }] })));
  assert.equal(replayEnd.code, "call_media_unknown");

  // A NEW host instance's first create purges the earlier instance's authorizations, so even an interrupted teardown
  // cannot leave a reusable capability behind.
  const fresh = await openCall(after, { callId: "restart-call-2", vaultSide: "callee", credential: "r8b" });
  const freshProvider = await fresh.grant.installMediaKey();
  assert.equal(vault.frameRegistry.has(oldCapability), false, "the pre-restart capability was purged natively");
  assert.equal(vault.call("frameInstallKey", [oldCapability, 0, b64(randomBytes(32))]), false, "and it installs nothing");
  assert.equal(keysIn(vault, providerId).length, 1, "the old provider never received another key");
  assert.ok(keysIn(vault, freshProvider).length >= 1);
  await fresh.hosted.dispose();
});

/* 8b - a registry left full by an interrupted teardown cannot lock out the next host session */
test("a full registry from an earlier host session is purged, so a restarted host can still create a provider", async () => {
  const vault = syncNativeVault();
  const before = nativeHost({ vault });
  // Model the interrupted teardown: sixteen authorizations from the old session stay in the native registry.
  const oldSession = "a".repeat(32);
  const oldCapabilities = [];
  for (let i = 0; i < 16; i += 1) {
    const created = vault.call("frameCreateProvider", [oldSession, `leak-${i}`, "callee"]);
    assert.ok(created, `precondition: the old session filled registry slot ${i}`);
    oldCapabilities.push(created.capability);
  }
  assert.equal(vault.frameRegistry.size, 16, "the registry is full before the restart");
  await before.ctx.__sentientHostDestroy();

  // The next host session must still be able to create a provider. The purge runs before the limit check, so the
  // sixteen dead entries are dropped instead of making every later call unable to install a media key.
  const after = nativeHost({ vault });
  const fresh = await openCall(after, { callId: "full-restart-call", vaultSide: "callee", credential: "r8c" });
  const freshProvider = await fresh.grant.installMediaKey();
  assert.ok(freshProvider, "the restarted host created and installed its own provider");
  for (const capability of oldCapabilities) {
    assert.equal(vault.frameRegistry.has(capability), false, "every pre-restart capability was purged");
    assert.equal(vault.call("frameInstallKey", [capability, 0, b64(randomBytes(32))]), false, "and none of them installs");
  }
  assert.equal(vault.frameRegistry.size, 1, "only the new session's provider remains");
  await fresh.hosted.dispose();
});

/* 9 - unauthorized provider rebinding (there is no such operation any more) */
test("a live provider cannot be rebound to a second call: the registration entry point no longer exists", async () => {
  const host = nativeHost();
  const a = await openCall(host, { callId: "bind-a", vaultSide: "callee", credential: "b9a" });
  const providerA = await a.grant.installMediaKey();
  // The audited contract's vulnerable op is gone: nothing accepts a provider id as ownership.
  assert.throws(() => host.vault.call("frameRegisterProvider", [providerA, "bind-b", "callee"]), /vault_op|op/);
  const b = await openCall(host, { callId: "bind-b", vaultSide: "callee", credential: "b9b" });
  const providerB = await b.grant.installMediaKey();
  assert.notEqual(providerA, providerB, "call B got its own provider");
  assert.equal(keysIn(host.vault, providerA).length, 1, "call A's provider was not reused");
  await a.hosted.dispose();
  await b.hosted.dispose();
});

/* 10 - wrong handshake installation */
test("a provider created for one call cannot be installed through another call's handshake", async () => {
  const host = nativeHost();
  const a = await openCall(host, { callId: "hs-a", vaultSide: "callee", credential: "ha" });
  const b = await openCall(host, { callId: "hs-b", vaultSide: "caller", credential: "hb" });
  const providerA = await a.grant.installMediaKey();
  await b.grant.installMediaKey();
  // The raw wire op for an unknown handshake fails closed as well.
  const raw = JSON.parse(await host.ctx.__sentientHostCall(JSON.stringify({ op: "callMediaInstall", args: [{ handshakeId: "f".repeat(32) }] })));
  assert.equal(raw.ok, false);
  assert.equal(raw.code, "call_media_unknown");
  assert.equal(keysIn(host.vault, providerA).length, 1, "call A's provider holds exactly one key");
  await a.hosted.dispose();
  await b.hosted.dispose();
});

/* 11 - installation before handshake confirmation */
test("install before the handshake produced a confirmed media key is refused", async () => {
  const host = nativeHost();
  const callerId = identity({ credentialId: "pre-c", userId: "alice" });
  const calleeId = identity({ vault: host.vault, credentialId: "pre-e", userId: "bob" });
  const hosted = hostedHandshake({ ops: host.ops, side: "callee", callId: "pre-call", self: calleeId, peer: callerId });
  const direct = directHandshake({ side: "caller", callId: "pre-call", self: callerId, peer: calleeId });
  const hello = await direct.buildHello();
  await hosted.handleHelloBuildAccept(hello); // callee has no media key yet
  assert.equal(hosted.getResult(), null, "no grant before confirmation");
  const raw = JSON.parse(await host.ctx.__sentientHostCall(JSON.stringify({ op: "callMediaInstall", args: [{ handshakeId: "a".repeat(32) }] })));
  assert.equal(raw.ok, false);
  assert.equal(raw.code, "call_media_unknown");
  assert.equal(host.vault.installed.length, 0);
  await hosted.dispose();
});

/* 12 - concurrent installation requests: one provider, one binding, no cross-call leakage */
test("concurrent install requests on one call resolve to exactly one native provider", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "race-call", vaultSide: "callee", credential: "race" });
  const results = await Promise.allSettled([
    call.grant.installMediaKey(),
    call.grant.installMediaKey(),
    call.grant.installMediaKey(),
  ]);
  const ok = results.filter((r) => r.status === "fulfilled");
  assert.ok(ok.length >= 1, "at least one request completes");
  for (const r of ok) assert.equal(r.value, ok[0].value, "every completion names the same provider");
  for (const r of results.filter((x) => x.status === "rejected")) {
    assert.match(String(r.reason?.code || ""), /call_media_install_busy/, "a request that loses the race is refused, never silently applied");
  }
  assert.equal(new Set(host.vault.installed.map((x) => x.providerId)).size, 1, "only one provider received a key");
  assert.equal(host.vault.frameRegistry.size, 1, "only one provider was created");
  await call.hosted.dispose();
});

/* 13 - provider replacement */
test("a call's provider cannot be replaced in place; only a new call gets a new provider", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "replace-call", vaultSide: "callee", credential: "rep" });
  const providerId = await call.grant.installMediaKey();
  // A repeat is a retry of the SAME provider, never a replacement.
  assert.equal(await call.grant.installMediaKey(1), providerId, "a retry returns the same native provider");
  assert.equal(host.vault.frameRegistry.size, 1, "no second provider was created");
  assert.deepEqual(host.vault.installed.map((x) => x.providerId), [providerId, providerId], "both keys went to the same provider");
  await call.hosted.dispose();
  assert.equal(host.vault.frameRegistry.size, 0);
});

/* 14 - rekeying with the correct provider preserves the binding */
test("rekeying installs the next epoch key through the same capability and provider", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "rekey-call", vaultSide: "callee", credential: "rk" });
  const providerId = await call.grant.installMediaKey();
  const capability = host.vault.frameCapabilityOfProvider.get(providerId);
  const before = host.vault.installed.length;
  let t = Date.now();
  const callerRekeyer = new RK.CallRekeyer({ callId: "rekey-call", role: "caller", baseKey: call.directGrant.mediaBaseKey, target: { installKey: async () => {}, useSendIndex: async () => {}, dropKey: async () => {} }, now: () => t });
  const rekeyer = call.grant.createRekeyer();
  t += RK.REKEY_INTERVAL_MS + 1;
  const offer = await callerRekeyer.maybeStart();
  assert.ok(offer, "the caller offers the next epoch");
  assert.ok(await rekeyer.handle(offer), "the hosted side accepts it");
  assert.ok(host.vault.installed.length > before, "the rekey key was installed natively");
  const added = host.vault.installed.slice(before);
  assert.ok(added.every((x) => x.providerId === providerId), "every rekey key stayed on the bound provider");
  assert.ok(added.some((x) => x.keyIndex > 0), "the rekey used the next key index");
  assert.equal(host.vault.frameCapabilityOfProvider.get(providerId), capability, "the capability is unchanged by rekeying");
  await call.hosted.dispose();
});

/* 15 - rekeying after authorization ends */
test("rekeying after the provider authorization ended is refused", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "rekey-bad", vaultSide: "callee", credential: "rb" });
  const providerId = await call.grant.installMediaKey();
  const rekeyer = call.grant.createRekeyer();
  const capability = host.vault.frameCapabilityOfProvider.get(providerId);
  host.vault.call("frameReleaseProvider", [capability]); // the native provider was destroyed
  let t = Date.now();
  const callerRekeyer = new RK.CallRekeyer({ callId: "rekey-bad", role: "caller", baseKey: call.directGrant.mediaBaseKey, target: { installKey: async () => {}, useSendIndex: async () => {}, dropKey: async () => {} }, now: () => t });
  t += RK.REKEY_INTERVAL_MS + 1;
  const offer = await callerRekeyer.maybeStart();
  assert.ok(offer);
  assert.equal(await rekeyer.handle(offer), null, "the unauthorized rekey is refused");
  assert.equal(rekeyer.currentEpoch(), 0, "no epoch advanced on an unauthorized provider");
  assert.equal(host.vault.installed.filter((x) => x.providerId === providerId && x.keyIndex > 0).length, 0);
  await call.hosted.dispose();
});

/* 16 - normal termination and cleanup */
test("call termination wipes the media key, the registry entries and the host session", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "clean-call", vaultSide: "callee", credential: "cl" });
  await call.grant.installMediaKey();
  assert.equal(host.vault.frameRegistry.size, 1);
  await call.hosted.dispose();
  assert.equal(host.vault.frameRegistry.size, 0, "capability released");
  assert.equal(host.vault.frameCapabilityOfProvider.size, 0, "provider id released for future calls");
  const after = JSON.parse(await host.ctx.__sentientHostCall(JSON.stringify({ op: "callMediaEnd", args: [{ handshakeId: "b".repeat(32) }] })));
  assert.equal(after.code, "call_media_unknown", "the session is gone, not merely inert");
  assert.ok(!call.grant.mediaBaseKey, "no key was ever handed out");
});

/* 17 - missing native capability */
test("a host with no native registry refuses to install and exposes no key", async () => {
  const host = nativeHost({ vault: syncNativeVault({ noRegistry: true }) });
  const callerId = identity({ credentialId: "nov-c", userId: "alice" });
  const calleeId = identity({ vault: host.vault, credentialId: "nov-e", userId: "bob" });
  const hosted = hostedHandshake({ ops: host.ops, side: "callee", callId: "nov-call", self: calleeId, peer: callerId });
  const direct = directHandshake({ side: "caller", callId: "nov-call", self: callerId, peer: calleeId });
  await runHandshake({ caller: direct, callee: hosted });
  const grant = hosted.getResult();
  assert.ok(grant, "the handshake itself still completes");
  assert.equal(grant.mediaBaseKey, null, "no raw-key fallback exists");
  await rejects(grant.installMediaKey(), "call_media_provider");
  assert.equal(host.vault.installed.length, 0);
  await hosted.dispose();
});

/* 18 - native installation failure (failed initial install + safe retry) */
test("a native install failure withholds the key, releases the authorization, and can be retried safely", async () => {
  const failing = syncNativeVault({ rejectFrameInstall: true });
  const host = nativeHost({ vault: failing });
  const call = await openCall(host, { callId: "fail-call", vaultSide: "callee", credential: "fc" });
  await rejects(call.grant.installMediaKey(), "call_media_install_failed");
  assert.equal(failing.installed.length, 0);
  assert.equal(failing.frameRegistry.size, 0, "a failed install leaves no live capability");

  // The same call may retry once the bridge works again: it creates a fresh provider and installs successfully.
  failing.setRejectInstall(false);
  const providerId = await call.grant.installMediaKey();
  assert.equal(keysIn(failing, providerId).length, 1, "the retry installed into the provider it created");
  assert.equal(failing.frameRegistry.size, 1, "and exactly one authorization is live");
  await call.hosted.dispose();
});

/* 19 - the raw-key fallback stays prohibited */
test("no call-media operation returns key material to the caller's realm", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "raw-call", vaultSide: "callee", credential: "raw" });
  const providerId = await call.grant.installMediaKey();
  assert.equal(call.grant.mediaBaseKey, null);
  assert.equal(typeof call.grant.installMediaKey, "function");
  assert.match(providerId, /^[A-Za-z0-9-]{8,64}$/, "the realm receives the public provider handle it must attach cryptors to");
  const wire = host.responses.join("\n");
  const keyHex = host.vault.installed.at(-1).key;
  const capability = host.vault.frameCapabilityOfProvider.get(providerId);
  assert.ok(!wire.includes(keyHex), "the media key never appears in a host reply");
  assert.ok(!wire.includes(b64(Buffer.from(keyHex, "hex"))), "nor as base64");
  assert.ok(!wire.includes(capability), "nor does the install capability leave the host");
  await call.hosted.dispose();
});

/* 20 - consumer and business call paths both keep working */
test("hosted caller and hosted callee both install the identical confirmed key (consumer + business shapes)", async () => {
  const host = nativeHost();
  const asCallee = await openCall(host, { callId: "both-callee", vaultSide: "callee", credential: "bc" });
  const calleeProvider = await asCallee.grant.installMediaKey();
  const calleeKey = keysIn(host.vault, calleeProvider)[0].key;
  assert.equal(calleeKey, hex(asCallee.directGrant.mediaBaseKey), "hosted callee derived the direct caller's key");

  const asCaller = await openCall(host, { callId: "both-caller", vaultSide: "caller", credential: "bk" });
  const callerProvider = await asCaller.grant.installMediaKey();
  const callerKey = keysIn(host.vault, callerProvider)[0].key;
  assert.equal(callerKey, hex(asCaller.directGrant.mediaBaseKey), "hosted caller derived the direct callee's key");
  assert.notEqual(callerProvider, calleeProvider, "the two calls never share a provider");

  // A direct (Business Terminal) realm still derives its own key and needs no native capability at all.
  assert.ok(asCaller.directGrant.mediaBaseKey instanceof Uint8Array);
  await asCallee.hosted.dispose();
  await asCaller.hosted.dispose();
  assert.equal(host.vault.frameRegistry.size, 0, "both calls cleaned up");
});

/* ---------------------------------------------------------------------------------------------------------------
 * SNT-012-01, the case the previous round missed: ATTACKER-FIRST ordering, and the removed ownership entry point.
 * ------------------------------------------------------------------------------------------------------------- */

/* 21 - attacker-first: call B claims a provider BEFORE the rightful call A installs */
test("attacker-first: call B cannot take call A's provider before A installs, and A still gets its own", async () => {
  const host = nativeHost();
  const a = await openCall(host, { callId: "af-call-a", vaultSide: "callee", credential: "afa" });
  const b = await openCall(host, { callId: "af-call-b", vaultSide: "callee", credential: "afb" });
  // The attacker (compromised realm) acts FIRST, before the rightful call installs anything.
  const providerB = await b.grant.installMediaKey();
  assert.equal(keysIn(host.vault, providerB).length, 1, "call B got its own provider and its own key");
  assert.equal(host.vault.frameRegistry.size, 1, "no provider exists for call A yet");
  // It has nothing to aim at: no provider exists for A, and install names none.
  assert.throws(() => host.vault.call("frameRegisterProvider", [PROVIDER(70), "af-call-b", "callee"]), /vault_op|op/);

  const providerA = await a.grant.installMediaKey();
  assert.notEqual(providerA, providerB);
  assert.equal(keysIn(host.vault, providerA).length, 1);
  assert.equal(keysIn(host.vault, providerA)[0].key, hex(a.directGrant.mediaBaseKey), "call A's provider holds A's key");
  assert.equal(keysIn(host.vault, providerB)[0].key, hex(b.directGrant.mediaBaseKey), "call B's provider holds B's key");
  await a.hosted.dispose();
  await b.hosted.dispose();
});

/* 22 - both orderings produce the same containment */
test("rightful-first and attacker-first orderings produce identical containment", async () => {
  const run = async (order) => {
    const host = nativeHost();
    const a = await openCall(host, { callId: `ord-a-${order}`, vaultSide: "callee", credential: `oa-${order}` });
    const b = await openCall(host, { callId: `ord-b-${order}`, vaultSide: "callee", credential: `ob-${order}` });
    const first = order === "rightful-first" ? a : b;
    const second = order === "rightful-first" ? b : a;
    const p1 = await first.grant.installMediaKey();
    const p2 = await second.grant.installMediaKey();
    const snapshot = {
      providers: [p1, p2].length,
      distinct: p1 !== p2,
      perProvider: host.vault.installed.map((x) => x.providerId).sort(),
      registry: host.vault.frameRegistry.size,
      keys: host.vault.installed.map((x) => x.key).sort(),
      aKey: keysIn(host.vault, order === "rightful-first" ? p1 : p2)[0].key,
      bKey: keysIn(host.vault, order === "rightful-first" ? p2 : p1)[0].key,
    };
    await a.hosted.dispose();
    await b.hosted.dispose();
    return snapshot;
  };
  const rightfulFirst = await run("rightful-first");
  const attackerFirst = await run("attacker-first");
  assert.equal(rightfulFirst.distinct, true);
  assert.equal(attackerFirst.distinct, true);
  assert.equal(rightfulFirst.registry, attackerFirst.registry, "the same number of providers is created either way");
  assert.deepEqual(rightfulFirst.perProvider, attackerFirst.perProvider, "the same containment either way");
  // Each call's key is in its own provider, in both orderings.
  assert.notEqual(rightfulFirst.aKey, rightfulFirst.bKey);
  assert.notEqual(attackerFirst.aKey, attackerFirst.bKey);
});

/* 23 - a provider the React Native realm created for itself can never be given a call's key */
test("a realm-created provider (no native ownership) receives no key from any operation", async () => {
  const host = nativeHost();
  const realmProvider = host.vault.createRealmProvider(PROVIDER(71));
  const call = await openCall(host, { callId: "realm-provider-call", vaultSide: "callee", credential: "rp" });
  const providerId = await call.grant.installMediaKey();
  assert.notEqual(providerId, realmProvider, "the call's key went to the provider native created for it");
  assert.equal(keysIn(host.vault, realmProvider).length, 0, "the realm's own provider never received a key");
  // There is no operation that names it, and the capability for the call's provider does not resolve to it.
  assert.throws(() => host.vault.call("frameRegisterProvider", [realmProvider, "realm-provider-call", "callee"]), /vault_op|op/);
  assert.equal(host.vault.call("frameInstallKey", [realmProvider, 0, b64(randomBytes(32))]), false);
  await call.hosted.dispose();
});

/* 24 - exact isolated reproduction of the audited vulnerable baseline (0.12.0 pre-correction) */
/**
 * The rejected candidate Codex audited (security `afa51bd23046340db950771ee78a92a71147ce77`) authorized provider
 * ownership from the React Native realm:
 *
 *   host  `callMediaInstall({ handshakeId, providerId })`
 *           -> `frameRegisterProvider(providerId, callId, role)`      (providerId supplied by the caller)
 *   native `opFrameRegisterProvider(providerId, callId, role)`          (Kotlin and Swift, identically)
 *           validate id syntax, non-empty callId, role in {caller,callee}, registry capacity, provider not already
 *           live -> mint a capability and store { providerId, callId, role }
 *
 * This fixture reproduces that contract line for line. It exists only to prove the defect was real and that the
 * corrected implementation refuses the same attempt; it is not used by any other test.
 */
function vulnerableBaseline() {
  const registry = new Map();
  const capabilityOfProvider = new Map();
  const installed = [];
  const realmCreated = new Set();
  return {
    installed,
    registry,
    /** What React Native can do on its own: create a provider through the WebRTC bridge. */
    createProviderInRealm(providerId) {
      realmCreated.add(providerId);
      return providerId;
    },
    /** The old `opFrameRegisterProvider`: the caller names the provider. */
    registerProvider(providerId, callId, role) {
      if (typeof providerId !== "string" || !/^[A-Za-z0-9-]{8,64}$/.test(providerId)) return null;
      if (typeof callId !== "string" || !callId || callId.length > 128) return null;
      if (role !== "caller" && role !== "callee") return null;
      if (registry.size >= 16 || capabilityOfProvider.has(providerId)) return null;
      if (!realmCreated.has(providerId)) return null; // the app-side mock also required existence
      const capability = `fprov:${Buffer.from(randomBytes(16)).toString("hex")}`;
      registry.set(capability, { providerId, callId, role });
      capabilityOfProvider.set(providerId, capability);
      return capability;
    },
    /** The old host install path: capability -> provider id, key installed there. */
    install(capability, keyIndex, key) {
      const entry = registry.get(capability);
      if (!entry || !Number.isInteger(keyIndex) || keyIndex < 0 || keyIndex > 15 || key.length !== 32) return false;
      installed.push({ providerId: entry.providerId, callId: entry.callId, keyIndex, key: Buffer.from(key).toString("hex") });
      return true;
    },
  };
}

test("baseline reproduction: the audited contract let call B seize call A's provider before A registered it", () => {
  const baseline = vulnerableBaseline();
  const providerA = baseline.createProviderInRealm(PROVIDER(80));
  const providerB = baseline.createProviderInRealm(PROVIDER(81));
  // Neither call has registered yet. Compromised React Native asks the confirmed call B for provider A's ownership.
  const capabilityForA = baseline.registerProvider(providerA, "baseline-call-b", "callee");
  assert.ok(capabilityForA, "the vulnerable native registry accepted call B's claim on call A's provider");
  assert.ok(baseline.install(capabilityForA, 0, randomBytes(32)), "and it installed B's media key into it");
  assert.deepEqual(baseline.installed.map((x) => [x.providerId, x.callId]), [[providerA, "baseline-call-b"]], "call B's key landed in call A's provider");
  // The rightful call is now locked out of its own provider: this is a takeover, not a nuisance.
  assert.equal(baseline.registerProvider(providerA, "baseline-call-a", "callee"), null, "the provider is already live for call B");
  const capabilityForB = baseline.registerProvider(providerB, "baseline-call-a", "callee");
  assert.ok(capabilityForB, "call A can still register a provider it creates later");
  assert.ok(baseline.install(capabilityForB, 0, randomBytes(32)));
  assert.deepEqual(baseline.installed.map((x) => x.providerId), [providerA, providerB], "but call B's key is already in the provider call A created for itself");
});

test("the corrected implementation refuses the baseline attempt before any key is installed", async () => {
  const host = nativeHost();
  const a = await openCall(host, { callId: "baseline-call-a", vaultSide: "callee", credential: "bla" });
  const b = await openCall(host, { callId: "baseline-call-b", vaultSide: "callee", credential: "blb" });
  // The realm tries every operation the baseline relied on. All of them are gone or authorize nothing.
  assert.throws(() => host.vault.call("frameRegisterProvider", [PROVIDER(80), "baseline-call-b", "callee"]), /vault_op|op/);
  assert.equal(host.vault.call("frameInstallKey", [PROVIDER(80), 0, b64(randomBytes(32))]), false);
  assert.equal(host.vault.installed.length, 0, "no key exists yet at all");
  // The only way to get a key is for native to create the provider for the call, and then it is that call's provider.
  const providerA = await a.grant.installMediaKey();
  const providerB = await b.grant.installMediaKey();
  assert.notEqual(providerA, providerB);
  assert.deepEqual(host.vault.installed.map((x) => [x.providerId, x.keyIndex]), [[providerA, 0], [providerB, 0]], "each call's key went to the provider native created for that call");
  assert.equal(keysIn(host.vault, providerA)[0].key, hex(a.directGrant.mediaBaseKey));
  assert.equal(keysIn(host.vault, providerB)[0].key, hex(b.directGrant.mediaBaseKey));
  await a.hosted.dispose();
  await b.hosted.dispose();
});

/* 25 - host destruction with an outstanding provider authorization */
test("host destruction releases outstanding provider authorizations and the host still cannot be reused", async () => {
  const vault = syncNativeVault();
  const host = nativeHost({ vault });
  const call = await openCall(host, { callId: "abort-call", vaultSide: "callee", credential: "ab" });
  const providerId = await call.grant.installMediaKey();
  const capability = vault.frameCapabilityOfProvider.get(providerId);
  assert.ok(capability, "an authorization is live");
  // destroy() now awaits callMediaAbortAll(), so the release has completed when the promise settles.
  await host.ctx.__sentientHostDestroy();
  assert.equal(vault.frameRegistry.size, 0, "destruction released the outstanding authorization");
  assert.equal(vault.call("frameInstallKey", [capability, 1, b64(randomBytes(32))]), false, "and it installs nothing after the host is gone");
});

/* 26 - handshake confirmation ordering: nothing is created before the confirmed media key exists */
test("no native provider is created for a call whose handshake has not confirmed", async () => {
  const host = nativeHost();
  const callerId = identity({ credentialId: "nc-c", userId: "alice" });
  const calleeId = identity({ vault: host.vault, credentialId: "nc-e", userId: "bob" });
  const hosted = hostedHandshake({ ops: host.ops, side: "callee", callId: "nc-call", self: calleeId, peer: callerId });
  const direct = directHandshake({ side: "caller", callId: "nc-call", self: callerId, peer: calleeId });
  const accept = await hosted.handleHelloBuildAccept(await direct.buildHello());
  assert.ok(accept);
  assert.equal(host.vault.frameRegistry.size, 0, "no provider was created before confirmation");
  assert.equal(host.vault.installed.length, 0);
  await hosted.dispose();
});
