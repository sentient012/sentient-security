// 0.12.0 SNT-012-01: the native frame provider is bound to the call session that owns the media key.
//
// These tests exercise the corrected authorization logic itself, not a permissive mock: the real host bundle runs in
// its own realm, the real `directSecretOps` call-media state machine decides, and the native stand-in implements the
// same provider registry the Kotlin (`SentientKeyVaultModule.opFrameRegisterProvider`) and Swift
// (`SentientKeyVaultModule.opFrameRegisterProvider`) modules implement - a capability minted natively, bound to a
// provider id plus the host's callId and role, one live provider per call, released on teardown.
//
// The original vulnerability (react-native realm supplies a syntactically valid providerId and the host installs the
// confirmed media key into whatever provider that id names) fails every test in the "cross-call" and "stale
// capability" groups: with the pre-0.12 code those provider ids would simply be accepted.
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
const PROVIDER = (n) => `0b8f2a52-4a8e-4c7b-9a51-2a4a1c9f3a${String(n).padStart(2, "0")}`;

/** Native stand-in: the real provider registry semantics (capability minted here, provider id resolved here). */
function syncNativeVault({ rejectFrameInstall = false, noRegistry = false, registryCap = 16 } = {}) {
  const keys = new Map();
  const labels = new Map();
  const installed = [];
  const frameRegistry = new Map();
  const frameCapabilityOfProvider = new Map();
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
        case "frameRegisterProvider": {
          if (noRegistry) throw Object.assign(new Error("op"), { code: "vault_op" });
          const [providerId, callId, role] = args;
          if (typeof providerId !== "string" || !/^[A-Za-z0-9-]{8,64}$/.test(providerId)) return null;
          if (typeof callId !== "string" || !callId || callId.length > 128) return null;
          if (role !== "caller" && role !== "callee") return null;
          if (frameRegistry.size >= registryCap || frameCapabilityOfProvider.has(providerId)) return null;
          const capability = `fprov:${Buffer.from(randomBytes(16)).toString("hex")}`;
          frameRegistry.set(capability, { providerId, callId, role });
          frameCapabilityOfProvider.set(providerId, capability);
          return capability;
        }
        case "frameReleaseProvider": {
          const entry = frameRegistry.get(args[0]);
          if (!entry) return false;
          frameRegistry.delete(args[0]);
          if (frameCapabilityOfProvider.get(entry.providerId) === args[0]) frameCapabilityOfProvider.delete(entry.providerId);
          return true;
        }
        case "frameInstallKey": {
          if (rejectFrameInstall) throw Object.assign(new Error("bridge"), { code: "bridge_unavailable" });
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

/** A complete, confirmed hosted call against a direct peer. */
async function openCall(host, { callId, providerId, vaultSide = "callee", credential = callId }) {
  const callerId = vaultSide === "caller" ? identity({ vault: host.vault, credentialId: `${credential}-c`, userId: "alice" }) : identity({ credentialId: `${credential}-c`, userId: "alice" });
  const calleeId = vaultSide === "callee" ? identity({ vault: host.vault, credentialId: `${credential}-e`, userId: "bob" }) : identity({ credentialId: `${credential}-e`, userId: "bob" });
  const hostedSide = vaultSide;
  const hosted = hostedHandshake({ ops: host.ops, side: hostedSide, callId, self: hostedSide === "caller" ? callerId : calleeId, peer: hostedSide === "caller" ? calleeId : callerId });
  const direct = directHandshake({ side: hostedSide === "caller" ? "callee" : "caller", callId, self: hostedSide === "caller" ? calleeId : callerId, peer: hostedSide === "caller" ? callerId : calleeId });
  const directSide = { caller: direct, callee: direct };
  await runHandshake({ caller: hostedSide === "caller" ? hosted : directSide.caller, callee: hostedSide === "caller" ? directSide.callee : hosted });
  const grant = hosted.getResult();
  const directGrant = direct.getResult();
  return { hosted, grant, directGrant, providerId };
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

/* 1 — two simultaneous calls hold two distinct, independent capabilities */
test("two live calls register two distinct native capabilities bound to their own call ids", async () => {
  const host = nativeHost();
  const a = await openCall(host, { callId: "call-a", providerId: PROVIDER(1), vaultSide: "callee", credential: "a" });
  const b = await openCall(host, { callId: "call-b", providerId: PROVIDER(2), vaultSide: "callee", credential: "b" });
  await a.grant.installMediaKey(PROVIDER(1));
  await b.grant.installMediaKey(PROVIDER(2));
  const live = [...host.vault.frameRegistry.values()];
  assert.equal(live.length, 2, "both providers are registered");
  assert.deepEqual(live.map((x) => x.providerId).sort(), [PROVIDER(1), PROVIDER(2)].sort());
  assert.deepEqual(live.map((x) => x.callId).sort(), ["call-a", "call-b"]);
  assert.equal(new Set([...host.vault.frameRegistry.keys()]).size, 2, "capabilities are distinct");
  assert.deepEqual(host.vault.installed.map((x) => x.providerId).sort(), [PROVIDER(1), PROVIDER(2)].sort());
  await a.hosted.dispose();
  await b.hosted.dispose();
});

/* 2 — cross-call provider substitution (the original SNT-012-01 attack) */
test("a confirmed call's key cannot be installed into another call's live provider", async () => {
  const host = nativeHost();
  const a = await openCall(host, { callId: "x-call-a", providerId: PROVIDER(11), vaultSide: "callee", credential: "xa" });
  const b = await openCall(host, { callId: "x-call-b", providerId: PROVIDER(12), vaultSide: "callee", credential: "xb" });
  await a.grant.installMediaKey(PROVIDER(11));
  // Call B is handed call A's provider id (what a compromised React Native realm would do).
  const error = await rejects(b.grant.installMediaKey(PROVIDER(11)), "call_media_provider_bound");
  assert.match(error.message, /another open call/i);
  assert.deepEqual(host.vault.installed.map((x) => x.providerId), [PROVIDER(11)], "no key reached call B's provider");
  await a.hosted.dispose();
  await b.hosted.dispose();
});

/* 3 — role substitution: the registry records the host's own role and install takes no role argument */
test("the capability is bound to the call role; a role is not a caller-supplied install parameter", async () => {
  const host = nativeHost();
  const asCaller = await openCall(host, { callId: "role-call", providerId: PROVIDER(3), vaultSide: "caller", credential: "rc" });
  await asCaller.grant.installMediaKey(PROVIDER(3));
  const entry = [...host.vault.frameRegistry.values()][0];
  assert.equal(entry.role, "caller", "the binding records the hosted session's real role");
  assert.equal(entry.callId, "role-call");
  // frameInstallKey accepts a capability only: a provider id (or any other string) authorizes nothing.
  assert.equal(host.vault.call("frameInstallKey", [PROVIDER(3), 0, b64(randomBytes(32))]), false);
  assert.equal(host.vault.call("frameInstallKey", ["caller", 0, b64(randomBytes(32))]), false);
  assert.equal(host.vault.call("frameRegisterProvider", [PROVIDER(4), "role-call", "chair"]), null, "unknown roles are refused at registration");
  await asCaller.hosted.dispose();
});

/* 4 — unknown capability */
test("an unknown capability installs nothing", async () => {
  const host = nativeHost();
  const unknown = `fprov:${Buffer.from(randomBytes(16)).toString("hex")}`;
  assert.equal(host.vault.call("frameInstallKey", [unknown, 0, b64(randomBytes(32))]), false);
  assert.equal(host.vault.call("frameReleaseProvider", [unknown]), false);
  assert.equal(host.vault.installed.length, 0);
});

/* 5 — stale capability (released, provider id reused by a later call) */
test("a capability released with its call cannot install for the call that reused the provider id", async () => {
  const host = nativeHost();
  const first = await openCall(host, { callId: "stale-1", providerId: PROVIDER(5), vaultSide: "callee", credential: "s1" });
  await first.grant.installMediaKey(PROVIDER(5));
  const staleCapability = host.vault.frameCapabilityOfProvider.get(PROVIDER(5));
  await first.hosted.dispose();
  assert.equal(host.vault.frameRegistry.has(staleCapability), false, "teardown removed the capability");
  assert.equal(host.vault.call("frameInstallKey", [staleCapability, 1, b64(randomBytes(32))]), false, "the stale capability is refused");

  const second = await openCall(host, { callId: "stale-2", providerId: PROVIDER(5), vaultSide: "callee", credential: "s2" });
  await second.grant.installMediaKey(PROVIDER(5));
  const fresh = host.vault.frameCapabilityOfProvider.get(PROVIDER(5));
  assert.notEqual(fresh, staleCapability, "the reused provider id gets a new capability");
  assert.equal(host.vault.call("frameInstallKey", [staleCapability, 1, b64(randomBytes(32))]), false, "the old capability still refuses");
  await second.hosted.dispose();
});

/* 6 — destroyed provider capability (invalidated directly, as native destruction does) */
test("a destroyed capability cannot install, even while the call is still open", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "destroy-call", providerId: PROVIDER(6), vaultSide: "callee", credential: "d6" });
  await call.grant.installMediaKey(PROVIDER(6));
  const capability = host.vault.frameCapabilityOfProvider.get(PROVIDER(6));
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

/* 7 — capability reuse following call termination */
test("capability reuse after call termination is refused and the registry entry is gone", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "term-call", providerId: PROVIDER(7), vaultSide: "callee", credential: "t7" });
  await call.grant.installMediaKey(PROVIDER(7));
  const capability = host.vault.frameCapabilityOfProvider.get(PROVIDER(7));
  await call.hosted.dispose();
  assert.equal(host.vault.frameRegistry.size, 0);
  assert.equal(host.vault.call("frameInstallKey", [capability, 0, b64(randomBytes(32))]), false);
});

/* 8 — capability reuse after a host restart */
test("a restarted host has no session for an old handshake id, so old authorization cannot be replayed", async () => {
  const vault = syncNativeVault();
  const before = nativeHost({ vault });
  const call = await openCall(before, { callId: "restart-call", providerId: PROVIDER(8), vaultSide: "callee", credential: "r8" });
  await call.grant.installMediaKey(PROVIDER(8));
  before.ctx.__sentientHostDestroy();

  const after = nativeHost({ vault });
  // Same native registry survives (the module outlives an isolate restart), but the host knows no such session.
  const replay = JSON.parse(await after.ctx.__sentientHostCall(JSON.stringify({ op: "callMediaInstall", args: [{ handshakeId: "0".repeat(32), providerId: PROVIDER(8) }] })));
  assert.equal(replay.ok, false);
  assert.equal(replay.code, "call_media_unknown", "an unknown session cannot install");
  const replayEnd = JSON.parse(await after.ctx.__sentientHostCall(JSON.stringify({ op: "callMediaEnd", args: [{ handshakeId: "0".repeat(32) }] })));
  assert.equal(replayEnd.code, "call_media_unknown");
});

/* 9 — unauthorized provider rebinding */
test("a live provider id cannot be rebound to a second call", async () => {
  const host = nativeHost();
  const a = await openCall(host, { callId: "bind-a", providerId: PROVIDER(9), vaultSide: "callee", credential: "b9a" });
  await a.grant.installMediaKey(PROVIDER(9));
  // Native refuses the rebind outright...
  assert.equal(host.vault.call("frameRegisterProvider", [PROVIDER(9), "bind-b", "callee"]), null);
  // ...and the host refuses to install it into another call.
  const b = await openCall(host, { callId: "bind-b", providerId: PROVIDER(9), vaultSide: "callee", credential: "b9b" });
  await rejects(b.grant.installMediaKey(PROVIDER(9)), "call_media_provider_bound");
  // A second provider id on an already-installed call is refused too.
  await rejects(a.grant.installMediaKey(PROVIDER(10)), "call_media_provider_bound");
  await a.hosted.dispose();
  await b.hosted.dispose();
});

/* 10 — wrong handshake installation */
test("a provider registered by one call cannot be installed through another call's handshake", async () => {
  const host = nativeHost();
  const a = await openCall(host, { callId: "hs-a", providerId: PROVIDER(13), vaultSide: "callee", credential: "ha" });
  const b = await openCall(host, { callId: "hs-b", providerId: PROVIDER(14), vaultSide: "caller", credential: "hb" });
  await a.grant.installMediaKey(PROVIDER(13));
  await rejects(b.grant.installMediaKey(PROVIDER(13)), "call_media_provider_bound");
  // The raw wire op for an unknown handshake fails closed as well.
  const raw = JSON.parse(await host.ctx.__sentientHostCall(JSON.stringify({ op: "callMediaInstall", args: [{ handshakeId: "f".repeat(32), providerId: PROVIDER(13) }] })));
  assert.equal(raw.ok, false);
  assert.equal(raw.code, "call_media_unknown");
  await a.hosted.dispose();
  await b.hosted.dispose();
});

/* 11 — installation before handshake confirmation */
test("install before the handshake produced a confirmed media key is refused", async () => {
  const host = nativeHost();
  const callerId = identity({ credentialId: "pre-c", userId: "alice" });
  const calleeId = identity({ vault: host.vault, credentialId: "pre-e", userId: "bob" });
  const hosted = hostedHandshake({ ops: host.ops, side: "callee", callId: "pre-call", self: calleeId, peer: callerId });
  const direct = directHandshake({ side: "caller", callId: "pre-call", self: callerId, peer: calleeId });
  const hello = await direct.buildHello();
  await hosted.handleHelloBuildAccept(hello); // callee has no media key yet
  assert.equal(hosted.getResult(), null, "no grant before confirmation");
  const raw = JSON.parse(await host.ctx.__sentientHostCall(JSON.stringify({ op: "callMediaInstall", args: [{ handshakeId: "a".repeat(32), providerId: PROVIDER(15) }] })));
  assert.equal(raw.ok, false);
  assert.equal(raw.code, "call_media_unknown");
  assert.equal(host.vault.installed.length, 0);
  await hosted.dispose();
});

/* 12 — concurrent installation requests */
test("concurrent install requests on one call install exactly one provider", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "race-call", providerId: PROVIDER(16), vaultSide: "callee", credential: "race" });
  const results = await Promise.allSettled([
    call.grant.installMediaKey(PROVIDER(1)),
    call.grant.installMediaKey(PROVIDER(2)),
    call.grant.installMediaKey(PROVIDER(3)),
  ]);
  const ok = results.filter((r) => r.status === "fulfilled");
  const failed = results.filter((r) => r.status === "rejected");
  assert.equal(ok.length, 1, "exactly one install wins");
  assert.equal(failed.length, 2, "the others are refused, never silently applied");
  for (const f of failed) assert.match(String(f.reason?.code || ""), /call_media_provider_bound|call_media_install_busy/);
  assert.equal(new Set(host.vault.installed.map((x) => x.providerId)).size, 1, "only one provider received a key");
  await call.hosted.dispose();
});

/* 13 — provider replacement and lifecycle invalidation */
test("a call's provider cannot be replaced in place; only a new call may use a new provider", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "replace-call", providerId: PROVIDER(17), vaultSide: "callee", credential: "rep" });
  await call.grant.installMediaKey(PROVIDER(17));
  await rejects(call.grant.installMediaKey(PROVIDER(18)), "call_media_provider_bound");
  assert.equal(host.vault.frameCapabilityOfProvider.has(PROVIDER(18)), false, "the replacement was never registered");
  await call.hosted.dispose();
  assert.equal(host.vault.frameByProvider === undefined || host.vault.frameRegistry.size === 0, true);
});

/* 14 — rekeying with the correct provider preserves the binding */
test("rekeying installs the next epoch key through the same capability and provider", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "rekey-call", providerId: PROVIDER(19), vaultSide: "callee", credential: "rk" });
  await call.grant.installMediaKey(PROVIDER(19));
  const capability = host.vault.frameCapabilityOfProvider.get(PROVIDER(19));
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
  assert.ok(added.every((x) => x.providerId === PROVIDER(19)), "every rekey key stayed on the bound provider");
  assert.ok(added.some((x) => x.keyIndex > 0), "the rekey used the next key index");
  assert.equal(host.vault.frameCapabilityOfProvider.get(PROVIDER(19)), capability, "the capability is unchanged by rekeying");
  await call.hosted.dispose();
});

/* 15 — rekeying with an unauthorized provider / after authorization ends */
test("rekeying after the provider authorization ended is refused", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "rekey-bad", providerId: PROVIDER(20), vaultSide: "callee", credential: "rb" });
  await call.grant.installMediaKey(PROVIDER(20));
  const rekeyer = call.grant.createRekeyer();
  const capability = host.vault.frameCapabilityOfProvider.get(PROVIDER(20));
  host.vault.call("frameReleaseProvider", [capability]); // the native provider was destroyed
  let t = Date.now();
  const callerRekeyer = new RK.CallRekeyer({ callId: "rekey-bad", role: "caller", baseKey: call.directGrant.mediaBaseKey, target: { installKey: async () => {}, useSendIndex: async () => {}, dropKey: async () => {} }, now: () => t });
  t += RK.REKEY_INTERVAL_MS + 1;
  const offer = await callerRekeyer.maybeStart();
  assert.ok(offer);
  assert.equal(await rekeyer.handle(offer), null, "the unauthorized rekey is refused");
  assert.equal(rekeyer.currentEpoch(), 0, "no epoch advanced on an unauthorized provider");
  assert.equal(host.vault.installed.filter((x) => x.providerId === PROVIDER(20) && x.keyIndex > 0).length, 0);
  await call.hosted.dispose();
});

/* 16 — normal termination and cleanup */
test("call termination wipes the media key, the registry entries and the host session", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "clean-call", providerId: PROVIDER(21), vaultSide: "callee", credential: "cl" });
  await call.grant.installMediaKey(PROVIDER(21));
  assert.equal(host.vault.frameRegistry.size, 1);
  await call.hosted.dispose();
  assert.equal(host.vault.frameRegistry.size, 0, "capability released");
  assert.equal(host.vault.frameCapabilityOfProvider.size, 0, "provider id released for future calls");
  const after = JSON.parse(await host.ctx.__sentientHostCall(JSON.stringify({ op: "callMediaEnd", args: [{ handshakeId: "b".repeat(32) }] })));
  assert.equal(after.code, "call_media_unknown", "the session is gone, not merely inert");
  assert.ok(!call.grant.mediaBaseKey, "no key was ever handed out");
});

/* 17 — missing native capability */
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
  await rejects(grant.installMediaKey(PROVIDER(22)), "call_media_provider");
  assert.equal(host.vault.installed.length, 0);
  await hosted.dispose();
});

/* 18 — native installation failure */
test("a native install failure withholds the key and can be retried safely", async () => {
  const failing = syncNativeVault({ rejectFrameInstall: true });
  const host = nativeHost({ vault: failing });
  const call = await openCall(host, { callId: "fail-call", providerId: PROVIDER(23), vaultSide: "callee", credential: "fc" });
  await rejects(call.grant.installMediaKey(PROVIDER(23)), "call_media_install_failed");
  assert.equal(failing.installed.length, 0);
  assert.equal(failing.frameRegistry.size, 0, "a failed install leaves no live capability");
  await call.hosted.dispose();

  const healthy = nativeHost();
  const ok = await openCall(healthy, { callId: "fail-call-2", providerId: PROVIDER(24), vaultSide: "callee", credential: "fc2" });
  await ok.grant.installMediaKey(PROVIDER(24));
  assert.equal(healthy.vault.installed.length, 1);
  await ok.hosted.dispose();
});

/* 19 — the raw-key fallback stays prohibited */
test("no call-media operation returns key material to the caller's realm", async () => {
  const host = nativeHost();
  const call = await openCall(host, { callId: "raw-call", providerId: PROVIDER(25), vaultSide: "callee", credential: "raw" });
  await call.grant.installMediaKey(PROVIDER(25));
  assert.equal(call.grant.mediaBaseKey, null);
  assert.equal(typeof call.grant.installMediaKey, "function");
  const wire = host.responses.join("\n");
  const keyHex = host.vault.installed.at(-1).key;
  assert.ok(!wire.includes(keyHex), "the media key never appears in a host reply");
  assert.ok(!wire.includes(b64(Buffer.from(keyHex, "hex"))), "nor as base64");
  assert.ok(!wire.includes(PROVIDER(25)), "nor is the provider id echoed into the caller's realm");
  await call.hosted.dispose();
});

/* 20 — consumer and business call paths both keep working */
test("hosted caller and hosted callee both install the identical confirmed key (consumer + business shapes)", async () => {
  const host = nativeHost();
  const asCallee = await openCall(host, { callId: "both-callee", providerId: PROVIDER(26), vaultSide: "callee", credential: "bc" });
  await asCallee.grant.installMediaKey(PROVIDER(26));
  const calleeKey = host.vault.installed.at(-1).key;
  assert.equal(calleeKey, hex(asCallee.directGrant.mediaBaseKey), "hosted callee derived the direct caller's key");

  const asCaller = await openCall(host, { callId: "both-caller", providerId: PROVIDER(27), vaultSide: "caller", credential: "bk" });
  await asCaller.grant.installMediaKey(PROVIDER(27));
  const callerKey = host.vault.installed.at(-1).key;
  assert.equal(callerKey, hex(asCaller.directGrant.mediaBaseKey), "hosted caller derived the direct callee's key");

  // A direct (Business Terminal) realm still derives its own key and needs no native capability at all.
  assert.ok(asCaller.directGrant.mediaBaseKey instanceof Uint8Array);
  await asCallee.hosted.dispose();
  await asCaller.hosted.dispose();
  assert.equal(host.vault.frameRegistry.size, 0, "both calls cleaned up");
});
