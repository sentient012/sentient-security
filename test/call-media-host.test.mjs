// 0.11.0 call-media isolation: the hybrid call handshake runs INSIDE the isolated host (the real host bundle, in a
// separate realm), the media key is installed into the "native" WebRTC frame-key provider and never returns to the
// app realm, and it interoperates byte-for-byte with a peer that runs the handshake directly (Business Terminal and
// pre-0.11 builds). Failure is always closed: no key, no media.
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

/** A synchronous stand-in for the native vault (Swift callbacks / Kotlin console RPC), including frameInstallKey. */
function syncNativeVault({ rejectFrameInstall = false } = {}) {
  const keys = new Map();
  const labels = new Map();
  const installed = [];
  const frameRegistry = new Map();
  const frameCapabilityOfProvider = new Map();
  // Native allocates provider ids now (SNT-012-01), so the stand-in does too.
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
    handleOf: (label) => labels.get(label) ?? null,
    nativeProviders: () => nativeProviderSeq,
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
        // 0.12.0 SNT-012-01 provider registry (same lifecycle the Kotlin/Swift modules implement): native ALLOCATES
        // the provider for the host's own callId/role and mints the capability that is the only authorization to
        // install. There is no operation that binds an existing provider id, so nothing the realm names can be given
        // a call's key.
        case "frameCreateProvider": {
          // Creation itself does not install a key: `rejectFrameInstall` models a bridge that creates and registers
          // but cannot hand the key to libwebrtc, which is the case the "no realm fallback" test needs.
          const [hostSession, callId, role] = args;
          if (typeof hostSession !== "string" || !/^[0-9a-f]{16,64}$/.test(hostSession)) return null;
          if (typeof callId !== "string" || !callId || callId.length > 128) return null;
          if (role !== "caller" && role !== "callee") return null;
          if (frameRegistry.size >= 16) return null;
          // A new host instance owns the registry: an earlier instance's authorizations are gone for good.
          for (const [capability, entry] of [...frameRegistry]) {
            if (entry.hostSession === hostSession) continue;
            frameRegistry.delete(capability);
            if (frameCapabilityOfProvider.get(entry.providerId) === capability) frameCapabilityOfProvider.delete(entry.providerId);
          }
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

/** Native side of the host: its own realm, the real bundle, the sync vault, committed counters outside app storage. */
function nativeHost({ vault = syncNativeVault(), withVault = true } = {}) {
  const counters = new Map();
  const sandbox = {
    console: { info: () => {}, log: () => {}, warn: () => {} },
    __native: {
      random: (n) => b64(randomBytes(n)),
      // The real native modules answer with { error: code } instead of throwing across the console callback.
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
  assert.equal(
    ctx.__sentientHostInit(JSON.stringify({ sealKey: b64(randomBytes(32)), vault: withVault ? "sync" : null, nativeAlgorithms: withVault ? ["x25519", "ed25519", "mldsa65", "mlkem768"] : [] })),
    "ok"
  );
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

/** A device identity. `hosted` holds its private keys in the vault; `direct` holds raw seeds (Business Terminal). */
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

function directHandshake({ side, callId, self, peer, now }) {
  return new CH.CallPqcHandshake({
    role: side,
    callId,
    callerUserId: "alice",
    calleeUserId: "bob",
    localIdentity: self.local,
    getPeerBundle: async (id) => (id === peer.deviceKeyId ? peer.bundle : null),
    localDtlsFingerprints: () => (side === "caller" ? ["sha-256:AA"] : ["sha-256:BB"]),
    ...(now ? { now } : {}),
  });
}

function hostedHandshake({ ops, side, callId, self, peer, onSendIndex }) {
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
    ...(onSendIndex ? { onSendIndex } : {}),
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
  assert.equal(await caller.handleConfirmed(confirmed), true, "caller verified the callee's confirmation");
  return { hello, accept, confirm, confirmed };
}

test("hosted callee: same protocol as a direct caller; the media key is installed natively and never returned", async () => {
  const { ops, vault, responses } = nativeHost();
  const callerId = identity({ credentialId: "caller-cred", userId: "alice" });
  const calleeId = identity({ vault, credentialId: "callee-cred", userId: "bob" });
  const caller = directHandshake({ side: "caller", callId: "call-1", self: callerId, peer: calleeId });
  const callee = hostedHandshake({ ops, side: "callee", callId: "call-1", self: calleeId, peer: callerId });
  await runHandshake({ caller, callee });

  const direct = caller.getResult();
  const hosted = callee.getResult();
  assert.ok(direct.mediaBaseKey instanceof Uint8Array, "direct peer derives the key in its realm");
  assert.equal(hosted.mediaBaseKey, null, "hosted grant never hands the key to the app realm");
  assert.equal(typeof hosted.installMediaKey, "function");
  assert.equal(vault.installed.length, 0, "nothing installed before the engine asks");

  // SNT-012-01: the realm supplies no provider id; the host/native creates the provider for this call and returns
  // only the public handle the engine attaches its frame cryptors to.
  const providerId = await hosted.installMediaKey();
  assert.match(providerId, /^[A-Za-z0-9-]{8,64}$/);
  assert.deepEqual(vault.installed.map((x) => [x.providerId, x.keyIndex]), [[providerId, 0]]);
  assert.equal(vault.frameRegistry.size, 1, "exactly one native provider was created for the call");
  assert.equal(vault.installed[0].key, hex(direct.mediaBaseKey), "both ends derived the same media key");

  const wire = responses.join("\n");
  assert.ok(!wire.includes(b64(direct.mediaBaseKey)), "no base64 media key in any host reply");
  assert.ok(!wire.includes(hex(direct.mediaBaseKey)), "no hex media key in any host reply");
  assert.equal(callee.state.state, "pq_signed_unattested_device");
  assert.equal(callee.state.peerAttestationVerified, false);
  await callee.dispose();
});

test("hosted caller against a direct callee: identical derivation in the other direction", async () => {
  const { ops, vault } = nativeHost();
  const callerId = identity({ vault, credentialId: "hcaller", userId: "alice" });
  const calleeId = identity({ credentialId: "dcallee", userId: "bob" });
  const caller = hostedHandshake({ ops, side: "caller", callId: "call-2", self: callerId, peer: calleeId });
  const callee = directHandshake({ side: "callee", callId: "call-2", self: calleeId, peer: callerId });
  await runHandshake({ caller, callee });
  const result = caller.getResult();
  assert.ok(result && result.mediaBaseKey === null);
  const providerId = await result.installMediaKey();
  assert.equal(vault.installed.at(-1).providerId, providerId);
  assert.equal(vault.installed.at(-1).key, hex(callee.getResult().mediaBaseKey));
  await caller.dispose();
});

test("authenticated rekeying across the boundary: the hosted side installs K(n+1) at the next key index", async () => {
  const { ops, vault } = nativeHost();
  const callerId = identity({ credentialId: "rekey-caller", userId: "alice" });
  const calleeId = identity({ vault, credentialId: "rekey-callee", userId: "bob" });
  let sendIndex = -1;
  let t = Date.now();
  const caller = directHandshake({ side: "caller", callId: "call-3", self: callerId, peer: calleeId, now: () => t });
  const callee = hostedHandshake({ ops, side: "callee", callId: "call-3", self: calleeId, peer: callerId, onSendIndex: (i) => void (sendIndex = i) });
  await runHandshake({ caller, callee });

  const providerId = await callee.getResult().installMediaKey();
  const mediaKeyHex = vault.installed.at(-1).key;
  assert.equal(vault.installed.at(-1).providerId, providerId);

  const installed = new Map();
  const callerRekeyer = new RK.CallRekeyer({
    callId: "call-3",
    role: "caller",
    baseKey: caller.getResult().mediaBaseKey,
    target: { installKey: async (key, index) => void installed.set(index, hex(key)), useSendIndex: async () => {}, dropKey: async () => {} },
    now: () => t,
  });
  const hostedRekeyer = callee.getResult().createRekeyer();
  t += RK.REKEY_INTERVAL_MS + 1;
  const offer = await callerRekeyer.maybeStart();
  assert.ok(offer, "offer");
  const ack = await hostedRekeyer.handle(offer);
  assert.ok(ack, "hosted ack");
  const done = await callerRekeyer.handle(ack);
  assert.ok(done, "caller switch-over");
  assert.equal(await hostedRekeyer.handle(done), null);
  assert.equal(hostedRekeyer.currentEpoch(), 1);
  const next = RK.keyIndexForEpoch(1);
  const hostedNext = vault.installed.filter((x) => x.keyIndex === next).at(-1);
  assert.ok(hostedNext, "new epoch key installed natively");
  assert.equal(hostedNext.key, installed.get(next), "both sides derived the same K(1)");
  assert.notEqual(hostedNext.key, mediaKeyHex);
  assert.equal(sendIndex, next, "engine told the send index only");
  await callee.dispose();
});

test("fail closed: no install before confirmation, no key after tampering, unknown handles refused", async () => {
  const { ops, vault } = nativeHost();
  const created = await ops.callMediaCreate({
    callId: "call-4",
    role: "callee",
    callerUserId: "alice",
    calleeUserId: "bob",
    signing: { credentialId: "c", deviceKeyId: "c:call-sign-v1", ed25519: `vault:${"a".repeat(32)}`, mlDsa: `vault:${"b".repeat(32)}` },
    dtlsFingerprints: [],
  });
  assert.equal(created.message, null, "a callee sends nothing before hello");
  await assert.rejects(() => ops.callMediaInstall({ handshakeId: created.handshakeId }), (e) => e.code === "call_media_not_established");
  await assert.rejects(() => ops.callMediaRekey({ handshakeId: created.handshakeId }), (e) => e.code === "call_media_not_installed");
  await ops.callMediaEnd({ handshakeId: created.handshakeId });
  await assert.rejects(() => ops.callMediaInstall({ handshakeId: created.handshakeId }), (e) => e.code === "call_media_unknown");
  // Signing material must be vault handles; raw bytes are refused.
  await assert.rejects(
    () => ops.callMediaCreate({ callId: "call-5", role: "caller", callerUserId: "a", calleeUserId: "b", signing: { credentialId: "c", deviceKeyId: "d", ed25519: "raw", mlDsa: "raw" }, dtlsFingerprints: [] }),
    (e) => e.code === "call_media_signing"
  );

  // A tampered confirm must not produce a grant or an install.
  const callerId = identity({ credentialId: "tamper-caller", userId: "alice" });
  const calleeId = identity({ vault, credentialId: "tamper-callee", userId: "bob" });
  const caller = directHandshake({ side: "caller", callId: "call-6", self: callerId, peer: calleeId });
  const callee = hostedHandshake({ ops, side: "callee", callId: "call-6", self: calleeId, peer: callerId });
  const accept = await callee.handleHelloBuildAccept(await caller.buildHello());
  const confirm = await caller.handleAcceptBuildConfirm(accept);
  const tampered = { ...confirm, mlKemCiphertext: b64(Uint8Array.from(unb64(confirm.mlKemCiphertext), (x, i) => (i === 10 ? x ^ 0xff : x))) };
  assert.equal(await callee.handleConfirmBuildConfirmed(tampered), null);
  assert.equal(callee.getResult(), null, "no grant after a failed confirmation");
  assert.equal(callee.state.state, "verification_failed");
  assert.equal(vault.installed.length, 0, "nothing installed");
  await callee.dispose();
});

test("a native bridge that refuses leaves the call without a key (no realm fallback)", async () => {
  const vault = syncNativeVault({ rejectFrameInstall: true });
  const { ops } = nativeHost({ vault });
  const callerId = identity({ credentialId: "no-bridge-caller", userId: "alice" });
  const calleeId = identity({ vault, credentialId: "no-bridge-callee", userId: "bob" });
  const caller = directHandshake({ side: "caller", callId: "call-7", self: callerId, peer: calleeId });
  const callee = hostedHandshake({ ops, side: "callee", callId: "call-7", self: calleeId, peer: callerId });
  await runHandshake({ caller, callee });
  await assert.rejects(() => callee.getResult().installMediaKey(), (e) => e.code === "call_media_install_failed");
  assert.equal(vault.installed.length, 0);
  await callee.dispose();
});

test("concurrent calls keep independent media keys and providers", async () => {
  const { ops, vault } = nativeHost();
  const setup = async (n) => {
    const callerId = identity({ credentialId: `cc-caller-${n}`, userId: "alice" });
    const calleeId = identity({ vault, credentialId: `cc-callee-${n}`, userId: "bob" });
    const caller = directHandshake({ side: "caller", callId: `call-${n}`, self: callerId, peer: calleeId });
    const callee = hostedHandshake({ ops, side: "callee", callId: `call-${n}`, self: calleeId, peer: callerId });
    await runHandshake({ caller, callee });
    return { caller, callee };
  };
  const a = await setup("A");
  const b = await setup("B");
  const providerA = await a.callee.getResult().installMediaKey();
  const providerB = await b.callee.getResult().installMediaKey();
  assert.notEqual(providerA, providerB, "each call gets its own native provider");
  const forProvider = (p) => vault.installed.filter((x) => x.providerId === p);
  assert.equal(forProvider(providerA).length, 1);
  assert.equal(forProvider(providerB).length, 1);
  assert.equal(forProvider(providerA)[0].key, hex(a.caller.getResult().mediaBaseKey));
  assert.equal(forProvider(providerB)[0].key, hex(b.caller.getResult().mediaBaseKey));
  assert.notEqual(forProvider(providerA)[0].key, forProvider(providerB)[0].key);
  await a.callee.dispose();
  assert.ok(b.callee.getResult(), "the other call is unaffected");
  await b.callee.dispose();
});
