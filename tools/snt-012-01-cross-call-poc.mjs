// Focused proof for SNT-012-01: does a compromised React Native realm get another live call's confirmed media key
// installed by naming that call's provider id?
//
// The native stand-in is deliberately PERMISSIVE at the boundary (it accepts a capability OR, as the pre-0.12 code
// did, a bare provider id), so the only thing under test is the host library: the audited 45ee97a8 build vs the
// corrected 0.12.0 build. Run the same script against both.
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

function vault2() {
  const keys = new Map(), installed = [], reg = new Map(), byProv = new Map();
  const size = (k) => (k === "mlkem768" ? 64 : 32);
  const pub = (k, s) => k === "x25519" ? x25519.getPublicKey(s) : k === "ed25519" ? ed25519.getPublicKey(s) : k === "mldsa65" ? ml_dsa65.keygen(s).publicKey : ml_kem768.keygen(s).publicKey;
  const put = (k, s) => { const h = hex(randomBytes(16)); keys.set(h, { k, s: Uint8Array.from(s) }); return { handle: h, publicKey: b64(pub(k, s)) }; };
  const get = (h) => { const x = keys.get(h); if (!x) throw Object.assign(new Error("h"), { code: "vault_handle" }); return x; };
  return {
    installed,
    call(op, a) {
      switch (op) {
        case "info": return { name: "permissive", storage: "os-protected", nativeAlgorithms: ["x25519", "ed25519", "mldsa65", "mlkem768"] };
        case "generate": return put(a[0], randomBytes(size(a[0])));
        case "importKey": return put(a[0], unb64(a[1]));
        case "publicKey": { const x = get(a[0]); return b64(pub(x.k, x.s)); }
        case "x25519": { const o = x25519.getSharedSecret(get(a[0]).s, unb64(a[1])); if (o.every((v) => v === 0)) throw Object.assign(new Error("low"), { code: "x25519_low_order" }); return b64(o); }
        case "sign": { const x = get(a[0]); const m = unb64(a[1]); return b64(x.k === "ed25519" ? ed25519.sign(m, x.s) : ml_dsa65.sign(m, ml_dsa65.keygen(x.s).secretKey)); }
        case "mlKemDecapsulate": return b64(ml_kem768.decapsulate(unb64(a[1]), ml_kem768.keygen(get(a[0]).s).secretKey));
        case "destroy": keys.delete(a[0]); return null;
        case "find": return null;
        case "frameRegisterProvider": {
          if (a[0] == null || byProv.has(a[0])) return null;
          const c = `fprov:${hex(randomBytes(16))}`;
          reg.set(c, a[0]); byProv.set(a[0], c);
          return c;
        }
        case "frameReleaseProvider": { const p = reg.get(a[0]); if (!p) return false; reg.delete(a[0]); byProv.delete(p); return true; }
        case "frameInstallKey": {
          const key = unb64(a[2]);
          if (!Number.isInteger(a[1]) || a[1] < 0 || a[1] > 15 || key.length !== 32) return false;
          // Permissive native boundary: a capability OR a bare provider id (the pre-0.12 contract).
          const providerId = reg.get(a[0]) ?? (/^[A-Za-z0-9-]{8,64}$/.test(String(a[0])) ? a[0] : null);
          if (!providerId) return false;
          installed.push({ providerId, keyIndex: a[1], key: hex(key) });
          return true;
        }
        default: throw Object.assign(new Error("op"), { code: "vault_op" });
      }
    },
  };
}

function host(vault) {
  const counters = new Map();
  const sandbox = { console: { info: () => {}, log: () => {}, warn: () => {} }, __native: { random: (n) => b64(randomBytes(n)), vault: (op, j) => { try { return JSON.stringify({ result: vault.call(op, JSON.parse(j)) }); } catch (e) { return JSON.stringify({ error: e?.code || "vault_error" }); } } } };
  const ctx = vm.createContext(sandbox);
  vm.runInContext(BUNDLE, ctx);
  ctx.__sentientHostInit(JSON.stringify({ sealKey: b64(randomBytes(32)), vault: "sync" }));
  const transport = async (json) => {
    const req = JSON.parse(json);
    req.counters = Object.fromEntries((req.scopes || []).map((s) => [s, counters.get(s) ?? 0]));
    req.entropy = b64(randomBytes(32));
    return ctx.__sentientHostCall(JSON.stringify(req));
  };
  const ops = SO.hostSecretOps(transport, { commit: async (scopes) => { for (const { s, g } of scopes) counters.set(s, Math.max(counters.get(s) ?? 0, g)); } });
  return { ctx, ops, vault };
}

function identity({ vault, credentialId, userId }) {
  if (vault) {
    const ed = vault.call("generate", ["ed25519", `id:${credentialId}:ed`, false]);
    const ml = vault.call("generate", ["mldsa65", `id:${credentialId}:ml`, false]);
    const dk = CH.createSigningDeviceKeyId(credentialId);
    return { deviceKeyId: dk, local: { credentialId, deviceKeyId: dk, ed25519PrivateKey: new Uint8Array(0), ed25519PublicKey: unb64(ed.publicKey), mlDsaSeed: new Uint8Array(0), mlDsaSecretKey: new Uint8Array(0), mlDsaPublicKey: unb64(ml.publicKey), vault: { ed25519: `vault:${ed.handle}`, mlDsa: `vault:${ml.handle}` } }, bundle: { id: dk, user_id: userId, credential_id: credentialId, protocol_version: CH.CALL_PQC_PROTOCOL_VERSION, ed25519_public_key: ed.publicKey, ml_dsa_public_key: ml.publicKey, is_active: true, attestation_verified: false } };
  }
  const l = CH.signingIdentityFromSeeds(credentialId, randomBytes(32), randomBytes(32));
  return { deviceKeyId: l.deviceKeyId, local: l, bundle: { id: l.deviceKeyId, user_id: userId, credential_id: credentialId, protocol_version: CH.CALL_PQC_PROTOCOL_VERSION, ed25519_public_key: b64(l.ed25519PublicKey), ml_dsa_public_key: b64(l.mlDsaPublicKey), is_active: true, attestation_verified: false } };
}

async function openCall(h, { callId, providerId, tag }) {
  const callerId = identity({ credentialId: `${tag}-c`, userId: "alice" });
  const calleeId = identity({ vault: h.vault, credentialId: `${tag}-e`, userId: "bob" });
  const hosted = new HostedCallPqcHandshake({ ops: h.ops, role: "callee", callId, callerUserId: "alice", calleeUserId: "bob", localIdentity: calleeId.local, getPeerBundle: async (id) => (id === callerId.deviceKeyId ? callerId.bundle : null), expectPeer: (b) => b.user_id === "alice", localDtlsFingerprints: () => ["sha-256:AA"] });
  const direct = new CH.CallPqcHandshake({ role: "caller", callId, callerUserId: "alice", calleeUserId: "bob", localIdentity: callerId.local, getPeerBundle: async (id) => (id === calleeId.deviceKeyId ? calleeId.bundle : null), localDtlsFingerprints: () => ["sha-256:AA"] });
  const hello = await direct.buildHello();
  const accept = await hosted.handleHelloBuildAccept(hello);
  const confirm = await direct.handleAcceptBuildConfirm(accept);
  const confirmed = await hosted.handleConfirmBuildConfirmed(confirm);
  await direct.handleConfirmed(confirmed);
  return { hosted, grant: hosted.getResult(), directGrant: direct.getResult(), providerId };
}

const h = host(vault2());
const A = await openCall(h, { callId: "call-a", providerId: "0b8f2a52-4a8e-4c7b-9a51-2a4a1c9f3a01", tag: "a" });
const B = await openCall(h, { callId: "call-b", providerId: "0b8f2a52-4a8e-4c7b-9a51-2a4a1c9f3a02", tag: "b" });
await A.grant.installMediaKey(A.providerId); // call A installs its own key
const keyOfA = h.vault.installed.at(-1).key;

// The attack: call B's confirmed key, aimed at call A's live provider id.
let outcome;
try {
  await B.grant.installMediaKey(A.providerId);
  outcome = "ACCEPTED";
} catch (e) {
  outcome = `REFUSED (${e.code || e.message})`;
}
const after = h.vault.installed.at(-1);
const bKey = hex(B.directGrant.mediaBaseKey);
if (outcome === "ACCEPTED" && after.providerId === A.providerId && after.key === bKey) {
  console.log(`RESULT: VULNERABLE — call B's media key (${after.key.slice(0, 16)}…) was installed into call A's live provider ${after.providerId}`);
  process.exitCode = 1;
} else {
  console.log(`RESULT: REFUSED — ${outcome}; call A's provider still holds only call A's key (${keyOfA.slice(0, 16)}…), call B's key never left its own session`);
  process.exitCode = 0;
}
