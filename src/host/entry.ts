/*
 * Entry point of the isolated host bundle (dist/host/sentient-secret-host.js, built by tools/build-host-bundle.mjs).
 * Loaded by native code into its OWN JavaScript realm (iOS: JSContext on a private JSVirtualMachine; Android:
 * androidx.javascriptengine isolate in a sandboxed process). Never imported by the app's React Native bundle.
 *
 * Native contract (globals):
 *   __sentientHostInit(configJson)  config = { sealKey: b64(32), vault?: "sync" | "async" | null, nativeKinds?: [...], entropy?: b64 }
 *   __sentientHostCall(requestJson) -> Promise<responseJson>   (request may carry `entropy`: b64, >= 32 bytes)
 *   __sentientHostDestroy()
 *   randomness: globalThis.__native.random(n) -> b64 (sync, iOS) and/or per-request / init `entropy` (Android); mixed
 *               into a ChaCha20 generator (forward-secure state) that backs crypto.getRandomValues for the library.
 *   vault:      "sync":  globalThis.__native.vault(op, argsJson) -> {"result"} | {"error"} JSON (iOS, Swift callbacks)
 *               "async": console.info("SVAULT " + {id, op, args}); native answers with __sentientVaultReply(id, ok, json)
 *                        (Android: console messaging + evaluateJavaScriptAsync).
 *   software keys for kinds the platform lacks (iOS 16.4-25: ML-KEM-768 / ML-DSA-65): globalThis.__native.kv(op, key,
 *               value?) persists them in a Secure-Enclave-wrapped Keychain item; they never enter the React Native realm.
 */
import { reseed, nativeEntropy, isSeeded } from "./random.js";
import { fromB64, toB64 } from "../encoding/index.js";
import { createIsolatedHost, compositeKeyVault } from "../experimental/secret-ops.js";
import { memoryKeyVault, registerKeyVault, type KeyVault, type VaultKind } from "../experimental/key-vault.js";

const g = globalThis as any;
const pending = new Map<string, { resolve: (v: any) => void; reject: (e: any) => void }>();
let vaultSeq = 0;
g.__sentientVaultReply = (id: string, ok: boolean, json: string) => {
  const p = pending.get(id);
  if (!p) return "unknown";
  pending.delete(id);
  if (ok) p.resolve(JSON.parse(json));
  else p.reject(Object.assign(new Error(json), { code: json }));
  return "ok";
};
function bridgeVault(mode: "sync" | "async"): KeyVault {
  const call = (op: string, args: unknown[]): Promise<any> => {
    if (mode === "sync") {
      const r = JSON.parse(String(g.__native.vault(op, JSON.stringify(args))));
      if (r?.error) return Promise.reject(Object.assign(new Error(r.error), { code: r.error }));
      return Promise.resolve(r.result);
    }
    const id = `v${++vaultSeq}`;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve: (r) => (r?.error ? reject(Object.assign(new Error(r.error), { code: r.error })) : resolve(r?.result)), reject });
      console.info("SVAULT " + JSON.stringify({ id, op, args }));
    });
  };
  const pair = (r: { handle: string; publicKey: string }) => ({ handle: r.handle, publicKey: fromB64(r.publicKey) });
  return {
    info: () => call("info", []),
    generate: async (kind, o = {}) => pair(await call("generate", [kind, o.label ?? null, !!o.ephemeral])),
    importKey: async (kind, s, o = {}) => pair(await call("importKey", [kind, toB64(s), o.label ?? null])),
    publicKey: async (h) => fromB64(await call("publicKey", [h])),
    x25519: async (h, p) => fromB64(await call("x25519", [h, toB64(p)])),
    sign: async (h, m) => fromB64(await call("sign", [h, toB64(m)])),
    mlKemDecapsulate: async (h, c) => fromB64(await call("mlKemDecapsulate", [h, toB64(c)])),
    destroy: (h) => call("destroy", [h]),
    find: (label) => call("find", [label]),
    // Call-media key hand-off (0.11.0/0.12.0, SNT-012-01): native owns the provider registry AND provider creation.
    // The host asks native to CREATE the provider for its own callId/role and a per-host-session id; native allocates
    // it, records the ownership there and then, and returns an opaque capability that never leaves this realm. Install
    // keys by capability only. Only the host reaches these; there is no equivalent function on the React Native
    // module surface, so neither the capability nor a way to name a provider crosses the React Native bridge.
    frameCreateProvider: async (hostSession, callId, role) => {
      const r = await call("frameCreateProvider", [hostSession, callId, role]).catch(() => null);
      if (!r || typeof r !== "object") return null;
      const providerId = typeof (r as any).providerId === "string" ? (r as any).providerId : "";
      const capability = typeof (r as any).capability === "string" ? (r as any).capability : "";
      return providerId && capability ? { providerId, capability } : null;
    },
    frameInstallKey: async (capability, keyIndex, key) => !!(await call("frameInstallKey", [capability, keyIndex, toB64(key)]).catch(() => false)),
    // SNT-012-01D: release destroys the underlying provider as well as the capability; false means it was already gone
    // (or the native destroy failed), never "still usable".
    frameReleaseProvider: async (capability) => !!(await call("frameReleaseProvider", [capability]).catch(() => false)),
    // SNT-012-01B: attachment is authorized by the capability and validated natively against the provider's call; the
    // realm supplies only the media target.
    frameAttachCryptor: async (capability, params) => {
      const r = await call("frameAttachCryptor", [capability, params.peerConnectionId, params.rtpId, params.type]).catch(() => null);
      return typeof r === "string" && r ? r : null;
    },
  };
}

/** Host-software keys (kinds the platform lacks), persisted by native in protected storage, used only in this realm. */
function persistedSoftwareVault(): KeyVault {
  const mem = memoryKeyVault("host-software");
  const kv = (op: "get" | "set" | "delete", k: string, v?: string) => (typeof g.__native?.kv === "function" ? g.__native.kv(op, k, v ?? null) : null);
  const labelOf = new Map<string, string>();
  const size = (kind: VaultKind) => (kind === "mlkem768" ? 64 : 32);
  const importKey: KeyVault["importKey"] = async (kind, secret, o = {}) => {
    const r = await mem.importKey(kind, secret, o);
    if (o.label) {
      kv("set", `sw:${o.label}`, JSON.stringify({ kind, secret: toB64(secret) }));
      labelOf.set(r.handle, o.label);
    }
    return r;
  };
  return {
    ...mem,
    info: async () => ({ name: "host-software", storage: "os-protected", nativeAlgorithms: [] }),
    generate: async (kind, o = {}) => {
      const s = g.crypto.getRandomValues(new Uint8Array(size(kind)));
      try {
        return o.ephemeral ? await mem.importKey(kind, s) : await importKey(kind, s, o);
      } finally {
        s.fill(0);
      }
    },
    importKey,
    find: async (label) => {
      const h = await mem.find(label);
      if (h) return h;
      const rec = kv("get", `sw:${label}`);
      if (!rec) return null;
      const { kind, secret } = JSON.parse(String(rec)) as { kind: VaultKind; secret: string };
      const s = fromB64(secret);
      try {
        const r = await mem.importKey(kind, s, { label });
        labelOf.set(r.handle, label);
        return r.handle;
      } finally {
        s.fill(0);
      }
    },
    destroy: async (h) => {
      const label = labelOf.get(h);
      if (label) kv("delete", `sw:${label}`);
      labelOf.delete(h);
      await mem.destroy(h);
    },
  };
}

let host: ReturnType<typeof createIsolatedHost> | null = null;
g.__sentientHostInit = (configJson: string) => {
  const cfg = JSON.parse(configJson) as { sealKey: string; vault?: "sync" | "async" | null; nativeKinds?: VaultKind[]; entropy?: string };
  if (cfg.entropy) reseed(fromB64(cfg.entropy));
  const fresh = nativeEntropy(32);
  if (fresh) reseed(fresh);
  if (!isSeeded()) throw new Error("host_entropy_unavailable");
  const sealKey = fromB64(cfg.sealKey);
  let vault: KeyVault | null = null;
  if (cfg.vault) {
    const nativeVault = bridgeVault(cfg.vault);
    const all: VaultKind[] = ["x25519", "ed25519", "mldsa65", "mlkem768"];
    const kinds = (cfg.nativeKinds ?? all).filter((k) => all.includes(k));
    vault = kinds.length === all.length ? nativeVault : compositeKeyVault(nativeVault, kinds, persistedSoftwareVault());
    registerKeyVault(vault);
  }
  host = createIsolatedHost({ sealKey, vault });
  sealKey.fill(0);
  return "ok";
};
g.__sentientHostCall = (requestJson: string): Promise<string> => {
  if (!host) return Promise.resolve(JSON.stringify({ ok: false, code: "host_not_initialized" }));
  try {
    const entropy = JSON.parse(requestJson)?.entropy;
    if (typeof entropy === "string") reseed(fromB64(entropy));
  } catch {
    /* the host reports the malformed request */
  }
  return host.handle(requestJson);
};
g.__sentientHostDestroy = () => {
  // Clear the host synchronously (a later request is `host_not_initialized` immediately), then hand back the teardown
  // promise so the native side can AWAIT the call-media abort and provider release (SNT-012-01) instead of leaving it
  // fire-and-forget. The native registry's per-host-session id is the backstop when the caller cannot await.
  const teardown = host?.destroy() ?? Promise.resolve();
  host = null;
  registerKeyVault(null);
  reseed(new Uint8Array(32).map(() => 0)); // generator state replaced
  return teardown.then(() => "ok");
};
