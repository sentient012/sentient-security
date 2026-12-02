/*
 * Opaque private-key handles (F-10 / PMA-09). Published as @sentient012/security/session/key-vault (0.9.0).
 *
 * A KeyVault generates, stores, uses and destroys private keys OUTSIDE the JavaScript heap. JavaScript only ever
 * holds a handle ("vault:<32 hex>") and public keys. The protocol modules accept a handle wherever they take a
 * long-term private key (pqxdh identity X25519 / Ed25519 / ML-DSA-65 keys, ML-KEM-768 prekey seeds; sealed-sender
 * opening) on their *Async paths; their synchronous paths refuse handles (code "vault_async_required").
 *
 * Implementations (each reports exactly what it is in info()):
 *   - Sentient app: modules/sentient-key-vault — Kotlin (Android Keystore AES-256-GCM wrapping key, StrongBox
 *     when available; X25519/Ed25519/ML-KEM/ML-DSA in BouncyCastle inside the app process) and Swift (Keychain
 *     ThisDeviceOnly items wrapped by a Secure Enclave P-256 key; CryptoKit Curve25519, MLKEM768, MLDSA65 on
 *     iOS 26+). Mobile secure hardware does NOT execute X25519 (iOS), ML-KEM or ML-DSA: those run in native
 *     software with the stored key material protected by OS/hardware key storage.
 *   - memoryKeyVault(): reference implementation for tests and browsers (keys in a closure, never returned).
 *     It protects against accidental export and JSON persistence, NOT against code running in the same JS realm.
 *
 * Interface rules every implementation must follow (checked by checkKeyVault()):
 *   - handles are random, unlinkable to the key, and refused after destroy();
 *   - export is impossible for non-exportable keys; there is no API that returns a private key otherwise;
 *   - x25519() rejects an all-zero output (low-order peer key);
 *   - operations on a handle are serialized by the implementation (safe under concurrent calls).
 */
import { x25519, ed25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { bytesToHex, randomBytes } from "@noble/hashes/utils.js";
import { sha256 } from "@noble/hashes/sha2.js";

export const VAULT_PREFIX = "vault:" as const;
export type VaultKind = "x25519" | "ed25519" | "mldsa65" | "mlkem768";
export type VaultStorage = "hardware-wrapped" | "os-protected" | "process-memory";
export type VaultInfo = { name: string; storage: VaultStorage; nativeAlgorithms: VaultKind[]; notes?: string };

export interface KeyVault {
  info(): Promise<VaultInfo>;
  /** New key generated inside the vault; persistent unless `ephemeral`. */
  generate(kind: VaultKind, opts?: { label?: string; ephemeral?: boolean }): Promise<{ handle: string; publicKey: Uint8Array }>;
  /** One-time migration of an existing key (the caller wipes its copy afterwards). Never exportable. */
  importKey(kind: VaultKind, secret: Uint8Array, opts?: { label?: string }): Promise<{ handle: string; publicKey: Uint8Array }>;
  publicKey(handle: string): Promise<Uint8Array>;
  x25519(handle: string, peerPublicKey: Uint8Array): Promise<Uint8Array>;
  /** Ed25519 or pure ML-DSA-65 (empty context), by the key's kind. */
  sign(handle: string, message: Uint8Array): Promise<Uint8Array>;
  mlKemDecapsulate(handle: string, cipherText: Uint8Array): Promise<Uint8Array>;
  /** Deletes the key material (persisted copies included). Idempotent. */
  destroy(handle: string): Promise<void>;
  /** Handle of a persisted key by label (survives restarts), or null. */
  find(label: string): Promise<string | null>;
  /**
   * 0.12.0 (call-media isolation, SNT-012-01, authoritative ownership): CREATE the native WebRTC frame key provider
   * for one hosted call and record its ownership at the instant it exists.
   *
   * This is the correction for the confused-deputy defect: the provider is allocated by native code for the call the
   * host names, not selected by the React Native realm afterwards. Native mints an UNPREDICTABLE capability
   * (`fprov:<32 hex>`), binds it to the provider it just created plus this `callId` and call `role`, and returns both
   * to the isolated host only. A provider that exists but was not created here has no capability, so no operation can
   * install a key into it - there is no "register this provider id" entry point at all.
   *
   * `hostSession` is the host instance's own random id. A capability minted under an older host instance is dropped
   * when a new instance creates its first provider, so a restarted host cannot inherit a live authorization even if
   * teardown was interrupted. Returns null when the bridge is absent, the arguments are rejected, or the bounded
   * registry is full.
   */
  frameCreateProvider?(
    hostSession: string,
    callId: string,
    role: "caller" | "callee"
  ): Promise<{ providerId: string; capability: string } | null>;
  /**
   * 0.11.0 (call-media isolation): install `key` as the WebRTC frame-cryptor shared key at `keyIndex`, WITHOUT the key
   * crossing into the JavaScript realm that called this. 0.12.0: the target is named by a `capability` from
   * `frameCreateProvider`, never by a caller-supplied provider id, so native state (not a React Native string)
   * decides which provider receives the key. Returns false when the capability is unknown, released, or expired; the
   * caller must then withhold media. Only the isolated host calls this; it is never a React Native module function.
   */
  frameInstallKey?(capability: string, keyIndex: number, key: Uint8Array): Promise<boolean>;
  /**
   * 0.12.0 (SNT-012-01): invalidate a capability AND destroy the underlying provider (SNT-012-01D). Called when the
   * owning call ends, on stale-session purge, on a failed install and on module teardown, so a handle the realm may
   * still hold cannot install a key into, attach, or export from a provider whose call is over. Returns true when the
   * underlying provider was actually destroyed; false when the capability was already gone or the native destroy
   * failed (idempotent - a second release is false).
   */
  frameReleaseProvider?(capability: string): Promise<boolean>;
  /**
   * 0.12.0 (SNT-012-01B): attach a frame cryptor to a media pipeline for the provider the CAPABILITY names.
   *
   * Native authorization, not a comparison of two caller-supplied ids: the call id recorded when the provider was
   * created, the peer connection's existing Sentient call binding, and the provider's existing media binding are all
   * checked natively, and the sender/receiver is resolved from that peer connection by native code. Legitimate
   * renegotiation and track replacement attach further senders/receivers of the SAME provider to the SAME peer
   * connection. Only the isolated host reaches this - the public WebRTC attachment API refuses a Sentient-owned
   * provider outright. Returns the native cryptor id, or null, in which case the call must withhold media.
   */
  frameAttachCryptor?(
    capability: string,
    params: { peerConnectionId: number; rtpId: string; type: "sender" | "receiver"; participantId?: string }
  ): Promise<string | null>;
}

/** Non-exportable, unlinkable handle for one live native frame-key provider (see frameCreateProvider). */
export const FRAME_CAPABILITY_PREFIX = "fprov:" as const;
export const FRAME_CAPABILITY_RE = /^fprov:[0-9a-f]{32}$/;
/** Provider ids are the native key-provider ids libwebrtc hands out (public, but namespace-limited). */
export const FRAME_PROVIDER_ID_RE = /^[A-Za-z0-9-]{8,64}$/;
/** Bounded registry: a full registry refuses new registrations instead of evicting a live one. */
export const FRAME_PROVIDER_LIMIT = 16;

export class VaultError extends Error {
  code: string;
  constructor(code: string, message = code) {
    super(message);
    this.name = "VaultError";
    this.code = code;
  }
}

let registered: KeyVault | null = null;
export function registerKeyVault(v: KeyVault | null) {
  registered = v;
}
export function keyVault(): KeyVault {
  if (!registered) throw new VaultError("vault_unavailable", "No key vault is registered.");
  return registered;
}
export function hasKeyVault(): boolean {
  return registered !== null;
}

export const isVaultRef = (value: unknown): value is string => typeof value === "string" && value.startsWith(VAULT_PREFIX) && /^vault:[0-9a-f]{32}$/.test(value);
export const vaultRef = (handle: string) => `${VAULT_PREFIX}${handle}`;
export const handleOfRef = (ref: string) => {
  if (!isVaultRef(ref)) throw new VaultError("vault_ref");
  return ref.slice(VAULT_PREFIX.length);
};
/** Synchronous protocol paths call this for every private-key input. */
export function assertNotVault(...values: unknown[]) {
  for (const v of values) if (isVaultRef(v)) throw new VaultError("vault_async_required", "This key is held by the key vault: use the *Async function.");
}

const zero = (b: Uint8Array) => b.every((x) => x === 0);

/** Reference vault: keys in a closure (tests, browsers). Not a security boundary against same-realm code. */
export function memoryKeyVault(name = "memory"): KeyVault {
  const keys = new Map<string, { kind: VaultKind; secret: Uint8Array; publicKey: Uint8Array; label?: string }>();
  const labels = new Map<string, string>();
  const chain = new Map<string, Promise<unknown>>();
  const installed: { providerId: string; keyIndex: number; sha256: string }[] = [];
  // Mirrors the native provider registry (Android SentientKeyVaultModule / iOS SentientKeyVaultModule): capability
  // -> binding, and providerId -> capability so a live provider cannot be rebound to another call.
  const frameRegistry = new Map<string, { providerId: string; callId: string; role: "caller" | "callee"; hostSession: string }>();
  const frameByProvider = new Map<string, string>();
  /*
   * SNT-012-01D: the provider RESOURCE is tracked separately from the authorization metadata, exactly as native code
   * keeps its provider object apart from the vault's capability maps. A test can therefore prove that release and
   * stale-session purge destroyed the resource, not merely the registry entry.
   */
  const frameProviderResources = new Map<string, { callId: string; attachedPeer: number | null }>();
  /** SNT-012-01B: which Sentient call a peer connection carries, and the cryptors attached to each provider. */
  const frameCallOfPeer = new Map<number, string>();
  const frameCryptors = new Map<string, { providerId: string; peer: number; type: "sender" | "receiver"; rtpId: string }>();
  const serial = <T>(h: string, fn: () => Promise<T> | T): Promise<T> => {
    const prev = chain.get(h) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    chain.set(h, next.catch(() => undefined));
    return next;
  };
  const get = (h: string) => {
    const k = keys.get(h);
    if (!k) throw new VaultError("vault_handle", "Unknown or destroyed key handle.");
    return k;
  };
  const pub = (kind: VaultKind, secret: Uint8Array) =>
    kind === "x25519" ? x25519.getPublicKey(secret) : kind === "ed25519" ? ed25519.getPublicKey(secret) : kind === "mldsa65" ? ml_dsa65.keygen(secret).publicKey : ml_kem768.keygen(secret).publicKey;
  const size = (kind: VaultKind) => (kind === "mlkem768" ? 64 : 32);
  const put = (kind: VaultKind, secret: Uint8Array, label?: string) => {
    if (secret.length !== size(kind)) throw new VaultError("vault_key_size");
    const handle = bytesToHex(randomBytes(16));
    const publicKey = pub(kind, secret);
    if (label) {
      const old = labels.get(label);
      if (old) keys.get(old)?.secret.fill(0), keys.delete(old);
      labels.set(label, handle);
    }
    keys.set(handle, { kind, secret: secret.slice(), publicKey, label });
    return { handle, publicKey: publicKey.slice() };
  };
  const vault: KeyVault = {
    info: async () => ({ name, storage: "process-memory", nativeAlgorithms: [], notes: "reference implementation; same-realm code is not excluded" }),
    generate: async (kind, opts = {}) => {
      const s = randomBytes(size(kind));
      try {
        return put(kind, s, opts.ephemeral ? undefined : opts.label);
      } finally {
        s.fill(0);
      }
    },
    importKey: async (kind, secret, opts = {}) => put(kind, secret, opts.label),
    publicKey: async (h) => get(h).publicKey.slice(),
    x25519: (h, peer) => serial(h, () => {
      const k = get(h);
      if (k.kind !== "x25519") throw new VaultError("vault_kind");
      const out = x25519.getSharedSecret(k.secret, peer);
      if (zero(out)) throw new VaultError("x25519_low_order");
      return out;
    }),
    sign: (h, msg) => serial(h, () => {
      const k = get(h);
      if (k.kind === "ed25519") return ed25519.sign(msg, k.secret);
      if (k.kind === "mldsa65") {
        const sk = ml_dsa65.keygen(k.secret).secretKey;
        try {
          return ml_dsa65.sign(msg, sk);
        } finally {
          sk.fill(0);
        }
      }
      throw new VaultError("vault_kind");
    }),
    mlKemDecapsulate: (h, ct) => serial(h, () => {
      const k = get(h);
      if (k.kind !== "mlkem768") throw new VaultError("vault_kind");
      const sk = ml_kem768.keygen(k.secret).secretKey;
      try {
        return ml_kem768.decapsulate(ct, sk);
      } finally {
        sk.fill(0);
      }
    }),
    destroy: (h) => serial(h, () => {
      const k = keys.get(h);
      if (!k) return;
      k.secret.fill(0);
      keys.delete(h);
      if (k.label && labels.get(k.label) === h) labels.delete(k.label);
    }),
    find: async (label) => labels.get(label) ?? null,
    // Reference provider registry: the same lifecycle the native modules implement. The provider is created here and
    // its ownership is recorded here; the capability is the only authorization to install, never a caller-supplied id.
    frameCreateProvider: async (hostSession, callId, role) => {
      if (typeof hostSession !== "string" || !/^[0-9a-f]{16,64}$/.test(hostSession)) return null;
      if (typeof callId !== "string" || !callId || callId.length > 128) return null;
      if (role !== "caller" && role !== "callee") return null;
      // A new host instance owns the registry: anything minted by an earlier one is no longer an authorization.
      // This runs BEFORE the limit check. Purging another session's entries never evicts a live one, and doing it
      // first is what makes a restart invalidate its predecessor even when teardown was interrupted: a registry left
      // full by an earlier session would otherwise fail this check and never reach the purge, locking out every later
      // host session for the life of the module.
      for (const [capability, entry] of [...frameRegistry.entries()]) {
        if (entry.hostSession === hostSession) continue;
        frameRegistry.delete(capability);
        if (frameByProvider.get(entry.providerId) === capability) frameByProvider.delete(entry.providerId);
        // SNT-012-01D: purging an earlier host session's authorization also destroys the underlying provider, so an
        // id the realm still holds cannot frame media or export a key after a restart.
        for (const [cryptorId, cryptor] of [...frameCryptors.entries()]) {
          if (cryptor.providerId === entry.providerId) frameCryptors.delete(cryptorId);
        }
        const stale = frameProviderResources.get(entry.providerId);
        if (stale?.attachedPeer !== null && stale?.attachedPeer !== undefined) {
          if (frameCallOfPeer.get(stale.attachedPeer) === entry.callId) frameCallOfPeer.delete(stale.attachedPeer);
        }
        frameProviderResources.delete(entry.providerId);
      }
      if (frameRegistry.size >= FRAME_PROVIDER_LIMIT) return null;
      // The provider is allocated here, exactly as native code allocates it; the caller never names one.
      const providerId = bytesToHex(randomBytes(16));
      if (!FRAME_PROVIDER_ID_RE.test(providerId) || frameByProvider.has(providerId)) return null;
      const capability = `${FRAME_CAPABILITY_PREFIX}${bytesToHex(randomBytes(16))}`;
      frameRegistry.set(capability, { providerId, callId, role, hostSession });
      frameByProvider.set(providerId, capability);
      // The underlying provider resource, tracked separately from the authorisation metadata (SNT-012-01D).
      frameProviderResources.set(providerId, { callId, attachedPeer: null });
      return { providerId, capability };
    },
    // Reference frame-key sink: records what a real native bridge would install. Never returns the key, so code that
    // observes only the return value cannot recover it; tests read `installedFrameKeys()` deliberately.
    frameInstallKey: async (capability, keyIndex, key) => {
      const key0 = typeof capability === "string" ? capability : "";
      const entry = frameRegistry.get(key0);
      if (!entry || frameByProvider.get(entry.providerId) !== key0) return false;
      if (!Number.isInteger(keyIndex) || keyIndex < 0 || keyIndex > 15) return false;
      if (!(key instanceof Uint8Array) || key.length !== 32) return false;
      installed.push({ providerId: entry.providerId, keyIndex, sha256: bytesToHex(sha256(key)).slice(0, 16) });
      return true;
    },
    // 0.12.0 SNT-012-01B: attachment authorization, modelled on the patched native bridge. The provider must be live,
    // the call id must be the one recorded at creation, a peer connection may carry only ONE Sentient call and a
    // provider may attach to only ONE peer connection. Ordinary (non-Sentient) providers are not represented here at
    // all, exactly as the native code leaves them alone.
    frameAttachCryptor: async (capability, params) => {
      const key0 = typeof capability === "string" ? capability : "";
      const entry = frameRegistry.get(key0);
      if (!entry || frameByProvider.get(entry.providerId) !== key0) return null;
      const provider = frameProviderResources.get(entry.providerId);
      if (!provider || provider.callId !== entry.callId) return null;
      const peer = params?.peerConnectionId;
      if (!Number.isInteger(peer) || peer < 0) return null;
      if (typeof params?.rtpId !== "string" || !params.rtpId || params.rtpId.length > 128) return null;
      if (params.type !== "sender" && params.type !== "receiver") return null;
      const peerCall = frameCallOfPeer.get(peer);
      if (peerCall !== undefined && peerCall !== entry.callId) return null;
      if (provider.attachedPeer !== null && provider.attachedPeer !== peer) return null;
      frameCallOfPeer.set(peer, entry.callId);
      provider.attachedPeer = peer;
      const cryptorId = `fcrypt:${bytesToHex(randomBytes(12))}`;
      frameCryptors.set(cryptorId, { providerId: entry.providerId, peer, type: params.type, rtpId: params.rtpId });
      return cryptorId;
    },
    frameReleaseProvider: async (capability) => {
      const key0 = typeof capability === "string" ? capability : "";
      const entry = frameRegistry.get(key0);
      if (!entry) return false;
      frameRegistry.delete(key0);
      if (frameByProvider.get(entry.providerId) === key0) frameByProvider.delete(entry.providerId);
      // SNT-012-01D: the registry entry was only the authorization. The underlying provider resource (its installed
      // keys, its call binding and every cryptor attached to it) is destroyed too, so the id cannot be used again.
      for (const [cryptorId, cryptor] of [...frameCryptors.entries()]) {
        if (cryptor.providerId === entry.providerId) frameCryptors.delete(cryptorId);
      }
      const provider = frameProviderResources.get(entry.providerId);
      if (provider?.attachedPeer !== null && provider?.attachedPeer !== undefined) {
        if (frameCallOfPeer.get(provider.attachedPeer) === entry.callId) frameCallOfPeer.delete(provider.attachedPeer);
      }
      return frameProviderResources.delete(entry.providerId);
    },
  };
  (vault as unknown as { liveFrameProviders: () => string[] }).liveFrameProviders = () => [...frameProviderResources.keys()];
  (vault as unknown as { frameCryptorsOf: (providerId: string) => number }).frameCryptorsOf = (providerId) =>
    [...frameCryptors.values()].filter((c) => c.providerId === providerId).length;
  (vault as unknown as { installedFrameKeys: () => typeof installed }).installedFrameKeys = () => installed.map((x) => ({ ...x }));
  // Diagnostics only: which providers are live, without exposing the capabilities themselves.
  (vault as unknown as { frameProviders: () => { providerId: string; callId: string; role: string }[] }).frameProviders = () =>
    [...frameRegistry.values()].map((x) => ({ ...x }));
  return vault;
}

/** Frame keys a memory vault was asked to install (test/diagnostic only; digests, never key bytes). */
export function installedFrameKeys(v: KeyVault): { providerId: string; keyIndex: number; sha256: string }[] | null {
  const sink = (v as { installedFrameKeys?: unknown }).installedFrameKeys;
  return typeof sink === "function" ? (sink as () => { providerId: string; keyIndex: number; sha256: string }[])() : null;
}

/**
 * Conformance check for a vault implementation (run at registration in the app): every algorithm interoperates
 * with Noble, handles are refused after destroy, low-order X25519 is refused, export does not exist.
 */
export async function checkKeyVault(v: KeyVault): Promise<string | null> {
  try {
    const x = await v.generate("x25519", { ephemeral: true });
    const peer = randomBytes(32);
    const ours = await v.x25519(x.handle, x25519.getPublicKey(peer));
    if (bytesToHex(ours) !== bytesToHex(x25519.getSharedSecret(peer, x.publicKey))) return "x25519";
    let lowOrder = false;
    try {
      await v.x25519(x.handle, new Uint8Array(32));
    } catch {
      lowOrder = true;
    }
    if (!lowOrder) return "x25519_low_order";
    const e = await v.generate("ed25519", { ephemeral: true });
    const msg = randomBytes(40);
    if (!ed25519.verify(await v.sign(e.handle, msg), msg, e.publicKey)) return "ed25519";
    const d = await v.generate("mldsa65", { ephemeral: true });
    if (!ml_dsa65.verify(await v.sign(d.handle, msg), msg, d.publicKey)) return "mldsa65";
    const k = await v.generate("mlkem768", { ephemeral: true });
    const enc = ml_kem768.encapsulate(k.publicKey);
    if (bytesToHex(await v.mlKemDecapsulate(k.handle, enc.cipherText)) !== bytesToHex(enc.sharedSecret)) return "mlkem768";
    for (const h of [x.handle, e.handle, d.handle, k.handle]) await v.destroy(h);
    let refused = false;
    try {
      await v.sign(e.handle, msg);
    } catch {
      refused = true;
    }
    if (!refused) return "destroy";
    if ("export" in (v as object) || "exportKey" in (v as object)) return "export_api";
    return null;
  } catch (error) {
    return `error:${(error as Error)?.message || error}`;
  }
}
