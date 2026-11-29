/*
 * Isolated secret operations (F-10 / PMA-09, 0.10.0). Published as @sentient012/security/session/secret-ops.
 *
 * Problem: the native key vault (key-vault.ts) keeps long-term private keys behind handles, but the session layer
 * still held every derived secret in the app's JavaScript realm: PQXDH shared secrets, ratchet root/chain keys,
 * rolling ML-KEM state, skipped and message keys, signed X25519 prekeys, group sender chains, sealed-sender
 * decapsulation results and franking ephemeral keys.
 *
 * Design: ONE interface, SecretOps, covering every secret-bearing step the session engine performs. Two
 * implementations:
 *   - directSecretOps()        the library functions themselves (plain state objects). Used inside the isolated host,
 *                              and by the app only where no host exists (reported, never silent);
 *   - hostSecretOps(transport) a client for an isolated host. Every secret-bearing object it returns is a SEALED
 *                              ENVELOPE (sentient-sealed-v1): XChaCha20-Poly1305 under a per-installation sealing key
 *                              that exists only inside the host, with public metadata the engine needs (retired,
 *                              iteration, signed-prekey age). The caller stores envelopes exactly like the plain
 *                              objects it stored before (atomic putMany unchanged) and can do nothing with them except
 *                              hand them back to the host.
 * createIsolatedHost(env) is the host side: it runs directSecretOps inside a JavaScript realm owned by native code (iOS:
 * a separate JavaScriptCore JSVirtualMachine; Android: an androidx.javascriptengine isolate in a separate sandboxed
 * process), so secrets never exist in the React Native realm. The cryptographic construction is unchanged: the host
 * executes the same pqxdh / sentient-tr-v1 / sender-key / sealed-sender / franking code (Task 5 freeze).
 *
 * Envelope rules:
 *   - scope `s` (random, fixed for an object's lineage) and generation `g` (+1 on every update) are authenticated;
 *   - rollback: the native layer keeps the highest COMMITTED generation per scope outside app storage (Keychain /
 *     Keystore-encrypted) and passes it with each request; an envelope older than its committed generation is refused
 *     (`sealed_rollback`). The caller commits after it persisted (crash before commit = still accepted, never lost);
 *   - envelopes are bound to the installation: copied to another device or after an account wipe (sealing key
 *     destroyed) they open nowhere;
 *   - the host has NO operation that returns a sealed secret in the clear (allowlist; checkSecretOpsHost tests it).
 * What this does NOT protect: code running inside the app realm can still ASK the host to decrypt messages it holds
 * ciphertext for (it legitimately receives plaintext); the host executes algorithms in software, not in secure
 * hardware; the sealing key is hardware-wrapped at rest only.
 */
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { bytesToHex, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { canonicalize, fromB64, toB64, utf8Decode } from "../encoding/index.js";
import * as X from "./pqxdh.js";
import * as R from "./ratchet.js";
import * as G from "./group-sender-keys.js";
import * as SS from "./sealed-sender.js";
import * as F from "./franking.js";
import * as SAC from "./anon-credential.js";
import * as RK from "../recovery/keys.js";
import * as BE from "../recovery/backup-epochs.js";
import { isVaultRef, type KeyVault, type VaultInfo, type VaultKind, VaultError } from "./key-vault.js";

export const SEALED_ENVELOPE = "sentient-sealed-v1" as const;
export const SECRET_OPS_HOST_PROTOCOL = "sentient-secret-ops-host-v1" as const;
export type SealedKind = "identity" | "prekeys" | "session" | "gchain" | "franking" | "sacholder" | "sacpending" | "saccred" | "backupkey";
export type SealedEnvelope = { v: typeof SEALED_ENVELOPE; k: SealedKind; s: string; g: number; m: Record<string, unknown>; n: string; c: string };
export class SecretOpsError extends Error {
  code: string;
  constructor(code: string, message = code) {
    super(message);
    this.name = "SecretOpsError";
    this.code = code;
  }
}
export const isSealed = (x: unknown): x is SealedEnvelope => !!x && typeof x === "object" && (x as { v?: unknown }).v === SEALED_ENVELOPE;

/** Plaintext for a pairwise message; a distribution template is expanded INSIDE (the chain key never leaves). */
export type SessionPlain = string | { distributionOf: unknown; distribution: { groupId: string; epoch: number; senderUserId: string; senderDeviceId: string }; wrap: { threadId: string; senderUserId: string; receiverUserId: string } };
export type DistributionExpect = { threadId: string; senderUserId: string; receiverUserId: string; from: { userId: string; deviceId: string }; group: { groupId: string; epoch: number } };

export interface SecretOps {
  readonly isolated: boolean;
  isSealed(x: unknown): boolean;
  isRetired(state: unknown): boolean;
  spkCreatedAt(store: unknown): string | null;
  chainIteration(chain: unknown): number;
  chainVersion(own: unknown): string | null;
  identityIsolated(secrets: unknown): boolean;
  frankingPublic(ephemeral: unknown): { ed25519: string; mlDsa: string };
  /** Sealed objects only: the scopes to commit after the caller persisted them. */
  scopesOf(...objects: unknown[]): { s: string; g: number }[];

  newIdentity(userId: string, deviceId: string, label: string): Promise<unknown>;
  /** Moves an identity into the strongest available protection (vault and/or host); same public keys. */
  migrateIdentity(secrets: unknown, label: string): Promise<unknown>;
  publicIdentity(secrets: unknown): Promise<X.PublicIdentity>;
  signCapabilities(secrets: unknown, protocols: string[]): Promise<unknown>;
  signHybrid(context: string, fields: Record<string, unknown>, secrets: unknown): Promise<unknown>;

  generatePrekeys(secrets: unknown, opts: { oneTimeCount: number; protocols: string[]; now: string }): Promise<{ store: unknown; bundle: { identity: unknown; capabilities: unknown; spk: unknown; pqspk: unknown } }>;
  rotateSignedPrekeys(secrets: unknown, store: unknown, now: string): Promise<{ store: unknown }>;
  addOneTimePrekeys(secrets: unknown, store: unknown, count: number): Promise<{ store: unknown; opks: unknown[]; pqopks: unknown[] }>;
  publicSignedPrekeys(secrets: unknown, store: unknown): Promise<{ spk: unknown; pqspk: unknown }>;
  releaseVaultKeys(before: unknown, after: unknown): Promise<number>;
  openSealed(secrets: unknown, store: unknown, params: { envelope: unknown; roots: unknown[]; now: string; deviceId: string }): Promise<{ certificate: any; content: any }>;

  initiate(params: { self: unknown; bundle: unknown; expectedResponder: unknown; plaintext: SessionPlain }): Promise<{ state: unknown; message: unknown }>;
  respond(params: { self: unknown; store: unknown; message: unknown; expectedInitiator: unknown; now: string }): Promise<{ plaintext: string; state: unknown; store: unknown }>;
  encrypt(state: unknown, plaintext: SessionPlain): Promise<{ state: unknown; message: unknown }>;
  decrypt(state: unknown, message: unknown): Promise<{ state: unknown; plaintext: string }>;
  /** Pairwise decrypt of a sender-key hand-off: binding checked inside; returns the accepted chain (sealed). */
  acceptDistribution(params: { kind: "initial" | "ratchet"; self?: unknown; store?: unknown; state?: unknown; message: unknown; expectedInitiator?: unknown; now: string; expect: DistributionExpect }): Promise<{ state: unknown; store?: unknown; chain: unknown }>;

  newSenderChain(params: { groupId: string; epoch: number; sender: { userId: string; deviceId: string } }): Promise<unknown>;
  encryptGroup(own: unknown, plaintext: string): Promise<{ state: unknown; message: unknown }>;
  decryptGroup(chain: unknown, message: unknown): Promise<{ state: unknown; plaintext: string }>;
  decryptGroupV0(chain: unknown, message: unknown, senderIdentity: unknown): Promise<{ state: unknown; plaintext: string }>;

  newFrankingEphemeral(): Promise<unknown>;
  frankMessage(params: { token: unknown; ephemeral: unknown; fields: Record<string, unknown> }): Promise<unknown>;

  /** SAC / BBS holder (anonymous credentials): the holder secret and prover blinds never leave the host. */
  sacNewHolder(): Promise<unknown>;
  sacRequest(holder: unknown): Promise<{ commitment: string; pending: unknown }>;
  sacFinalize(holder: unknown, pending: unknown, params: { response: unknown; issuer: { kid: string; publicKey: string }; expect: Record<string, unknown> }): Promise<unknown>;
  sacPresent(credential: unknown, holder: unknown, binding: { aud: string; scope: string; request: string }): Promise<SAC.Presentation>;
  /** Public attributes of a (sealed or plain) credential. */
  sacAttributes(credential: unknown): Record<string, unknown> | null;

  /** Backup key (history backups): generated, unwrapped and used only in the host. */
  backupNewKey(): Promise<unknown>;
  backupUnwrap(wrapKey: string, wrapped: string, userId: string): Promise<unknown>;
  backup(backupKey: unknown, fn: BackupFn, params: Record<string, any>): Promise<any>;
}
export type BackupFn = "wrap" | "epochSeal" | "epochOpen" | "legacyOpen" | "sealManifest" | "verifyManifest" | "sealHead" | "verifyHead" | "headIndex";

/* ------------------------------ direct implementation ------------------------------------------ */

const plainOf = (p: SessionPlain): string => {
  if (typeof p === "string") return p;
  const own = p.distributionOf as G.SenderChainState & { ck: string; signingKey?: unknown };
  if (!own || (own as { v?: string }).v !== G.GROUP_SK_PROTOCOL) throw new SecretOpsError("distribution_chain");
  const d = p.distribution;
  const distribution = { v: G.GROUP_SK_PROTOCOL, groupId: d.groupId, epoch: d.epoch, senderDeviceId: d.senderDeviceId, senderUserId: d.senderUserId, chainKey: own.ck, iteration: (own as { iteration: number }).iteration, signingKey: own.signingKey };
  return JSON.stringify({ t: JSON.stringify(distribution), threadId: p.wrap.threadId, senderUserId: p.wrap.senderUserId, receiverUserId: p.wrap.receiverUserId });
};
const acceptInner = (plaintext: string, expect: DistributionExpect) => {
  const inner = JSON.parse(plaintext);
  if (inner.threadId !== expect.threadId || inner.senderUserId !== expect.senderUserId || inner.receiverUserId !== expect.receiverUserId) throw new SecretOpsError("binding", "Authenticated context does not match this group key.");
  const parsed = JSON.parse(inner.t);
  return parsed?.v === G.GROUP_SK_V0_PROTOCOL ? G.acceptDistributionV0(parsed, expect.from, expect.group) : G.acceptDistribution(parsed, expect.from, expect.group);
};

/** The library functions on plain objects (inside the host, or in a realm without one). */
export function directSecretOps(): SecretOps {
  const any = (x: unknown) => x as any;
  return {
    isolated: false,
    isSealed: (x) => isSealed(x),
    isRetired: (s) => R.isRetired(s),
    spkCreatedAt: (store) => any(store)?.spk?.createdAt ?? null,
    chainIteration: (c) => Number(any(c)?.iteration ?? 0),
    chainVersion: (own) => any(own)?.v ?? null,
    identityIsolated: (s) => isVaultRef(any(s)?.ikPriv),
    frankingPublic: (e) => any(e).publicKey,
    scopesOf: () => [],
    newIdentity: (userId, deviceId, label) => X.newDeviceIdentityAsync(userId, deviceId, { label }),
    migrateIdentity: (secrets, label) => X.migrateIdentityToVault(any(secrets), { label }),
    publicIdentity: (s) => X.publicIdentityAsync(any(s)),
    signCapabilities: (s, protocols) => X.signCapabilitiesAsync(any(s), protocols),
    signHybrid: (context, fields, s) => X.signHybridWithIdentityAsync(context, fields, any(s)),
    generatePrekeys: async (s, opts) => {
      const g = await X.generatePrekeysAsync(any(s), { oneTimeCount: opts.oneTimeCount, protocols: opts.protocols });
      (g.store as any).spk.createdAt = opts.now;
      // The public bundle (no one-time keys: those are published separately).
      return { store: g.store, bundle: g.bundle() as any };
    },
    rotateSignedPrekeys: async (s, store, now) => ({ store: (await X.rotateSignedPrekeysAsync(any(s), any(store), { now: new Date(now) })).store }),
    addOneTimePrekeys: async (s, store, count) => {
      const r = await X.addOneTimePrekeysAsync(any(s), any(store), count);
      return { store: r.store, opks: r.opks, pqopks: r.pqopks };
    },
    publicSignedPrekeys: (s, store) => X.publicSignedPrekeysAsync(any(s), any(store)) as Promise<{ spk: unknown; pqspk: unknown }>,
    releaseVaultKeys: (before, after) => X.releaseVaultKeys(any(before), any(after)),
    openSealed: async (s, store, p) => {
      const st = any(store);
      const pick = (e: any) => (e ? (String(e.seed || "").startsWith("vault:") ? e.seed : e.dk) : null);
      const pqSecretById = (id: string) => (st.pqspk?.id === id ? pick(st.pqspk) : pick(st.retired?.pqspks?.find((k: any) => k.id === id)));
      return SS.openSealedMessageAsync({ envelope: p.envelope, keys: { deviceId: p.deviceId, ikPriv: any(s).ikPriv, pqSecretById } as any, roots: p.roots as any, now: new Date(p.now) });
    },
    initiate: (p) => X.initiateAsync({ self: any(p.self), bundle: any(p.bundle), expectedResponder: any(p.expectedResponder), plaintext: plainOf(p.plaintext) }) as Promise<{ state: unknown; message: unknown }>,
    respond: (p) => X.respondAsync({ self: any(p.self), store: any(p.store), message: any(p.message), expectedInitiator: any(p.expectedInitiator), now: new Date(p.now) }) as Promise<{ plaintext: string; state: unknown; store: unknown }>,
    encrypt: (state, plaintext) => R.encryptAsync(any(state), plainOf(plaintext)),
    decrypt: (state, message) => R.decryptAsync(any(state), any(message)),
    acceptDistribution: async (p) => {
      if (p.kind === "initial") {
        const out = await X.respondAsync({ self: any(p.self), store: any(p.store), message: any(p.message), expectedInitiator: any(p.expectedInitiator), now: new Date(p.now) });
        return { state: out.state, store: out.store, chain: acceptInner(out.plaintext, p.expect) };
      }
      const out = await R.decryptAsync(any(p.state), any(p.message));
      return { state: out.state, chain: acceptInner(out.plaintext, p.expect) };
    },
    newSenderChain: async (p) => (await G.newSenderChain(p)).own,
    encryptGroup: (own, plaintext) => G.encryptGroup(any(own), plaintext),
    decryptGroup: (chain, m) => G.decryptGroup(any(chain), any(m)),
    decryptGroupV0: async (chain, m, identity) => G.decryptGroupV0(any(chain), any(m), any(identity)),
    newFrankingEphemeral: () => F.newFrankingEphemeral(),
    frankMessage: (p) => F.frankMessage({ token: any(p.token), ephemeral: any(p.ephemeral), fields: any(p.fields) }),
    sacNewHolder: async () => ({ hs: toB64(SAC.generateHolderSecret()) }),
    sacRequest: async (holder) => {
      const pending = await SAC.requestCredential(fromB64(any(holder).hs));
      return { commitment: pending.commitment, pending };
    },
    sacFinalize: (holder, pending, p) => SAC.finalizeCredential({ holderSecret: fromB64(any(holder).hs), pending: any(pending), response: any(p.response), issuer: p.issuer, expect: any(p.expect) }),
    sacPresent: (credential, holder, binding) => SAC.present({ credential: any(credential), holderSecret: fromB64(any(holder).hs), binding }),
    sacAttributes: (c) => (isSealed(c) ? ((c.m.attributes as Record<string, unknown>) ?? null) : (any(c)?.attributes ?? null)),
    backupNewKey: async () => ({ k: toB64(randomBytes(32)) }),
    backupUnwrap: async (wrapKey, wrapped, userId) => ({ k: toB64(RK.unwrapBackupKey(fromB64(wrapKey), wrapped, userId)) }),
    backup: async (bk, fn, p) => {
      const backupKey = fromB64(any(bk).k);
      const epochKey = () => BE.deriveEpochBackupKey({ backupKey, supplemental: fromB64(p.supplemental), userId: p.userId, epoch: p.epoch });
      try {
        switch (fn) {
          case "wrap": return RK.wrapBackupKey(fromB64(p.wrapKey), backupKey, p.userId);
          case "epochSeal": { const k = epochKey(); try { return RK.sealBackup(k, p.userId, p.version, p.snapshot); } finally { k.fill(0); } }
          case "epochOpen": { const k = epochKey(); try { return RK.openBackup(k, p.userId, p.body); } finally { k.fill(0); } }
          case "legacyOpen": return RK.openBackup(backupKey, p.userId, p.sealed);
          case "sealManifest": return BE.sealManifest({ backupKey, userId: p.userId, epoch: p.epoch, counter: p.counter, chunks: p.chunks, anchoredCounter: p.anchoredCounter });
          case "verifyManifest": return BE.verifyManifest({ backupKey, manifest: p.manifest, userId: p.userId, minCounter: p.minCounter });
          case "sealHead": return BE.sealBackupHead({ backupKey, userId: p.userId, manifest: p.manifest, previous: p.previous });
          case "verifyHead": return BE.verifyBackupHead({ backupKey, userId: p.userId, head: p.head });
          case "headIndex": return BE.backupHeadIndex(backupKey, p.userId);
          default: throw new SecretOpsError("op");
        }
      } finally {
        backupKey.fill(0);
      }
    },
  };
}

/* ------------------------------ host side ----------------------------------------------------- */

export type HostEnv = {
  /** 32-byte per-installation sealing key (native: Keychain item wrapped by the Secure Enclave / Keystore AES-GCM). */
  sealKey: Uint8Array;
  /** Optional native key vault reachable from INSIDE the host (identity / prekey / call-signing keys). */
  vault?: KeyVault | null;
};
type Req = { id?: string; op: string; args: unknown[]; counters?: Record<string, number> };

/** Which positional arguments are sealed inputs, and which result paths are sealed outputs, per operation. */
const SPEC: Record<string, { in: Record<number, SealedKind | `${SealedKind}?` | "plain"> | ((args: unknown[]) => void); out: Record<string, SealedKind> | SealedKind | null; derive?: string }> = {
  newIdentity: { in: {}, out: "identity" },
  migrateIdentity: { in: {}, out: "identity" }, // arg 0 is the legacy PLAIN identity (one-time migration)
  adoptPlain: { in: {}, out: null },             // special-cased below
  publicIdentity: { in: { 0: "identity" }, out: null },
  signCapabilities: { in: { 0: "identity" }, out: null },
  signHybrid: { in: { 2: "identity" }, out: null },
  generatePrekeys: { in: { 0: "identity" }, out: { store: "prekeys" } },
  rotateSignedPrekeys: { in: { 0: "identity", 1: "prekeys" }, out: { store: "prekeys" }, derive: "1" },
  addOneTimePrekeys: { in: { 0: "identity", 1: "prekeys" }, out: { store: "prekeys" }, derive: "1" },
  publicSignedPrekeys: { in: { 0: "identity", 1: "prekeys" }, out: null },
  releaseVaultKeys: { in: { 0: "prekeys", 1: "prekeys" }, out: null },
  openSealed: { in: { 0: "identity", 1: "prekeys" }, out: null },
  initiate: { in: { 0: "plain" }, out: { state: "session" } },
  respond: { in: { 0: "plain" }, out: { state: "session", store: "prekeys" } },
  encrypt: { in: { 0: "session", 1: "plain" }, out: { state: "session" }, derive: "0" },
  decrypt: { in: { 0: "session" }, out: { state: "session" }, derive: "0" },
  acceptDistribution: { in: { 0: "plain" }, out: { state: "session", store: "prekeys", chain: "gchain" } },
  newSenderChain: { in: {}, out: "gchain" },
  encryptGroup: { in: { 0: "gchain" }, out: { state: "gchain" }, derive: "0" },
  decryptGroup: { in: { 0: "gchain" }, out: { state: "gchain" }, derive: "0" },
  decryptGroupV0: { in: { 0: "gchain" }, out: { state: "gchain" }, derive: "0" },
  newFrankingEphemeral: { in: {}, out: "franking" },
  frankMessage: { in: { 0: "plain" }, out: null },
  sacNewHolder: { in: {}, out: "sacholder" },
  sacRequest: { in: { 0: "sacholder" }, out: { pending: "sacpending" } },
  sacFinalize: { in: { 0: "sacholder", 1: "sacpending" }, out: "saccred" },
  sacPresent: { in: { 0: "saccred", 1: "sacholder" }, out: null },
  backupNewKey: { in: {}, out: "backupkey" },
  backupUnwrap: { in: {}, out: "backupkey" },
  backup: { in: { 0: "backupkey" }, out: null },
};
export const SECRET_OPS = Object.keys(SPEC);

function metaOf(kind: SealedKind, obj: any): Record<string, unknown> {
  switch (kind) {
    case "session": return { retired: R.isRetired(obj) };
    case "prekeys": return { spkCreatedAt: obj?.spk?.createdAt ?? null };
    case "gchain": return { v: obj?.v ?? null, iteration: Number(obj?.iteration ?? 0) };
    case "identity": return { vault: isVaultRef(obj?.ikPriv), pub: obj?.pub ?? null };
    case "franking": return { publicKey: obj?.publicKey ?? null };
    case "sacholder": return {};
    case "sacpending": return {};
    case "saccred": return { kid: obj?.kid ?? null, attributes: obj?.attributes ?? null };
    case "backupkey": return {};
  }
}

/**
 * The isolated host. `handle` takes and returns JSON strings (the only thing that crosses the realm boundary).
 * Every request runs strictly one at a time (atomic state transitions; the engine also serializes per session).
 */
export function createIsolatedHost(env: HostEnv) {
  if (!(env.sealKey instanceof Uint8Array) || env.sealKey.length !== 32) throw new SecretOpsError("seal_key");
  const key = env.sealKey.slice();
  const ops = directSecretOps() as unknown as Record<string, (...a: unknown[]) => Promise<any>>;
  const aad = (e: Omit<SealedEnvelope, "n" | "c">) => utf8ToBytes(canonicalize({ v: e.v, k: e.k, s: e.s, g: e.g, m: e.m }));
  const seal = (kind: SealedKind, obj: unknown, lineage?: { s: string; g: number }): SealedEnvelope => {
    const head = { v: SEALED_ENVELOPE, k: kind, s: lineage?.s ?? bytesToHex(randomBytes(16)), g: (lineage?.g ?? 0) + 1, m: metaOf(kind, obj) } as const;
    const n = randomBytes(24);
    const c = xchacha20poly1305(key, n, aad(head)).encrypt(utf8ToBytes(JSON.stringify(obj)));
    return { ...head, m: { ...head.m }, n: toB64(n), c: toB64(c) };
  };
  const open = (e: unknown, kind: SealedKind, counters: Record<string, number>): any => {
    if (!isSealed(e) || e.k !== kind || !/^[0-9a-f]{32}$/.test(e.s) || !Number.isSafeInteger(e.g) || e.g < 1) throw new SecretOpsError("sealed_format", `Expected a sealed ${kind}.`);
    const committed = counters[e.s] ?? 0;
    if (e.g < committed) throw new SecretOpsError("sealed_rollback", "This state is older than one already committed.");
    let pt: Uint8Array;
    try {
      pt = xchacha20poly1305(key, fromB64(e.n), aad(e)).decrypt(fromB64(e.c));
    } catch {
      throw new SecretOpsError("sealed_auth", "The sealed state does not open on this installation.");
    }
    return JSON.parse(utf8Decode(pt));
  };
  // A sealed value may sit in a plain argument object (e.g. initiate({ self, ... })). Known fields only.
  const PLAIN_FIELDS: Record<string, SealedKind> = { self: "identity", store: "prekeys", state: "session", distributionOf: "gchain", ephemeral: "franking" };
  const unsealDeep = (value: any, counters: Record<string, number>, lineage: Map<string, { s: string; g: number }>): any => {
    if (!value || typeof value !== "object" || Array.isArray(value) || isSealed(value)) return value;
    const out: any = { ...value };
    for (const [field, kind] of Object.entries(PLAIN_FIELDS)) {
      if (isSealed(out[field])) {
        lineage.set(field, { s: out[field].s, g: out[field].g });
        out[field] = open(out[field], kind, counters);
      }
    }
    if (out.plaintext && typeof out.plaintext === "object") out.plaintext = unsealDeep(out.plaintext, counters, lineage);
    return out;
  };
  let queue: Promise<unknown> = Promise.resolve();
  const run = async (req: Req): Promise<unknown> => {
    const spec = SPEC[req.op];
    if (!spec || !Array.isArray(req.args)) throw new SecretOpsError("op", "Operation not allowed.");
    const counters = req.counters && typeof req.counters === "object" ? req.counters : {};
    if (req.op === "migrateIdentity") {
      // The legacy plain identity (JS-readable before this version) is moved into vault/host protection once.
      const plain = req.args[0] as any;
      if (isSealed(plain)) return plain;
      const migrated = env.vault ? await ops.migrateIdentity(plain, String(req.args[1])).catch(() => plain) : plain;
      return seal("identity", migrated);
    }
    if (req.op === "adoptPlain") {
      const kind = req.args[0] as SealedKind;
      if (!["session", "prekeys", "gchain", "franking", "sacholder", "saccred", "backupkey"].includes(kind)) throw new SecretOpsError("op");
      if (kind === "backupkey" && !isSealed(req.args[1])) {
        // Legacy backup key (base64, 32 bytes) kept in SecureStore before 0.10.0.
        const raw = fromB64(String(req.args[1] ?? ""));
        if (raw.length !== 32) throw new SecretOpsError("backup_key");
        return seal("backupkey", { k: toB64(raw) });
      }
      if (kind === "sacholder" && !isSealed(req.args[1])) {
        // Legacy holder secret (hex, 48 bytes) kept in SecureStore before 0.10.0.
        const hex = String(req.args[1] ?? "");
        if (!/^[0-9a-f]{96}$/.test(hex)) throw new SecretOpsError("sac_holder");
        return seal("sacholder", { hs: toB64(Uint8Array.from(hex.match(/../g)!, (x) => parseInt(x, 16))) });
      }
      return isSealed(req.args[1]) ? req.args[1] : seal(kind, req.args[1]);
    }
    const lineage = new Map<string, { s: string; g: number }>();
    const args = req.args.map((a, i) => {
      const k = (spec.in as Record<number, string>)[i];
      if (k === "plain") return unsealDeep(a, counters, lineage);
      if (k) {
        lineage.set(String(i), { s: (a as SealedEnvelope).s, g: (a as SealedEnvelope).g });
        // releaseVaultKeys: arg 0 is the store just replaced (already committed past); it only lets the host destroy
        // vault keys that the CURRENT store (arg 1, rollback-checked) no longer references.
        return open(a, k.replace("?", "") as SealedKind, req.op === "releaseVaultKeys" && i === 0 ? {} : counters);
      }
      if (isSealed(a)) throw new SecretOpsError("sealed_position");
      return a;
    });
    const result = await ops[req.op](...args);
    const out = spec.out;
    if (!out) return result;
    if (typeof out === "string") return seal(out, result);
    const sealedResult: any = { ...result };
    for (const [field, kind] of Object.entries(out)) {
      if (result?.[field] === undefined) continue;
      // Updated objects keep their lineage (scope) and advance the generation; new objects start a lineage.
      const from = spec.derive !== undefined ? lineage.get(spec.derive) : field === "store" ? lineage.get("store") : field === "state" ? lineage.get("state") : undefined;
      sealedResult[field] = seal(kind, result[field], from);
    }
    return sealedResult;
  };
  return {
    protocol: SECRET_OPS_HOST_PROTOCOL,
    async handle(json: string): Promise<string> {
      let req: Req;
      try {
        req = decode(JSON.parse(json));
      } catch {
        return JSON.stringify({ ok: false, code: "request" });
      }
      const job = queue.then(() => run(req));
      queue = job.catch(() => undefined);
      try {
        return JSON.stringify({ id: req.id, ok: true, result: encode(await job) });
      } catch (error: any) {
        return JSON.stringify({ id: req.id, ok: false, code: String(error?.code || "error"), message: String(error?.message || "").slice(0, 200) });
      }
    },
    /** Account wipe inside the host (the native side also deletes the stored key). */
    destroy() {
      key.fill(0);
    },
  };
}

/* Binary values cross the boundary as {$b64: "..."}; everything else is JSON. */
function encode(v: any): any {
  if (v instanceof Uint8Array) return { $b64: toB64(v) };
  if (Array.isArray(v)) return v.map(encode);
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).filter(([, x]) => typeof x !== "function").map(([k, x]) => [k, encode(x)]));
  return v;
}
function decode(v: any): any {
  if (Array.isArray(v)) return v.map(decode);
  if (v && typeof v === "object") {
    if (typeof v.$b64 === "string" && Object.keys(v).length === 1) return fromB64(v.$b64);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, decode(x)]));
  }
  return v;
}

/* ------------------------------ client side ---------------------------------------------------- */

/**
 * Client for an isolated host. `transport` sends one request JSON and returns the response JSON. The native layer
 * adds `counters` (committed generations of the scopes listed in `scopes`) before the request reaches the host, and
 * implements `commit` itself (the host never sees commits, so app-realm code cannot lower a counter).
 */
export function hostSecretOps(transport: (requestJson: string) => Promise<string>, opts: { commit?: (scopes: { s: string; g: number }[]) => Promise<void> } = {}): SecretOps & { adopt(kind: SealedKind, obj: unknown): Promise<unknown>; commit(...objects: unknown[]): Promise<void> } {
  let seq = 0;
  const scopesIn = (v: any, acc: { s: string; g: number }[] = [], depth = 0): { s: string; g: number }[] => {
    if (depth > 4 || !v || typeof v !== "object") return acc;
    if (isSealed(v)) acc.push({ s: v.s, g: v.g });
    else for (const x of Array.isArray(v) ? v : Object.values(v)) scopesIn(x, acc, depth + 1);
    return acc;
  };
  const call = async (op: string, ...args: unknown[]): Promise<any> => {
    const id = String(++seq);
    const scopes = scopesIn(args).map((x) => x.s);
    const res = JSON.parse(await transport(JSON.stringify({ id, op, args: encode(args), scopes })));
    if (!res?.ok) throw new SecretOpsError(String(res?.code || "host_error"), res?.message || undefined);
    return decode(res.result);
  };
  const meta = (x: unknown) => (isSealed(x) ? x.m : null);
  const self = {
    isolated: true,
    isSealed: (x: unknown) => isSealed(x),
    isRetired: (s: unknown) => (isSealed(s) ? s.m.retired === true : R.isRetired(s)),
    spkCreatedAt: (store: unknown) => (meta(store)?.spkCreatedAt as string | null) ?? (store as any)?.spk?.createdAt ?? null,
    chainIteration: (c: unknown) => Number(meta(c)?.iteration ?? (c as any)?.iteration ?? 0),
    chainVersion: (own: unknown) => (meta(own)?.v as string | null) ?? (own as any)?.v ?? null,
    identityIsolated: (s: unknown) => isSealed(s),
    frankingPublic: (e: unknown) => ((meta(e)?.publicKey as any) ?? (e as any)?.publicKey),
    scopesOf: (...objects: unknown[]) => scopesIn(objects),
    async adopt(kind: SealedKind, obj: unknown) {
      return isSealed(obj) ? obj : call("adoptPlain", kind, obj);
    },
    async commit(...objects: unknown[]) {
      const scopes = scopesIn(objects);
      if (scopes.length && opts.commit) await opts.commit(scopes);
    },
  } as any;
  self.sacAttributes = (c: unknown) => (isSealed(c) ? ((c.m.attributes as Record<string, unknown>) ?? null) : ((c as any)?.attributes ?? null));
  for (const op of SECRET_OPS) if (op !== "adoptPlain") self[op] = (...args: unknown[]) => call(op, ...args);
  return self;
}

/* ------------------------------ composite vault (older iOS) ----------------------------------- */

/**
 * A vault whose kinds are split between a native vault (`nativeKinds`) and a software vault inside the host whose keys
 * are persisted SEALED by the native side (`store`). Used where the platform has native classical algorithms but no
 * native ML-KEM / ML-DSA (iOS 16.4-25): classical keys stay native; PQ keys never enter the React Native realm.
 */
export function compositeKeyVault(nativeVault: KeyVault, nativeKinds: VaultKind[], software: KeyVault): KeyVault {
  const route = new Map<string, KeyVault>();
  const pick = (kind: VaultKind) => (nativeKinds.includes(kind) ? nativeVault : software);
  const by = (h: string) => {
    const v = route.get(h);
    if (!v) throw new VaultError("vault_handle", "Unknown key handle.");
    return v;
  };
  const remember = async (v: KeyVault, p: Promise<{ handle: string; publicKey: Uint8Array }>) => {
    const r = await p;
    route.set(r.handle, v);
    return r;
  };
  return {
    info: async (): Promise<VaultInfo> => {
      const a = await nativeVault.info();
      return { name: `${a.name}+host-software`, storage: a.storage, nativeAlgorithms: nativeKinds, notes: `${nativeKinds.join(",")} native; others in the isolated host (software, sealed at rest)` };
    },
    generate: (kind, o) => remember(pick(kind), pick(kind).generate(kind, o)),
    importKey: (kind, s, o) => remember(pick(kind), pick(kind).importKey(kind, s, o)),
    publicKey: (h) => by(h).publicKey(h),
    x25519: (h, p) => by(h).x25519(h, p),
    sign: (h, m) => by(h).sign(h, m),
    mlKemDecapsulate: (h, c) => by(h).mlKemDecapsulate(h, c),
    destroy: async (h) => {
      const v = route.get(h);
      if (v) await v.destroy(h);
      route.delete(h);
    },
    find: async (label) => {
      for (const v of [nativeVault, software]) {
        const h = await v.find(label);
        if (h) {
          route.set(h, v);
          return h;
        }
      }
      return null;
    },
  };
}

/**
 * Conformance of a host (run by the app before activating it): round trips, rollback refusal, wrong-kind refusal,
 * no plaintext-returning operation. Returns null on success or the failing check.
 */
export async function checkSecretOpsHost(ops: ReturnType<typeof hostSecretOps>): Promise<string | null> {
  try {
    const own = await ops.newSenderChain({ groupId: "0".repeat(32), epoch: 1, sender: { userId: "u", deviceId: "d" } });
    if (!isSealed(own) || JSON.stringify(own).includes("\"ck\"")) return "sealed_output";
    const a = await ops.encryptGroup(own, "conformance");
    if (!isSealed(a.state) || a.state.s !== (own as SealedEnvelope).s || a.state.g !== (own as SealedEnvelope).g + 1) return "lineage";
    await ops.commit(a.state);
    let refused = "";
    try {
      await ops.encryptGroup(own, "rollback");
    } catch (e: any) {
      refused = e?.code;
    }
    if (refused !== "sealed_rollback") return "rollback";
    try {
      await ops.decrypt(own, {});
      return "kind";
    } catch (e: any) {
      if (e?.code !== "sealed_format") return "kind";
    }
    for (const forbidden of ["unseal", "export", "exportKey", "dump"]) if (forbidden in (ops as object)) return "export_api";
    return null;
  } catch (error: any) {
    return `error:${error?.code || error?.message || error}`;
  }
}
