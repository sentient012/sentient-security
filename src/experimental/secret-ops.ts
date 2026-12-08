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
import * as RS from "./ratchet-state.js";
import * as G from "./group-sender-keys.js";
import * as SS from "./sealed-sender.js";
import * as F from "./franking.js";
import * as SAC from "./anon-credential.js";
import * as AM from "./anon-membership.js";
import * as AM2 from "./anon-membership-v2.js";
import * as HY from "../hybrid-v1/index.js";
import * as BCK from "../business/conversation-keys.js";
import * as CH from "../call/handshake.js";
import { CallRekeyer, keyIndexForEpoch } from "../call/rekey.js";
import * as RK from "../recovery/keys.js";
import * as BE from "../recovery/backup-epochs.js";
import { FRAME_CAPABILITY_RE, FRAME_PROVIDER_ID_RE, isVaultRef, keyVault, type KeyVault, type VaultInfo, type VaultKind, VaultError } from "./key-vault.js";

export const SEALED_ENVELOPE = "sentient-sealed-v1" as const;
export const SECRET_OPS_HOST_PROTOCOL = "sentient-secret-ops-host-v1" as const;
export type VaultReferenceCensus = {
  name: "host-sealed-stores";
  complete: boolean;
  handles: string[];
  stores: number;
  refused: number;
};

/** Every vault handle referenced anywhere inside `value` (handles only, `vault:` prefix removed), bounded walk. */
export function collectVaultHandles(value: unknown, into: Set<string> = new Set(), depth = 0): Set<string> {
  if (depth > 32) throw new SecretOpsError("census_depth", "Store nesting exceeds the census bound.");
  if (typeof value === "string") {
    if (isVaultRef(value)) into.add(value.slice("vault:".length));
  } else if (Array.isArray(value)) {
    for (const entry of value) collectVaultHandles(entry, into, depth + 1);
  } else if (value && typeof value === "object") {
    for (const entry of Object.values(value as Record<string, unknown>)) collectVaultHandles(entry, into, depth + 1);
  }
  return into;
}

const MAX_CENSUS_STORES = 4096;

export type SealedKind = "identity" | "prekeys" | "session" | "gchain" | "franking" | "sacholder" | "sacpending" | "saccred" | "backupkey" | "pgmcred" | "histkeys";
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
/**
 * Public identity of a (sealed or plain) historical key set: the credential and the device key id an envelope must
 * name. Read from authenticated envelope metadata, so matching an envelope to a key never opens the key.
 */
export function hybridV1KeyInfo(keys: unknown): { credentialId: string; deviceKeyId: string } | null {
  if (isSealed(keys)) {
    const m = keys.m ?? {};
    const deviceKeyId = typeof m.deviceKeyId === "string" ? m.deviceKeyId : "";
    const credentialId = typeof m.credentialId === "string" ? m.credentialId : "";
    return deviceKeyId || credentialId ? { credentialId, deviceKeyId } : null;
  }
  const k = keys as { credentialId?: unknown; deviceKeyId?: unknown } | null;
  if (!k || typeof k !== "object" || typeof k.deviceKeyId !== "string" || !k.deviceKeyId) return null;
  return { credentialId: String(k.credentialId ?? ""), deviceKeyId: k.deviceKeyId };
}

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
  /**
   * Category I10 (I13-AUD-11): which key-vault handles the given stores reference. Read-only: opens (isolated host) or
   * reads (direct) each store, collects every `vault:<32 hex>` string, and returns handles only — never key material,
   * never store contents. `complete` is false when any supplied store could not be opened (rollback, wrong kind,
   * foreign installation), so a planner treats the census as BLOCKED rather than as "nothing referenced".
   */
  vaultReferenceCensus(stores: unknown[]): Promise<VaultReferenceCensus>;
  openSealed(secrets: unknown, store: unknown, params: { envelope: unknown; roots: unknown[]; now: string; deviceId: string }): Promise<{ certificate: any; content: any }>;

  initiate(params: { self: unknown; bundle: unknown; expectedResponder: unknown; plaintext: SessionPlain }): Promise<{ state: unknown; message: unknown }>;
  respond(params: { self: unknown; store: unknown; message: unknown; expectedInitiator: unknown; now: string }): Promise<{ plaintext: string; state: unknown; store: unknown }>;
  encrypt(state: unknown, plaintext: SessionPlain): Promise<{ state: unknown; message: unknown }>;
  decrypt(state: unknown, message: unknown): Promise<{ state: unknown; plaintext: string }>;
  /**
   * Category J / CRV-02: retention maintenance for one session state.
   *
   * Applies the same retention migration `readRatchetState` applies on load (expired skipped message keys, receive
   * chains older than the retained epoch window) and validates the result, WITHOUT encrypting, decrypting or
   * advancing the ratchet. In the isolated host this is the ONLY way a sealed session can be swept: the host opens
   * the envelope, normalizes a copy, re-seals it with the same lineage (scope + next generation), and returns the
   * sealed envelope plus public counters. Plain key material never crosses back to the caller, and no operation here
   * returns a key, a chain key or a root key.
   *
   * `changed` is false when the state already satisfied retention, so a consumer can skip the write entirely (no
   * unnecessary re-seal, no generation churn, no session re-establishment).
   */
  maintainSession(state: unknown, params: { now: number }): Promise<SessionMaintenance>;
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

  /**
   * Anonymous group membership credentials (sentient-pgm-v1): the holder secret and the stored credentials never leave
   * the host. The host returns only the public holder commitment, the presentation and a per-scope pseudonym inside it.
   */
  pgmNewHolder(params: { groupId: string; seed: string }): Promise<unknown>;
  pgmCommitment(holder: unknown): Promise<string>;
  pgmAccept(holder: unknown, params: { credential: unknown; issuer: unknown }): Promise<unknown>;
  pgmPresent(holder: unknown, binding: { aud: string; scope: string; request: string }, index?: number): Promise<AM.MembershipPresentation>;
  /** Wipe the holder secret and every stored credential; returns the emptied state the device must persist. */
  pgmWipe(holder: unknown): Promise<unknown>;
  /**
   * Anonymous group membership credentials, current protocol (sentient-pgm-v2): the holder secret AND the per-member
   * tag key never leave the host. The host returns the two public commitments, the presentation (with its optional
   * verifiable-encryption disclosure) and the sealed membership record. It never returns a private scalar.
   */
  pgmV2NewHolder(params: { groupId: string; seed: string }): Promise<unknown>;
  pgmV2Commitment(holder: unknown): Promise<AM2.HolderCommitment>;
  pgmV2Accept(holder: unknown, params: { credential: unknown; issuer: unknown; record?: unknown }): Promise<unknown>;
  pgmV2Present(holder: unknown, binding: { aud: string; scope: string; request: string }, opts?: { index?: number; revoke?: boolean }): Promise<AM2.MembershipPresentation>;
  pgmV2SealRecord(holder: unknown, params: { issuer: unknown; aud: string; epoch: number }): Promise<AM2.TagRecord>;
  pgmV2Wipe(holder: unknown): Promise<unknown>;
  /** Public attributes of a (sealed or plain) credential. */
  sacAttributes(credential: unknown): Record<string, unknown> | null;

  /**
   * Historical sentient-hybrid-v1 decryption (ENG-05 / SNT-011-16), DECRYPT-ONLY. The historical X25519 private key,
   * the ML-KEM seed and the message key derived from them never leave the host: the only result is the plaintext the
   * authorized user already has a ciphertext for. There is deliberately no operation that encrypts with the retired
   * protocol — the protocol's encryption entry points are not reachable from here at all.
   */
  hybridV1Decrypt(keys: unknown, params: HistoricalDecryptParams): Promise<{ plaintext: string }>;
  /**
   * Business conversation-key wraps addressed to a HISTORICAL device key (Android keyring restore). Returns the epoch
   * conversation keys only; the KEM private key that opened them stays in the host.
   */
  hybridV1OpenWraps(keys: unknown, params: { state: unknown; recipientKind: string; recipientKeyId: string }): Promise<{ epochs: { epoch: number; key: string }[]; failures: { epoch: number; code: string }[] }>;
  /** Public identity of a (sealed or plain) historical key set. Never secret material. */
  hybridV1KeyInfo(keys: unknown): { credentialId: string; deviceKeyId: string } | null;
  /** Wipe the historical key material (best effort) and return the emptied state the device must persist. */
  hybridV1Wipe(keys: unknown): Promise<unknown>;

  /** Backup key (history backups): generated, unwrapped and used only in the host. */
  backupNewKey(): Promise<unknown>;
  backupUnwrap(wrapKey: string, wrapped: string, userId: string): Promise<unknown>;
  backup(backupKey: unknown, fn: BackupFn, params: Record<string, any>): Promise<any>;

  /**
   * Call media (0.11.0). The call handshake, its ephemeral private keys, the media base key and every rekey key live
   * inside the host; the results are wire messages (public) and the security state. `callMediaInstall` CREATES the
   * call's native WebRTC frame key provider (SNT-012-01: ownership is bound at creation, by native code, for this
   * host's confirmed `callId` and `role`), installs the media key into it, and never returns key bytes.
   */
  callMediaCreate(params: CallMediaCreateParams): Promise<CallMediaCreateResult>;
  callMediaStep(params: CallMediaStepParams): Promise<CallMediaStepResult>;
  callMediaInstall(params: { handshakeId: string; keyIndex?: number }): Promise<{ installed: true; keyIndex: number; epoch: number; providerId: string }>;
  /**
   * 0.12.0 (SNT-012-01B): attach this call's frame cryptor to one of its media pipelines. The host holds the only
   * authorization (the native capability), so the realm cannot attach one call's provider to another call's sender or
   * receiver; native code additionally validates the call/peer/provider binding. Returns the native cryptor id.
   */
  callMediaAttach(params: { handshakeId: string; peerConnectionId: number; rtpId: string; type: "sender" | "receiver"; participantId?: string }): Promise<{ cryptorId: string }>;
  callMediaRekey(params: { handshakeId: string; message?: unknown; force?: boolean }): Promise<{ message: unknown | null; epoch: number; keyIndex: number }>;
  callMediaEnd(params: { handshakeId: string }): Promise<{ ok: true }>;
}
/** What a retention pass on one session state removed. Public counters only: no key material. */
export type SessionMaintenance = {
  /** The same state under the current retention policy (sealed when this runs in the isolated host). */
  state: unknown;
  /** False when nothing had to be removed; the caller must then not rewrite the row. */
  changed: boolean;
  removed: { skipped: number; receiveChains: number };
};

export type HistoricalDecryptParams = {
  /** The authenticated transcript context the envelope is bound to (public). */
  payload: { threadId: string; senderUserId: string; receiverUserId: string };
  envelope: unknown;
  /** Optional stricter expectation (P-1 binding), checked inside the host. */
  expect?: HY.ExpectedContext;
};
export type BackupFn = "wrap" | "epochSeal" | "epochOpen" | "legacyOpen" | "sealManifest" | "verifyManifest" | "sealHead" | "verifyHead" | "headIndex";

/** Vault refs of this device's call-signing keys (handles are not secrets). */
export type CallMediaSigning = { credentialId: string; deviceKeyId: string; ed25519: string; mlDsa: string };
export type CallMediaCreateParams = {
  callId: string;
  role: "caller" | "callee";
  callerUserId: string;
  calleeUserId: string;
  signing: CallMediaSigning;
  dtlsFingerprints: string[];
  /** The peer's signing bundle when it is already known (callee at accept time); public data. */
  peerBundle?: unknown;
  /** The caller's own local binding decision on that bundle (user/roster/attestation policy). */
  peerAccepted?: boolean;
};
export type CallMediaCreateResult = { handshakeId: string; message: unknown | null; state: CH.CallPqcSecurityState };
export type CallMediaStepParams = { handshakeId: string; step: "accept" | "confirm" | "confirmed" | "finish"; message: unknown; peerBundle?: unknown; peerAccepted?: boolean };
export type CallMediaStepResult = { message: unknown | null; state: CH.CallPqcSecurityState; secure: boolean };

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

  // ---- call media (host-side state) -------------------------------------------------------------------
  // Everything here stays in this realm: the handshake object owns its ephemeral private keys (vault handles) and
  // the derived media key; the rekeyer owns K(n). Nothing below returns a key, and the only route a key takes out of
  // this realm is the native frame-key install, which returns a boolean.
  type CallMediaSession = {
    handshake: CH.CallPqcHandshake;
    callId: string;
    role: "caller" | "callee";
    peerBundle: unknown;
    peerAccepted: boolean;
    media: Uint8Array | null;
    providerId: string | null;
    /** Native capability authorizing installs for this call's provider (SNT-012-01). Never leaves the host. */
    capability: string | null;
    /** One install at a time per call, so two racing requests cannot both win the provider binding. */
    installing: boolean;
    rekeyer: CallRekeyer | null;
  };
  const calls = new Map<string, CallMediaSession>();
  /**
   * This host instance's own random id (SNT-012-01). Native binds every provider it creates to it and drops the
   * capabilities minted by an earlier instance, so a restarted host inherits no live authorization even if the
   * asynchronous teardown below was interrupted.
   */
  const hostSession = bytesToHex(randomBytes(16));
  const releaseFrameProvider = async (capability: string | null) => {
    if (!capability) return;
    try {
      const v = keyVault();
      if (typeof v.frameReleaseProvider === "function") await v.frameReleaseProvider(capability);
    } catch {
      /* the capability is already unusable once the host session is gone */
    }
  };
  const callOf = (id: unknown): CallMediaSession => {
    const e = typeof id === "string" ? calls.get(id) : undefined;
    if (!e) throw new SecretOpsError("call_media_unknown", "That call is not open in the isolated host.");
    return e;
  };
  const wipeCall = (e: CallMediaSession) => {
    e.rekeyer?.dispose();
    e.rekeyer = null;
    e.media?.fill(0);
    e.media = null;
    const r = e.handshake.getResult();
    if (r?.mediaBaseKey instanceof Uint8Array) r.mediaBaseKey.fill(0);
  };
  const callMediaCreate = async (p: CallMediaCreateParams): Promise<CallMediaCreateResult> => {
    const callId = String(p?.callId ?? "");
    const role = p?.role;
    if (!/^[A-Za-z0-9:_.-]{1,128}$/.test(callId) || (role !== "caller" && role !== "callee")) throw new SecretOpsError("call_media_params");
    for (const v of [p?.callerUserId, p?.calleeUserId, p?.signing?.deviceKeyId]) {
      if (typeof v !== "string" || v.length === 0 || v.length > 128) throw new SecretOpsError("call_media_params");
    }
    if (!isVaultRef(p?.signing?.ed25519) || !isVaultRef(p?.signing?.mlDsa)) throw new SecretOpsError("call_media_signing", "Call-signing keys must be key-vault handles.");
    const entry = {
      callId,
      role,
      peerBundle: p.peerBundle ?? null,
      peerAccepted: p.peerAccepted !== false,
      media: null,
      providerId: null,
      capability: null,
      installing: false,
      rekeyer: null,
    } as unknown as CallMediaSession;
    entry.handshake = new CH.CallPqcHandshake({
      role,
      callId,
      callerUserId: p.callerUserId,
      calleeUserId: p.calleeUserId,
      localIdentity: {
        credentialId: String(p.signing.credentialId ?? ""),
        deviceKeyId: p.signing.deviceKeyId,
        ed25519PrivateKey: new Uint8Array(0),
        ed25519PublicKey: new Uint8Array(0),
        mlDsaSeed: new Uint8Array(0),
        mlDsaSecretKey: new Uint8Array(0),
        mlDsaPublicKey: new Uint8Array(0),
        vault: { ed25519: p.signing.ed25519, mlDsa: p.signing.mlDsa },
      },
      // The peer's bundle is supplied by the caller (public data); the host never fetches anything itself.
      getPeerBundle: async () => entry.peerBundle as CH.DeviceCallSigningKeyBundle | null,
      expectPeer: () => entry.peerAccepted !== false,
      localDtlsFingerprints: () => (Array.isArray(p.dtlsFingerprints) ? p.dtlsFingerprints.slice(0, 8).map(String) : []),
    });
    const handshakeId = bytesToHex(randomBytes(16));
    calls.set(handshakeId, entry);
    const message = role === "caller" ? await entry.handshake.buildHello() : null;
    return { handshakeId, message, state: entry.handshake.state };
  };
  const callMediaStep = async (p: CallMediaStepParams): Promise<CallMediaStepResult> => {
    const e = callOf(p?.handshakeId);
    if (p?.peerBundle && typeof p.peerBundle === "object") e.peerBundle = p.peerBundle;
    if (typeof p?.peerAccepted === "boolean") e.peerAccepted = p.peerAccepted;
    const m = p?.message;
    let message: unknown = null;
    if (p?.step === "accept") message = await e.handshake.handleHelloBuildAccept(m as any);
    else if (p?.step === "confirm") message = await e.handshake.handleAcceptBuildConfirm(m as any);
    else if (p?.step === "confirmed") message = await e.handshake.handleConfirmBuildConfirmed(m as any);
    else if (p?.step === "finish") message = (await e.handshake.handleConfirmed(m as any)) ? { ok: true } : null;
    else throw new SecretOpsError("call_media_step");
    const result = e.handshake.getResult();
    if (result && !e.media) e.media = (result.mediaBaseKey as Uint8Array).slice();
    return { message, state: e.handshake.state, secure: !!result };
  };
  /**
   * Installs the confirmed media key into the native frame provider that belongs to THIS call (SNT-012-01).
   *
   * The React Native realm supplies nothing here: no provider id, no call id, no role. The host asks the native
   * registry to CREATE the provider for its own confirmed handshake (`frameCreateProvider`), and native code allocates
   * the provider and records its ownership at that instant - before any key exists. The registry returns an opaque,
   * unpredictable capability bound to the provider it just created, which stays here.
   *
   * A provider created anywhere else (by the realm, by another call, by an older host instance) has no capability, and
   * there is no operation that hands one a key: the previous "register this provider id against my call" entry point
   * is gone. A compromised realm therefore cannot give call B's media key to call A's provider - it cannot make a
   * provider that call B owns, and it cannot name one.
   */
  const callMediaInstall = async (p: { handshakeId: string; keyIndex?: number }) => {
    const e = callOf(p?.handshakeId);
    // The install path takes a key index and nothing else: no provider handle, no call id, no role (SNT-012-01). A
    // caller that supplies something that is not a key index is refused rather than silently coerced, so no
    // React Native argument can be reinterpreted as an ownership decision.
    if (p?.keyIndex !== undefined && !Number.isSafeInteger(p.keyIndex)) throw new SecretOpsError("call_media_key_index");
    const keyIndex = Number.isSafeInteger(p?.keyIndex) ? Number(p.keyIndex) : 0;
    if (keyIndex < 0 || keyIndex >= 16) throw new SecretOpsError("call_media_key_index");
    const media = e.media;
    if (!media) throw new SecretOpsError("call_media_not_established", "The handshake has not produced a confirmed media key.");
    const v = keyVault();
    const create = v.frameCreateProvider;
    const install = v.frameInstallKey;
    if (typeof create !== "function" || typeof install !== "function") {
      throw new SecretOpsError("call_media_unsupported", "This build has no native frame-key hand-off.");
    }
    // A repeat for the SAME call is a retry: it must re-prove that the native capability is still live (the provider
    // may have been destroyed since) and it returns the same public provider handle. No caller-supplied id is taken.
    if (e.capability) {
      if (!(await install.call(v, e.capability, keyIndex, media))) throw new SecretOpsError("call_media_install_failed");
      return { installed: true as const, keyIndex, epoch: e.rekeyer!.currentEpoch(), providerId: e.providerId! };
    }
    if (e.installing) throw new SecretOpsError("call_media_install_busy", "Another install is in progress for this call.");
    e.installing = true;
    let capability: string | null = null;
    try {
      const created = await create.call(v, hostSession, e.callId, e.role);
      if (
        !created ||
        typeof created.providerId !== "string" ||
        !FRAME_PROVIDER_ID_RE.test(created.providerId) ||
        typeof created.capability !== "string" ||
        !FRAME_CAPABILITY_RE.test(created.capability)
      ) {
        throw new SecretOpsError("call_media_provider", "The native provider registry refused to create a frame provider.");
      }
      capability = created.capability;
      if (!(await install.call(v, capability, keyIndex, media))) throw new SecretOpsError("call_media_install_failed");
      e.capability = capability;
      e.providerId = created.providerId;
    } catch (error) {
      // A capability that never authorized a successful install is released so a retry can create a provider again.
      if (!e.capability) await releaseFrameProvider(capability);
      throw error;
    } finally {
      e.installing = false;
    }
    const bound = capability as string;
    if (!e.rekeyer) {
      e.rekeyer = new CallRekeyer({
        callId: e.callId,
        role: e.role,
        baseKey: media,
        // Keys are installed natively; moving the senders to an index is done by the call engine (no key material).
        // Rekeying reuses the SAME capability, so the binding survives the key's lifecycle but cannot outlive it.
        target: {
          installKey: async (key, index) => {
            if (e.capability !== bound) throw new SecretOpsError("call_media_provider_bound", "This call's frame provider authorization ended.");
            if (!(await install.call(v, bound, index, key))) throw new SecretOpsError("call_media_install_failed");
          },
          useSendIndex: async () => {},
          dropKey: async () => {},
        },
      });
    }
    return { installed: true as const, keyIndex, epoch: e.rekeyer.currentEpoch(), providerId: e.providerId! };
  };
  /**
   * 0.12.0 (SNT-012-01B): attach this call's frame cryptor to a media pipeline.
   *
   * The realm supplies only the media TARGET (peer connection id, sender/receiver id). It never supplies, and cannot
   * supply, the provider: that is resolved from the call's own native capability, which stays in the host. Native code
   * then validates that the peer connection is not already bound to a different Sentient call, that the provider is not
   * attached to a different peer connection, and that the sender/receiver really exists on that peer connection. A
   * refusal throws, so the call engine keeps media withheld instead of falling back to an unprotected path.
   */
  const callMediaAttach = async (p: { handshakeId: string; peerConnectionId: number; rtpId: string; type: "sender" | "receiver"; participantId?: string }) => {
    const e = callOf(p?.handshakeId);
    const capability = e.capability;
    if (!capability) throw new SecretOpsError("call_media_not_installed", "Install this call's media key before attaching frame cryptors.");
    if (!Number.isSafeInteger(p?.peerConnectionId) || Number(p.peerConnectionId) < 0) throw new SecretOpsError("call_media_params");
    if (typeof p?.rtpId !== "string" || p.rtpId.length === 0 || p.rtpId.length > 128) throw new SecretOpsError("call_media_params");
    if (p?.type !== "sender" && p?.type !== "receiver") throw new SecretOpsError("call_media_params");
    if (p?.participantId !== undefined && (typeof p.participantId !== "string" || p.participantId.length > 128)) throw new SecretOpsError("call_media_params");
    const v = keyVault();
    const attach = v.frameAttachCryptor;
    if (typeof attach !== "function") throw new SecretOpsError("call_media_unsupported", "This build has no native frame-cryptor attachment.");
    const cryptorId = await attach.call(v, capability, {
      peerConnectionId: Number(p.peerConnectionId),
      rtpId: p.rtpId,
      type: p.type,
      ...(p.participantId ? { participantId: p.participantId } : {}),
    });
    if (typeof cryptorId !== "string" || !cryptorId) {
      throw new SecretOpsError("call_media_attach_refused", "Native code refused to attach this call's frame cryptor to that media pipeline.");
    }
    return { cryptorId };
  };
  const callMediaRekey = async (p: { handshakeId: string; message?: unknown; force?: boolean }) => {
    const e = callOf(p?.handshakeId);
    if (!e.rekeyer) throw new SecretOpsError("call_media_not_installed");
    const reply = p?.message ? await e.rekeyer.handle(p.message as any) : await e.rekeyer.maybeStart(!!p?.force);
    const epoch = e.rekeyer.currentEpoch();
    return { message: reply, epoch, keyIndex: keyIndexForEpoch(epoch) };
  };
  /**
   * Host shutdown/restart: every open session is forgotten and every capability it held is released. Not part of the
   * wire surface (it is absent from SPEC), so the app realm cannot invoke it. A restarted host also cannot be made to
   * install anything with an old handshake id: the ids are host-random and die with the session map.
   */
  const callMediaAbortAll = async (): Promise<void> => {
    const open = [...calls.entries()];
    calls.clear();
    for (const [, e] of open) {
      const capability = e.capability;
      e.capability = null;
      e.providerId = null;
      wipeCall(e);
      await releaseFrameProvider(capability);
    }
  };
  const callMediaEnd = async (p: { handshakeId: string }) => {
    const id = String(p?.handshakeId);
    const e = callOf(p?.handshakeId);
    const capability = e.capability;
    e.capability = null;
    e.providerId = null;
    wipeCall(e);
    calls.delete(id);
    // Teardown invalidates the native authorization: a stale capability cannot install after the call is over.
    await releaseFrameProvider(capability);
    return { ok: true as const };
  };

  // ---- historical sentient-hybrid-v1 decryption (decrypt-only) ----------------------------------
  // The retired protocol is preserved for reading the history it produced. Its private keys are sealed here and its
  // decapsulation runs here; the derived message key is wiped before the call returns and only the plaintext leaves.
  // Nothing in this section can encrypt: the library exposes no hybrid-v1 encryption entry point and no operation
  // below calls one.
  const historicalKeysOf = (keys: unknown) => {
    const k = any(keys);
    if (!k || typeof k !== "object" || k.v === SEALED_ENVELOPE) throw new SecretOpsError("hist_keys", "Expected an opened historical key set.");
    let x25519PrivateKey: Uint8Array;
    let mlKemSeed: Uint8Array;
    try {
      x25519PrivateKey = fromB64(String(k.x25519PrivateKey ?? ""));
      mlKemSeed = fromB64(String(k.mlKemSeed ?? ""));
    } catch {
      throw new SecretOpsError("hist_keys", "Historical key material is not the expected encoding.");
    }
    if (x25519PrivateKey.length !== 32 || mlKemSeed.length !== 64) {
      x25519PrivateKey.fill(0);
      mlKemSeed.fill(0);
      throw new SecretOpsError("hist_keys", "Historical key material is the wrong size.");
    }
    return { x25519PrivateKey, mlKemSeed, credentialId: String(k.credentialId ?? ""), deviceKeyId: String(k.deviceKeyId ?? "") };
  };
  const historicalDeviceKeys = (h: ReturnType<typeof historicalKeysOf>) => {
    let derived: { x25519PublicKey: Uint8Array; mlKemPublicKey: Uint8Array; mlKemSecretKey: Uint8Array };
    try {
      derived = HY.deviceKeysFromSecrets(h.x25519PrivateKey, h.mlKemSeed);
    } catch {
      h.x25519PrivateKey.fill(0);
      h.mlKemSeed.fill(0);
      throw new SecretOpsError("hist_keys", "Historical key material does not expand to a device key.");
    }
    // The seed has done its job: the expanded secret key is the only thing decapsulation needs.
    h.mlKemSeed.fill(0);
    return { x25519PrivateKey: h.x25519PrivateKey, mlKemSecretKey: derived.mlKemSecretKey, x25519PublicKey: derived.x25519PublicKey, mlKemPublicKey: derived.mlKemPublicKey };
  };
  const hybridV1Decrypt = async (keys: unknown, p: HistoricalDecryptParams): Promise<{ plaintext: string }> => {
    const h = historicalKeysOf(keys);
    const deviceKeys = historicalDeviceKeys(h);
    try {
      const payload = p?.payload;
      if (!payload || typeof payload.threadId !== "string" || typeof payload.senderUserId !== "string" || typeof payload.receiverUserId !== "string") throw new SecretOpsError("hist_params", "A historical decrypt needs its thread and participant context.");
      if (payload.threadId.length > 200 || payload.senderUserId.length > 200 || payload.receiverUserId.length > 200) throw new SecretOpsError("hist_params");
      if (!p?.envelope || typeof p.envelope !== "object" || Array.isArray(p.envelope)) throw new SecretOpsError("hist_params", "A historical decrypt needs the stored envelope.");
      const plaintext = HY.decryptEnvelope(
        payload,
        p.envelope as HY.HybridEnvelope,
        { deviceKeyId: h.deviceKeyId, x25519PrivateKey: deviceKeys.x25519PrivateKey, mlKemSecretKey: deviceKeys.mlKemSecretKey },
        p.expect,
      );
      return { plaintext };
    } finally {
      // Forward secrecy for the window this operation opened: neither secret survives the call.
      deviceKeys.x25519PrivateKey.fill(0);
      deviceKeys.mlKemSecretKey.fill(0);
    }
  };
  const hybridV1OpenWraps = async (keys: unknown, p: { state: unknown; recipientKind: string; recipientKeyId: string }) => {
    const h = historicalKeysOf(keys);
    if (!p || typeof p.state !== "object" || p.state === null) {
      h.x25519PrivateKey.fill(0);
      h.mlKemSeed.fill(0);
      throw new SecretOpsError("hist_params", "Conversation-key wraps need the key state they belong to.");
    }
    if (typeof p.recipientKind !== "string" || !p.recipientKind || typeof p.recipientKeyId !== "string" || !p.recipientKeyId) {
      h.x25519PrivateKey.fill(0);
      h.mlKemSeed.fill(0);
      throw new SecretOpsError("hist_params");
    }
    // The wraps are addressed to ONE device key. A caller cannot point them at another key that happens to be here.
    if (h.deviceKeyId && p.recipientKeyId !== h.deviceKeyId) {
      h.x25519PrivateKey.fill(0);
      h.mlKemSeed.fill(0);
      throw new SecretOpsError("hist_binding", "These wraps are addressed to a different device key.");
    }
    const deviceKeys = historicalDeviceKeys(h);
    try {
      const out: any = BCK.unwrapMyConversationKeys({
        state: p.state,
        recipientPrivate: { x25519PrivateKey: deviceKeys.x25519PrivateKey, mlKemSecretKey: deviceKeys.mlKemSecretKey },
        recipientKind: p.recipientKind,
        recipientKeyId: p.recipientKeyId,
      });
      return {
        epochs: [...(out.keys as Map<number, Uint8Array>)].map(([epoch, key]) => ({ epoch: Number(epoch), key: toB64(key) })),
        failures: (out.failures as { epoch: number; code: string }[]) ?? [],
      };
    } finally {
      deviceKeys.x25519PrivateKey.fill(0);
      deviceKeys.mlKemSecretKey.fill(0);
    }
  };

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
    vaultReferenceCensus: async (stores) => {
      // Direct (non-isolated) mode: stores are plain objects in this realm.
      if (!Array.isArray(stores) || stores.length > MAX_CENSUS_STORES) throw new SecretOpsError("census_input");
      const handles = new Set<string>();
      for (const store of stores) collectVaultHandles(store, handles);
      return { name: "host-sealed-stores", complete: true, handles: [...handles].sort(), stores: stores.length, refused: 0 };
    },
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
    /**
     * Retention maintenance (Category J / CRV-02). This is the same normalization + validation the storage reader
     * performs, applied deliberately so a DORMANT session can be swept without opening a conversation: the ratchet is
     * not advanced, a key is never derived, and only retention surplus is dropped. A state that fails validation is
     * refused rather than repaired (the reader's rule, unchanged).
     */
    maintainSession: async (state, p) => {
      const now = Number(p?.now);
      if (!Number.isSafeInteger(now) || now <= 0) throw new SecretOpsError("maintain_params", "Session maintenance needs a wall-clock instant.");
      const counts = (s: any) => ({
        skipped: Array.isArray(s?.skipped) ? s.skipped.length : 0,
        receiveChains: s?.pq && typeof s.pq.recv === "object" && s.pq.recv !== null ? Object.keys(s.pq.recv).length : 0,
      });
      const beforeCounts = counts(any(state));
      const before = canonicalize(any(state));
      // parseRatchetState normalizes retention on a private copy and then validates it; it never touches the input.
      const after = RS.parseRatchetState(state, now).state;
      const afterCounts = counts(after);
      return {
        state: after,
        changed: canonicalize(after) !== before,
        removed: {
          skipped: Math.max(0, beforeCounts.skipped - afterCounts.skipped),
          receiveChains: Math.max(0, beforeCounts.receiveChains - afterCounts.receiveChains),
        },
      };
    },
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
    pgmNewHolder: async (p: { groupId: string; seed: string }) => ({
      h: toB64(AM.generateHolderSecret()),
      groupId: String(p?.groupId ?? ""),
      seed: String(p?.seed ?? ""),
      credentials: [] as { credential: unknown; issuer: unknown }[],
    }),
    pgmCommitment: async (holder) => AM.holderCommitment(fromB64(any(holder).h), { groupId: any(holder).groupId, seed: any(holder).seed }),
    pgmAccept: async (holder, p) => {
      const h = any(holder);
      if (!h || typeof h !== "object" || !Array.isArray(h.credentials)) throw new SecretOpsError("pgm_holder");
      if (!p || typeof p.credential !== "object" || typeof p.issuer !== "object") throw new SecretOpsError("pgm_credential");
      const credential = p.credential as { groupId?: string; seed?: string };
      if (credential.groupId !== h.groupId || credential.seed !== h.seed) throw new SecretOpsError("pgm_credential", "This credential is for another group.");
      // Keep the newest credential for the current epoch plus one previous (renewal overlap); older ones are dropped.
      h.credentials = [{ credential: p.credential, issuer: p.issuer }, ...h.credentials].slice(0, 2);
      return h;
    },
    pgmPresent: async (holder, binding, index) => {
      const h = any(holder);
      const entry = h?.credentials?.[Number.isSafeInteger(index) ? Number(index) : 0];
      if (!entry) throw new SecretOpsError("pgm_no_credential", "This device holds no membership credential for that group.");
      return AM.presentMembership({ credential: entry.credential, issuer: entry.issuer, holderSecret: fromB64(h.h), binding });
    },
    pgmWipe: async (holder) => {
      const h = any(holder);
      if (h && typeof h === "object") {
        try { fromB64(h.h).fill(0); } catch { /* already gone */ }
        h.h = "";
        h.credentials = [];
      }
      return h;
    },
    pgmV2NewHolder: async (p: { groupId: string; seed: string }) => {
      if (typeof p?.groupId !== "string" || typeof p?.seed !== "string") throw new SecretOpsError("pgm_params");
      const material = AM2.generateHolderMaterial();
      return { h: toB64(material.h), a1: toB64(material.a1), groupId: p.groupId, seed: p.seed, credentials: [] as unknown[] };
    },
    pgmV2Commitment: async (holder) => {
      const h = any(holder);
      return AM2.holderCommitment({ h: fromB64(h.h), a1: fromB64(h.a1) }, { groupId: h.groupId, seed: h.seed });
    },
    pgmV2Accept: async (holder, p) => {
      const h = any(holder);
      if (!h || typeof h !== "object" || !Array.isArray(h.credentials)) throw new SecretOpsError("pgm_holder");
      if (!p || typeof p.credential !== "object" || typeof p.issuer !== "object") throw new SecretOpsError("pgm_credential");
      const credential = p.credential as { v?: string; groupId?: string; seed?: string };
      if (credential.v !== AM2.PGM_V2) throw new SecretOpsError("pgm_credential", "This credential is for another protocol version.");
      if (credential.groupId !== h.groupId || credential.seed !== h.seed) throw new SecretOpsError("pgm_credential", "This credential is for another group.");
      // Current and previous epoch only: a credential for an epoch older than the last change cannot be spent.
      h.credentials = [{ credential: p.credential, issuer: p.issuer, record: p.record ?? null }, ...h.credentials].slice(0, 2);
      return h;
    },
    pgmV2Present: async (holder, binding, opts) => {
      const h = any(holder);
      const index = Number.isSafeInteger(opts?.index) ? Number(opts?.index) : 0;
      const entry = h?.credentials?.[index];
      if (!entry) throw new SecretOpsError("pgm_no_credential", "This device holds no membership credential for that group.");
      // 0.12.0: no revocation material goes out with a presentation. There is no option for it any more.
      return AM2.presentMembership({
        credential: entry.credential,
        issuer: entry.issuer,
        material: { h: fromB64(h.h), a1: fromB64(h.a1) },
        binding,
      });
    },
    pgmV2SealRecord: async (holder, p) => {
      const h = any(holder);
      if (!h || typeof h !== "object") throw new SecretOpsError("pgm_holder");
      return AM2.sealTagRecord({
        material: { h: fromB64(h.h), a1: fromB64(h.a1) },
        params: { groupId: h.groupId, seed: h.seed },
        issuer: any(p).issuer,
        aud: String(any(p).aud ?? ""),
        epoch: Number(any(p).epoch),
      });
    },
    pgmV2Wipe: async (holder) => {
      const h = any(holder);
      if (h && typeof h === "object") {
        for (const field of ["h", "a1"]) {
          try { fromB64(h[field]).fill(0); } catch { /* already gone */ }
          h[field] = "";
        }
        h.credentials = [];
      }
      return h;
    },
    sacNewHolder: async () => ({ hs: toB64(SAC.generateHolderSecret()) }),
    sacRequest: async (holder) => {
      const pending = await SAC.requestCredential(fromB64(any(holder).hs));
      return { commitment: pending.commitment, pending };
    },
    sacFinalize: (holder, pending, p) => SAC.finalizeCredential({ holderSecret: fromB64(any(holder).hs), pending: any(pending), response: any(p.response), issuer: p.issuer, expect: any(p.expect) }),
    sacPresent: (credential, holder, binding) => SAC.present({ credential: any(credential), holderSecret: fromB64(any(holder).hs), binding }),
    sacAttributes: (c) => (isSealed(c) ? ((c.m.attributes as Record<string, unknown>) ?? null) : (any(c)?.attributes ?? null)),
    hybridV1KeyInfo,
    hybridV1Decrypt,
    hybridV1OpenWraps,
    hybridV1Wipe: async (keys) => {
      const k = any(keys);
      if (k && typeof k === "object") {
        for (const field of ["x25519PrivateKey", "mlKemSeed"]) {
          try { fromB64(String(k[field] ?? "")).fill(0); } catch { /* already gone */ }
          k[field] = "";
        }
      }
      return k;
    },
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
    callMediaCreate,
    callMediaStep,
    callMediaInstall,
    callMediaAttach,
    callMediaRekey,
    callMediaEnd,
    callMediaAbortAll,
  } as SecretOps;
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
  vaultReferenceCensus: { in: {}, out: null },   // special-cased below: a list of sealed envelopes of any kind
  openSealed: { in: { 0: "identity", 1: "prekeys" }, out: null },
  initiate: { in: { 0: "plain" }, out: { state: "session" } },
  respond: { in: { 0: "plain" }, out: { state: "session", store: "prekeys" } },
  encrypt: { in: { 0: "session", 1: "plain" }, out: { state: "session" }, derive: "0" },
  decrypt: { in: { 0: "session" }, out: { state: "session" }, derive: "0" },
  // Retention maintenance: the sealed session is opened and re-sealed with the same lineage (scope + next
  // generation), so the rollback counter keeps advancing and the row's identity is preserved.
  maintainSession: { in: { 0: "session" }, out: { state: "session" }, derive: "0" },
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
  // Membership credentials: the holder secret lives in the sealed blob; issuance takes only the PUBLIC commitment.
  pgmNewHolder: { in: {}, out: "pgmcred" },
  pgmCommitment: { in: { 0: "pgmcred" }, out: null },
  pgmAccept: { in: { 0: "pgmcred" }, out: "pgmcred", derive: "0" },
  pgmPresent: { in: { 0: "pgmcred" }, out: null },
  pgmWipe: { in: { 0: "pgmcred" }, out: "pgmcred", derive: "0" },
  pgmV2NewHolder: { in: {}, out: "pgmcred" },
  pgmV2Commitment: { in: { 0: "pgmcred" }, out: null },
  pgmV2Accept: { in: { 0: "pgmcred" }, out: "pgmcred", derive: "0" },
  pgmV2Present: { in: { 0: "pgmcred" }, out: null },
  pgmV2SealRecord: { in: { 0: "pgmcred" }, out: null },
  pgmV2Wipe: { in: { 0: "pgmcred" }, out: "pgmcred", derive: "0" },
  backup: { in: { 0: "backupkey" }, out: null },
  // Historical hybrid-v1 (decrypt-only): the sealed key set is opened in the host and the result is plaintext or the
  // business epoch keys -- never key material for the retired protocol.
  hybridV1Decrypt: { in: { 0: "histkeys" }, out: null },
  hybridV1OpenWraps: { in: { 0: "histkeys" }, out: null },
  hybridV1Wipe: { in: { 0: "histkeys" }, out: "histkeys", derive: "0" },
  // Call media: no argument is a sealed object. The media key neither enters nor leaves as a value: it is installed
  // into the native frame key provider by the host (see key-vault.ts frameInstallKey), so these ops return no secret.
  callMediaCreate: { in: {}, out: null },
  callMediaStep: { in: {}, out: null },
  callMediaInstall: { in: {}, out: null },
  callMediaAttach: { in: {}, out: null },
  callMediaRekey: { in: {}, out: null },
  callMediaEnd: { in: {}, out: null },
};
export const SECRET_OPS = Object.keys(SPEC);
const CENSUS_KINDS: readonly SealedKind[] = ["identity", "prekeys", "session", "gchain", "franking", "sacholder", "sacpending", "saccred", "backupkey", "pgmcred", "histkeys"];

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
    case "histkeys": return { credentialId: obj?.credentialId ?? null, deviceKeyId: obj?.deviceKeyId ?? null };
    case "pgmcred": return { groupId: obj?.groupId ?? null, v: obj?.credentials?.[0]?.credential?.v ?? null, kid: obj?.credentials?.[0]?.credential?.kid ?? null, count: Array.isArray(obj?.credentials) ? obj.credentials.length : 0 };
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
    if (req.op === "vaultReferenceCensus") {
      // Category I10 (I13-AUD-11). Every envelope is opened with the normal rollback check; a store that does not
      // open is counted as refused and makes the census incomplete. Only handles leave this realm.
      const stores = req.args[0];
      if (!Array.isArray(stores) || stores.length > MAX_CENSUS_STORES) throw new SecretOpsError("census_input");
      const handles = new Set<string>();
      let refused = 0;
      for (const envelope of stores) {
        if (!isSealed(envelope) || !CENSUS_KINDS.includes(envelope.k)) { refused++; continue; }
        try {
          collectVaultHandles(open(envelope, envelope.k, counters), handles);
        } catch {
          refused++;
        }
      }
      const census: VaultReferenceCensus = { name: "host-sealed-stores", complete: refused === 0, handles: [...handles].sort(), stores: stores.length, refused };
      return census;
    }
    if (req.op === "adoptPlain") {
      const kind = req.args[0] as SealedKind;
      if (!["session", "prekeys", "gchain", "franking", "sacholder", "saccred", "backupkey", "histkeys"].includes(kind)) throw new SecretOpsError("op");
      if (kind === "histkeys" && !isSealed(req.args[1])) {
        // One-time migration of the pre-0.12.0 plain historical device key (SecureStore: base64 X25519 private key +
        // base64 64-byte ML-KEM seed). From here on the key set exists only as a sealed envelope.
        const raw = req.args[1] as any;
        if (!raw || typeof raw !== "object") throw new SecretOpsError("hist_keys");
        let x: Uint8Array;
        let seed: Uint8Array;
        try {
          x = fromB64(String(raw.x25519PrivateKey ?? ""));
          seed = fromB64(String(raw.mlKemSeed ?? ""));
        } catch {
          throw new SecretOpsError("hist_keys", "Historical key material is not the expected encoding.");
        }
        if (x.length !== 32 || seed.length !== 64) throw new SecretOpsError("hist_keys", "Historical key material is the wrong size.");
        const sealed = seal("histkeys", {
          credentialId: String(raw.credentialId ?? ""),
          deviceKeyId: String(raw.deviceKeyId ?? ""),
          x25519PrivateKey: toB64(x),
          mlKemSeed: toB64(seed),
        });
        x.fill(0);
        seed.fill(0);
        return sealed;
      }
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
    async destroy() {
      // The sealing key is wiped synchronously, so the moment destroy() is called the host is shut: every later request
      // fails. Then every call session and its provider capability is released, and the caller can AWAIT that part
      // (SNT-012-01) instead of leaving it fire-and-forget. The per-host-session id in the native registry is the
      // backstop if the awaiting caller is itself torn down.
      key.fill(0);
      await (ops as unknown as { callMediaAbortAll?: () => Promise<void> }).callMediaAbortAll?.().catch(() => undefined);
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
  // Public envelope metadata only: no host round trip, no secret opened.
  self.hybridV1KeyInfo = (k: unknown) => hybridV1KeyInfo(k);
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
    // Call-media key hand-off is a native capability; host-software keys cannot create or install one (fail closed).
    // The registry and every install go to the native module only, and the provider is created there.
    frameCreateProvider: (hostSession, callId, role) =>
      nativeVault.frameCreateProvider ? nativeVault.frameCreateProvider(hostSession, callId, role) : Promise.resolve(null),
    frameInstallKey: (capability, keyIndex, key) =>
      nativeVault.frameInstallKey ? nativeVault.frameInstallKey(capability, keyIndex, key) : Promise.resolve(false),
    frameReleaseProvider: (capability) =>
      nativeVault.frameReleaseProvider ? nativeVault.frameReleaseProvider(capability) : Promise.resolve(false),
    frameAttachCryptor: (capability, params) =>
      nativeVault.frameAttachCryptor ? nativeVault.frameAttachCryptor(capability, params) : Promise.resolve(null),
  };
}

/**
 * Non-fatal observations from a conformance run. A host bundle that predates an optional operation has to stay
 * activatable (the app keeps working), but the absence must be REPORTED rather than inferred from silence.
 */
export type HostConformanceReport = {
  /** Whether the bundle answered the retention-maintenance operation; a pre-CRV-02 bundle answers `op`. */
  maintenance?: "available" | "unavailable";
};

/**
 * Conformance of a host (run by the app before activating it): round trips, rollback refusal, wrong-kind refusal,
 * no plaintext-returning operation. Returns null on success or the failing check.
 *
 * A missing OPTIONAL operation (retention maintenance, historical decrypt) is not a failure for an older bundle, but
 * it never short-circuits the remaining assertions: it is recorded in `report` and the export-API and
 * historical-decrypt checks still run (CRV-02-O1). Returning early there would let an older bundle that also exposes
 * a plaintext-returning operation pass conformance.
 */
export async function checkSecretOpsHost(
  ops: ReturnType<typeof hostSecretOps>,
  report?: HostConformanceReport,
): Promise<string | null> {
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
    // Category J / CRV-02: retention maintenance exists and refuses an object of another kind instead of
    // reinterpreting it as a session. A bundle that predates the operation answers "op": the app then leaves sealed
    // session rows untouched (it never falls back to rewriting them in the clear), so this is not a hard failure -
    // but the absence is recorded and the checks below still run (CRV-02-O1).
    let maintenance: "available" | "unavailable" = "available";
    try {
      await ops.maintainSession(own, { now: Date.now() });
      return "maintain_kind";
    } catch (e: any) {
      if (e?.code === "op") maintenance = "unavailable";
      else if (e?.code !== "sealed_format") return "maintain_kind";
    }
    if (report) report.maintenance = maintenance;
    for (const forbidden of ["unseal", "export", "exportKey", "dump"]) if (forbidden in (ops as object)) return "export_api";
    // The retired protocol must be reachable for DECRYPTION only, and a sealed state of another kind must be refused
    // rather than reinterpreted (a session envelope is not a historical key set).
    for (const op of SECRET_OPS) if (/^hybridV1/i.test(op) && !/^hybridV1(Decrypt|OpenWraps|Wipe)$/.test(op)) return "retired_encrypt_api";
    try {
      await ops.hybridV1Decrypt(own, { payload: { threadId: "t", senderUserId: "u", receiverUserId: "u" }, envelope: {} });
      return "hist_kind";
    } catch (e: any) {
      // A host bundle that predates the historical-decrypt commands answers "op": nothing to conformance-check there
      // (the app then keeps the plain keyring path and reports it through secretHostStatus()).
      if (e?.code === "op") return null;
      if (e?.code !== "sealed_format") return "hist_kind";
    }
    return null;
  } catch (error: any) {
    return `error:${error?.code || error?.message || error}`;
  }
}
