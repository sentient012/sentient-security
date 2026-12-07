/*
 * Directory index key lifecycle ("sentient-kt-index-keys-v1").
 *
 * The private directory lookup indexes log entries by a VOPRF of the account id (session/witness,
 * "sentient-kt-index-voprf-ristretto255-sha512-v1"). Until this module the key was a single static secret
 * (KT_DIRECTORY_OPRF_KEY) with no rotation path: a key compromise could only be answered by re-keying the
 * deployment by hand, and nothing told a client which key or which INDEX VERSION an evaluation belonged to.
 *
 * This module adds the missing lifecycle without inventing a construction: the OPRF itself is unchanged
 * (RFC 9497 ristretto255-SHA512 via @noble/curves, evaluated by `evaluateBlindedForKey`/`finalizeIndexForKey`,
 * which call the same primitives as witness.ts). What is new is the AUTHENTICATED KEY SET:
 *
 *   DirectoryIndexKeyConfig = { v, directoryId, version, prevHash, rotation, compromisedKeyId?, activeKeyId,
 *                               legacyKeyId, keys: [{ keyId, indexVersion, publicKey, state, notBefore,
 *                                                     notAfter, revokedAt?, revokedReason? }],
 *                               issuedAt, expiresAt }
 *   signatures: [{ rootId, signature }], at least `threshold` distinct roots of the PINNED root set.
 *
 * Trust anchor: exactly the architecture the gateway configuration already uses — a hybrid (Ed25519 + ML-DSA-65)
 * offline directory ROOT signs the document and clients verify it against their compile-time pin. There is no new
 * root, no new ceremony and no server-held signing key. `version`/`prevHash` give a hash chain (no fork, no
 * rollback); `issuedAt`/`expiresAt` give freshness.
 *
 * WHY AN INDEX VERSION. VOPRF_k(account) changes when k changes, so a rotation changes every account's directory
 * index. The lifecycle therefore rotates a KEY and its INDEX VERSION together, and the rules make an inconsistent
 * pair impossible:
 *   - `indexVersion` is immutable per `keyId` and never decreases (`key_version_monotonic`);
 *   - the active key must carry a strictly HIGHER indexVersion than every key still in `overlap`, so `overlap`
 *     always means "the previous version, still answering while the new one is rolled out";
 *   - a lookup must name the key AND its index version; a request that pairs one with the other's version is
 *     refused (`index_version_mismatch`) instead of returning an index outside the migrated set;
 *   - the server only serves a new version once the directory says the migration finished
 *     (`verifyIndexRotationState`: every account indexed at the new version, nothing pending, every current entry
 *     republished). Until then the previous key stays usable and the new one answers nothing — partial state can
 *     never be read as a completed rotation.
 *
 * PLANNED vs EMERGENCY ROTATION (different by design, both signed):
 *   planned    — the new key is `active`, the old key becomes `overlap` with a FINITE `notAfter` (retirement
 *                deadline, at most MAX_INDEX_KEY_OVERLAP_MS after the config is issued). Lookups under the old key
 *                keep working until that deadline, so clients and entries can move without an outage. The deadline
 *                can never be extended by a later config (`overlap_extension`), so a planned rotation cannot decay
 *                into an indefinite fallback.
 *   emergency  — the compromised key is `revoked` with reason "compromise" in the SAME config that introduces the
 *                replacement, `compromisedKeyId` must name it, it may not be `overlap`, and it may not be the
 *                `legacyKeyId`. Every use of it fails closed immediately (`key_revoked`), so the availability cost is
 *                accepted deliberately. A revoked key is permanent: a later config cannot re-activate it
 *                (`key_unrevoked`).
 *
 * FAIL-CLOSED. Every refusal is a typed code, never a default key: an unsigned or forged config, a wrong root, an
 * expired config, a rollback, a key-id substitution (same id, different key), a retired index version, an
 * inconsistent key/index pair, a revoked key, an expired key and an incomplete rotation all refuse. There is no
 * branch that returns a usable key because a check could not run.
 *
 * LIMITS (stated, unchanged): the directory operator holds every index key it has not retired and the
 * account→index mapping, so it can compute the index of any id it knows and recognise an index it is asked for.
 * Rotation bounds the lifetime of that capability and makes it attributable, signed and expiring; it does not
 * remove it. Operator privacy still needs a second, independently operated OPRF key holder or PIR
 * (docs/directory-privacy.md).
 */
import { ristretto255_oprf } from "@noble/curves/ed25519.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { signHybrid, verifyHybrid } from "../business/core.js";
import { canonicalize } from "../encoding/index.js";
import { DIRECTORY_INDEX_PROTOCOL, type RootPublicKey } from "./witness.js";

export const DIRECTORY_INDEX_KEYS_PROTOCOL = "sentient-kt-index-keys-v1" as const;
export const DIRECTORY_INDEX_KEYS_CONTEXT = `${DIRECTORY_INDEX_KEYS_PROTOCOL}/config`;

/** Longest authorized overlap between a planned rotation and the retirement of the previous key. */
export const MAX_INDEX_KEY_OVERLAP_MS = 90 * 24 * 60 * 60 * 1000;
/** Longest validity window a single index key may be issued for (a key is rotated, not left forever). */
export const MAX_INDEX_KEY_LIFETIME_MS = 2 * 366 * 24 * 60 * 60 * 1000;
/** Keys the directory may keep in one configuration (active + overlap + revoked history). */
export const MAX_INDEX_KEYS = 16;

export type IndexKeyState = "active" | "overlap" | "revoked";
export type IndexKeyRevocationReason = "compromise" | "retirement";

export type DirectoryIndexKeyEntry = {
  keyId: number;
  /** The directory index generation this key produces. Immutable per keyId; strictly increasing per rotation. */
  indexVersion: number;
  /** ristretto255 public key, hex (64 characters). Pinned by clients through this signed document. */
  publicKey: string;
  state: IndexKeyState;
  notBefore: string;
  notAfter: string;
  revokedAt?: string | null;
  revokedReason?: IndexKeyRevocationReason | null;
};

export type DirectoryIndexKeyConfigBody = {
  v: typeof DIRECTORY_INDEX_KEYS_PROTOCOL;
  directoryId: string;
  version: number;
  prevHash: string | null;
  rotation: "planned" | "emergency";
  /** Emergency only: the key being withdrawn because it is compromised. Must be revoked in this same version. */
  compromisedKeyId?: number | null;
  activeKeyId: number;
  /**
   * The key that answers requests which do not name one (an older client). It must be in `overlap`; `null` means
   * "no unnamed evaluation at all", which is what an emergency rotation sets.
   */
  legacyKeyId: number | null;
  keys: DirectoryIndexKeyEntry[];
  issuedAt: string;
  expiresAt: string;
};

type HybridSig = { ed25519: string; mlDsa: string };
export type DirectoryIndexKeyConfig = DirectoryIndexKeyConfigBody & { signatures: { rootId: string; signature: HybridSig }[] };

export type DirectoryIndexMigrationState = {
  /** Index version the directory database is currently serving entries for. */
  activeVersion: number;
  accounts: number;
  indexedActive: number;
  pending: number;
  publishedActive: number;
  retiredVersions?: number[];
};

export class IndexKeyError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "IndexKeyError";
    this.code = code;
  }
}
const fail = (code: string, message?: string): never => {
  throw new IndexKeyError(code, message);
};

const isInt = (x: unknown): x is number => Number.isSafeInteger(x);
const isHex = (x: unknown, bytes: number): x is string => typeof x === "string" && new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(x);
const isDate = (x: unknown): x is string => typeof x === "string" && Number.isFinite(Date.parse(x));

const keyFields = (k: DirectoryIndexKeyEntry) => ({
  keyId: k.keyId,
  indexVersion: k.indexVersion,
  publicKey: k.publicKey,
  state: k.state,
  notBefore: k.notBefore,
  notAfter: k.notAfter,
  revokedAt: k.revokedAt ?? null,
  revokedReason: k.revokedReason ?? null,
});

export function indexKeyConfigBody(c: DirectoryIndexKeyConfigBody | DirectoryIndexKeyConfig): DirectoryIndexKeyConfigBody {
  return {
    v: c.v,
    directoryId: c.directoryId,
    version: c.version,
    prevHash: c.prevHash,
    rotation: c.rotation,
    compromisedKeyId: c.compromisedKeyId ?? null,
    activeKeyId: c.activeKeyId,
    legacyKeyId: c.legacyKeyId,
    keys: (c.keys || []).map(keyFields),
    issuedAt: c.issuedAt,
    expiresAt: c.expiresAt,
  };
}

/** Stable digest of a configuration: the chain link (`prevHash`) and what a client pins. */
export function indexKeyConfigHash(c: DirectoryIndexKeyConfigBody | DirectoryIndexKeyConfig): string {
  return bytesToHex(sha256(utf8ToBytes(canonicalize(indexKeyConfigBody(c)))));
}

/* ------------------------------ signing (offline root tooling) -------------------------------- */

export function signDirectoryIndexKeyConfig(
  body: DirectoryIndexKeyConfigBody,
  signers: { rootId: string; keys: { ed25519PrivateKey: Uint8Array; mlDsaSecretKey: Uint8Array } }[],
): DirectoryIndexKeyConfig {
  const problem = configShapeProblem(body);
  if (problem) throw new IndexKeyError(`config_${problem}`);
  const fields = indexKeyConfigBody(body);
  if (!signers.length) throw new IndexKeyError("config_unsigned");
  const ids = new Set(signers.map((s) => s.rootId));
  if (ids.size !== signers.length) throw new IndexKeyError("config_duplicate_root");
  return { ...fields, signatures: signers.map((s) => ({ rootId: s.rootId, signature: signHybrid(DIRECTORY_INDEX_KEYS_CONTEXT, fields, s.keys) })) };
}

const rootsSigning = (c: DirectoryIndexKeyConfig, roots: RootPublicKey[]): Set<string> => {
  const fields = indexKeyConfigBody(c);
  const ok = new Set<string>();
  for (const s of c.signatures || []) {
    const root = roots.find((r) => r.rootId === s?.rootId);
    if (root && !ok.has(root.rootId) && verifyHybrid(DIRECTORY_INDEX_KEYS_CONTEXT, fields, s.signature, root).both) ok.add(root.rootId);
  }
  return ok;
};

/* ------------------------------ shape and transition rules ------------------------------------ */

/** Structural checks that do not depend on time or on a previously pinned configuration. */
function configShapeProblem(c: DirectoryIndexKeyConfigBody): string | null {
  if (!c || c.v !== DIRECTORY_INDEX_KEYS_PROTOCOL || typeof c.directoryId !== "string" || !c.directoryId) return "shape";
  if (!isInt(c.version) || c.version < 1) return "version";
  if (!(c.prevHash === null || isHex(c.prevHash, 32))) return "prev_hash";
  if (c.rotation !== "planned" && c.rotation !== "emergency") return "rotation";
  if (c.compromisedKeyId !== null && c.compromisedKeyId !== undefined && !isInt(c.compromisedKeyId)) return "compromised_key";
  if (!isDate(c.issuedAt) || !isDate(c.expiresAt) || Date.parse(c.expiresAt) <= Date.parse(c.issuedAt)) return "dates";
  if (!Array.isArray(c.keys) || !c.keys.length || c.keys.length > MAX_INDEX_KEYS) return "keys";
  const ids = new Set<number>();
  for (const k of c.keys) {
    if (!isInt(k?.keyId) || k.keyId < 0 || k.keyId > 255) return "key_id";
    if (ids.has(k.keyId)) return "key_duplicate";
    ids.add(k.keyId);
    if (!isInt(k.indexVersion) || k.indexVersion < 1) return "index_version";
    if (!isHex(k.publicKey, 32)) return "key_public";
    if (k.state !== "active" && k.state !== "overlap" && k.state !== "revoked") return "key_state";
    if (!isDate(k.notBefore) || !isDate(k.notAfter) || Date.parse(k.notAfter) <= Date.parse(k.notBefore)) return "key_dates";
    if (k.state === "revoked") {
      if (!isDate(k.revokedAt) || (k.revokedReason !== "compromise" && k.revokedReason !== "retirement")) return "key_revocation";
    } else if (k.revokedAt || k.revokedReason) {
      return "key_revocation_state";
    }
  }
  const active = c.keys.filter((k) => k.state === "active");
  if (active.length !== 1 || active[0].keyId !== c.activeKeyId) return "active_key";
  if (c.keys.filter((k) => k.state === "overlap").length > 1) return "overlap_count";
  if (c.legacyKeyId !== null) {
    const legacy = c.keys.find((k) => k.keyId === c.legacyKeyId);
    if (!legacy || legacy.state !== "overlap") return "legacy_key";
  }
  const versions = new Set(c.keys.map((k) => k.indexVersion));
  if (versions.size !== c.keys.length) return "index_version_duplicate";
  // The active key must be the newest index generation: `overlap` can only mean "the previous one".
  const older = c.keys.filter((k) => k.keyId !== c.activeKeyId);
  if (older.some((k) => k.indexVersion >= active[0].indexVersion)) return "index_version_order";
  return null;
}

export type VerifyIndexKeyConfigOptions = {
  /** The newest configuration this client accepted. `null` on first contact. */
  pinned?: DirectoryIndexKeyConfig | null;
  now?: Date;
  threshold?: number;
  /** A version floor compiled into the client (never accept an older generation than this). */
  minimumVersion?: number;
};

/**
 * Client check. `roots` is the pinned offline root set (the same anchor that signs the gateway configuration).
 *
 * Rules, in order: shape, hybrid signature threshold, freshness, chain (rollback/fork), key identity (a keyId can
 * never be re-used for a different key or index version), permanent revocation, the planned/emergency distinction,
 * bounded overlap, and monotonic index versions.
 */
export function verifyDirectoryIndexKeyConfig(signed: unknown, roots: RootPublicKey[] | RootPublicKey, opts: VerifyIndexKeyConfigOptions = {}): DirectoryIndexKeyConfig {
  const c = signed as DirectoryIndexKeyConfig;
  const body = c ? indexKeyConfigBody(c) : (null as unknown as DirectoryIndexKeyConfigBody);
  const problem = body ? configShapeProblem(body) : "shape";
  if (problem) throw fail(`config_${problem}`);
  const rootList = Array.isArray(roots) ? roots : [roots];
  const threshold = Math.max(1, Math.min(opts.threshold ?? 1, rootList.length));
  if (rootsSigning(c, rootList).size < threshold) throw fail("config_signature");

  const now = (opts.now ?? new Date()).getTime();
  if (Date.parse(body.issuedAt) > now) throw fail("config_not_yet_valid");
  if (Date.parse(body.expiresAt) <= now) throw fail("config_expired");

  const minVersion = opts.minimumVersion ?? 1;
  if (body.version < minVersion) throw fail("config_version_floor");
  const pinned = opts.pinned ?? null;
  if (pinned) {
    const p = indexKeyConfigBody(pinned);
    if (body.directoryId !== p.directoryId) throw fail("config_directory");
    if (body.version <= p.version) throw fail("config_rollback", "An older directory index key configuration was offered.");
    if (body.version !== p.version + 1 || body.prevHash !== indexKeyConfigHash(pinned)) throw fail("config_chain", "The configuration does not extend the pinned one.");
    if (Date.parse(body.issuedAt) < Date.parse(p.issuedAt)) throw fail("config_issued_in_past");
    // Revocation is permanent.
    for (const old of p.keys) {
      if (old.state !== "revoked") continue;
      const next = body.keys.find((k) => k.keyId === old.keyId);
      if (!next) throw fail("key_history_dropped", "A revoked key was removed from the key set.");
      if (next.state !== "revoked") throw fail("key_unrevoked");
    }
    // A key id is immutable: same id means the same key and the same index generation, for the key's whole life.
    for (const old of p.keys) {
      const next = body.keys.find((k) => k.keyId === old.keyId);
      if (!next) continue;
      if (next.publicKey !== old.publicKey) throw fail("key_substituted", "A key id was re-used for a different public key.");
      if (next.indexVersion !== old.indexVersion) throw fail("key_version_changed", "A key id was re-used for another index version.");
    }
    // Planned overlap is authorized once and never extended.
    for (const old of p.keys) {
      if (old.state !== "overlap") continue;
      const next = body.keys.find((k) => k.keyId === old.keyId);
      if (next?.state === "overlap" && Date.parse(next.notAfter) > Date.parse(old.notAfter)) throw fail("overlap_extension");
    }
    if (body.rotation === "planned") {
      const previousActive = p.keys.find((k) => k.keyId === p.activeKeyId);
      if (previousActive && body.activeKeyId !== p.activeKeyId) {
        const next = body.keys.find((k) => k.keyId === previousActive.keyId);
        if (!next) throw fail("key_planned_retirement", "A planned rotation must retire the previous key explicitly.");
        if (next.state === "revoked" && next.revokedReason !== "retirement") throw fail("key_planned_retirement");
        if (next.state === "active") throw fail("key_planned_retirement");
      }
    } else {
      const compromised = body.compromisedKeyId;
      if (!isInt(compromised)) throw fail("key_emergency_scope");
      const wasUsable = p.keys.find((k) => k.keyId === compromised && (k.state === "active" || k.state === "overlap"));
      if (!wasUsable) throw fail("key_emergency_scope", "An emergency rotation withdraws a key that was in use.");
      const withdrawn = body.keys.find((k) => k.keyId === compromised);
      if (!withdrawn || withdrawn.state !== "revoked" || withdrawn.revokedReason !== "compromise") {
        throw fail("key_emergency_revocation", "The compromised key must be revoked in the same configuration.");
      }
      if (Date.parse(withdrawn.revokedAt as string) > Date.parse(body.issuedAt)) throw fail("key_emergency_revocation");
      if (body.legacyKeyId === compromised) throw fail("key_emergency_fallback", "A compromised key cannot answer unnamed requests.");
      if (body.activeKeyId === compromised) throw fail("key_emergency_revocation");
    }
  } else if (body.version === 1 && body.prevHash !== null) {
    throw fail("config_chain");
  }

  // Key lifetime and authorized overlap, independent of any pinned configuration.
  for (const k of body.keys) {
    if (k.state === "revoked") continue;
    if (Date.parse(k.notAfter) - Date.parse(k.notBefore) > MAX_INDEX_KEY_LIFETIME_MS) throw fail("key_lifetime");
    if (k.state === "overlap" && Date.parse(k.notAfter) - Date.parse(body.issuedAt) > MAX_INDEX_KEY_OVERLAP_MS) throw fail("key_overlap_too_long");
    if (k.state === "active" && Date.parse(k.notBefore) > now) throw fail("key_not_yet_valid");
  }
  return { ...body, signatures: c.signatures };
}

/* ------------------------------ key selection ------------------------------------------------ */

export type IndexKeyUse = "evaluate" | "write";

/**
 * The key a request may use. `evaluate` accepts the active key and a still-authorized overlap key (so a planned
 * rotation does not break lookups); `write` accepts only the active key (new entries always go to the newest index
 * generation). A revoked, expired, not-yet-valid or unknown key refuses, and so does a pair that names one key with
 * another key's index version.
 */
export function resolveIndexKey(
  config: DirectoryIndexKeyConfig | DirectoryIndexKeyConfigBody,
  keyId: number,
  opts: { now?: Date; indexVersion?: number; use?: IndexKeyUse } = {},
): DirectoryIndexKeyEntry {
  const now = (opts.now ?? new Date()).getTime();
  const use = opts.use ?? "evaluate";
  const key = (config.keys || []).find((k) => k.keyId === keyId);
  if (!key) throw fail("key_unknown", "The requested directory index key is not in the signed configuration.");
  if (key.state === "revoked") throw fail("key_revoked", "The directory index key is revoked.");
  if (use === "write" && key.state !== "active") throw fail("key_not_active", "Only the active key writes directory indexes.");
  if (Date.parse(key.notBefore) > now) throw fail("key_not_yet_valid");
  if (Date.parse(key.notAfter) <= now) throw fail("key_expired");
  if (opts.indexVersion !== undefined && opts.indexVersion !== key.indexVersion) {
    throw fail("index_version_mismatch", "The request pairs a key with another key's index version.");
  }
  return key;
}

/** The active key (the one new indexes are written with, and the one a current client asks for). */
export function activeIndexKey(config: DirectoryIndexKeyConfig | DirectoryIndexKeyConfigBody, now: Date = new Date()): DirectoryIndexKeyEntry {
  return resolveIndexKey(config, config.activeKeyId, { now, use: "write" });
}

/**
 * The key that answers a request which does not name one (an older client). `null` means such a request is refused:
 * after an emergency rotation, or once the authorized overlap has ended, an unnamed evaluation must stop working
 * rather than be served by whichever key is newest (which would yield a proof for the wrong index version).
 */
export function legacyIndexKey(config: DirectoryIndexKeyConfig | DirectoryIndexKeyConfigBody, now: Date = new Date()): DirectoryIndexKeyEntry | null {
  if (config.legacyKeyId === null || config.legacyKeyId === undefined) return null;
  try {
    return resolveIndexKey(config, config.legacyKeyId, { now });
  } catch {
    return null;
  }
}

/** Index versions whose key may no longer serve evaluate() at `now` (retirement candidates for the directory). */
export function retirableIndexVersions(config: DirectoryIndexKeyConfig | DirectoryIndexKeyConfigBody, now: Date = new Date()): number[] {
  const at = now.getTime();
  const out = new Set<number>();
  for (const k of config.keys) {
    if (k.state === "revoked") out.add(k.indexVersion);
    else if (Date.parse(k.notAfter) <= at) out.add(k.indexVersion);
  }
  return [...out].sort((a, b) => a - b);
}

/* ------------------------------ rotation state consistency ----------------------------------- */

/**
 * The signed configuration and the directory database must agree before a new index version is served. A version
 * that is not fully migrated is never presented as active (`index_rotation_incomplete`), a version the database has
 * retired is never presented as usable (`index_version_retired`), and the database may not move backwards relative
 * to the signed configuration (`index_state_rollback`). This is what makes an INTERRUPTED rotation safe: the old
 * key keeps answering, the new one refuses, and nothing is half-published.
 */
export function verifyIndexRotationState(
  config: DirectoryIndexKeyConfig | DirectoryIndexKeyConfigBody,
  state: DirectoryIndexMigrationState,
  now: Date = new Date(),
): { ok: true } | { ok: false; reason: string; detail: Record<string, unknown> } {
  const active = (config.keys || []).find((k) => k.keyId === config.activeKeyId);
  if (!active) return { ok: false, reason: "key_unknown", detail: { activeKeyId: config.activeKeyId } };
  const activeVersion = Number(state?.activeVersion);
  if (!isInt(activeVersion) || activeVersion < 1) return { ok: false, reason: "index_state_shape", detail: { state } };
  if (active.indexVersion < activeVersion) {
    return { ok: false, reason: "index_state_rollback", detail: { keyVersion: active.indexVersion, databaseVersion: activeVersion } };
  }
  for (const k of config.keys || []) {
    if ((state.retiredVersions || []).includes(k.indexVersion) && k.state !== "revoked") {
      return { ok: false, reason: "index_version_retired", detail: { keyId: k.keyId, indexVersion: k.indexVersion } };
    }
  }
  if (active.indexVersion > activeVersion) {
    const accounts = Number(state.accounts);
    const incomplete = !isInt(accounts) || accounts < 0
      || Number(state.indexedActive) !== accounts
      || Number(state.pending) !== 0
      || Number(state.publishedActive) !== accounts;
    if (incomplete) {
      return {
        ok: false,
        reason: "index_rotation_incomplete",
        detail: { indexVersion: active.indexVersion, databaseVersion: activeVersion, accounts, indexed: state.indexedActive, pending: state.pending, published: state.publishedActive },
      };
    }
  }
  void now;
  return { ok: true };
}

/* ------------------------------ the OPRF itself (unchanged construction) ---------------------- */

/**
 * The exact bytes an index is computed over: the frozen domain separator of the deployed construction plus the account
 * id. Kept identical to witness.ts's `indexInput` (the equality with `directoryIndex` is regression-tested), so this
 * module needs nothing from a consumer's older vendor copy beyond the protocol id.
 */
const indexInput = (accountId: string) => utf8ToBytes(`${DIRECTORY_INDEX_PROTOCOL}|${accountId}`);

const VOPRF = ristretto255_oprf.voprf as unknown as {
  evaluate(sk: Uint8Array, input: Uint8Array): Uint8Array;
  blind(input: Uint8Array): { blind: Uint8Array; blinded: Uint8Array };
  blindEvaluate(sk: Uint8Array, pk: Uint8Array, blinded: Uint8Array): { evaluated: Uint8Array; proof: Uint8Array };
  finalize(input: Uint8Array, blind: Uint8Array, evaluated: Uint8Array, blinded: Uint8Array, pk: Uint8Array, proof: Uint8Array): Uint8Array;
};

type Evaluation = { evaluated: string; proof: string };

/**
 * Directory side: the index of an account under a specific (signed) key. `secretKeyHex` is that key's secret (the
 * caller resolves the key entry first, so an index is always written together with the key id and index version it
 * belongs to). Evaluates the unchanged RFC 9497 construction from witness.ts.
 */
export function indexForAccountKey(secretKeyHex: string, accountId: string): string {
  return bytesToHex(VOPRF.evaluate(hexToBytes(secretKeyHex), indexInput(accountId)));
}

/** Directory side: evaluate a blinded request under a specific key (learns nothing about the account id). */
export function evaluateBlindedForKey(key: Pick<DirectoryIndexKeyEntry, "publicKey">, secretKeyHex: string, blinded: string): Evaluation {
  const out = VOPRF.blindEvaluate(hexToBytes(secretKeyHex), hexToBytes(key.publicKey), hexToBytes(blinded));
  return { evaluated: bytesToHex(out.evaluated), proof: bytesToHex(out.proof) };
}

/** Client: verify the DLEQ proof against the PINNED key of the index version it asked for, then unblind. */
export function finalizeIndexForKey(params: {
  key: Pick<DirectoryIndexKeyEntry, "keyId" | "indexVersion" | "publicKey">;
  accountId: string;
  blind: string;
  blinded: string;
  evaluated: string;
  proof: string;
  /** The configuration the client verified: the key it used must still resolve in it. */
  config?: DirectoryIndexKeyConfig | DirectoryIndexKeyConfigBody;
  now?: Date;
}): { index: string; keyId: number; indexVersion: number } {
  if (params.config) resolveIndexKey(params.config, params.key.keyId, { now: params.now, indexVersion: params.key.indexVersion });
  try {
    const index = bytesToHex(VOPRF.finalize(indexInput(params.accountId), hexToBytes(params.blind), hexToBytes(params.evaluated), hexToBytes(params.blinded), hexToBytes(params.key.publicKey), hexToBytes(params.proof)));
    return { index, keyId: params.key.keyId, indexVersion: params.key.indexVersion };
  } catch {
    throw fail("index_proof", "The directory's index proof did not verify against the pinned key.");
  }
}

/** The protocol identifier the index input is domain-separated with (unchanged from witness.ts). */
export const DIRECTORY_INDEX_INPUT_PROTOCOL = DIRECTORY_INDEX_PROTOCOL;

/**
 * A client's view of the key set: verify the newest signed configuration against the pinned root, keep only a
 * strictly newer one (rollback refused), and return the key to use for this index version. `pinned` is what the
 * caller persisted last time; the caller persists `config` only after this returns.
 */
export function adoptDirectoryIndexKeyConfig(params: {
  signed: unknown;
  roots: RootPublicKey[] | RootPublicKey;
  pinned?: DirectoryIndexKeyConfig | null;
  now?: Date;
  minimumVersion?: number;
  threshold?: number;
}): { config: DirectoryIndexKeyConfig; key: DirectoryIndexKeyEntry; changed: boolean } {
  const next = verifyDirectoryIndexKeyConfig(params.signed, params.roots, { pinned: params.pinned ?? null, now: params.now, minimumVersion: params.minimumVersion, threshold: params.threshold });
  const now = params.now ?? new Date();
  const key = activeIndexKey(next, now);
  return { config: next, key, changed: !params.pinned || next.version > params.pinned.version };
}

/** Structural digest of the key set, for evidence and operator logs (no secrets: public keys only). */
export function describeIndexKeyConfig(config: DirectoryIndexKeyConfig | DirectoryIndexKeyConfigBody): {
  directoryId: string; version: number; rotation: string; activeKeyId: number; activeIndexVersion: number;
  keys: { keyId: number; indexVersion: number; state: IndexKeyState; publicKey: string; notAfter: string }[];
  digest: string;
} {
  const active = (config.keys || []).find((k) => k.keyId === config.activeKeyId);
  return {
    directoryId: config.directoryId,
    version: config.version,
    rotation: config.rotation,
    activeKeyId: config.activeKeyId,
    activeIndexVersion: active?.indexVersion ?? 0,
    keys: (config.keys || []).map((k) => ({ keyId: k.keyId, indexVersion: k.indexVersion, state: k.state, publicKey: k.publicKey, notAfter: k.notAfter })),
    digest: indexKeyConfigHash(config),
  };
}
