/*
 * Rotating supplemental backup keys ("sentient-backup-epoch-v1"). Published as
 * @sentient012/security/recovery/backup-epochs.
 *
 * The long-lived backup key K_b (32 random bytes, wrapped under the two
 * recovery keys, never sent in clear) is combined with a SUPPLEMENTAL secret
 * S_e that a separate key service creates per backup epoch e and later deletes:
 *
 *   K_e = HKDF-SHA-256(ikm = K_b || S_e, salt = "sentient-backup-epoch-v1",
 *                      info = userId || epoch, 32)
 *
 * Backup e is sealed under K_e. When epoch e is superseded and its grace period
 * ends, the key service deletes S_e (cryptographic erasure): from then on the
 * old snapshot cannot be decrypted even by someone who later steals K_b or the
 * recovery keys. The key service never receives K_b, and the backup store never
 * receives S_e, so neither alone can decrypt.
 *
 * AUTHENTICATED STATE / ROLLBACK. Each backup carries a manifest MAC'd with a
 * key derived from K_b: account, epoch, a strictly increasing counter, chunk
 * count and the SHA-256 of every chunk. Restore refuses a manifest whose
 * counter is below the highest counter the device (or the server) has seen,
 * and any chunk whose hash differs.
 *
 * ASSURANCE (stated exactly): with the key service implemented as a Supabase
 * Edge Function over a private table, erasure depends on that operator really
 * deleting; it is NOT equivalent to Signal's remotely attested enclave until
 * the same key-service API runs inside attested hardware.
 */
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { canonicalBytes, constantTimeEqualText, fromB64, toB64, wipe } from "../encoding/index.js";

export const BACKUP_EPOCH_PROTOCOL = "sentient-backup-epoch-v1" as const;

export class BackupEpochError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "BackupEpochError";
    this.code = code;
  }
}

export function deriveEpochBackupKey(params: { backupKey: Uint8Array; supplemental: Uint8Array | string; userId: string; epoch: number }): Uint8Array {
  const s = typeof params.supplemental === "string" ? fromB64(params.supplemental) : params.supplemental;
  if (params.backupKey.length !== 32 || s.length !== 32) throw new BackupEpochError("key_length");
  if (!Number.isSafeInteger(params.epoch) || params.epoch < 1) throw new BackupEpochError("epoch");
  const ikm = concatBytes(params.backupKey, s);
  try {
    return hkdf(sha256, ikm, utf8ToBytes(BACKUP_EPOCH_PROTOCOL), utf8ToBytes(`${params.userId}|${params.epoch}`), 32);
  } finally {
    wipe(ikm);
  }
}

export type BackupManifest = {
  v: typeof BACKUP_EPOCH_PROTOCOL;
  userId: string;
  epoch: number;
  counter: number;
  chunkCount: number;
  chunkHashes: string[];
  createdAt: string;
  /**
   * 0.9.0 (F-08): counter of the newest backup head this device had published (or verified in the log) when it
   * made this backup; 0 or absent = none known. Authenticated by the manifest MAC. A restore that finds NO head in the
   * log although the backup itself proves one existed refuses (head suppression), instead of bootstrapping.
   */
  anchoredCounter?: number;
  mac: string;
};

const manifestKey = (backupKey: Uint8Array) => hkdf(sha256, backupKey, utf8ToBytes(BACKUP_EPOCH_PROTOCOL), utf8ToBytes("manifest"), 32);
const manifestFields = (m: Omit<BackupManifest, "mac">) => ({ v: m.v, userId: m.userId, epoch: m.epoch, counter: m.counter, chunkCount: m.chunkCount, chunkHashes: m.chunkHashes, createdAt: m.createdAt, ...(m.anchoredCounter ? { anchoredCounter: m.anchoredCounter } : {}) });

export function chunkHash(ciphertext: string | Uint8Array): string {
  return bytesToHex(sha256(typeof ciphertext === "string" ? utf8ToBytes(ciphertext) : ciphertext));
}

export function sealManifest(params: { backupKey: Uint8Array; userId: string; epoch: number; counter: number; chunks: (string | Uint8Array)[]; now?: Date; anchoredCounter?: number }): BackupManifest {
  if (params.anchoredCounter !== undefined && (!Number.isSafeInteger(params.anchoredCounter) || params.anchoredCounter < 0 || params.anchoredCounter >= params.counter)) throw new BackupEpochError("anchor");
  if (!Number.isSafeInteger(params.counter) || params.counter < 1) throw new BackupEpochError("counter");
  const unsigned = {
    v: BACKUP_EPOCH_PROTOCOL, userId: params.userId, epoch: params.epoch, counter: params.counter,
    chunkCount: params.chunks.length, chunkHashes: params.chunks.map(chunkHash), createdAt: (params.now ?? new Date()).toISOString(),
    ...(params.anchoredCounter ? { anchoredCounter: params.anchoredCounter } : {}),
  } as const;
  return { ...unsigned, chunkHashes: [...unsigned.chunkHashes], mac: toB64(hmac(sha256, manifestKey(params.backupKey), canonicalBytes(manifestFields(unsigned)))) };
}

/**
 * Restore-side check. `minCounter` is the highest counter this device or the
 * server's monotonic record has seen (0 on a brand-new device): an older
 * snapshot is a rollback and is refused.
 */
export function verifyManifest(params: { backupKey: Uint8Array; manifest: unknown; userId: string; minCounter: number }): BackupManifest {
  const m = params.manifest as BackupManifest;
  if (!m || m.v !== BACKUP_EPOCH_PROTOCOL || m.userId !== params.userId || !Array.isArray(m.chunkHashes) || m.chunkHashes.length !== m.chunkCount) throw new BackupEpochError("format");
  const expected = toB64(hmac(sha256, manifestKey(params.backupKey), canonicalBytes(manifestFields(m))));
  if (!constantTimeEqualText(expected, m.mac)) throw new BackupEpochError("manifest_auth", "The backup manifest is not authentic.");
  if (m.counter < params.minCounter) throw new BackupEpochError("rollback", "This backup is older than one already seen.");
  return m;
}

/** Checks one downloaded chunk against the authenticated manifest. */
export function verifyChunk(manifest: BackupManifest, index: number, ciphertext: string | Uint8Array): void {
  if (index < 0 || index >= manifest.chunkCount || chunkHash(ciphertext) !== manifest.chunkHashes[index]) throw new BackupEpochError("chunk", `Chunk ${index} does not match the manifest.`);
}

// ---------------------------------------------------------------------------------------------
// Backup-state commitments in key transparency (PMA-08, 0.8.0): "sentient-backup-head-v1".
//
// After a backup completes, the uploading device appends a HEAD to the key-transparency log:
//   { v, index, counter, epoch, manifestHash, prev, mac }
//   index        = HMAC(backupKey, "index" | userId): opaque and stable; only the account's devices can compute it.
//   manifestHash = SHA-256 of the canonical authenticated manifest of that backup.
//   prev         = SHA-256 of the previous head's canonical encoding ("" for the first): a hash chain.
//   mac          = HMAC(backupKey, canonical fields): only the account can produce a head; the server cannot.
// The log entry reveals no content, only that the holder of an opaque index made backup number `counter`.
// Restore (a NEW device whose local minimum counter is 0) looks up the latest head for its index through the
// witness-verified log and refuses a backup whose counter is lower (rollback), or equal with another manifest
// (substitution). A newer, authentic but not-yet-logged backup (publication interrupted) is accepted and its
// head published then: an interrupted publication never makes a backup unusable.
// Boundaries: this defeats stale responses and rollbacks by a server that does not also control the log's
// witnesses; an operator controlling the log AND every witness can show a recovering device an older (at most
// one head-age, 24 h, old) view. Independent witnesses are what close that (see THREAT_MODEL.md, PMA-06).
export const BACKUP_HEAD_PROTOCOL = "sentient-backup-head-v1" as const;
export type BackupHead = { v: typeof BACKUP_HEAD_PROTOCOL; index: string; counter: number; epoch: number; manifestHash: string; prev: string; mac: string };
const headKey = (backupKey: Uint8Array) => hkdf(sha256, backupKey, utf8ToBytes(BACKUP_HEAD_PROTOCOL), utf8ToBytes("head"), 32);
const headFields = (h: Omit<BackupHead, "mac">) => ({ v: h.v, index: h.index, counter: h.counter, epoch: h.epoch, manifestHash: h.manifestHash, prev: h.prev });

export function backupHeadIndex(backupKey: Uint8Array, userId: string): string {
  return bytesToHex(hmac(sha256, headKey(backupKey), utf8ToBytes(`index|${userId}`)));
}
export function manifestDigest(manifest: BackupManifest): string {
  return bytesToHex(sha256(canonicalBytes({ ...manifestFields(manifest), mac: manifest.mac })));
}
export const headDigest = (h: BackupHead) => bytesToHex(sha256(canonicalBytes({ ...headFields(h), mac: h.mac })));

/** The head to publish for a completed backup (`previous`: the latest head this device knows, or null). */
export function sealBackupHead(params: { backupKey: Uint8Array; userId: string; manifest: BackupManifest; previous: BackupHead | null }): BackupHead {
  const { manifest, previous } = params;
  if (previous && previous.counter >= manifest.counter) throw new BackupEpochError("rollback", "A head may only move forward.");
  const unsigned = { v: BACKUP_HEAD_PROTOCOL, index: backupHeadIndex(params.backupKey, params.userId), counter: manifest.counter, epoch: manifest.epoch, manifestHash: manifestDigest(manifest), prev: previous ? headDigest(previous) : "" } as const;
  return { ...unsigned, mac: toB64(hmac(sha256, headKey(params.backupKey), canonicalBytes(headFields(unsigned)))) };
}

/** Authenticity of a head read from the log (any party could have asked the server to log garbage). */
export function verifyBackupHead(params: { backupKey: Uint8Array; userId: string; head: unknown }): BackupHead {
  const h = params.head as BackupHead;
  if (!h || h.v !== BACKUP_HEAD_PROTOCOL || !Number.isSafeInteger(h.counter) || h.counter < 1 || !Number.isSafeInteger(h.epoch) || typeof h.manifestHash !== "string" || typeof h.prev !== "string") throw new BackupEpochError("format");
  if (h.index !== backupHeadIndex(params.backupKey, params.userId)) throw new BackupEpochError("head_index");
  const expected = toB64(hmac(sha256, headKey(params.backupKey), canonicalBytes(headFields(h))));
  if (!constantTimeEqualText(expected, h.mac)) throw new BackupEpochError("head_auth", "The backup head is not authentic.");
  return h;
}

/**
 * Restore-time decision for a downloaded, authenticated manifest against the latest LOGGED head (null when the
 * log has none for this account). Throws "rollback" or "substitution"; returns whether the head must be
 * (re)published because this backup is newer than the log.
 */
export function checkAgainstHead(manifest: BackupManifest, head: BackupHead | null): { publish: boolean } {
  if (!head) {
    // Head-absence bootstrap is allowed only when the backup does not prove an earlier logged head (F-08).
    if (manifest.anchoredCounter && manifest.anchoredCounter > 0) throw new BackupEpochError("head_suppressed", "The log shows no backup head although this backup was made after one was published.");
    return { publish: true };
  }
  if (manifest.anchoredCounter && head.counter < manifest.anchoredCounter) throw new BackupEpochError("head_rollback", "The log shows an older backup head than this backup proves existed.");
  if (manifest.counter < head.counter) throw new BackupEpochError("rollback", "A newer backup was made; this one is older.");
  if (manifest.counter === head.counter) {
    if (manifestDigest(manifest) !== head.manifestHash) throw new BackupEpochError("substitution", "This is not the backup the log names.");
    return { publish: false };
  }
  return { publish: true };
}
