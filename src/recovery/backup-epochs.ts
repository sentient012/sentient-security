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
  mac: string;
};

const manifestKey = (backupKey: Uint8Array) => hkdf(sha256, backupKey, utf8ToBytes(BACKUP_EPOCH_PROTOCOL), utf8ToBytes("manifest"), 32);
const manifestFields = (m: Omit<BackupManifest, "mac">) => ({ v: m.v, userId: m.userId, epoch: m.epoch, counter: m.counter, chunkCount: m.chunkCount, chunkHashes: m.chunkHashes, createdAt: m.createdAt });

export function chunkHash(ciphertext: string | Uint8Array): string {
  return bytesToHex(sha256(typeof ciphertext === "string" ? utf8ToBytes(ciphertext) : ciphertext));
}

export function sealManifest(params: { backupKey: Uint8Array; userId: string; epoch: number; counter: number; chunks: (string | Uint8Array)[]; now?: Date }): BackupManifest {
  if (!Number.isSafeInteger(params.counter) || params.counter < 1) throw new BackupEpochError("counter");
  const unsigned = {
    v: BACKUP_EPOCH_PROTOCOL, userId: params.userId, epoch: params.epoch, counter: params.counter,
    chunkCount: params.chunks.length, chunkHashes: params.chunks.map(chunkHash), createdAt: (params.now ?? new Date()).toISOString(),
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
