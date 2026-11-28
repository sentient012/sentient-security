/*
 * Key-transparency witnesses and private directory lookup
 * ("sentient-kt-witness-v1"). Published as @sentient012/security/session/witness.
 *
 * WITNESSES (split-view and rollback detection). A witness is an independent
 * service with its own hybrid signing key. It remembers, per log, the last tree
 * head it accepted. It cosigns a new signed tree head only if:
 *   - the log's own hybrid signature verifies under the pinned log key;
 *   - the size never shrinks (rollback) and, at equal size, the root is equal
 *     (otherwise it returns signed EQUIVOCATION EVIDENCE: two heads, both
 *     signed by the log, same size, different roots);
 *   - a consistency proof from its last head to the new one verifies (the log
 *     only appended).
 * Because every witness accepts only append-only extensions of what it saw
 * before, a log that shows different histories to different clients cannot
 * obtain a quorum of cosignatures for both unless the quorum of witnesses
 * colludes. Clients require a quorum (verifyCosignedHead) and keep their own
 * checkpoint (rollback). Witness keys are pinned in the client; independence
 * is an operational property (who runs each witness), not a cryptographic one.
 *
 * PRIVATE LOOKUP. Log entries are indexed by a verifiable OPRF of the account id
 * (RFC 9497 VOPRF, ristretto255-SHA512, via @noble/curves) instead of the id
 * itself: auditors and log readers see opaque indexes and cannot enumerate who
 * is in the directory. A client computes an index OBLIVIOUSLY (it blinds the
 * account id, the directory evaluates without learning it, the client verifies
 * the DLEQ proof against the directory's pinned OPRF public key and unblinds).
 * Limitation: the directory, which holds the OPRF key, can compute the index of
 * any id it knows, and it sees which index is then fetched.
 */
import { ristretto255_oprf } from "@noble/curves/ed25519.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { signHybrid, verifyHybrid } from "../business/core.js";
import { type LogPublicKey, type SignedTreeHead, verifyConsistency, verifyTreeHead } from "./transparency.js";

export const WITNESS_PROTOCOL = "sentient-kt-witness-v1" as const;
const COSIGN_CONTEXT = `${WITNESS_PROTOCOL}/cosignature`;
const EVIDENCE_CONTEXT = `${WITNESS_PROTOCOL}/equivocation`;
/** A cosignature older than this does not count towards a quorum. */
export const COSIGNATURE_MAX_AGE_MS = 48 * 60 * 60 * 1000;

type SigningKeys = { ed25519PrivateKey: Uint8Array; ed25519PublicKey: Uint8Array; mlDsaSecretKey: Uint8Array; mlDsaPublicKey: Uint8Array };
type HybridSig = { ed25519: string; mlDsa: string };

export type WitnessPublicKey = { witnessId: string; ed25519_public_key: string; ml_dsa_public_key: string };
export type Checkpoint = { logId: string; size: number; root: string };
export type Cosignature = { v: typeof WITNESS_PROTOCOL; witnessId: string; logId: string; size: number; root: string; cosignedAt: string; signature: HybridSig };
export type EquivocationEvidence = { v: typeof WITNESS_PROTOCOL; kind: "equivocation" | "rollback"; logId: string; first: SignedTreeHead; second: SignedTreeHead; reportedBy: string; signature: HybridSig };

export class WitnessError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "WitnessError";
    this.code = code;
  }
}

function cosignFields(c: Omit<Cosignature, "signature">) {
  return { v: c.v, witnessId: c.witnessId, logId: c.logId, size: c.size, root: c.root, cosignedAt: c.cosignedAt };
}

export type WitnessDecision =
  | { status: "cosigned"; cosignature: Cosignature; checkpoint: SignedTreeHead }
  | { status: "evidence"; evidence: EquivocationEvidence }
  | { status: "rejected"; reason: string };

/**
 * The witness's decision for a new head. `last` is the head this witness
 * accepted before for this log (null on first contact: trust-on-first-use for
 * the witness itself, which is why several independent witnesses are required).
 * The caller persists `checkpoint` atomically before returning the cosignature.
 */
export function witnessCosign(params: {
  witnessId: string;
  witnessKeys: SigningKeys;
  logKey: LogPublicKey;
  last: SignedTreeHead | null;
  next: unknown;
  consistency: (Uint8Array | string)[];
  now?: Date;
}): WitnessDecision {
  const now = params.now ?? new Date();
  const next = params.next as SignedTreeHead;
  if (!verifyTreeHead(next, params.logKey)) return { status: "rejected", reason: "bad_log_signature" };
  const last = params.last;
  if (last) {
    if (last.logId !== next.logId) return { status: "rejected", reason: "wrong_log" };
    const evidence = (kind: "equivocation" | "rollback"): WitnessDecision => {
      const fields = { v: WITNESS_PROTOCOL, kind, logId: next.logId, first: last, second: next, reportedBy: params.witnessId };
      return { status: "evidence", evidence: { ...fields, signature: signHybrid(EVIDENCE_CONTEXT, fields, params.witnessKeys) } };
    };
    if (next.size < last.size) return evidence("rollback");
    if (next.size === last.size && next.root !== last.root) return evidence("equivocation");
    if (next.size > last.size && last.size > 0) {
      const ok = verifyConsistency({ first: last.size, second: next.size, firstRoot: last.root, secondRoot: next.root, proof: params.consistency });
      if (!ok) return evidence("equivocation");
    }
  }
  const unsigned = { v: WITNESS_PROTOCOL, witnessId: params.witnessId, logId: next.logId, size: next.size, root: next.root, cosignedAt: now.toISOString() } as const;
  return { status: "cosigned", checkpoint: next, cosignature: { ...unsigned, signature: signHybrid(COSIGN_CONTEXT, cosignFields(unsigned), params.witnessKeys) } };
}

export function verifyCosignature(c: unknown, head: Checkpoint, witness: WitnessPublicKey, now: Date = new Date()): boolean {
  if (!c || typeof c !== "object") return false;
  const cs = c as Cosignature;
  if (cs.v !== WITNESS_PROTOCOL || cs.witnessId !== witness.witnessId || cs.logId !== head.logId || cs.size !== head.size || cs.root !== head.root) return false;
  const at = Date.parse(cs.cosignedAt);
  if (!Number.isFinite(at) || now.getTime() - at > COSIGNATURE_MAX_AGE_MS || at - now.getTime() > 5 * 60 * 1000) return false;
  return verifyHybrid(COSIGN_CONTEXT, cosignFields(cs), cs.signature, witness).both;
}

/** True when at least `quorum` DISTINCT pinned witnesses cosigned exactly this head. */
export function verifyCosignedHead(params: { head: Checkpoint; cosignatures: unknown[]; witnesses: WitnessPublicKey[]; quorum: number; now?: Date }): { ok: boolean; count: number; witnesses: string[] } {
  const seen = new Set<string>();
  for (const c of params.cosignatures || []) {
    const id = (c as Cosignature | null)?.witnessId;
    if (!id || seen.has(id)) continue;
    const witness = params.witnesses.find((w) => w.witnessId === id);
    if (witness && verifyCosignature(c, params.head, witness, params.now)) seen.add(id);
  }
  const quorum = Math.max(1, params.quorum);
  return { ok: seen.size >= quorum, count: seen.size, witnesses: [...seen] };
}

/** Anyone holding two log-signed heads can check a split view without trusting the reporter. */
export function verifyEquivocationEvidence(e: unknown, logKey: LogPublicKey, reporter?: WitnessPublicKey): boolean {
  if (!e || typeof e !== "object") return false;
  const ev = e as EquivocationEvidence;
  if (ev.v !== WITNESS_PROTOCOL || !verifyTreeHead(ev.first, logKey) || !verifyTreeHead(ev.second, logKey)) return false;
  if (ev.first.logId !== ev.second.logId) return false;
  const proves = ev.kind === "rollback" ? ev.second.size < ev.first.size : ev.first.size === ev.second.size ? ev.first.root !== ev.second.root : ev.kind === "equivocation";
  if (!proves) return false;
  if (!reporter) return true;
  const { signature, ...fields } = ev;
  return verifyHybrid(EVIDENCE_CONTEXT, fields, signature, reporter).both;
}

/** Client-side comparison of two heads it obtained through different paths (gossip). */
export function detectSplitView(a: SignedTreeHead, b: SignedTreeHead, logKey: LogPublicKey): "consistent_or_unknown" | "split_view" {
  if (!verifyTreeHead(a, logKey) || !verifyTreeHead(b, logKey) || a.logId !== b.logId) return "consistent_or_unknown";
  return a.size === b.size && a.root !== b.root ? "split_view" : "consistent_or_unknown";
}

// --- Private (oblivious) directory index -----------------------------------------
const VOPRF = ristretto255_oprf.voprf;
export const DIRECTORY_INDEX_PROTOCOL = "sentient-kt-index-voprf-ristretto255-sha512-v1" as const;
const indexInput = (accountId: string) => utf8ToBytes(`${DIRECTORY_INDEX_PROTOCOL}|${accountId}`);

export type DirectoryOprfKeys = { secretKey: string; publicKey: string };

/** Directory side: a new OPRF key pair (hex). Kept as a server secret; the public key is pinned by clients. */
export function newDirectoryOprfKeys(): DirectoryOprfKeys {
  const k = VOPRF.generateKeyPair();
  return { secretKey: bytesToHex(k.secretKey), publicKey: bytesToHex(k.publicKey) };
}

/** Directory side: the index of an account (used when writing log entries). */
export function directoryIndex(keys: DirectoryOprfKeys, accountId: string): string {
  return bytesToHex((VOPRF as unknown as { evaluate(sk: Uint8Array, input: Uint8Array): Uint8Array }).evaluate(hexToBytes(keys.secretKey), indexInput(accountId)));
}

/** Client: blind an account id. Keep `blind` secret; send `blinded`. */
export function blindIndexRequest(accountId: string): { blind: string; blinded: string } {
  const r = VOPRF.blind(indexInput(accountId));
  return { blind: bytesToHex(r.blind), blinded: bytesToHex(r.blinded) };
}

/** Directory: evaluate a blinded request (learns nothing about the account id). */
export function evaluateIndexRequest(keys: DirectoryOprfKeys, blinded: string): { evaluated: string; proof: string } {
  const out = VOPRF.blindEvaluate(hexToBytes(keys.secretKey), hexToBytes(keys.publicKey), hexToBytes(blinded));
  return { evaluated: bytesToHex(out.evaluated), proof: bytesToHex(out.proof) };
}

/** Client: verify the DLEQ proof against the PINNED directory key and unblind. Throws on a bad proof. */
export function finalizeIndex(params: { accountId: string; blind: string; blinded: string; evaluated: string; proof: string; pinnedPublicKey: string }): string {
  try {
    return bytesToHex(VOPRF.finalize(indexInput(params.accountId), hexToBytes(params.blind), hexToBytes(params.evaluated), hexToBytes(params.blinded), hexToBytes(params.pinnedPublicKey), hexToBytes(params.proof)));
  } catch {
    throw new WitnessError("index_proof", "The directory's index proof did not verify against the pinned key.");
  }
}

