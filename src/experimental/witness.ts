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
import { evaluateTreeHead, type LogPublicKey, type SignedTreeHead, verifyConsistency, verifyEntryInclusion, verifyTreeHead } from "./transparency.js";
import { canonicalize } from "../encoding/index.js";
import { sha256 } from "@noble/hashes/sha2.js";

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

/**
 * Anyone holding two log-signed heads can check a split view without trusting the reporter.
 *
 * The evidence must demonstrate what its `kind` claims. Previously a document labelled "equivocation" whose two heads
 * had DIFFERENT sizes was accepted as proof, even though two differently sized heads prove nothing (they may simply be
 * an append). Both kinds are now pinned to the only head pair that actually demonstrates them.
 */
export function verifyEquivocationEvidence(e: unknown, logKey: LogPublicKey, reporter?: WitnessPublicKey): boolean {
  if (!e || typeof e !== "object") return false;
  const ev = e as EquivocationEvidence;
  if (ev.v !== WITNESS_PROTOCOL || !verifyTreeHead(ev.first, logKey) || !verifyTreeHead(ev.second, logKey)) return false;
  if (ev.first.logId !== ev.second.logId) return false;
  const rollback = ev.second.size < ev.first.size;
  const equivocation = ev.first.size === ev.second.size && ev.first.root !== ev.second.root;
  const proves = ev.kind === "rollback" ? rollback : ev.kind === "equivocation" ? equivocation : false;
  if (!proves) return false;
  if (!reporter) return true;
  const { signature, ...fields } = ev;
  return verifyHybrid(EVIDENCE_CONTEXT, fields, signature, reporter).both;
}

/**
 * Client-side comparison of two heads it obtained through different paths (gossip).
 *
 * "unverifiable" is a distinct answer: a head that does not verify (forged, foreign log, malformed) tells the caller
 * nothing at all. Collapsing that into the same value as agreement would let a monitor read a forged head as consent.
 */
export function detectSplitView(a: SignedTreeHead, b: SignedTreeHead, logKey: LogPublicKey): "consistent_or_unknown" | "split_view" | "unverifiable" {
  if (!a || !b || !verifyTreeHead(a, logKey) || !verifyTreeHead(b, logKey) || a.logId !== b.logId) return "unverifiable";
  return a.size === b.size && a.root !== b.root ? "split_view" : "consistent_or_unknown";
}

// --- Private (oblivious) directory index -----------------------------------------
const VOPRF = ristretto255_oprf.voprf;
export const DIRECTORY_INDEX_PROTOCOL = "sentient-kt-index-voprf-ristretto255-sha512-v1" as const;
const indexInput = (accountId: string) => utf8ToBytes(`${DIRECTORY_INDEX_PROTOCOL}|${accountId}`);
/**
 * The exact bytes an index is computed over (domain-separated by the protocol id). Exported so the key-lifecycle
 * module (directory-index-keys.ts) evaluates the SAME construction without duplicating the encoding.
 */
export const directoryIndexInput = (accountId: string): Uint8Array => indexInput(accountId);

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


// --- Dynamic witness trust configuration (0.9.0, F-04 / PMA-06) ------------------------------------------
//
// Clients no longer hard-code "these witnesses, this quorum". They pin CONFIGURATION ROOT keys and a bootstrap
// configuration (by hash); later configurations are signed documents:
//   WitnessConfig = { v, logId, version, prevHash, issuedAt, expiresAt, quorum, minOperators,
//                     witnesses: [{ witnessId, ed25519_public_key, ml_dsa_public_key, operator, independent,
//                                   validFrom, revokedAt? }],
//                     roots: { keys: [hybrid public keys], threshold } }
//   signatures: [{ rootId, signature }], at least `threshold` distinct roots OF THE CURRENT configuration.
// Update rules (verifyWitnessConfigUpdate):
//   * version = current.version + 1 and prevHash = configHash(current) (hash chain; no rollback, no fork);
//   * signed by the current roots' threshold (root rotation = a config naming new roots, signed by the old ones);
//   * quorum and minOperators never decrease, and a non-revoked independent witness is never dropped without a
//     revocation entry, unless EVERY current root signs (one compromised root cannot weaken trust);
//   * witness keys are immutable per id (rotation = new id + revocation of the old); revocations are permanent;
//   * expired configs are refused; clients keep the newest accepted version (rollback protection).
// Head acceptance (verifyCosignedHeadWithConfig): `quorum` distinct, unrevoked, currently valid witnesses cosigned
// exactly the head, from at least `minOperators` distinct operators. `independent` is the operator attestation
// published in the config; software counts operators, it cannot prove organisational independence.
export const WITNESS_CONFIG_PROTOCOL = "sentient-kt-witness-config-v1" as const;
const CONFIG_CONTEXT = `${WITNESS_CONFIG_PROTOCOL}/config`;
export type RootPublicKey = { rootId: string; ed25519_public_key: string; ml_dsa_public_key: string };
export type ConfiguredWitness = WitnessPublicKey & { operator: string; independent: boolean; validFrom: string; revokedAt?: string | null };
export type WitnessConfigBody = {
  v: typeof WITNESS_CONFIG_PROTOCOL; logId: string; version: number; prevHash: string | null; issuedAt: string; expiresAt: string;
  quorum: number; minOperators: number; witnesses: ConfiguredWitness[]; roots: { keys: RootPublicKey[]; threshold: number };
};
export type WitnessConfig = WitnessConfigBody & { signatures: { rootId: string; signature: HybridSig }[] };

const configBody = (c: WitnessConfigBody | WitnessConfig): WitnessConfigBody => ({
  v: c.v, logId: c.logId, version: c.version, prevHash: c.prevHash, issuedAt: c.issuedAt, expiresAt: c.expiresAt, quorum: c.quorum, minOperators: c.minOperators,
  witnesses: c.witnesses.map((w) => ({ witnessId: w.witnessId, ed25519_public_key: w.ed25519_public_key, ml_dsa_public_key: w.ml_dsa_public_key, operator: w.operator, independent: !!w.independent, validFrom: w.validFrom, revokedAt: w.revokedAt ?? null })),
  roots: { keys: c.roots.keys.map((k) => ({ rootId: k.rootId, ed25519_public_key: k.ed25519_public_key, ml_dsa_public_key: k.ml_dsa_public_key })), threshold: c.roots.threshold },
});
export function configHash(c: WitnessConfigBody | WitnessConfig): string {
  return bytesToHex(sha256(utf8ToBytes(canonicalize(configBody(c)))));
}

function checkConfigShape(c: WitnessConfigBody): string | null {
  const int = (x: unknown) => Number.isSafeInteger(x) && (x as number) >= 0;
  if (!c || c.v !== WITNESS_CONFIG_PROTOCOL || typeof c.logId !== "string" || !int(c.version) || c.version < 1) return "shape";
  if (!int(c.quorum) || c.quorum < 1 || !int(c.minOperators) || c.minOperators < 1 || !Array.isArray(c.witnesses) || c.witnesses.length > 64) return "shape";
  if (!Number.isFinite(Date.parse(c.issuedAt)) || !Number.isFinite(Date.parse(c.expiresAt)) || Date.parse(c.expiresAt) <= Date.parse(c.issuedAt)) return "dates";
  const ids = new Set(c.witnesses.map((w) => w.witnessId));
  if (ids.size !== c.witnesses.length || c.witnesses.some((w) => typeof w.operator !== "string" || !w.operator || !Number.isFinite(Date.parse(w.validFrom)))) return "witnesses";
  const live = c.witnesses.filter((w) => !w.revokedAt);
  if (live.length < c.quorum) return "quorum_unreachable";
  if (new Set(live.map((w) => w.operator)).size < c.minOperators) return "operators_unreachable";
  if (!c.roots || !Array.isArray(c.roots.keys) || !c.roots.keys.length || !int(c.roots.threshold) || c.roots.threshold < 1 || c.roots.threshold > c.roots.keys.length) return "roots";
  if (new Set(c.roots.keys.map((k) => k.rootId)).size !== c.roots.keys.length) return "roots";
  return null;
}

/** Root signing (offline tooling: tools/witness-config.mjs). */
export function signWitnessConfig(body: WitnessConfigBody, signers: { rootId: string; keys: SigningKeys }[]): WitnessConfig {
  const problem = checkConfigShape(body);
  if (problem) throw new WitnessError(`config_${problem}`);
  const fields = configBody(body);
  return { ...fields, signatures: signers.map((s) => ({ rootId: s.rootId, signature: signHybrid(CONFIG_CONTEXT, fields, s.keys) })) };
}

function rootsSigning(c: WitnessConfig, roots: RootPublicKey[]): Set<string> {
  const fields = configBody(c);
  const ok = new Set<string>();
  for (const s of c.signatures || []) {
    const k = roots.find((r) => r.rootId === s?.rootId);
    if (k && !ok.has(k.rootId) && verifyHybrid(CONFIG_CONTEXT, fields, s.signature, k).both) ok.add(k.rootId);
  }
  return ok;
}

/** Bootstrap: the pinned configuration must match the pinned hash and carry its own root threshold. */
export function verifyBootstrapConfig(c: WitnessConfig, pinnedHash: string): { ok: true } | { ok: false; reason: string } {
  const problem = checkConfigShape(c);
  if (problem) return { ok: false, reason: problem };
  if (configHash(c) !== pinnedHash) return { ok: false, reason: "pinned_hash" };
  if (rootsSigning(c, c.roots.keys).size < c.roots.threshold) return { ok: false, reason: "signatures" };
  return { ok: true };
}

/** Accepts `next` only as the direct, authorized successor of `current`. */
export function verifyWitnessConfigUpdate(current: WitnessConfig, next: unknown, now: Date = new Date()): { ok: true; config: WitnessConfig } | { ok: false; reason: string } {
  const n = next as WitnessConfig;
  const problem = checkConfigShape(n);
  if (problem) return { ok: false, reason: problem };
  if (n.logId !== current.logId) return { ok: false, reason: "log" };
  if (n.version <= current.version) return { ok: false, reason: "rollback" };
  if (n.version !== current.version + 1 || n.prevHash !== configHash(current)) return { ok: false, reason: "chain" };
  if (Date.parse(n.expiresAt) <= now.getTime()) return { ok: false, reason: "expired" };
  const signed = rootsSigning(n, current.roots.keys);
  if (signed.size < current.roots.threshold) return { ok: false, reason: "signatures" };
  const weakens = n.quorum < current.quorum || n.minOperators < current.minOperators
    || current.witnesses.some((w) => w.independent && !w.revokedAt && !n.witnesses.some((x) => x.witnessId === w.witnessId));
  if (weakens && signed.size < current.roots.keys.length) return { ok: false, reason: "weakening_needs_all_roots" };
  for (const w of n.witnesses) {
    const old = current.witnesses.find((x) => x.witnessId === w.witnessId);
    if (old && (old.ed25519_public_key !== w.ed25519_public_key || old.ml_dsa_public_key !== w.ml_dsa_public_key)) return { ok: false, reason: "witness_key_changed" };
    if (old?.revokedAt && !w.revokedAt) return { ok: false, reason: "unrevoke" };
  }
  return { ok: true, config: n };
}

/** Witnesses that count at `now` (valid, not revoked). */
export function activeWitnesses(c: WitnessConfig, now: Date = new Date()): ConfiguredWitness[] {
  return c.witnesses.filter((w) => Date.parse(w.validFrom) <= now.getTime() && (!w.revokedAt || Date.parse(w.revokedAt) > now.getTime()));
}

/**
 * Head acceptance under a configuration: quorum distinct active witnesses from at least minOperators operators.
 *
 * Cosignatures from witnesses this configuration does not know, and from witnesses whose id is revoked or not yet
 * valid, never count (fail closed). They are REPORTED rather than silently swallowed, so monitoring can tell "nobody
 * cosigned" apart from "strangers cosigned and were ignored", which is the difference between an outage and someone
 * else's key set.
 */
export function verifyCosignedHeadWithConfig(params: { head: Checkpoint; cosignatures: unknown[]; config: WitnessConfig; now?: Date }): {
  ok: boolean; count: number; operators: number; witnesses: string[]; reason?: string;
  unknownWitnesses: string[]; inactiveWitnesses: string[];
} {
  const now = params.now ?? new Date();
  const empty = { count: 0, operators: 0, witnesses: [], unknownWitnesses: [], inactiveWitnesses: [] };
  if (Date.parse(params.config.expiresAt) <= now.getTime()) return { ok: false, ...empty, reason: "config_expired" };
  const active = activeWitnesses(params.config, now);
  const activeIds = new Set(active.map((w) => w.witnessId));
  const configured = new Set(params.config.witnesses.map((w) => w.witnessId));
  const unknownWitnesses = new Set<string>();
  const inactiveWitnesses = new Set<string>();
  for (const c of params.cosignatures || []) {
    const id = (c as Cosignature | null)?.witnessId;
    if (typeof id !== "string" || activeIds.has(id)) continue;
    if (configured.has(id)) inactiveWitnesses.add(id);
    else unknownWitnesses.add(id);
  }
  const r = verifyCosignedHead({ head: params.head, cosignatures: params.cosignatures, witnesses: active, quorum: params.config.quorum, now });
  const operators = new Set(r.witnesses.map((id) => active.find((w) => w.witnessId === id)!.operator)).size;
  const ok = r.ok && operators >= params.config.minOperators;
  return {
    ok, count: r.count, operators, witnesses: r.witnesses,
    unknownWitnesses: [...unknownWitnesses].sort(), inactiveWitnesses: [...inactiveWitnesses].sort(),
    ...(ok ? {} : { reason: r.ok ? "operators" : "quorum" }),
  };
}

// --- Client trust policy for a directory answer (SMAX-002, added 2026-12-03) -----------------------------
//
// The primitives above each answer a narrow question. A client needs one decision, and it must be impossible to reach
// "allow" by accident:
//
//   * an ESTABLISHED session and a FIRST CONTACT are different states. A first contact is trust-on-first-use against
//     the log's key; it must never be reported as if the identity had already been verified.
//   * a CHANGED identity key is not a new beginning. It needs the user's explicit re-verification, so this function
//     refuses instead of choosing for them.
//   * every failure is a refusal. There is no branch here that returns "allow" because a check could not be run, and
//     `reason: "network"` is reserved for the caller's transport failure, which is also a refusal for a NEW lookup
//     while an already-established session continues on the state it verified earlier.
//
// Witnesses this configuration does not know, or whose id is revoked, never count towards the quorum; they are
// reported separately so monitoring can tell an outage (nobody cosigned) from a foreign key set (strangers did).
export type TrustFailureReason =
  | "head_signature" | "head_future" | "head_stale" | "head_rollback" | "head_equivocation" | "head_inconsistent"
  | "quorum_short" | "operators_short" | "config_expired" | "not_included" | "identity_changed" | "network";

export type TrustDecision =
  | {
      allow: true;
      /** `first_contact` is TOFU against the pinned log key. Only `verified_continuation` extends a verified history. */
      basis: "first_contact" | "verified_continuation";
      head: SignedTreeHead;
      witnesses: string[];
      operators: number;
      /** Cosigner ids that did not count because they are unknown or revoked. Presence is not an error by itself. */
      unaccountedWitnesses: string[];
    }
  | { allow: false; reason: TrustFailureReason; detail: Record<string, unknown> };

export function evaluateDirectoryTrust(params: {
  head: unknown;
  cosignatures: unknown[];
  config: WitnessConfig;
  /** The last head this client accepted, or null on first contact. */
  pinnedHead: SignedTreeHead | null;
  consistency?: (Uint8Array | string)[];
  logKey: LogPublicKey;
  /** When supplied, the exact log entry the answer depends on must be included in this head. */
  entry?: { value: string; index: number; path: (Uint8Array | string)[] };
  /** The identity key the directory just returned, and the one this client already holds for this contact. */
  identityKey?: string | null;
  expectedIdentityKey?: string | null;
  now?: Date;
  maxAgeMs?: number;
}): TrustDecision {
  const now = params.now ?? new Date();
  const verdict = evaluateTreeHead(params.pinnedHead, params.head, params.consistency ?? [], params.logKey, { now, maxAgeMs: params.maxAgeMs });
  if (verdict.status === "rejected") {
    return { allow: false, reason: `head_${verdict.reason}` as TrustFailureReason, detail: { headReason: verdict.reason } };
  }
  const head = (verdict as { head: SignedTreeHead }).head;
  const q = verifyCosignedHeadWithConfig({ head, cosignatures: params.cosignatures, config: params.config, now });
  if (!q.ok) {
    const reason: TrustFailureReason = q.reason === "config_expired" ? "config_expired" : q.reason === "operators" ? "operators_short" : "quorum_short";
    return {
      allow: false,
      reason,
      detail: {
        count: q.count, operators: q.operators, quorum: params.config.quorum, minOperators: params.config.minOperators,
        unknownWitnesses: q.unknownWitnesses, inactiveWitnesses: q.inactiveWitnesses,
      },
    };
  }
  if (params.entry && !verifyEntryInclusion({ entry: params.entry.value, index: params.entry.index, head, path: params.entry.path })) {
    return { allow: false, reason: "not_included", detail: { size: head.size } };
  }
  if (params.expectedIdentityKey && params.identityKey && params.expectedIdentityKey !== params.identityKey) {
    return { allow: false, reason: "identity_changed", detail: { expected: params.expectedIdentityKey, presented: params.identityKey } };
  }
  return {
    allow: true,
    basis: params.pinnedHead === null ? "first_contact" : "verified_continuation",
    head,
    witnesses: q.witnesses,
    operators: q.operators,
    unaccountedWitnesses: [...q.unknownWitnesses, ...q.inactiveWitnesses],
  };
}

// --- Enforcement wrapper: what a passing evaluation is ALLOWED to mean (SMAX-002, added 2026-12-03) ---------
//
// `evaluateDirectoryTrust` answers "may this head be accepted". That is necessary but not sufficient: a deployment
// can pass that check with a single operator's witnesses and still have no independent transparency guarantee. Two
// modes exist, and the caller must name the one it is enforcing:
//
//   * `pinned-log`   — the supported mode today. The head is checked against the pinned log key and must carry the
//                      configured witness quorum, but the witnesses are Sentient-operated. A pass here means
//                      "append-only, log-signed, cosigned by the configured witnesses". It does NOT mean
//                      independently witnessed, and `independence: "single_operator"` says so.
//   * `witnessed`    — the stronger mode. Same checks PLUS at least MIN_INDEPENDENT_OPERATORS distinct operators
//                      that the configuration marks `independent`. It fails closed with `independence_required`
//                      while such operators are not enrolled, which is why it must be activated deliberately and
//                      never silently downgraded to `pinned-log`.
//
// There is no third mode and no branch that turns a failed evaluation into an allow. A deployment that has not
// enrolled independent operators keeps working in `pinned-log`; it just cannot claim independent transparency.
export const DIRECTORY_TRUST_MODES = ["pinned-log", "witnessed"] as const;
export type DirectoryTrustMode = (typeof DIRECTORY_TRUST_MODES)[number];
/** "single_operator": the configured witnesses passed, but independence is not established. */
export type TrustIndependence = "single_operator" | "independent_witnesses";

export type TrustEnforcement =
  | {
      allow: true;
      mode: DirectoryTrustMode;
      independence: TrustIndependence;
      basis: "first_contact" | "verified_continuation";
      head: SignedTreeHead;
      witnesses: string[];
      operators: number;
      independentOperators: number;
      /** Guaranteed common witnesses between any two quorums of the accepted configuration: 2q - n. */
      quorumIntersection: number;
      /** True only for `witnessed` with a quorum that survives its corruption exposure. */
      preventsSplitView: boolean;
      unaccountedWitnesses: string[];
    }
  | {
      allow: false;
      mode: DirectoryTrustMode;
      /** Every `evaluateDirectoryTrust` refusal, plus the three this wrapper can add. */
      reason: TrustFailureReason | "independence_required" | "mode_invalid" | "quorum_policy_insufficient";
      detail: Record<string, unknown>;
    };

/** The documented activation requirement for `witnessed`. Two is a floor, not a target. */
export const MIN_INDEPENDENT_OPERATORS = 2;

/** Distinct operators among `witnessIds` that the configuration marks `independent` and that are active at `now`. */
export function independentOperatorCount(config: WitnessConfig, witnessIds: string[], now: Date = new Date()): number {
  const active = new Map(activeWitnesses(config, now).map((w) => [w.witnessId, w]));
  const operators = new Set<string>();
  for (const id of witnessIds) {
    const w = active.get(id);
    if (w?.independent) operators.add(w.operator);
  }
  return operators.size;
}

/**
 * The single runtime authorization decision for directory material. Consumers must branch on `allow` and use
 * `independence` to describe what they got; nothing may treat a refusal as consent.
 */
export function enforceDirectoryTrust(
  params: Parameters<typeof evaluateDirectoryTrust>[0] & { mode: DirectoryTrustMode; minIndependentOperators?: number },
): TrustEnforcement {
  const mode = params.mode;
  if (!(DIRECTORY_TRUST_MODES as readonly string[]).includes(mode)) {
    return { allow: false, mode, reason: "mode_invalid", detail: { mode } };
  }
  const decision = evaluateDirectoryTrust(params);
  if (!decision.allow) return { allow: false, mode, reason: decision.reason, detail: decision.detail };
  const now = params.now ?? new Date();
  const independentOperators = independentOperatorCount(params.config, decision.witnesses, now);
  if (mode === "witnessed") {
    const required = Math.max(MIN_INDEPENDENT_OPERATORS, params.minIndependentOperators ?? MIN_INDEPENDENT_OPERATORS);
    if (params.config.minOperators < required || independentOperators < required) {
      // Fail closed. Silent fall-back to `pinned-log` would report a weaker guarantee as the stronger one.
      return {
        allow: false,
        mode,
        reason: "independence_required",
        detail: {
          independentOperators, minOperators: params.config.minOperators, required,
          witnesses: decision.witnesses, quorum: params.config.quorum,
        },
      };
    }
    // B4 / SMAX-002 (0.13.0 runtime integration): the quorum analysis above is only a security property if it decides
    // something. `witnessed` claims INDEPENDENT transparency, so the configuration must PREVENT two conflicting
    // checkpoints under its own corruption exposure - not merely permit detecting one afterwards. Until this check
    // existed, `analyzeQuorumPolicy` was advisory: a 2-of-3 configuration reported "independently witnessed" while
    // one malicious witness plus either honest signer could cosign a second, conflicting head.
    const policy = analyzeWitnessConfig(params.config, now);
    const floor = meetsWitnessedActivationFloor({
      witnesses: policy.activeWitnesses, quorum: params.config.quorum, malicious: policy.malicious, operators: policy.operators,
    });
    if (!floor.ok) {
      // Fail closed, exactly like `independence_required`: a weaker guarantee is never reported as the stronger one.
      return {
        allow: false,
        mode,
        reason: "quorum_policy_insufficient",
        detail: {
          floor: floor.reason ?? "structure", witnesses: policy.activeWitnesses, quorum: params.config.quorum,
          malicious: policy.malicious, operators: policy.operators, independentOperators,
          intersection: policy.intersection, toleratedMalicious: policy.toleratedMalicious,
          preventsEquivocation: policy.preventsEquivocation,
        },
      };
    }
    return {
      allow: true, mode, independence: "independent_witnesses", basis: decision.basis, head: decision.head,
      witnesses: decision.witnesses, operators: decision.operators, independentOperators,
      /** What the accepted configuration guarantees: 2q - n common witnesses and the corruption it survives. */
      quorumIntersection: policy.intersection, preventsSplitView: true,
      unaccountedWitnesses: decision.unaccountedWitnesses,
    };
  }
  // `pinned-log` stays as it was: an enforced append-only head under cosigned witnesses, WITHOUT an independent
  // quorum guarantee. It is not downgraded by the check above, and it does not inherit its claim.
  return {
    allow: true, mode, independence: "single_operator", basis: decision.basis, head: decision.head,
    witnesses: decision.witnesses, operators: decision.operators, independentOperators,
    quorumIntersection: analyzeWitnessConfig(params.config, now).intersection, preventsSplitView: false,
    unaccountedWitnesses: decision.unaccountedWitnesses,
  };
}

/* ------------------------------ quorum security model (B4 / SMAX-002, 0.13.0) ------------------ */
//
// The primitives above answer "did enough witnesses cosign this head". That is not a security
// argument by itself: `quorum: 2` of three witnesses says nothing about what happens when one of them
// is malicious, and two cosigned heads at the same size are only IMPOSSIBLE if every two quorums must
// share an honest witness. This block makes the argument explicit and executable, so a deployment
// cannot pick a policy that looks strong and still permits a split view.
//
// Threat model (stated, not assumed away):
//   * the adversary may corrupt up to `malicious` witnesses by count. It does not need their keys on
//     the client; it needs only their cosignatures, because it chooses which head each witness sees;
//   * two quorums of `quorum` out of `witnesses` intersect in at least max(0, 2q - n) witnesses;
//   * a split view is PREVENTED iff that guaranteed intersection contains an honest witness, i.e.
//     2q - n > malicious (equivalently q > (n + malicious) / 2). With n = 3, q = 2 and one malicious
//     witness, 2q - n = 1, so 2-of-3 does NOT prevent a split view: that witness plus one honest
//     signer is a quorum, and so is that witness plus the OTHER honest signer;
//   * otherwise a split view can still be cosigned, and the remaining defence is DETECTION: a client
//     that obtains both heads can publish equivocation evidence and refuse the second, and peers that
//     gossip compare. Detection is weaker than prevention because it needs someone to observe the
//     inconsistency; a client that only ever sees one branch accepts it.
//
// Independence is an ORGANIZATIONAL property. `operators` counts the distinct operator ids the
// configuration declares and `analyzeWitnessConfig` uses the witnesses NOT marked independent as the
// corruption exposure (fail closed). Software can count operators; it cannot prove they are separately
// governed, so `independent` stays the operator's attestation.

export type QuorumPolicy = { witnesses: number; quorum: number; malicious: number; operators: number };

export type QuorumAnalysis = {
  ok: boolean;
  witnesses: number;
  quorum: number;
  malicious: number;
  operators: number;
  /** Guaranteed common witnesses between any two quorums: max(0, 2q - n). */
  intersection: number;
  /** Largest malicious count under which a split view cannot be cosigned: intersection - 1. */
  toleratedMalicious: number;
  preventsEquivocation: boolean;
  detectsEquivocation: boolean;
  reason?: string;
};

/**
 * Evaluate a quorum policy. A shape error, a quorum larger than the witness set, or a corruption
 * assumption that already covers the quorum is a refusal; `ok` means the policy PREVENTS a split
 * view under its stated malicious assumption, not merely that it has a quorum.
 */
export function analyzeQuorumPolicy(policy: QuorumPolicy): QuorumAnalysis {
  const base: QuorumAnalysis = {
    ok: false, witnesses: Number(policy?.witnesses ?? 0), quorum: Number(policy?.quorum ?? 0),
    malicious: Number(policy?.malicious ?? 0), operators: Number(policy?.operators ?? 0),
    intersection: 0, toleratedMalicious: 0, preventsEquivocation: false, detectsEquivocation: false,
  };
  const { witnesses: n, quorum: q, malicious: f, operators: ops } = policy ?? ({} as QuorumPolicy);
  const whole = (x: unknown, min: number) => Number.isSafeInteger(x) && (x as number) >= min;
  if (!whole(n, 1) || !whole(q, 1) || !whole(f, 0) || !whole(ops, 0)) return { ...base, reason: "shape" };
  if (n < 2) return { ...base, reason: "not_a_quorum" };
  if (q > n) return { ...base, reason: "quorum_exceeds_witnesses" };
  if (f >= q) return { ...base, reason: "quorum_inside_corruption" };
  const intersection = Math.max(0, 2 * q - n);
  const preventsEquivocation = intersection > f;
  const analysis: QuorumAnalysis = {
    ok: preventsEquivocation, witnesses: n, quorum: q, malicious: f, operators: ops,
    intersection, toleratedMalicious: Math.max(0, intersection - 1), preventsEquivocation,
    detectsEquivocation: n >= 2 && q >= 2,
  };
  return preventsEquivocation ? analysis : { ...analysis, reason: "split_view_possible" };
}

/** The documented activation floor for independent transparency: at least a 2-of-3, three operators. */
export const MIN_WITNESSED_WITNESSES = 3;
export const MIN_WITNESSED_QUORUM = 2;
export const MIN_WITNESSED_OPERATORS = 3;
/** The corruption the documented floor is expected to survive without permitting a split view. */
export const MIN_WITNESSED_TOLERATED_MALICIOUS = 1;

export type WitnessedFloor = { ok: boolean; structure: boolean; preventsEquivocation: boolean; reason?: string };

/**
 * Whether a policy meets the documented floor for `witnessed` mode: three separately governed
 * witnesses, a 2-of-3 or stronger quorum, and PREVENTION (not merely detection) under the stated
 * malicious assumption. A 2-of-3 policy is truthfully reported as not meeting it for one malicious
 * witness; the operator needs a 3-of-4 or better, or must accept detection only.
 */
export function meetsWitnessedActivationFloor(policy: QuorumPolicy): WitnessedFloor {
  const structure =
    Number.isSafeInteger(policy?.witnesses) && policy.witnesses >= MIN_WITNESSED_WITNESSES &&
    Number.isSafeInteger(policy?.quorum) && policy.quorum >= MIN_WITNESSED_QUORUM && policy.quorum <= policy.witnesses &&
    Number.isSafeInteger(policy?.operators) && policy.operators >= MIN_WITNESSED_OPERATORS;
  const analysis = analyzeQuorumPolicy({ ...policy, malicious: Math.max(Number(policy?.malicious ?? 0), MIN_WITNESSED_TOLERATED_MALICIOUS) });
  if (!structure) return { ok: false, structure, preventsEquivocation: analysis.preventsEquivocation, reason: "structure" };
  return analysis.preventsEquivocation
    ? { ok: true, structure, preventsEquivocation: true }
    : { ok: false, structure, preventsEquivocation: false, reason: analysis.reason ?? "split_view_possible" };
}

/**
 * The same analysis for an actual witness configuration. Witnesses that this configuration does not
 * mark `independent` are treated as corruption exposure, so a configuration whose quorum reuses one
 * operator's witnesses cannot report prevention it does not have.
 */
export function analyzeWitnessConfig(config: WitnessConfig, now: Date = new Date()): QuorumAnalysis & { independentOperators: number; activeWitnesses: number } {
  const active = activeWitnesses(config, now);
  const operators = new Set(active.map((w) => w.operator));
  const independent = new Set(active.filter((w) => w.independent).map((w) => w.operator));
  const exposure = Math.max(0, active.length - independent.size);
  const analysis = analyzeQuorumPolicy({ witnesses: active.length, quorum: config.quorum, malicious: exposure, operators: operators.size });
  return { ...analysis, independentOperators: independent.size, activeWitnesses: active.length };
}
