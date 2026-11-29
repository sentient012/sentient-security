/*
 * Remote-attestation support for the backup supplemental-key service (F-09 / PMA-08, 0.9.0).
 * Published as @sentient012/security/recovery/attestation.
 *
 * Today the supplemental (epoch) secrets that make old backups undecryptable after rotation are ordinary database
 * values: deleting them is not provable erasure. A TEE/HSM-backed key service can make that claim verifiable. This
 * module is the CLIENT-SIDE policy and protocol for that, independent of the hardware vendor:
 *
 *   1. The key service presents attestation evidence bound to a fresh client nonce and to the service's release
 *      public key (Ed25519 here; carried in the evidence's user-data field).
 *   2. A registered AttestationVerifier for that evidence format (e.g. AWS Nitro Enclaves COSE_Sign1 document with
 *      the AWS root, AMD SEV-SNP report with the AMD VCEK chain, Intel TDX quote via DCAP) checks the vendor chain
 *      and returns the measurements. NO production verifier is bundled: they depend on the chosen infrastructure,
 *      which does not exist yet. With none registered every evaluation fails closed ("no_verifier").
 *   3. evaluateAttestation() applies a pinned, versioned KeyReleasePolicy: allowed formats, allowed measurement
 *      values per register, revoked measurements, maximum evidence age, nonce equality.
 *   4. Erasure receipts: the attested service signs { epoch, secretId, erasedAt, policyVersion } with the attested
 *      release key; verifyErasureReceipt() accepts a receipt only under a key that passed evaluateAttestation().
 * What this does not do: prove anything about hardware or replicas by itself; that depends entirely on the vendor
 * root of trust and on the measured service code (reproducible builds), both external to this library.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { canonicalBytes, fromB64 } from "../encoding/index.js";

export const ATTESTATION_POLICY_PROTOCOL = "sentient-key-release-policy-v1" as const;
export const ERASURE_RECEIPT_PROTOCOL = "sentient-erasure-receipt-v1" as const;

export type AttestationEvidence = { format: string; document: string; nonce: string; issuedAt: string };
export type VerifiedAttestation = { measurements: Record<string, string>; releasePublicKey: string; nonce: string; timestamp: string; platform: string };
export interface AttestationVerifier {
  format: string;
  /** Verifies the vendor signature chain and returns the attested values. Throws on any failure. */
  verify(evidence: AttestationEvidence): Promise<VerifiedAttestation>;
}
export type KeyReleasePolicy = {
  v: typeof ATTESTATION_POLICY_PROTOCOL;
  version: number;
  allowedFormats: string[];
  /** register name -> allowed hex values (e.g. PCR0/PCR1/PCR2 for Nitro, MEASUREMENT for SEV-SNP). All listed registers are required. */
  measurements: Record<string, string[]>;
  revokedMeasurements: string[];
  maxEvidenceAgeMs: number;
};

const verifiers = new Map<string, AttestationVerifier>();
export function registerAttestationVerifier(v: AttestationVerifier) {
  verifiers.set(v.format, v);
}
export function clearAttestationVerifiers() {
  verifiers.clear();
}

export type AttestationDecision = { ok: true; attestation: VerifiedAttestation } | { ok: false; reason: string };

export async function evaluateAttestation(params: { evidence: AttestationEvidence; policy: KeyReleasePolicy; nonce: string; now?: Date }): Promise<AttestationDecision> {
  const { evidence, policy } = params;
  const now = params.now ?? new Date();
  if (!policy || policy.v !== ATTESTATION_POLICY_PROTOCOL) return { ok: false, reason: "policy" };
  if (!evidence || !policy.allowedFormats.includes(evidence.format)) return { ok: false, reason: "format_not_allowed" };
  const verifier = verifiers.get(evidence.format);
  if (!verifier) return { ok: false, reason: "no_verifier" };
  let a: VerifiedAttestation;
  try {
    a = await verifier.verify(evidence);
  } catch {
    return { ok: false, reason: "evidence_invalid" };
  }
  if (a.nonce !== params.nonce || evidence.nonce !== params.nonce) return { ok: false, reason: "nonce" };
  const at = Date.parse(a.timestamp);
  if (!Number.isFinite(at) || now.getTime() - at > policy.maxEvidenceAgeMs || at - now.getTime() > 5 * 60_000) return { ok: false, reason: "stale" };
  for (const [register, allowed] of Object.entries(policy.measurements)) {
    const value = a.measurements[register];
    if (!value || !allowed.includes(value)) return { ok: false, reason: `measurement_${register}` };
    if (policy.revokedMeasurements.includes(value)) return { ok: false, reason: `revoked_${register}` };
  }
  if (!Object.keys(policy.measurements).length) return { ok: false, reason: "policy_empty" };
  try {
    if (fromB64(a.releasePublicKey).length !== 32) return { ok: false, reason: "release_key" };
  } catch {
    return { ok: false, reason: "release_key" };
  }
  return { ok: true, attestation: a };
}

export type ErasureReceipt = { v: typeof ERASURE_RECEIPT_PROTOCOL; epoch: number; secretId: string; erasedAt: string; policyVersion: number; signature: string };

/** An erasure receipt counts only under a release key that passed evaluateAttestation() for the same policy version. */
export function verifyErasureReceipt(receipt: ErasureReceipt, attested: VerifiedAttestation, policy: KeyReleasePolicy): boolean {
  if (!receipt || receipt.v !== ERASURE_RECEIPT_PROTOCOL || receipt.policyVersion !== policy.version || !Number.isSafeInteger(receipt.epoch)) return false;
  const { signature, ...body } = receipt;
  try {
    return ed25519.verify(fromB64(signature), canonicalBytes(body), fromB64(attested.releasePublicKey));
  } catch {
    return false;
  }
}
