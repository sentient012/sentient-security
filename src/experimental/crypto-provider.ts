/*
 * Asynchronous cryptography provider (@sentient012/security/session/crypto-provider).
 *
 * The protocol modules are synchronous and run Noble in JavaScript. On a phone
 * a single ML-DSA-65 signature or ML-KEM-768 key generation blocks the
 * JavaScript thread for its whole duration. An app can register a provider
 * whose methods run on native worker threads (the Sentient app's
 * modules/sentient-native-crypto: BouncyCastle on Android, CryptoKit on iOS 26+)
 * and the *Async functions in pqxdh use it for the expensive steps.
 *
 * INTEROPERABILITY: a provider must produce byte-identical public keys from the
 * same seeds (FIPS 203 / FIPS 204 seed-based key generation) and standard pure
 * ML-DSA-65 signatures with an empty context. registerPqProvider() runs
 * known-answer comparisons against Noble first, so a non-conforming native
 * build falls back to Noble instead of producing incompatible keys. Signatures
 * are randomized (hedged) and are compared by verification, not bytes.
 */
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

export type KeyPair = { publicKey: Uint8Array; secretKey: Uint8Array };
export type AsyncPqProvider = {
  name: string;
  mlKem768Keygen(seed64: Uint8Array): Promise<KeyPair>;
  mlDsa65Keygen(seed32: Uint8Array): Promise<KeyPair>;
  mlDsa65Sign(secretKey: Uint8Array, message: Uint8Array): Promise<Uint8Array>;
  mlDsa65Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean>;
};

export const noblePqProvider: AsyncPqProvider = {
  name: "noble",
  mlKem768Keygen: async (seed) => ml_kem768.keygen(seed),
  mlDsa65Keygen: async (seed) => ml_dsa65.keygen(seed),
  mlDsa65Sign: async (sk, msg) => ml_dsa65.sign(msg, sk),
  mlDsa65Verify: async (pk, msg, sig) => {
    try {
      return ml_dsa65.verify(sig, msg, pk);
    } catch {
      return false;
    }
  },
};

let active: AsyncPqProvider = noblePqProvider;
export const pqProvider = () => active;

/** Known-answer conformance against Noble; null when the provider conforms, else the reason. */
export async function checkProvider(candidate: AsyncPqProvider): Promise<string | null> {
  try {
    const kemSeed = new Uint8Array(64).map((_, i) => (i * 7 + 3) & 0xff);
    const dsaSeed = new Uint8Array(32).map((_, i) => (i * 13 + 5) & 0xff);
    const kem = await candidate.mlKem768Keygen(kemSeed);
    if (bytesToHex(kem.publicKey) !== bytesToHex(ml_kem768.keygen(kemSeed).publicKey)) return "ml_kem_public_key_mismatch";
    const ref = ml_dsa65.keygen(dsaSeed);
    const dsa = await candidate.mlDsa65Keygen(dsaSeed);
    if (bytesToHex(dsa.publicKey) !== bytesToHex(ref.publicKey)) return "ml_dsa_public_key_mismatch";
    const msg = utf8ToBytes("sentient-crypto-provider-conformance");
    const sig = await candidate.mlDsa65Sign(ref.secretKey, msg);
    if (!ml_dsa65.verify(sig, msg, ref.publicKey)) return "ml_dsa_signature_not_verifiable_by_noble";
    if (!(await candidate.mlDsa65Verify(ref.publicKey, msg, ml_dsa65.sign(msg, ref.secretKey)))) return "ml_dsa_cannot_verify_noble";
    if (await candidate.mlDsa65Verify(ref.publicKey, utf8ToBytes("other"), sig)) return "ml_dsa_accepts_wrong_message";
    return null;
  } catch (error) {
    return `provider_error:${(error as Error)?.message || error}`;
  }
}

/** Registers a provider after the conformance check. Returns the active provider's name. */
export async function registerPqProvider(candidate: AsyncPqProvider): Promise<{ active: string; rejected?: string }> {
  const problem = await checkProvider(candidate);
  if (problem) return { active: active.name, rejected: problem };
  active = candidate;
  return { active: candidate.name };
}

/** Tests only: back to Noble. */
export function resetPqProvider() {
  active = noblePqProvider;
}
