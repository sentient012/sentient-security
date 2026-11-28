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
  /** Public key from the FIPS 204 32-byte seed (native providers keep the private key inside native code). */
  mlDsa65PublicKey(seed32: Uint8Array): Promise<Uint8Array>;
  /** Pure ML-DSA-65, empty context, signing key given by its 32-byte seed. */
  mlDsa65Sign(seed32: Uint8Array, message: Uint8Array): Promise<Uint8Array>;
  mlDsa65Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean>;
  /** ML-KEM-768 encapsulation to a public key (FIPS 203). */
  mlKem768Encapsulate?(publicKey: Uint8Array): Promise<{ cipherText: Uint8Array; sharedSecret: Uint8Array }>;
  /** ML-KEM-768 decapsulation with the key given by its 64-byte FIPS 203 seed (d || z). */
  mlKem768DecapsulateSeed?(seed64: Uint8Array, cipherText: Uint8Array): Promise<Uint8Array>;
};

export const noblePqProvider: AsyncPqProvider = {
  name: "noble",
  mlKem768Encapsulate: async (pk) => ml_kem768.encapsulate(pk),
  mlKem768DecapsulateSeed: async (seed, ct) => ml_kem768.decapsulate(ct, ml_kem768.keygen(seed).secretKey),
  mlKem768Keygen: async (seed) => ml_kem768.keygen(seed),
  mlDsa65PublicKey: async (seed) => ml_dsa65.keygen(seed).publicKey,
  mlDsa65Sign: async (seed, msg) => ml_dsa65.sign(msg, ml_dsa65.keygen(seed).secretKey),
  mlDsa65Verify: async (pk, msg, sig) => {
    try {
      return ml_dsa65.verify(sig, msg, pk);
    } catch {
      return false;
    }
  },
};

/**
 * Provider over a standards WebCrypto `subtle` with ML-DSA-65 ("raw-seed" import),
 * e.g. react-native-quick-crypto 1.1+ (native OpenSSL 3.5, off the JS thread)
 * or Node 24. ML-DSA signing and verification run natively; the private key is
 * imported as a NON-extractable CryptoKey once per seed and cached. ML-KEM
 * encapsulation runs natively from the raw public key; decapsulation runs
 * natively from the 64-byte seed (WebCrypto "raw-seed"; seedless expanded keys
 * are refused by OpenSSL/Node/quick-crypto, so keys stored only as expanded
 * decapsulation keys use Noble). ML-KEM key generation stays on Noble: the
 * session store also keeps the expanded key for those Noble paths.
 */
export function webCryptoPqProvider(subtle: any, name = "webcrypto"): AsyncPqProvider {
  const signKeys = new Map<string, Promise<any>>();
  const publicKeys = new Map<string, Promise<Uint8Array>>();
  const alg = { name: "ML-DSA-65" };
  const fromB64Url = (v: string) => {
    const b = atob(v.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((v.length + 3) % 4));
    return Uint8Array.from(b, (c) => c.charCodeAt(0));
  };
  const signKey = (seed: Uint8Array) => {
    const id = bytesToHex(seed);
    let k = signKeys.get(id);
    if (!k) {
      k = subtle.importKey("raw-seed", seed, alg, false, ["sign"]);
      signKeys.set(id, k!);
      if (signKeys.size > 8) signKeys.delete(signKeys.keys().next().value as string);
    }
    return k!;
  };
  const kem = { name: "ML-KEM-768" };
  const decapKeys = new Map<string, Promise<any>>();
  const decapKey = (seed: Uint8Array) => {
    const id = bytesToHex(seed);
    let k = decapKeys.get(id);
    if (!k) {
      k = subtle.importKey("raw-seed", seed, kem, false, ["decapsulateBits"]);
      decapKeys.set(id, k!);
      if (decapKeys.size > 16) decapKeys.delete(decapKeys.keys().next().value as string);
    }
    return k!;
  };
  return {
    name,
    mlKem768Keygen: noblePqProvider.mlKem768Keygen,
    mlKem768Encapsulate: async (publicKey) => {
      const k = await subtle.importKey("raw-public", publicKey, kem, false, ["encapsulateBits"]);
      const out = await subtle.encapsulateBits(kem, k);
      return { cipherText: new Uint8Array(out.ciphertext), sharedSecret: new Uint8Array(out.sharedKey) };
    },
    mlKem768DecapsulateSeed: async (seed, cipherText) => new Uint8Array(await subtle.decapsulateBits(kem, await decapKey(seed), cipherText)),
    mlDsa65PublicKey: (seed) => {
      const id = bytesToHex(seed);
      let p = publicKeys.get(id);
      if (!p) {
        p = (async () => {
          const k = await subtle.importKey("raw-seed", seed, alg, true, ["sign"]);
          const jwk = await subtle.exportKey("jwk", k);
          return fromB64Url(jwk.pub);
        })();
        publicKeys.set(id, p);
      }
      return p;
    },
    mlDsa65Sign: async (seed, message) => new Uint8Array(await subtle.sign(alg, await signKey(seed), message)),
    mlDsa65Verify: async (publicKey, message, signature) => {
      try {
        const k = await subtle.importKey("raw-public", publicKey, alg, false, ["verify"]);
        return (await subtle.verify(alg, k, signature, message)) === true;
      } catch {
        return false;
      }
    },
  };
}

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
    if (bytesToHex(await candidate.mlDsa65PublicKey(dsaSeed)) !== bytesToHex(ref.publicKey)) return "ml_dsa_public_key_mismatch";
    const msg = utf8ToBytes("sentient-crypto-provider-conformance");
    const sig = await candidate.mlDsa65Sign(dsaSeed, msg);
    if (!ml_dsa65.verify(sig, msg, ref.publicKey)) return "ml_dsa_signature_not_verifiable_by_noble";
    if (!(await candidate.mlDsa65Verify(ref.publicKey, msg, ml_dsa65.sign(msg, ref.secretKey)))) return "ml_dsa_cannot_verify_noble";
    if (await candidate.mlDsa65Verify(ref.publicKey, utf8ToBytes("other"), sig)) return "ml_dsa_accepts_wrong_message";
    // ML-KEM: the provider's encapsulation must decapsulate under Noble and vice versa.
    const refKem = ml_kem768.keygen(kemSeed);
    if (candidate.mlKem768Encapsulate) {
      const enc = await candidate.mlKem768Encapsulate(refKem.publicKey);
      if (bytesToHex(ml_kem768.decapsulate(enc.cipherText, refKem.secretKey)) !== bytesToHex(enc.sharedSecret)) return "ml_kem_encapsulation_mismatch";
    }
    if (candidate.mlKem768DecapsulateSeed) {
      const enc = ml_kem768.encapsulate(refKem.publicKey);
      if (bytesToHex(await candidate.mlKem768DecapsulateSeed(kemSeed, enc.cipherText)) !== bytesToHex(enc.sharedSecret)) return "ml_kem_decapsulation_mismatch";
    }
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
