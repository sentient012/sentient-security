/*
 * TEST-ONLY: produces sentient-hybrid-v1 payloads so the decrypt-only history
 * reader can be tested. sentient-hybrid-v1 is retired for all new messages.
 */
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { fromB64, toB64, wipe } from "../encoding/index.js";
import { ALGORITHM, PROTOCOL_VERSION, buildTranscript, deriveMessageKey, type DevicePublicKeyBundle, type HybridEnvelope, type HybridMessagePayload, type RandomSource } from "../hybrid-v1/index.js";

/** One envelope. Randomness order: 32 (ephemeral), 32 (ML-KEM message), 24 (nonce). */
export function encryptEnvelope(params: {
  plaintext: string;
  threadId: string;
  senderUserId: string;
  receiverUserId: string;
  recipient: DevicePublicKeyBundle;
  rand?: RandomSource;
}): HybridEnvelope {
  const rand = params.rand ?? randomBytes;
  const ephemeralPrivate = rand(32);
  const ephemeralPublic = x25519.getPublicKey(ephemeralPrivate);
  const x25519Shared = x25519.getSharedSecret(ephemeralPrivate, fromB64(params.recipient.x25519_public_key));
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(fromB64(params.recipient.ml_kem_public_key), rand(32));
  const transcript = buildTranscript({
    threadId: params.threadId,
    senderUserId: params.senderUserId,
    receiverUserId: params.receiverUserId,
    deviceKeyId: params.recipient.id,
    userId: params.recipient.user_id,
    credentialId: params.recipient.credential_id,
    ephemeralX25519PublicKey: toB64(ephemeralPublic),
    mlKemCiphertext: toB64(cipherText),
  });
  const key = deriveMessageKey(x25519Shared, sharedSecret, transcript);
  const nonce = rand(24);
  const ciphertext = xchacha20poly1305(key, nonce, transcript).encrypt(utf8ToBytes(params.plaintext));
  wipe(ephemeralPrivate, x25519Shared, sharedSecret, key);
  return {
    deviceKeyId: params.recipient.id,
    userId: params.recipient.user_id,
    credentialId: params.recipient.credential_id,
    ephemeralX25519PublicKey: toB64(ephemeralPublic),
    mlKemCiphertext: toB64(cipherText),
    nonce: toB64(nonce),
    ciphertext: toB64(ciphertext),
  };
}

/** A payload with one envelope per recipient device, in the given order (deployed clients pass sender devices first). */
export function encryptPayload(params: {
  plaintext: string;
  threadId: string;
  senderUserId: string;
  receiverUserId: string;
  recipients: DevicePublicKeyBundle[];
  rand?: RandomSource;
}): HybridMessagePayload {
  const envelopes = params.recipients.map((recipient) =>
    encryptEnvelope({
      plaintext: params.plaintext,
      threadId: params.threadId,
      senderUserId: params.senderUserId,
      receiverUserId: params.receiverUserId,
      recipient,
      rand: params.rand,
    })
  );
  return {
    version: PROTOCOL_VERSION,
    algorithm: ALGORITHM,
    threadId: params.threadId,
    senderUserId: params.senderUserId,
    receiverUserId: params.receiverUserId,
    envelopes,
  };
}

