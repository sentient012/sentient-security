/*
 * Message franking for sealed-sender messages ("sentient-franking-v1").
 * Published as @sentient012/security/session/franking.
 *
 * Construction (committing franking in the style of Facebook Messenger's scheme, adapted so the
 * delivery service never learns the sender):
 *   1. The sender draws a fresh 32-byte franking key fk per message and computes the commitment
 *        c = HMAC-SHA256(fk, canonical({ v, senderUserId, senderDeviceId, recipientUserId,
 *                                         threadId, messageId, body, sentAt }))
 *      and a hybrid (Ed25519 + ML-DSA-65) signature by the sending DEVICE over { v, c }.
 *   2. fk and the signature travel INSIDE the end-to-end encrypted content. Only c is given to the
 *      server, beside the sealed envelope. c is a keyed hash: without fk it reveals nothing about
 *      the message or its sender.
 *   3. The server stamps what it delivered: stamp = HMAC(serverKey, c || recipient || time). It
 *      does this without knowing the sender (sealed sender).
 *   4. The recipient checks on receipt that c opens to the decrypted message under fk and that the
 *      signature verifies under the sender's PINNED identity; a mismatch is not displayed.
 *   5. To report, the recipient discloses the message fields, fk, the signature, the sender's
 *      public identity, c, and the stamp. The server re-derives c, checks its own stamp (it
 *      delivered exactly this commitment to this recipient at that time) and the signature, and
 *      checks the identity against the published directory. Other messages stay confidential.
 *
 * Properties: a report is verifiable (a recipient cannot fabricate a reportable message from
 * someone else, nor alter one); unreported messages stay confidential; the server learns the
 * sender of a message only when it is reported. Trade-off, stated exactly: the device signature
 * makes a received message attributable to its sender by anyone the recipient shows it to, i.e.
 * sealed messages are NOT deniable (Signal's messages are). This is inherent to attributable
 * franking without a sender-aware server.
 */
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, randomBytes } from "@noble/hashes/utils.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { canonicalBytes, fromB64, toB64 } from "../encoding/index.js";
import { hybridSigningInput, verifyHybrid } from "../business/core.js";
import { pqProvider } from "./crypto-provider.js";
import { signingKeysOf, verifyPublicIdentity, type DeviceIdentitySecrets, type PublicIdentity } from "./pqxdh.js";

export const FRANKING_PROTOCOL = "sentient-franking-v1" as const;
const SIGN_CONTEXT = `${FRANKING_PROTOCOL}/commitment`;

export type FrankedFields = {
  senderUserId: string;
  senderDeviceId: string;
  recipientUserId: string;
  threadId: string;
  messageId: string;
  body: string;
  sentAt: string;
};
export type FrankingSignature = { ed25519: string; mlDsa: string };
export type Franking = { fk: string; commitment: string; signature: FrankingSignature };

export class FrankingError extends Error {
  code: string;
  constructor(code: string, message = code) {
    super(message);
    this.name = "FrankingError";
    this.code = code;
  }
}

function commitmentOf(fk: Uint8Array, fields: FrankedFields): string {
  if (fk.length !== 32) throw new FrankingError("fk_length");
  const f = fields;
  for (const k of ["senderUserId", "senderDeviceId", "recipientUserId", "threadId", "messageId", "body", "sentAt"] as const) {
    if (typeof f[k] !== "string") throw new FrankingError("fields");
  }
  return bytesToHex(hmac(sha256, fk, canonicalBytes({ v: FRANKING_PROTOCOL, ...f })));
}

/** The commitment to recompute from disclosed fields (server and recipient). */
export function frankingCommitment(fkB64: string, fields: FrankedFields): string {
  return commitmentOf(fromB64(fkB64), fields);
}

/** Sender: a fresh key, the commitment, and the device's hybrid signature (ML-DSA on the async provider). */
export async function frankMessage(self: DeviceIdentitySecrets, fields: FrankedFields, rand: (n: number) => Uint8Array = randomBytes): Promise<Franking> {
  if (fields.senderUserId !== self.userId || fields.senderDeviceId !== self.deviceId) throw new FrankingError("sender_mismatch");
  const fk = rand(32);
  const commitment = commitmentOf(fk, fields);
  const message = hybridSigningInput(SIGN_CONTEXT, { v: FRANKING_PROTOCOL, c: commitment });
  const keys = signingKeysOf(self);
  const mlDsa = await pqProvider().mlDsa65Sign(fromB64(self.mlDsaSeed), message);
  return { fk: toB64(fk), commitment, signature: { ed25519: toB64(ed25519.sign(message, keys.ed25519PrivateKey)), mlDsa: toB64(mlDsa) } };
}

/**
 * Recipient (on receipt) and server (on report): c opens to these fields under fk, the claimed
 * commitment is that c, and the signature verifies under `identity`, which must be the sender
 * device named in the fields. Throws FrankingError; returns the commitment.
 */
export function verifyFranking(params: { fields: FrankedFields; fk: string; commitment: string; signature: FrankingSignature; identity: PublicIdentity }): string {
  const { fields, identity } = params;
  if (identity.userId !== fields.senderUserId || identity.deviceId !== fields.senderDeviceId) throw new FrankingError("identity_mismatch");
  if (!verifyPublicIdentity(identity)) throw new FrankingError("identity_binding");
  let c: string;
  try {
    c = frankingCommitment(params.fk, fields);
  } catch {
    throw new FrankingError("commitment");
  }
  if (c !== params.commitment) throw new FrankingError("commitment");
  const sig = params.signature;
  if (!sig?.ed25519 || !sig?.mlDsa || !verifyHybrid(SIGN_CONTEXT, { v: FRANKING_PROTOCOL, c }, sig, identity).both) throw new FrankingError("signature");
  return c;
}

/** Same check with the ML-DSA verification on the async provider (phones). */
export async function verifyFrankingAsync(params: Parameters<typeof verifyFranking>[0]): Promise<string> {
  const { fields, identity } = params;
  if (identity.userId !== fields.senderUserId || identity.deviceId !== fields.senderDeviceId) throw new FrankingError("identity_mismatch");
  let c: string;
  try {
    c = frankingCommitment(params.fk, fields);
  } catch {
    throw new FrankingError("commitment");
  }
  if (c !== params.commitment) throw new FrankingError("commitment");
  const sig = params.signature;
  if (!sig?.ed25519 || !sig?.mlDsa) throw new FrankingError("signature");
  const message = hybridSigningInput(SIGN_CONTEXT, { v: FRANKING_PROTOCOL, c });
  let edOk = false;
  try {
    edOk = ed25519.verify(fromB64(sig.ed25519), message, fromB64(identity.ed25519_public_key));
  } catch {
    edOk = false;
  }
  if (!edOk || !(await pqProvider().mlDsa65Verify(fromB64(identity.ml_dsa_public_key), message, fromB64(sig.mlDsa)))) throw new FrankingError("signature");
  return c;
}

/** Server stamp over what it delivered (the SQL computes the same: hex HMAC-SHA256). */
export function frankingStamp(serverKey: Uint8Array, commitment: string, recipientUserId: string, deliveredAt: string): string {
  return bytesToHex(hmac(sha256, serverKey, new TextEncoder().encode(`${FRANKING_PROTOCOL}|${commitment}|${recipientUserId}|${deliveredAt}`)));
}
