/*
 * Anonymous authorization tokens ("sentient-anon-token-v1"). Published as
 * @sentient012/security/session/anon-token.
 *
 * Privacy Pass-style tokens (RFC 9576 architecture, issuance as in RFC 9578 type 0x0001) over the
 * RFC 9497 VOPRF ristretto255-SHA512 implementation of @noble/curves. No new primitive.
 *
 *   ISSUANCE (authenticated). A client that the server has decided is entitled (policy evaluated on
 *   the server, under the client's account) sends BLINDED inputs; the server evaluates them under
 *   the key of (purpose, epoch) and returns a batched DLEQ proof that it used the published key.
 *   The server never sees the inputs.
 *   REDEMPTION (unlinkable). The token is the input and the unblinded output. The server recomputes
 *   the PRF and checks a spent set. Because of the blinding it cannot link a redemption to the
 *   issuance it came from.
 *
 * PUBLIC METADATA. The input is canonical { v, purpose, epoch, binding, nonce }. `binding` is
 * revealed at redemption and must equal what the redeemer proves there (e.g. the downloading
 * account and its safety-policy version, or a group member key). Changing what goes into the
 * binding (a policy version bump) invalidates every outstanding token for it.
 *
 * KEYS. One key per (purpose, epoch), derived from a server master secret with RFC 9497
 * DeriveKeyPair. Clients pin the public key per (purpose, epoch) on first use and refuse a different
 * key for the same pair (a server handing different keys to different clients could otherwise tag
 * issuances).
 *
 * LIMITS (stated exactly): unlinkability holds against the issuer only when other clients redeem
 * tokens of the same (purpose, epoch, binding) in the same period (anonymity set); network metadata
 * (IP address, timing) is out of scope. Tokens are not post-quantum unforgeable (ristretto255); their
 * blinding is perfectly hiding, so a future quantum adversary cannot link past issuances either.
 */
import { ristretto255_oprf } from "@noble/curves/ed25519.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { canonicalBytes } from "../encoding/index.js";

export const ANON_TOKEN_PROTOCOL = "sentient-anon-token-v1" as const;
const VOPRF = ristretto255_oprf.voprf as unknown as {
  deriveKeyPair(seed: Uint8Array, info: Uint8Array): { secretKey: Uint8Array; publicKey: Uint8Array };
  blind(input: Uint8Array): { blind: Uint8Array; blinded: Uint8Array };
  blindEvaluateBatch(sk: Uint8Array, pk: Uint8Array, blinded: Uint8Array[]): { evaluated: Uint8Array[]; proof: Uint8Array };
  finalizeBatch(items: { input: Uint8Array; blind: Uint8Array; evaluated: Uint8Array; blinded: Uint8Array }[], pk: Uint8Array, proof: Uint8Array): Uint8Array[];
  evaluate(sk: Uint8Array, input: Uint8Array): Uint8Array;
};

export const MAX_TOKENS_PER_ISSUANCE = 50;

export class AnonTokenError extends Error {
  code: string;
  constructor(code: string, message = code) {
    super(message);
    this.name = "AnonTokenError";
    this.code = code;
  }
}
const fail = (code: string) => new AnonTokenError(code);

export type IssuerKey = { purpose: string; epoch: number; secretKey: string; publicKey: string };
export type AnonToken = { v: typeof ANON_TOKEN_PROTOCOL; purpose: string; epoch: number; binding: string; nonce: string; output: string };
export type PendingIssuance = { purpose: string; epoch: number; binding: string; items: { nonce: string; blind: string; blinded: string }[] };

const SAFE = /^[a-z0-9][a-z0-9._:-]{0,63}$/;
function tokenInput(purpose: string, epoch: number, binding: string, nonce: string) {
  if (!SAFE.test(purpose) || !Number.isSafeInteger(epoch) || epoch < 0 || typeof binding !== "string" || binding.length > 512 || !/^[0-9a-f]{64}$/.test(nonce)) throw fail("input");
  return canonicalBytes({ v: ANON_TOKEN_PROTOCOL, purpose, epoch, binding, nonce });
}

/** Server: the issuer key of (purpose, epoch), derived from a 32+-byte master secret (hex). */
export function issuerKey(masterSecretHex: string, purpose: string, epoch: number): IssuerKey {
  const seed = hexToBytes(masterSecretHex);
  if (seed.length < 32 || !SAFE.test(purpose) || !Number.isSafeInteger(epoch) || epoch < 0) throw fail("key");
  const k = VOPRF.deriveKeyPair(sha256(seed), utf8ToBytes(`${ANON_TOKEN_PROTOCOL}|${purpose}|${epoch}`));
  return { purpose, epoch, secretKey: bytesToHex(k.secretKey), publicKey: bytesToHex(k.publicKey) };
}

/** Epoch number for a period (default: one day). */
export function tokenEpoch(at: Date = new Date(), periodMs = 24 * 3600_000): number {
  return Math.floor(at.getTime() / periodMs);
}

/** Client: blinded requests for `count` tokens of (purpose, epoch, binding). Keep the result secret. */
export function blindTokenRequest(params: { purpose: string; epoch: number; binding: string; count: number; rand?: (n: number) => Uint8Array }): { pending: PendingIssuance; blinded: string[] } {
  const count = Math.floor(params.count);
  if (!(count >= 1 && count <= MAX_TOKENS_PER_ISSUANCE)) throw fail("count");
  const rand = params.rand ?? randomBytes;
  const items = Array.from({ length: count }, () => {
    const nonce = bytesToHex(rand(32));
    const r = VOPRF.blind(tokenInput(params.purpose, params.epoch, params.binding, nonce));
    return { nonce, blind: bytesToHex(r.blind), blinded: bytesToHex(r.blinded) };
  });
  return { pending: { purpose: params.purpose, epoch: params.epoch, binding: params.binding, items }, blinded: items.map((i) => i.blinded) };
}

/** Server: evaluates blinded elements (after its policy check) with a batched DLEQ proof. */
export function issueTokens(key: IssuerKey, blinded: string[]): { evaluated: string[]; proof: string } {
  if (!Array.isArray(blinded) || !blinded.length || blinded.length > MAX_TOKENS_PER_ISSUANCE) throw fail("count");
  let out: { evaluated: Uint8Array[]; proof: Uint8Array };
  try {
    out = VOPRF.blindEvaluateBatch(hexToBytes(key.secretKey), hexToBytes(key.publicKey), blinded.map((b) => hexToBytes(String(b))));
  } catch {
    throw fail("blinded");
  }
  return { evaluated: out.evaluated.map(bytesToHex), proof: bytesToHex(out.proof) };
}

/** Client: verifies the proof against the PINNED public key and unblinds. Throws on any mismatch. */
export function finalizeTokens(params: { pending: PendingIssuance; evaluated: string[]; proof: string; pinnedPublicKey: string }): AnonToken[] {
  const { pending } = params;
  if (!Array.isArray(params.evaluated) || params.evaluated.length !== pending.items.length) throw fail("count");
  let outputs: Uint8Array[];
  try {
    outputs = VOPRF.finalizeBatch(
      pending.items.map((it, i) => ({ input: tokenInput(pending.purpose, pending.epoch, pending.binding, it.nonce), blind: hexToBytes(it.blind), evaluated: hexToBytes(params.evaluated[i]), blinded: hexToBytes(it.blinded) })),
      hexToBytes(params.pinnedPublicKey),
      hexToBytes(params.proof),
    );
  } catch {
    throw fail("proof");
  }
  return pending.items.map((it, i) => ({ v: ANON_TOKEN_PROTOCOL, purpose: pending.purpose, epoch: pending.epoch, binding: pending.binding, nonce: it.nonce, output: bytesToHex(outputs[i]) }));
}

/**
 * Server: checks a presented token under the issuer key and the binding the redeemer proves. Does
 * NOT check double spending: the caller records `spentId` atomically (unique) and refuses a repeat.
 */
export function verifyToken(key: IssuerKey, token: AnonToken, expected: { purpose: string; binding: string }): { spentId: string } {
  if (!token || token.v !== ANON_TOKEN_PROTOCOL || token.purpose !== expected.purpose || token.purpose !== key.purpose || token.epoch !== key.epoch) throw fail("token");
  if (token.binding !== expected.binding) throw fail("binding");
  const input = tokenInput(token.purpose, token.epoch, token.binding, token.nonce);
  const want = VOPRF.evaluate(hexToBytes(key.secretKey), input);
  let got: Uint8Array;
  try {
    got = hexToBytes(String(token.output));
  } catch {
    throw fail("output");
  }
  if (got.length !== want.length) throw fail("output");
  let diff = 0;
  for (let i = 0; i < want.length; i++) diff |= want[i] ^ got[i];
  if (diff !== 0) throw fail("output");
  return { spentId: bytesToHex(sha256(input)) };
}

/** Binding helper: a stable hex digest of public metadata parts. */
export function bindingOf(...parts: string[]): string {
  return bytesToHex(sha256(canonicalBytes({ v: ANON_TOKEN_PROTOCOL, parts })));
}
