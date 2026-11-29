/*
 * Published as @sentient012/security/session/group-sender-keys since 0.2.0.
 * Protocol id: "sentient-group-sk-v1" (0.7.0). "sentient-group-sk-v0-experimental" is DECRYPT-ONLY
 * (history): v0 signed every message with the sender's long-term identity key, which gave any member a
 * transferable proof of authorship. v1 signs with a per-chain EPHEMERAL hybrid key (Ed25519 + ML-DSA-65)
 * whose public half travels only inside the authenticated, deniable pairwise session with the
 * distribution (as Signal's sender keys do): members still cannot forge each other's messages, but what
 * a member can show a third party is a signature by a key that appears nowhere outside the group.
 *
 * Sender-key group messaging with per-sender symmetric ratchets, as a possible
 * successor to sentient-group-*-v1's per-epoch group key.
 *
 * Deployed v1: one group key per epoch, used for every message in it. Anyone
 * who obtains it reads the whole epoch, past and future.
 * Here: each member device has its own sender chain per epoch:
 *     mk_i, ck_{i+1} = HMAC(ck_i, 0x01), HMAC(ck_i, 0x02)
 * Chain keys and message keys are deleted as soon as they are used, so a device
 * compromise reveals only messages after the compromise in the current epoch
 * (forward secrecy inside an epoch). Membership changes start a new epoch with
 * new sender chains for every remaining member (removed members lose access,
 * post-compromise recovery at epoch granularity). Every message is signed
 * with the sender's hybrid identity key (Ed25519 + ML-DSA-65), so a member
 * cannot forge another member's messages, which a shared symmetric key alone
 * would allow.
 *
 * A sender's initial chain key ("sender key distribution") must reach the
 * other members over AUTHENTICATED pairwise channels (the experimental
 * sentient-tr-v0 sessions). This module only defines the chain, the message
 * format and the distribution payload.
 *
 * NOT provided: the strong group properties of MLS (RFC 9420), such as
 * efficient post-compromise security for large groups or agreed group state.
 * See docs/experimental/GROUPS.md.
 */
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { canonicalBytes, fromB64, toB64, utf8Decode } from "../encoding/index.js";
import { hybridSigningInput, verifyHybrid } from "../business/core.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { pqProvider } from "./crypto-provider.js";
import type { DeviceIdentitySecrets, PublicIdentity } from "./pqxdh.js";

export const GROUP_SK_PROTOCOL = "sentient-group-sk-v1" as const;
/** Decrypt-only (history). */
export const GROUP_SK_V0_PROTOCOL = "sentient-group-sk-v0-experimental" as const;
const SIGN_CONTEXT = `${GROUP_SK_PROTOCOL}/message`;
const V0_SIGN_CONTEXT = `${GROUP_SK_V0_PROTOCOL}/message`;
const AEAD_INFO = utf8ToBytes(`${GROUP_SK_PROTOCOL}:aead`);
const V0_AEAD_INFO = utf8ToBytes(`${GROUP_SK_V0_PROTOCOL}:aead`);
export const MAX_GROUP_SKIP = 2000;

export class GroupSenderKeyError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "GroupSenderKeyError";
    this.code = code;
  }
}

/** What a sender gives each member (over a pairwise session) for one epoch. `signingKey`: the chain's ephemeral public key. */
export type SenderKeyDistribution = { v: typeof GROUP_SK_PROTOCOL; groupId: string; epoch: number; senderDeviceId: string; senderUserId: string; chainKey: string; iteration: number; signingKey: { ed25519: string; mlDsa: string } };

/**
 * One member's local view of one sender chain. The sender's own chain also holds `signingSeeds`
 * (32-byte Ed25519 and ML-DSA seeds, never distributed).
 */
export type SenderChainState = {
  v?: typeof GROUP_SK_PROTOCOL; groupId: string; epoch: number; senderDeviceId: string; senderUserId: string; ck: string; iteration: number; skipped: [number, string][];
  signingKey?: { ed25519: string; mlDsa: string }; signingSeeds?: { ed25519: string; mlDsa: string };
};

export type GroupMessage = {
  v: typeof GROUP_SK_PROTOCOL | typeof GROUP_SK_V0_PROTOCOL;
  groupId: string;
  epoch: number;
  senderUserId: string;
  senderDeviceId: string;
  iteration: number;
  nonce: string;
  ciphertext: string;
  signature: { ed25519: string; mlDsa: string };
};

/** A new chain for this device in an epoch, with a fresh ephemeral signing key (ML-DSA public key on the native provider). */
export async function newSenderChain(params: { groupId: string; epoch: number; sender: { userId: string; deviceId: string }; rand?: (n: number) => Uint8Array }): Promise<{ own: SenderChainState; distribution: SenderKeyDistribution }> {
  const rand = params.rand ?? randomBytes;
  const ck = toB64(rand(32));
  const edSeed = rand(32);
  const dsaSeed = rand(32);
  const signingKey = { ed25519: toB64(ed25519.getPublicKey(edSeed)), mlDsa: toB64(await pqProvider().mlDsa65PublicKey(dsaSeed)) };
  const own: SenderChainState = { v: GROUP_SK_PROTOCOL, groupId: params.groupId, epoch: params.epoch, senderDeviceId: params.sender.deviceId, senderUserId: params.sender.userId, ck, iteration: 0, skipped: [], signingKey, signingSeeds: { ed25519: toB64(edSeed), mlDsa: toB64(dsaSeed) } };
  edSeed.fill(0);
  dsaSeed.fill(0);
  return { own, distribution: { v: GROUP_SK_PROTOCOL, groupId: params.groupId, epoch: params.epoch, senderDeviceId: params.sender.deviceId, senderUserId: params.sender.userId, chainKey: ck, iteration: 0, signingKey } };
}

/**
 * Accept a sender's chain for one epoch. `from` is the peer of the AUTHENTICATED pairwise session the
 * distribution arrived over (its pinned identity), and `group` what the caller expects. A distribution
 * claiming another sender, group or epoch is refused (audit E-5).
 */
export function acceptDistribution(d: SenderKeyDistribution, from: { userId: string; deviceId: string }, group?: { groupId: string; epoch: number }): SenderChainState {
  if (!from || typeof from.userId !== "string" || typeof from.deviceId !== "string") throw new GroupSenderKeyError("unauthenticated", "A distribution must come with its authenticated session peer.");
  if (!d || d.v !== GROUP_SK_PROTOCOL || fromB64(d.chainKey).length !== 32 || !Number.isSafeInteger(d.iteration) || d.iteration < 0) throw new GroupSenderKeyError("distribution");
  if (!d.signingKey || fromB64(String(d.signingKey.ed25519)).length !== 32 || fromB64(String(d.signingKey.mlDsa)).length !== 1952) throw new GroupSenderKeyError("distribution");
  if (d.senderUserId !== from.userId || d.senderDeviceId !== from.deviceId) throw new GroupSenderKeyError("wrong_sender", "The distribution's sender is not the session peer it came from.");
  if (group && (d.groupId !== group.groupId || d.epoch !== group.epoch)) throw new GroupSenderKeyError("wrong_chain", "The distribution is for another group or epoch.");
  return { v: GROUP_SK_PROTOCOL, groupId: d.groupId, epoch: d.epoch, senderDeviceId: d.senderDeviceId, senderUserId: d.senderUserId, ck: d.chainKey, iteration: d.iteration, skipped: [], signingKey: { ed25519: d.signingKey.ed25519, mlDsa: d.signingKey.mlDsa } };
}

function step(ck: Uint8Array) {
  return { mk: hmac(sha256, ck, new Uint8Array([1])), ck: hmac(sha256, ck, new Uint8Array([2])) };
}
function aead(mk: Uint8Array<ArrayBufferLike>, info: Uint8Array = AEAD_INFO) {
  const out = hkdf(sha256, mk, new Uint8Array(32), info, 56);
  return { key: out.slice(0, 32), nonce: out.slice(32) };
}
function header(m: Omit<GroupMessage, "nonce" | "ciphertext" | "signature">) {
  return { v: m.v, groupId: m.groupId, epoch: m.epoch, senderUserId: m.senderUserId, senderDeviceId: m.senderDeviceId, iteration: m.iteration };
}

/** Encrypts on this device's own chain; the ephemeral ML-DSA signature runs on the async (native) provider. */
export async function encryptGroup(own: SenderChainState, plaintext: string): Promise<{ state: SenderChainState; message: GroupMessage }> {
  if (own.v !== GROUP_SK_PROTOCOL || !own.signingSeeds) throw new GroupSenderKeyError("not_own_chain");
  const s = step(fromB64(own.ck));
  const h = header({ v: GROUP_SK_PROTOCOL, groupId: own.groupId, epoch: own.epoch, senderUserId: own.senderUserId, senderDeviceId: own.senderDeviceId, iteration: own.iteration });
  const { key, nonce } = aead(s.mk);
  const ciphertext = xchacha20poly1305(key, nonce, canonicalBytes(h)).encrypt(utf8ToBytes(plaintext));
  s.mk.fill(0);
  key.fill(0);
  const unsigned = { ...h, nonce: toB64(nonce), ciphertext: toB64(ciphertext) };
  const msg = hybridSigningInput(SIGN_CONTEXT, unsigned);
  const mlDsa = await pqProvider().mlDsa65Sign(fromB64(own.signingSeeds.mlDsa), msg);
  const signature = { ed25519: toB64(ed25519.sign(msg, fromB64(own.signingSeeds.ed25519))), mlDsa: toB64(mlDsa) };
  return { state: { ...own, ck: toB64(s.ck), iteration: own.iteration + 1 }, message: { ...unsigned, signature } };
}

function advance(chain: SenderChainState, iteration: number) {
  if (!Number.isSafeInteger(iteration) || iteration < 0) throw new GroupSenderKeyError("iteration");
  const state: SenderChainState = JSON.parse(JSON.stringify(chain));
  let mk: Uint8Array<ArrayBufferLike>;
  if (iteration < state.iteration) {
    const i = state.skipped.findIndex(([n]) => n === iteration);
    if (i < 0) throw new GroupSenderKeyError("key_used", "Message key already used or deleted (replay).");
    mk = fromB64(state.skipped[i][1]);
    state.skipped.splice(i, 1);
  } else {
    if (iteration - state.iteration > MAX_GROUP_SKIP) throw new GroupSenderKeyError("too_many_skipped");
    let ck = fromB64(state.ck);
    while (state.iteration < iteration) {
      const s = step(ck);
      state.skipped.push([state.iteration, toB64(s.mk)]);
      if (state.skipped.length > MAX_GROUP_SKIP) state.skipped.shift();
      ck = s.ck;
      state.iteration += 1;
    }
    const s = step(ck);
    mk = s.mk;
    state.ck = toB64(s.ck);
    state.iteration += 1;
  }
  return { state, mk };
}

function open(message: GroupMessage, mk: Uint8Array<ArrayBufferLike>, info: Uint8Array) {
  const { key, nonce } = aead(mk, info);
  if (toB64(nonce) !== message.nonce) throw new GroupSenderKeyError("nonce");
  try {
    return utf8Decode(xchacha20poly1305(key, nonce, canonicalBytes(header(message))).decrypt(fromB64(message.ciphertext)), { fatal: true });
  } catch {
    throw new GroupSenderKeyError("authentication");
  } finally {
    key.fill(0);
    mk.fill(0);
  }
}

function checkChain(chain: SenderChainState, message: GroupMessage) {
  if (message.groupId !== chain.groupId || message.epoch !== chain.epoch || message.senderDeviceId !== chain.senderDeviceId || message.senderUserId !== chain.senderUserId) throw new GroupSenderKeyError("wrong_chain", "Message does not belong to this sender chain (group, epoch or sender).");
}

/** v1: verifies the chain's ephemeral signature (async provider), then decrypts. Used keys are deleted. */
export async function decryptGroup(chain: SenderChainState, message: GroupMessage): Promise<{ state: SenderChainState; plaintext: string }> {
  if (!message || message.v !== GROUP_SK_PROTOCOL || chain.v !== GROUP_SK_PROTOCOL || !chain.signingKey) throw new GroupSenderKeyError("version");
  checkChain(chain, message);
  const { signature, ...unsigned } = message;
  const msg = hybridSigningInput(SIGN_CONTEXT, unsigned);
  let edOk = false;
  try {
    edOk = !!signature && ed25519.verify(fromB64(signature.ed25519), msg, fromB64(chain.signingKey.ed25519));
  } catch {
    edOk = false;
  }
  if (!edOk || !(await pqProvider().mlDsa65Verify(fromB64(chain.signingKey.mlDsa), msg, fromB64(signature.mlDsa)))) throw new GroupSenderKeyError("signature", "The sender's signature is not valid.");
  const { state, mk } = advance(chain, message.iteration);
  return { state, plaintext: open(message, mk, AEAD_INFO) };
}

/** Synchronous v1 decryption (tests, servers): Noble ML-DSA. */
export function decryptGroupSync(chain: SenderChainState, message: GroupMessage): { state: SenderChainState; plaintext: string } {
  if (!message || message.v !== GROUP_SK_PROTOCOL || chain.v !== GROUP_SK_PROTOCOL || !chain.signingKey) throw new GroupSenderKeyError("version");
  checkChain(chain, message);
  const { signature, ...unsigned } = message;
  const msg = hybridSigningInput(SIGN_CONTEXT, unsigned);
  let ok = false;
  try {
    ok = ed25519.verify(fromB64(signature.ed25519), msg, fromB64(chain.signingKey.ed25519)) && ml_dsa65.verify(fromB64(signature.mlDsa), msg, fromB64(chain.signingKey.mlDsa));
  } catch {
    ok = false;
  }
  if (!ok) throw new GroupSenderKeyError("signature", "The sender's signature is not valid.");
  const { state, mk } = advance(chain, message.iteration);
  return { state, plaintext: open(message, mk, AEAD_INFO) };
}

/**
 * DECRYPT-ONLY: v0 history (messages signed with the sender's long-term identity, which is why v0 is no
 * longer created). Verifies against the PINNED identity, then decrypts.
 */
export function decryptGroupV0(chain: SenderChainState, message: GroupMessage, senderIdentity: PublicIdentity): { state: SenderChainState; plaintext: string } {
  if (!message || message.v !== GROUP_SK_V0_PROTOCOL) throw new GroupSenderKeyError("version");
  checkChain(chain, message);
  if (senderIdentity.deviceId !== message.senderDeviceId || senderIdentity.userId !== message.senderUserId) throw new GroupSenderKeyError("wrong_sender");
  const { signature, ...unsigned } = message;
  if (!signature || !verifyHybrid(V0_SIGN_CONTEXT, unsigned, signature, senderIdentity).both) throw new GroupSenderKeyError("signature", "The sender's signature is not valid.");
  const { state, mk } = advance(chain, message.iteration);
  return { state, plaintext: open(message, mk, V0_AEAD_INFO) };
}

/** DECRYPT-ONLY: accepts a v0 distribution for reading history. */
export function acceptDistributionV0(d: { v: string; groupId: string; epoch: number; senderDeviceId: string; senderUserId: string; chainKey: string; iteration: number }, from: { userId: string; deviceId: string }, group?: { groupId: string; epoch: number }): SenderChainState {
  if (!d || d.v !== GROUP_SK_V0_PROTOCOL || fromB64(d.chainKey).length !== 32 || !Number.isSafeInteger(d.iteration) || d.iteration < 0) throw new GroupSenderKeyError("distribution");
  if (!from || d.senderUserId !== from.userId || d.senderDeviceId !== from.deviceId) throw new GroupSenderKeyError("wrong_sender");
  if (group && (d.groupId !== group.groupId || d.epoch !== group.epoch)) throw new GroupSenderKeyError("wrong_chain");
  return { groupId: d.groupId, epoch: d.epoch, senderDeviceId: d.senderDeviceId, senderUserId: d.senderUserId, ck: d.chainKey, iteration: d.iteration, skipped: [] };
}

export type { DeviceIdentitySecrets };
