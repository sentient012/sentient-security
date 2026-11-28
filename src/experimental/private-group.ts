/*
 * Private group state ("sentient-private-group-v1"). Published as
 * @sentient012/security/session/private-group.
 *
 * Every member device holds the group MASTER KEY (32 bytes, distributed only
 * inside end-to-end encrypted session messages). From it:
 *   groupId          HKDF(master, "group-id")      public, opaque routing id
 *   attribute key    HKDF(master, "attributes")    name, description, avatar key, settings
 *   member key       HKDF(master, "member")        member ciphertexts
 *
 * WHAT THE SERVER STORES: the opaque groupId, encrypted attributes, and for each
 * member a DETERMINISTIC member ciphertext (same account -> same ciphertext
 * within one group, different across groups) plus a role. The stored roster
 * therefore does not name anyone; a database copy, backup or legal demand of
 * stored rows does not reveal membership or titles without a member's key.
 *
 * AUTHENTICATED STATE. The group state is a hash chain of signed changes.
 * Each change carries version = previous + 1, the previous state hash, the
 * actor's member ciphertext, encrypted change details, and the actor device's
 * hybrid (Ed25519 + ML-DSA-65) signature. Clients apply a change only if the
 * chain links, the actor is an administrator in the CURRENT state (or the
 * change is a member leaving themselves), and the signature verifies under
 * the actor's pinned session identity. A server cannot add, remove, promote or
 * roll back members without a valid admin signature; withholding or replaying
 * an old change is detected by the version and hash chain.
 *
 * MEMBERSHIP CHANGES rotate the master key for removals (the new key is sent
 * only to remaining members), so a removed member cannot read future traffic.
 *
 * LIMITATION (stated exactly): server AUTHORIZATION of a request still runs
 * under the caller's authenticated account, so the server can link an account
 * to its member ciphertext AT REQUEST TIME. Signal's zkgroup anonymous
 * credentials remove that link; they are not implemented here (they need an
 * algebraic-MAC anonymous credential scheme and a reviewed implementation).
 */
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { bytesToHex, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { canonicalBytes, canonicalize, fromB64, toB64, utf8Decode } from "../encoding/index.js";
import { signHybrid, verifyHybrid } from "../business/core.js";

export const PRIVATE_GROUP_PROTOCOL = "sentient-private-group-v1" as const;
const CHANGE_CONTEXT = `${PRIVATE_GROUP_PROTOCOL}/change`;
type RandomSource = (length: number) => Uint8Array;
type SigningKeys = { ed25519PrivateKey: Uint8Array; ed25519PublicKey: Uint8Array; mlDsaSecretKey: Uint8Array; mlDsaPublicKey: Uint8Array };
type HybridSig = { ed25519: string; mlDsa: string };
type PublicSigner = { userId: string; deviceId: string; ed25519_public_key: string; ml_dsa_public_key: string };

export class PrivateGroupError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "PrivateGroupError";
    this.code = code;
  }
}
const fail = (code: string, message?: string) => new PrivateGroupError(code, message);

const derive = (master: string, label: string, length = 32) => hkdf(sha256, fromB64(master), undefined, utf8ToBytes(`${PRIVATE_GROUP_PROTOCOL}/${label}`), length);

export function newGroupMasterKey(rand: RandomSource = randomBytes): string {
  return toB64(rand(32));
}
export function groupIdOf(master: string): string {
  return bytesToHex(derive(master, "group-id", 16));
}

// --- Member ciphertexts (deterministic, authenticated) --------------------------
export function memberCiphertext(master: string, userId: string): string {
  const key = derive(master, "member");
  const nonce = hmac(sha256, key, utf8ToBytes(userId)).slice(0, 24); // SIV-style: deterministic per (group, account)
  const sealed = xchacha20poly1305(key, nonce, utf8ToBytes(groupIdOf(master))).encrypt(utf8ToBytes(userId));
  return `${toB64(nonce)}.${toB64(sealed)}`;
}

export function openMemberCiphertext(master: string, ciphertext: string): string {
  const [n, c] = String(ciphertext || "").split(".");
  const key = derive(master, "member");
  let userId: string;
  try {
    userId = utf8Decode(xchacha20poly1305(key, fromB64(n), utf8ToBytes(groupIdOf(master))).decrypt(fromB64(c)), { fatal: true });
  } catch {
    throw fail("member_ciphertext");
  }
  // The nonce is a function of the plaintext: a re-randomized ciphertext for the same account is rejected.
  if (memberCiphertext(master, userId) !== ciphertext) throw fail("member_ciphertext", "Not the canonical ciphertext.");
  return userId;
}

// --- Encrypted attributes ----------------------------------------------------------
export function encryptGroupAttribute(master: string, field: string, value: string, rand: RandomSource = randomBytes): string {
  const nonce = rand(24);
  const aad = canonicalBytes({ v: PRIVATE_GROUP_PROTOCOL, groupId: groupIdOf(master), field });
  return `${toB64(nonce)}.${toB64(xchacha20poly1305(derive(master, "attributes"), nonce, aad).encrypt(utf8ToBytes(value)))}`;
}
export function decryptGroupAttribute(master: string, field: string, ciphertext: string): string {
  const [n, c] = String(ciphertext || "").split(".");
  const aad = canonicalBytes({ v: PRIVATE_GROUP_PROTOCOL, groupId: groupIdOf(master), field });
  try {
    return utf8Decode(xchacha20poly1305(derive(master, "attributes"), fromB64(n), aad).decrypt(fromB64(c)), { fatal: true });
  } catch {
    throw fail("attribute");
  }
}

// --- Authenticated state chain -----------------------------------------------------
export type Role = "admin" | "member";
export type GroupState = { groupId: string; version: number; hash: string; members: Record<string, Role> /* member ciphertext -> role */ };
export type ChangeOp =
  | { op: "add"; member: string; role: Role }
  | { op: "remove"; member: string }
  | { op: "role"; member: string; role: Role }
  | { op: "leave" }
  | { op: "attribute"; field: string; value: string };
export type SignedChange = {
  v: typeof PRIVATE_GROUP_PROTOCOL;
  groupId: string;
  version: number;
  prevHash: string;
  actor: string; // actor's member ciphertext
  actorDevice: string;
  ops: ChangeOp[];
  signature: HybridSig;
};

const stateHash = (s: Omit<GroupState, "hash">) => bytesToHex(sha256(utf8ToBytes(canonicalize({ v: PRIVATE_GROUP_PROTOCOL, groupId: s.groupId, version: s.version, members: s.members }))));
const changeFields = (c: Omit<SignedChange, "signature">) => ({ v: c.v, groupId: c.groupId, version: c.version, prevHash: c.prevHash, actor: c.actor, actorDevice: c.actorDevice, ops: c.ops });

/** Genesis: the creator is the only admin. */
export function genesisState(master: string, creatorUserId: string): GroupState {
  const base = { groupId: groupIdOf(master), version: 0, members: { [memberCiphertext(master, creatorUserId)]: "admin" as Role } };
  return { ...base, hash: stateHash(base) };
}

export function signChange(params: { master: string; state: GroupState; actorUserId: string; actorDeviceId: string; ops: ChangeOp[]; keys: SigningKeys }): SignedChange {
  const unsigned = { v: PRIVATE_GROUP_PROTOCOL, groupId: params.state.groupId, version: params.state.version + 1, prevHash: params.state.hash, actor: memberCiphertext(params.master, params.actorUserId), actorDevice: params.actorDeviceId, ops: params.ops } as const;
  return { ...unsigned, signature: signHybrid(CHANGE_CONTEXT, changeFields(unsigned), params.keys) };
}

/**
 * Applies a change after checking chain, authorization and signature.
 * `actorIdentity` must be the actor device's PINNED session identity (the caller
 * resolves it from the opened actor ciphertext and its own pins).
 */
export function applyChange(params: { master: string; state: GroupState; change: unknown; actorIdentity: PublicSigner }): GroupState {
  const c = params.change as SignedChange;
  const s = params.state;
  if (!c || c.v !== PRIVATE_GROUP_PROTOCOL || c.groupId !== s.groupId) throw fail("format");
  if (c.version !== s.version + 1) throw fail(c.version <= s.version ? "replay_or_rollback" : "gap", `expected version ${s.version + 1}`);
  if (c.prevHash !== s.hash) throw fail("fork", "The change does not extend this state.");
  const actorUser = openMemberCiphertext(params.master, c.actor);
  if (actorUser !== params.actorIdentity.userId || c.actorDevice !== params.actorIdentity.deviceId) throw fail("actor_identity");
  if (!verifyHybrid(CHANGE_CONTEXT, changeFields(c), c.signature, params.actorIdentity).both) throw fail("signature");
  const actorRole = s.members[c.actor];
  if (!actorRole) throw fail("not_member", "The actor is not a member.");
  const members = { ...s.members };
  for (const op of c.ops) {
    const adminOnly = op.op !== "leave";
    if (adminOnly && actorRole !== "admin") throw fail("not_admin");
    if (op.op === "add") {
      openMemberCiphertext(params.master, op.member); // canonical, decryptable
      if (members[op.member]) throw fail("already_member");
      members[op.member] = op.role;
    } else if (op.op === "remove") {
      if (!members[op.member]) throw fail("not_member");
      delete members[op.member];
    } else if (op.op === "role") {
      if (!members[op.member]) throw fail("not_member");
      members[op.member] = op.role;
    } else if (op.op === "leave") {
      delete members[c.actor];
    } else if (op.op === "attribute") {
      if (typeof op.field !== "string" || typeof op.value !== "string") throw fail("attribute");
    } else {
      throw fail("unknown_op");
    }
  }
  if (!Object.values(members).includes("admin") && Object.keys(members).length) throw fail("no_admin", "A group must keep an administrator.");
  const base = { groupId: s.groupId, version: c.version, members };
  return { ...base, hash: stateHash(base) };
}

/** True when the change removes someone: the caller must rotate the master key and send the new one only to remaining members. */
export function requiresKeyRotation(change: SignedChange): boolean {
  return change.ops.some((op) => op.op === "remove" || op.op === "leave");
}

/** Members (account ids) of a state, for the member-key holder. */
export function openRoster(master: string, state: GroupState): { userId: string; role: Role }[] {
  return Object.entries(state.members).map(([ct, role]) => ({ userId: openMemberCiphertext(master, ct), role }));
}
