/*
 * Private groups ("sentient-private-group-v2"). Published as @sentient012/security/session/private-group.
 *
 * Goal: the server stores and authorizes groups WITHOUT a readable roster. It never learns which
 * accounts are in a group, the group's name or picture, or who changed what.
 *
 * GROUP MASTER KEY M (32 bytes), held only by members' devices (distributed inside end-to-end
 * encrypted, sealed-sender messages). From it:
 *     groupId    HKDF(M, "group-id")     opaque routing id (the server's only handle)
 *     attributes HKDF(M, "attributes")   name, description, settings (XChaCha20-Poly1305)
 *     records    HKDF(M, "records")      member records: account id, profile key, display name
 *     blobs      HKDF(M, "blobs")        group picture and other blobs
 *
 * PSEUDONYMOUS MEMBER KEYS. Each member holds a per-group, per-join hybrid signing key pair
 * (Ed25519 + ML-DSA-65) drawn at random when it joins (so rejoining is unlinkable to an earlier
 * membership). The roster maps memberId = H(public key) -> { public key, role, encrypted record,
 * sponsor }. Requests to the server are signed with the member key and sent WITHOUT an account
 * session, so the server can check "a current member (or administrator) of this group signed this"
 * without learning which account it is. This is standard signature-based authorization over
 * pseudonyms; it is NOT Signal's zkgroup (anonymous credentials over encrypted UIDs, AGPL-3.0,
 * not usable here). The difference is stated in LIMITS below.
 *
 * AUTHENTICATED STATE. The state is a hash chain of signed changes (version, prevHash). The server
 * validates every change with applyChange() BEFORE storing it, and every client re-validates the
 * chain, so neither a modified client nor the server alone can add, remove or promote members:
 *   - administrator-only: invite, revoke invitation, remove, role, attribute, dissolve;
 *   - an invited account accepts with the INVITATION key (sent to it end to end by the inviting
 *     administrator) plus a proof of possession of its new member key; its record must name the
 *     account the administrator invited (clients compare), so membership is administrator-vouched;
 *   - anyone may leave; a member may replace its own record (display name, profile key);
 *   - under-13 members are admitted only with a sponsor signature by a member key already in the
 *     group (the guardian); removing or losing the sponsor removes the dependent in the same change.
 * Admission policy the server must enforce but cannot see (age tier, guardian relationship, the
 * right to create groups) is proven with holder-bound anonymous credentials (session/anon-credential), bound to the new
 * member key, outside this chain.
 *
 * KEYS FOR MESSAGES are not M: group messages use sender keys (session/group-sender-keys) whose
 * epoch is the state version at which the sender last saw a membership change. Every add or
 * removal starts a new epoch: new members cannot read earlier messages, removed members cannot read
 * later ones (requiresNewEpoch()).
 *
 * LIMITS (stated exactly):
 *   - The server can link all actions of ONE member key within ONE group (it cannot link them to an
 *     account or across groups). zkgroup has the same per-group linkability for UID ciphertexts.
 *   - Network metadata (IP address, timing of a member's requests and its sealed deliveries) can
 *     correlate a member key with an account; zkgroup does not address this either.
 *   - A removed member keeps M and the state it last saw; the server refuses its key afterwards, and
 *     message keys rotate. M itself is not rotated (as in Signal), so a server breach combined with a
 *     removed member's copy of M would expose the encrypted roster and attributes.
 */
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { bytesToHex, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { canonicalBytes, canonicalize, fromB64, toB64, utf8Decode } from "../encoding/index.js";
import { hybridSigningInput } from "../business/core.js";
import { pqProvider } from "./crypto-provider.js";
import { padToBucket } from "./sealed-sender.js";

export const PRIVATE_GROUP_PROTOCOL = "sentient-private-group-v2" as const;
const CHANGE_CONTEXT = `${PRIVATE_GROUP_PROTOCOL}/change`;
const PROOF_CONTEXT = `${PRIVATE_GROUP_PROTOCOL}/possession`;
const SPONSOR_CONTEXT = `${PRIVATE_GROUP_PROTOCOL}/sponsor`;
const REQUEST_CONTEXT = `${PRIVATE_GROUP_PROTOCOL}/request`;
export const REQUEST_MAX_AGE_MS = 5 * 60 * 1000;
export const MAX_MEMBERS = 1000;
export const MAX_RECORD = 4096;
export const MAX_ATTRIBUTE = 8192;
type RandomSource = (length: number) => Uint8Array;

export class PrivateGroupError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "PrivateGroupError";
    this.code = code;
  }
}
const fail = (code: string, message?: string) => new PrivateGroupError(code, message);

// --- Keys ---------------------------------------------------------------------------------------
const derive = (master: string, label: string, length = 32) => {
  const m = fromB64(master);
  if (m.length !== 32) throw fail("master_key");
  return hkdf(sha256, m, undefined, utf8ToBytes(`${PRIVATE_GROUP_PROTOCOL}/${label}`), length);
};
export function newGroupMasterKey(rand: RandomSource = randomBytes): string {
  return toB64(rand(32));
}
export function groupIdOf(master: string): string {
  return bytesToHex(derive(master, "group-id", 16));
}

export type HybridPublic = { ed25519: string; mlDsa: string };
export type HybridSig = { ed25519: string; mlDsa: string };
/** A member (or invitation) signing key. Seeds never leave the member's own devices. */
export type MemberKeys = { ed25519Seed: string; mlDsaSeed: string; publicKey: HybridPublic };

export function memberIdOf(pub: HybridPublic): string {
  return bytesToHex(sha256(canonicalBytes({ v: PRIVATE_GROUP_PROTOCOL, ed25519: pub.ed25519, mlDsa: pub.mlDsa }))).slice(0, 32);
}
/** Fresh random member or invitation keys (ML-DSA public key on the native provider). */
export async function newMemberKeys(rand: RandomSource = randomBytes): Promise<MemberKeys> {
  const ed = rand(32);
  const dsa = rand(32);
  return { ed25519Seed: toB64(ed), mlDsaSeed: toB64(dsa), publicKey: { ed25519: toB64(ed25519.getPublicKey(ed)), mlDsa: toB64(await pqProvider().mlDsa65PublicKey(dsa)) } };
}

async function signAsync(context: string, body: unknown, keys: MemberKeys): Promise<HybridSig> {
  const msg = hybridSigningInput(context, body);
  const mlDsa = await pqProvider().mlDsa65Sign(fromB64(keys.mlDsaSeed), msg);
  return { ed25519: toB64(ed25519.sign(msg, fromB64(keys.ed25519Seed))), mlDsa: toB64(mlDsa) };
}
/** Synchronous signing (tests and servers; phones use the async path). */
function signSync(context: string, body: unknown, keys: MemberKeys): HybridSig {
  const msg = hybridSigningInput(context, body);
  return { ed25519: toB64(ed25519.sign(msg, fromB64(keys.ed25519Seed))), mlDsa: toB64(ml_dsa65.sign(msg, ml_dsa65.keygen(fromB64(keys.mlDsaSeed)).secretKey)) };
}
function verifySync(context: string, body: unknown, sig: HybridSig | undefined, pub: HybridPublic): boolean {
  if (!sig || typeof sig.ed25519 !== "string" || typeof sig.mlDsa !== "string") return false;
  const msg = hybridSigningInput(context, body);
  try {
    return ed25519.verify(fromB64(sig.ed25519), msg, fromB64(pub.ed25519)) && ml_dsa65.verify(fromB64(sig.mlDsa), msg, fromB64(pub.mlDsa));
  } catch {
    return false;
  }
}
async function verifyAsync(context: string, body: unknown, sig: HybridSig | undefined, pub: HybridPublic): Promise<boolean> {
  if (!sig || typeof sig.ed25519 !== "string" || typeof sig.mlDsa !== "string") return false;
  const msg = hybridSigningInput(context, body);
  let ok = false;
  try {
    ok = ed25519.verify(fromB64(sig.ed25519), msg, fromB64(pub.ed25519));
  } catch {
    ok = false;
  }
  return ok && (await pqProvider().mlDsa65Verify(fromB64(pub.mlDsa), msg, fromB64(sig.mlDsa)));
}
function checkPublic(pub: unknown): asserts pub is HybridPublic {
  const p = pub as HybridPublic;
  if (!p || typeof p.ed25519 !== "string" || typeof p.mlDsa !== "string") throw fail("public_key");
  if (fromB64(p.ed25519).length !== 32 || fromB64(p.mlDsa).length !== 1952) throw fail("public_key");
}

// --- Encrypted records, attributes and blobs -------------------------------------------------------
function seal(key: Uint8Array, aad: unknown, plaintext: Uint8Array, rand: RandomSource): string {
  const nonce = rand(24);
  return `${toB64(nonce)}.${toB64(xchacha20poly1305(key, nonce, canonicalBytes(aad)).encrypt(plaintext))}`;
}
function open(key: Uint8Array, aad: unknown, ciphertext: string, code: string): Uint8Array {
  const [n, c] = String(ciphertext || "").split(".");
  try {
    return xchacha20poly1305(key, fromB64(n), canonicalBytes(aad)).decrypt(fromB64(c));
  } catch {
    throw fail(code);
  }
}

/** What members learn about each other. `invitedUserId` is set on invitation entries by the administrator. */
export type MemberRecord = { userId?: string; invitedUserId?: string; profileKey?: string; displayName?: string | null; useAccountName?: boolean };
export function encryptRecord(master: string, memberId: string, record: MemberRecord, rand: RandomSource = randomBytes): string {
  const out = seal(derive(master, "records"), { v: PRIVATE_GROUP_PROTOCOL, groupId: groupIdOf(master), memberId }, utf8ToBytes(canonicalize(record)), rand);
  if (out.length > MAX_RECORD) throw fail("record_too_large");
  return out;
}
export function decryptRecord(master: string, memberId: string, ciphertext: string): MemberRecord {
  const bytes = open(derive(master, "records"), { v: PRIVATE_GROUP_PROTOCOL, groupId: groupIdOf(master), memberId }, ciphertext, "record");
  try {
    return JSON.parse(utf8Decode(bytes, { fatal: true }));
  } catch {
    throw fail("record");
  }
}
export function encryptGroupAttribute(master: string, field: string, value: string, rand: RandomSource = randomBytes): string {
  const out = seal(derive(master, "attributes"), { v: PRIVATE_GROUP_PROTOCOL, groupId: groupIdOf(master), field }, utf8ToBytes(value), rand);
  if (out.length > MAX_ATTRIBUTE) throw fail("attribute_too_large");
  return out;
}
export function decryptGroupAttribute(master: string, field: string, ciphertext: string): string {
  try {
    return utf8Decode(open(derive(master, "attributes"), { v: PRIVATE_GROUP_PROTOCOL, groupId: groupIdOf(master), field }, ciphertext, "attribute"), { fatal: true });
  } catch (e) {
    throw e instanceof PrivateGroupError ? e : fail("attribute");
  }
}
/** Group picture (and other blobs): encrypted under the group key, stored at an opaque path. */
export function encryptGroupBlob(master: string, label: string, bytes: Uint8Array, rand: RandomSource = randomBytes): Uint8Array {
  const nonce = rand(24);
  const ct = xchacha20poly1305(derive(master, "blobs"), nonce, canonicalBytes({ v: PRIVATE_GROUP_PROTOCOL, groupId: groupIdOf(master), label })).encrypt(bytes);
  const out = new Uint8Array(24 + ct.length);
  out.set(nonce);
  out.set(ct, 24);
  return out;
}
export function decryptGroupBlob(master: string, label: string, blob: Uint8Array): Uint8Array {
  try {
    return xchacha20poly1305(derive(master, "blobs"), blob.slice(0, 24), canonicalBytes({ v: PRIVATE_GROUP_PROTOCOL, groupId: groupIdOf(master), label })).decrypt(blob.slice(24));
  } catch {
    throw fail("blob");
  }
}

// --- State and changes -------------------------------------------------------------------------------
export type Role = "admin" | "member";
export type Tier = "standard" | "u13";
/** sponsorUntil: an under-13 entry counts as a member only until then (its guardian renews it, see "sponsor"). */
export type Entry = { pub: HybridPublic; role: Role; record: string; pending: boolean; tier: Tier; sponsor: string | null; sponsorUntil: string | null };
/** Longest sponsorship a guardian may grant or renew at once. */
export const MAX_SPONSORSHIP_MS = 31 * 24 * 3600_000;
/**
 * keyEpoch: the STATE KEY epoch. Records and attributes are encrypted under the state key of the current
 * epoch (epoch 0: the master key). A removal is followed, in the same change, by a "rekey" that re-encrypts
 * every record and attribute under a fresh random state key, sent end to end only to the remaining members:
 * a removed member's master key opens nothing written afterwards.
 */
export type GroupState = { groupId: string; version: number; hash: string; members: Record<string, Entry>; attributes: Record<string, string>; dissolved: boolean; keyEpoch: number; rekeyDue?: true };
export type ChangeOp =
  | { op: "invite"; member: string; pub: HybridPublic; record: string; role: Role }
  | { op: "revoke"; member: string }
  | { op: "accept"; member: string; pub: HybridPublic; record: string; tier: Tier; sponsor: string | null; sponsorUntil?: string | null }
  | { op: "sponsor"; member: string; until: string }
  | { op: "decline" }
  | { op: "remove"; member: string }
  | { op: "role"; member: string; role: Role }
  | { op: "leave" }
  | { op: "record"; record: string }
  | { op: "attribute"; field: string; value: string | null }
  | { op: "dissolve" }
  | { op: "rekey"; keyEpoch: number; keyCheck: string; records: Record<string, string>; attributes: Record<string, string> };
export type SignedChange = {
  v: typeof PRIVATE_GROUP_PROTOCOL;
  groupId: string;
  version: number;
  prevHash: string;
  /** Member id of the signer (an invitation id for accept / decline). */
  actor: string;
  at: string;
  ops: ChangeOp[];
  signature: HybridSig;
  /** accept: proof of possession by the new member key; u13: the sponsor's signature. */
  proofs?: { member?: HybridSig; sponsor?: HybridSig };
};

const FIELD = /^[a-z][a-z0-9_]{0,31}$/;
const MEMBER = /^[0-9a-f]{32}$/;
function stateHash(s: Omit<GroupState, "hash">): string {
  return bytesToHex(sha256(utf8ToBytes(canonicalize({ v: PRIVATE_GROUP_PROTOCOL, groupId: s.groupId, version: s.version, members: s.members, attributes: s.attributes, dissolved: s.dissolved, keyEpoch: s.keyEpoch ?? 0, ...(s.rekeyDue === true ? { rekeyDue: true } : {}) }))));
}
const changeBody = (c: Omit<SignedChange, "signature" | "proofs">) => ({ v: c.v, groupId: c.groupId, version: c.version, prevHash: c.prevHash, actor: c.actor, at: c.at, ops: c.ops });
const possessionBody = (groupId: string, member: string, change: Omit<SignedChange, "signature" | "proofs">) => ({ v: PRIVATE_GROUP_PROTOCOL, groupId, member, change: changeBody(change) });
const sponsorBody = (groupId: string, member: string, sponsor: string, until: string) => ({ v: PRIVATE_GROUP_PROTOCOL, groupId, member, sponsor, until });

/** Genesis (version 0): the creator is the only member and an administrator. */
export function genesisState(params: { master: string; creator: MemberKeys; record: string; attributes?: Record<string, string> }): GroupState {
  const groupId = groupIdOf(params.master);
  const id = memberIdOf(params.creator.publicKey);
  const attributes = { ...(params.attributes || {}) };
  for (const [k, v] of Object.entries(attributes)) if (!FIELD.test(k) || typeof v !== "string" || v.length > MAX_ATTRIBUTE) throw fail("attribute");
  const base = { groupId, version: 0, members: { [id]: { pub: params.creator.publicKey, role: "admin" as Role, record: params.record, pending: false, tier: "standard" as Tier, sponsor: null, sponsorUntil: null } }, attributes, dissolved: false, keyEpoch: 0 };
  return { ...base, hash: stateHash(base) };
}
/** Server and clients: a genesis state presented for creation is well-formed and self-consistent. */
export function checkGenesis(s: GroupState): GroupState {
  const ids = Object.keys(s?.members || {});
  if (!s || s.version !== 0 || ids.length !== 1 || s.dissolved !== false || typeof s.groupId !== "string" || !/^[0-9a-f]{32}$/.test(s.groupId)) throw fail("genesis");
  const e = s.members[ids[0]];
  checkPublic(e.pub);
  if (memberIdOf(e.pub) !== ids[0] || e.role !== "admin" || e.pending || e.tier !== "standard" || e.sponsor !== null || e.sponsorUntil !== null || typeof e.record !== "string" || e.record.length > MAX_RECORD) throw fail("genesis");
  for (const [k, v] of Object.entries(s.attributes || {})) if (!FIELD.test(k) || typeof v !== "string" || v.length > MAX_ATTRIBUTE) throw fail("genesis");
  if ((s.keyEpoch ?? 0) !== 0) throw fail("genesis");
  const base = { groupId: s.groupId, version: 0, members: s.members, attributes: s.attributes || {}, dissolved: false, keyEpoch: 0 };
  if (stateHash(base) !== s.hash) throw fail("genesis_hash");
  return { ...base, hash: s.hash };
}

function unsignedChange(state: GroupState, actor: string, ops: ChangeOp[], at: Date) {
  return { v: PRIVATE_GROUP_PROTOCOL, groupId: state.groupId, version: state.version + 1, prevHash: state.hash, actor, at: at.toISOString(), ops } as const;
}

/** Builds and signs a change by `keys` (a member key, or the invitation key for accept/decline). */
export async function signChange(params: { state: GroupState; keys: MemberKeys; ops: ChangeOp[]; newMember?: MemberKeys; sponsor?: MemberKeys; sponsorSignature?: HybridSig; at?: Date; sync?: boolean }): Promise<SignedChange> {
  const unsigned = unsignedChange(params.state, memberIdOf(params.keys.publicKey), params.ops, params.at ?? new Date());
  const sign = (ctx: string, body: unknown, k: MemberKeys) => (params.sync ? Promise.resolve(signSync(ctx, body, k)) : signAsync(ctx, body, k));
  const change: SignedChange = { ...unsigned, signature: await sign(CHANGE_CONTEXT, changeBody(unsigned), params.keys) };
  const accept = params.ops.find((o) => o.op === "accept") as Extract<ChangeOp, { op: "accept" }> | undefined;
  if (accept) {
    if (!params.newMember) throw fail("possession");
    change.proofs = { member: await sign(PROOF_CONTEXT, possessionBody(unsigned.groupId, accept.member, unsigned), params.newMember) };
    if (accept.tier === "u13") {
      if (!accept.sponsor || !accept.sponsorUntil) throw fail("sponsor_required");
      if (params.sponsorSignature) change.proofs.sponsor = params.sponsorSignature;
      else if (params.sponsor) change.proofs.sponsor = await sign(SPONSOR_CONTEXT, sponsorBody(unsigned.groupId, accept.member, accept.sponsor, accept.sponsorUntil), params.sponsor);
      else throw fail("sponsor_required");
    }
  }
  return change;
}
/** A guardian's sponsor signature, produced on the guardian's device and sent to the child. */
export async function signSponsorship(params: { groupId: string; childMember: string; until: string; sponsor: MemberKeys; sync?: boolean }): Promise<HybridSig> {
  const body = sponsorBody(params.groupId, params.childMember, memberIdOf(params.sponsor.publicKey), params.until);
  return params.sync ? signSync(SPONSOR_CONTEXT, body, params.sponsor) : signAsync(SPONSOR_CONTEXT, body, params.sponsor);
}
/** Whether an entry counts as an active member at `now` (an expired sponsorship does not). */
export function isActiveEntry(e: Entry, now: Date = new Date()): boolean {
  if (e.pending) return false;
  if (e.tier !== "u13") return true;
  return !!e.sponsorUntil && Date.parse(e.sponsorUntil) > now.getTime();
}

type Verify = (context: string, body: unknown, sig: HybridSig | undefined, pub: HybridPublic) => boolean;

/** Removes `id` and, recursively, every entry it sponsored (a child leaves with its guardian). */
function removeWithDependents(members: Record<string, Entry>, id: string, removed: string[]) {
  if (!members[id]) return;
  delete members[id];
  removed.push(id);
  for (const [other, e] of Object.entries(members)) if (e.sponsor === id) removeWithDependents(members, other, removed);
}

function applyWith(state: GroupState, raw: unknown, verify: Verify): { state: GroupState; removed: string[]; added: string[] } {
  const c = raw as SignedChange;
  const s = state;
  if (s.dissolved) throw fail("dissolved");
  if (!c || c.v !== PRIVATE_GROUP_PROTOCOL || c.groupId !== s.groupId || !Array.isArray(c.ops) || !c.ops.length || c.ops.length > 50) throw fail("format");
  if (c.version !== s.version + 1) throw fail(c.version <= s.version ? "replay_or_rollback" : "gap", `expected version ${s.version + 1}`);
  if (c.prevHash !== s.hash) throw fail("fork", "The change does not extend this state.");
  if (!Number.isFinite(Date.parse(c.at))) throw fail("format");
  const actor = s.members[c.actor];
  if (!actor) throw fail("not_member", "The signer is not in this group.");
  const unsigned = { v: c.v, groupId: c.groupId, version: c.version, prevHash: c.prevHash, actor: c.actor, at: c.at, ops: c.ops };
  if (!(verify(CHANGE_CONTEXT, changeBody(unsigned), c.signature, actor.pub))) throw fail("signature");
  const members: Record<string, Entry> = JSON.parse(JSON.stringify(s.members));
  const attributes = { ...s.attributes };
  const removed: string[] = [];
  const added: string[] = [];
  let dissolved = false;
  let keyEpoch = s.keyEpoch ?? 0;
  let rekeyed = false;
  const isAdmin = actor.role === "admin" && !actor.pending;
  const inviteOnly = (o: ChangeOp) => o.op === "accept" || o.op === "decline";
  if (actor.pending && !c.ops.every(inviteOnly)) throw fail("invitation_only");
  if (!actor.pending && c.ops.some(inviteOnly)) throw fail("not_invitation");
  if (actor.pending && c.ops.length !== 1) throw fail("format");
  for (const op of c.ops) {
    switch (op.op) {
      case "invite": {
        if (!isAdmin) throw fail("not_admin");
        checkPublic(op.pub);
        if (memberIdOf(op.pub) !== op.member || members[op.member]) throw fail("member_id");
        if (op.role !== "member" && op.role !== "admin") throw fail("role");
        if (typeof op.record !== "string" || op.record.length > MAX_RECORD) throw fail("record");
        members[op.member] = { pub: op.pub, role: op.role, record: op.record, pending: true, tier: "standard", sponsor: null, sponsorUntil: null };
        break;
      }
      case "revoke": {
        if (!isAdmin) throw fail("not_admin");
        if (!members[op.member]?.pending) throw fail("not_invitation");
        delete members[op.member];
        break;
      }
      case "accept": {
        checkPublic(op.pub);
        if (memberIdOf(op.pub) !== op.member || members[op.member] || !MEMBER.test(op.member)) throw fail("member_id");
        if (typeof op.record !== "string" || op.record.length > MAX_RECORD) throw fail("record");
        if (!(verify(PROOF_CONTEXT, possessionBody(s.groupId, op.member, unsigned), c.proofs?.member, op.pub))) throw fail("possession");
        let sponsor: string | null = null;
        let sponsorUntil: string | null = null;
        if (op.tier === "u13") {
          const sp = op.sponsor ? members[op.sponsor] : undefined;
          if (!sp || sp.pending || sp.tier === "u13") throw fail("sponsor_not_member");
          const until = Date.parse(String(op.sponsorUntil));
          if (!Number.isFinite(until) || until > Date.parse(c.at) + MAX_SPONSORSHIP_MS) throw fail("sponsor_until");
          if (!(verify(SPONSOR_CONTEXT, sponsorBody(s.groupId, op.member, op.sponsor!, String(op.sponsorUntil)), c.proofs?.sponsor, sp.pub))) throw fail("sponsor_signature");
          sponsor = op.sponsor!;
          sponsorUntil = String(op.sponsorUntil);
        } else if (op.tier !== "standard" || op.sponsor !== null || (op.sponsorUntil ?? null) !== null) throw fail("tier");
        const role = actor.role;
        delete members[c.actor];
        members[op.member] = { pub: op.pub, role: op.tier === "u13" ? "member" : role, record: op.record, pending: false, tier: op.tier, sponsor, sponsorUntil };
        added.push(op.member);
        break;
      }
      case "decline":
        delete members[c.actor];
        break;
      case "remove": {
        if (!isAdmin) throw fail("not_admin");
        if (!members[op.member] || members[op.member].pending) throw fail("not_member");
        removeWithDependents(members, op.member, removed);
        break;
      }
      case "role": {
        if (!isAdmin) throw fail("not_admin");
        const e = members[op.member];
        if (!e || e.pending || (op.role !== "admin" && op.role !== "member") || (op.role === "admin" && e.tier === "u13")) throw fail("role");
        e.role = op.role;
        break;
      }
      case "leave":
        removeWithDependents(members, c.actor, removed);
        break;
      case "sponsor": {
        const e = members[op.member];
        if (!e || e.tier !== "u13" || e.sponsor !== c.actor) throw fail("not_sponsor");
        const until = Date.parse(String(op.until));
        if (!Number.isFinite(until) || until > Date.parse(c.at) + MAX_SPONSORSHIP_MS) throw fail("sponsor_until");
        e.sponsorUntil = String(op.until);
        break;
      }
      case "record": {
        if (!members[c.actor] || typeof op.record !== "string" || op.record.length > MAX_RECORD) throw fail("record");
        members[c.actor].record = op.record;
        break;
      }
      case "attribute": {
        if (!isAdmin) throw fail("not_admin");
        if (!FIELD.test(op.field) || (op.value !== null && (typeof op.value !== "string" || op.value.length > MAX_ATTRIBUTE))) throw fail("attribute");
        if (op.value === null) delete attributes[op.field];
        else attributes[op.field] = op.value;
        break;
      }
      case "rekey": {
        // 0.9.0 liveness: while a rekey is DUE (someone left; no administrator online), any active adult member
        // may perform the rekey alone (ops = [rekey]); every current member is trusted with the state key anyway.
        const upkeep = s.rekeyDue === true && c.ops.length === 1 && !actor.pending && actor.tier !== "u13";
        if (!isAdmin && !upkeep) throw fail("not_admin");
        if (op.keyEpoch !== keyEpoch + 1 || !/^[0-9a-f]{64}$/.test(String(op.keyCheck))) throw fail("rekey");
        const ids = Object.keys(members).sort();
        const given = Object.keys(op.records || {}).sort();
        if (ids.length !== given.length || ids.some((id, i) => id !== given[i])) throw fail("rekey_records", "Every entry must be re-encrypted.");
        for (const id of ids) {
          if (typeof op.records[id] !== "string" || op.records[id].length > MAX_RECORD) throw fail("record");
          members[id].record = op.records[id];
        }
        const attrs = op.attributes || {};
        for (const [k, v] of Object.entries(attrs)) if (!FIELD.test(k) || typeof v !== "string" || v.length > MAX_ATTRIBUTE) throw fail("attribute");
        for (const k of Object.keys(attributes)) delete attributes[k];
        Object.assign(attributes, attrs);
        keyEpoch = op.keyEpoch;
        rekeyed = true;
        break;
      }
      case "dissolve":
        if (!isAdmin) throw fail("not_admin");
        dissolved = true;
        break;
      default:
        throw fail("unknown_op");
    }
  }
  const live = Object.values(members).filter((e) => !e.pending && e.tier !== "u13");
  if (Object.keys(members).length > MAX_MEMBERS) throw fail("too_many_members");
  if (!dissolved && live.length && !live.some((e) => e.role === "admin")) throw fail("no_admin", "A group must keep an administrator.");
  if (!live.length) dissolved = true; // the last member left
  // An administrator's removal must rotate the state key in the same change. A member leaving (and dependents
  // leaving with it) is followed by a rekey from an administrator's device (the leaver must not pick the key).
  if (c.ops.some((o) => o.op === "remove") && !rekeyed && !dissolved && live.length) throw fail("rekey_required", "A removal must rotate the state key in the same change.");
  // Voluntary departure (leave), a declined or revoked invitation (the invitee received the current state key)
  // makes a rekey DUE. While due, no change may write new encrypted content (records, attributes, invitations,
  // admissions) under the key the departed party still holds; only membership reductions, sponsorship, roles,
  // dissolution and the rekey itself are accepted. The next administrator change must be (or include) the rekey.
  const wasDue = s.rekeyDue === true;
  const writesContent = c.ops.some((o) => o.op === "record" || o.op === "attribute" || o.op === "invite" || o.op === "accept");
  if (wasDue && !rekeyed && writesContent) throw fail("rekey_due", "A member left: an administrator must rotate the state key first.");
  const rekeyDue = !rekeyed && !dissolved && (wasDue || c.ops.some((o) => o.op === "leave" || o.op === "decline" || o.op === "revoke"));
  const base = { groupId: s.groupId, version: c.version, members, attributes, dissolved, keyEpoch, ...(rekeyDue ? { rekeyDue: true as const } : {}) };
  return { state: { ...base, hash: stateHash(base) }, removed, added };
}

/** Applies a change after checking chain, authorization and signatures (server: Noble ML-DSA). */
export function applyChange(state: GroupState, change: unknown): { state: GroupState; removed: string[]; added: string[] } {
  return applyWith(state, change, verifySync);
}

const verifyKey = (context: string, body: unknown, sig: HybridSig | undefined, pub: HybridPublic) => canonicalize({ context, body, sig: sig ?? null, pub });

/**
 * Same as applyChange with ML-DSA verification on the async (native) provider (phones): the
 * signatures the change carries are verified first, then the same synchronous rules run with
 * those verdicts (any check not prepared here falls back to Noble).
 */
export async function applyChangeAsync(state: GroupState, change: unknown): Promise<{ state: GroupState; removed: string[]; added: string[] }> {
  const c = change as SignedChange;
  const verdicts = new Map<string, boolean>();
  const tasks: [string, unknown, HybridSig | undefined, HybridPublic][] = [];
  try {
    const unsigned = { v: c.v, groupId: c.groupId, version: c.version, prevHash: c.prevHash, actor: c.actor, at: c.at, ops: c.ops };
    const actor = state.members[c.actor];
    if (actor) tasks.push([CHANGE_CONTEXT, changeBody(unsigned), c.signature, actor.pub]);
    for (const op of c.ops || []) {
      if (op.op !== "accept") continue;
      tasks.push([PROOF_CONTEXT, possessionBody(state.groupId, op.member, unsigned), c.proofs?.member, op.pub]);
      const sp = op.sponsor ? state.members[op.sponsor] : undefined;
      if (sp) tasks.push([SPONSOR_CONTEXT, sponsorBody(state.groupId, op.member, op.sponsor!, String(op.sponsorUntil)), c.proofs?.sponsor, sp.pub]);
    }
  } catch {
    // Malformed: the synchronous rules below reject it.
  }
  await Promise.all(tasks.map(async ([ctx, body, sig, pub]) => {
    try {
      verdicts.set(verifyKey(ctx, body, sig, pub), await verifyAsync(ctx, body, sig, pub));
    } catch {
      verdicts.set(verifyKey(ctx, body, sig, pub), false);
    }
  }));
  return applyWith(state, change, (ctx, body, sig, pub) => {
    const v = verdicts.get(verifyKey(ctx, body, sig, pub));
    return v === undefined ? verifySync(ctx, body, sig, pub) : v;
  });
}

/** A fresh state key and its public check value (a member compares the key it received with the check). */
export function newStateKey(rand: RandomSource = randomBytes): { key: string; check: string } {
  const key = toB64(rand(32));
  return { key, check: stateKeyCheck(key) };
}
export function stateKeyCheck(key: string): string {
  return bytesToHex(hkdf(sha256, fromB64(key), undefined, utf8ToBytes(`${PRIVATE_GROUP_PROTOCOL}/state-key-check`), 32));
}
/**
 * Builds the "rekey" op: every entry's record and every attribute re-encrypted under `next` (decrypted with
 * `current`). Entries whose record cannot be opened are re-encrypted as empty records (they stay listed).
 */
export function rekeyOp(params: { state: GroupState; current: string; next: { key: string; check: string }; drop?: string[]; rand?: RandomSource }): Extract<ChangeOp, { op: "rekey" }> {
  const rand = params.rand ?? randomBytes;
  const records: Record<string, string> = {};
  for (const [id, e] of Object.entries(params.state.members)) {
    if (params.drop?.includes(id)) continue;
    let rec: MemberRecord = {};
    try { rec = decryptRecord(params.current, id, e.record); } catch { rec = {}; }
    records[id] = encryptRecord(params.next.key, id, rec, rand);
  }
  const attributes: Record<string, string> = {};
  for (const [field, ct] of Object.entries(params.state.attributes)) {
    try { attributes[field] = encryptGroupAttribute(params.next.key, field, decryptGroupAttribute(params.current, field, ct), rand); } catch { /* unreadable: dropped */ }
  }
  return { op: "rekey", keyEpoch: (params.state.keyEpoch ?? 0) + 1, keyCheck: params.next.check, records, attributes };
}

/** Every membership change starts a new sender-key epoch (least-privilege history in both directions). */
export function requiresNewEpoch(result: { removed: string[]; added: string[] }): boolean {
  return result.removed.length > 0 || result.added.length > 0;
}

/** Members (with decrypted records) for a key holder. Invitation entries carry `invitedUserId`. */
export function openRoster(master: string, state: GroupState, now: Date = new Date()): { memberId: string; role: Role; pending: boolean; active: boolean; tier: Tier; sponsor: string | null; sponsorUntil: string | null; record: MemberRecord | null }[] {
  return Object.entries(state.members).map(([memberId, e]) => {
    let record: MemberRecord | null = null;
    try {
      record = decryptRecord(master, memberId, e.record);
    } catch {
      record = null;
    }
    return { memberId, role: e.role, pending: e.pending, active: isActiveEntry(e, now), tier: e.tier, sponsor: e.sponsor, sponsorUntil: e.sponsorUntil ?? null, record };
  });
}

/**
 * Client check for an accept: the joining record must name the account the administrator invited
 * (administrator-vouched membership). Call with the state BEFORE the change.
 */
export function acceptMatchesInvitation(master: string, before: GroupState, change: SignedChange): boolean {
  const accept = change.ops.find((o) => o.op === "accept") as Extract<ChangeOp, { op: "accept" }> | undefined;
  if (!accept) return true;
  const invite = before.members[change.actor];
  if (!invite?.pending) return false;
  try {
    const invited = decryptRecord(master, change.actor, invite.record).invitedUserId;
    const joined = decryptRecord(master, accept.member, accept.record).userId;
    return typeof invited === "string" && invited === joined;
  } catch {
    return false;
  }
}

// --- Signed requests (server authorization without an account) ---------------------------------------
export type SignedRequest = { v: typeof PRIVATE_GROUP_PROTOCOL; groupId: string; member: string; action: string; at: string; nonce: string; body: string; signature: HybridSig };
const requestBody = (r: Omit<SignedRequest, "signature">) => ({ v: r.v, groupId: r.groupId, member: r.member, action: r.action, at: r.at, nonce: r.nonce, body: r.body });

/** Client: signs a request (`body` is a digest of the request's payload, e.g. the change's hash). */
export async function signRequest(params: { groupId: string; keys: MemberKeys; action: string; body?: string; at?: Date; rand?: RandomSource; sync?: boolean }): Promise<SignedRequest> {
  const unsigned = { v: PRIVATE_GROUP_PROTOCOL, groupId: params.groupId, member: memberIdOf(params.keys.publicKey), action: params.action, at: (params.at ?? new Date()).toISOString(), nonce: bytesToHex((params.rand ?? randomBytes)(16)), body: params.body ?? "" } as const;
  const signature = params.sync ? signSync(REQUEST_CONTEXT, requestBody(unsigned), params.keys) : await signAsync(REQUEST_CONTEXT, requestBody(unsigned), params.keys);
  return { ...unsigned, signature };
}
/**
 * Server: the request is fresh, for this group and action, and signed by an entry of the current
 * state (members, or invitations when allowPending). Replay within the window is the caller's
 * nonce table. Returns the signer's entry.
 */
export function verifyRequest(state: GroupState, request: SignedRequest, expected: { action: string; body?: string; allowPending?: boolean; now?: Date }): { member: string; entry: Entry } {
  const r = request;
  if (!r || r.v !== PRIVATE_GROUP_PROTOCOL || r.groupId !== state.groupId || r.action !== expected.action || (expected.body !== undefined && r.body !== expected.body) || !/^[0-9a-f]{32}$/.test(String(r.nonce))) throw fail("request");
  const at = Date.parse(r.at);
  const now = (expected.now ?? new Date()).getTime();
  if (!Number.isFinite(at) || Math.abs(now - at) > REQUEST_MAX_AGE_MS) throw fail("request_stale");
  const entry = state.members[r.member];
  if (!entry || (entry.pending && !expected.allowPending)) throw fail("not_member");
  if (!verifySync(REQUEST_CONTEXT, requestBody(r), r.signature, entry.pub)) throw fail("request_signature");
  return { member: r.member, entry };
}

/** Digest used to bind a request to its payload (e.g. a change). */
export function payloadDigest(value: unknown): string {
  return bytesToHex(sha256(utf8ToBytes(canonicalize(value))));
}

/** Test/server convenience: synchronous key generation (Noble). */
export function newMemberKeysSync(rand: RandomSource = randomBytes): MemberKeys {
  const ed = rand(32);
  const dsa = rand(32);
  return { ed25519Seed: toB64(ed), mlDsaSeed: toB64(dsa), publicKey: { ed25519: toB64(ed25519.getPublicKey(ed)), mlDsa: toB64(ml_dsa65.keygen(dsa).publicKey) } };
}

// --- Group mailbox (0.9.0, F-18) ---------------------------------------------------------------------------
//
// Group content is posted ONCE to the private-group mailbox, which accepts a post only from a current member key
// at the current membership epoch and returns posts only to current member keys (server-verified; see migration
// 20261212005700). The item is encrypted under a key derived from the current STATE key, which the server does
// not hold, so the sender ids inside the sender-key message stay hidden from it:
//   k    = HKDF-SHA-256(stateKey, info = "sentient-private-group-v1/mailbox|" groupId "|" keyEpoch "|" epoch)
//   item = { v: "sentient-pg-mailbox-v1", n: 24-byte nonce, c: XChaCha20-Poly1305(k, n, aad = canonical(v, groupId,
//            keyEpoch, epoch), canonical(message)) }
// Binding the sender-key epoch and the state-key epoch into the AAD means a post cannot be replayed under
// another epoch's metadata.
export const MAILBOX_PROTOCOL = "sentient-pg-mailbox-v1" as const;
export type MailboxItem = { v: typeof MAILBOX_PROTOCOL; n: string; c: string };
const mailboxKey = (stateKey: string, groupId: string, keyEpoch: number, epoch: number) =>
  hkdf(sha256, fromB64(stateKey), undefined, utf8ToBytes(`${PRIVATE_GROUP_PROTOCOL}/mailbox|${groupId}|${keyEpoch}|${epoch}`), 32);
const mailboxAad = (groupId: string, keyEpoch: number, epoch: number) => canonicalBytes({ v: MAILBOX_PROTOCOL, groupId, keyEpoch, epoch });

export function sealMailboxItem(p: { stateKey: string; groupId: string; keyEpoch: number; epoch: number; message: unknown; rand?: RandomSource }): MailboxItem {
  if (!/^[0-9a-f]{32}$/.test(p.groupId) || !Number.isSafeInteger(p.keyEpoch) || !Number.isSafeInteger(p.epoch) || p.keyEpoch < 0 || p.epoch < 0) throw fail("format");
  const n = (p.rand ?? randomBytes)(24);
  const k = mailboxKey(p.stateKey, p.groupId, p.keyEpoch, p.epoch);
  // F-12: padded to a size bucket (sealed-sender padToBucket); openMailboxItem returns the message without it.
  const c = xchacha20poly1305(k, n, mailboxAad(p.groupId, p.keyEpoch, p.epoch)).encrypt(padToBucket({ m: p.message }));
  k.fill(0);
  return { v: MAILBOX_PROTOCOL, n: toB64(n), c: toB64(c) };
}

export function openMailboxItem<T = unknown>(p: { stateKey: string; groupId: string; keyEpoch: number; epoch: number; item: MailboxItem }): T {
  if (!p.item || p.item.v !== MAILBOX_PROTOCOL || typeof p.item.n !== "string" || typeof p.item.c !== "string") throw fail("format");
  const k = mailboxKey(p.stateKey, p.groupId, p.keyEpoch, p.epoch);
  try {
    const opened = JSON.parse(utf8Decode(xchacha20poly1305(k, fromB64(p.item.n), mailboxAad(p.groupId, p.keyEpoch, p.epoch)).decrypt(fromB64(p.item.c)), { fatal: true }));
    return (opened && typeof opened === "object" && "m" in opened && "pad" in opened ? opened.m : opened) as T;
  } catch {
    throw fail("mailbox");
  } finally {
    k.fill(0);
  }
}

/** Membership epoch after one applied change: the change's version when it added or removed a member. */
export function membershipEpochAfter(previous: number, version: number, result: { removed: string[]; added: string[] }): number {
  return requiresNewEpoch(result) ? version : previous;
}

/** Server/client: membership epoch of a whole verified chain (genesis epoch 0). */
export function membershipEpochOfChain(genesis: GroupState, changes: unknown[]): { state: GroupState; epoch: number } {
  let state = checkGenesis(genesis);
  let epoch = 0;
  for (const c of changes) {
    const r = applyChange(state, c);
    epoch = membershipEpochAfter(epoch, r.state.version, r);
    state = r.state;
  }
  return { state, epoch };
}
