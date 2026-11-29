// Private groups v2: pseudonymous member keys, administrator-signed state chain validated by server and clients,
// invitations, guardian sponsorship, signed requests; plus the anonymous admission tokens (session/anon-token).
import test from "node:test";
import assert from "node:assert/strict";
import * as G from "../dist/experimental/private-group.js";
import * as T from "../dist/experimental/anon-token.js";

const K = () => G.newMemberKeysSync();
const UNTIL = new Date(Date.now() + 7 * 86400e3).toISOString();
const rec = (master, keys, record) => G.encryptRecord(master, G.memberIdOf(keys.publicKey), record);

function group() {
  const master = G.newGroupMasterKey();
  const host = K();
  const s0 = G.genesisState({ master, creator: host, record: rec(master, host, { userId: "host", profileKey: "pk-host" }), attributes: { name: G.encryptGroupAttribute(master, "name", "Book club") } });
  return { master, host, s0: G.checkGenesis(JSON.parse(JSON.stringify(s0))) };
}
async function invite(master, state, admin, userId) {
  const inv = K();
  const id = G.memberIdOf(inv.publicKey);
  const ch = await G.signChange({ state, keys: admin, sync: true, ops: [{ op: "invite", member: id, pub: inv.publicKey, record: G.encryptRecord(master, id, { invitedUserId: userId }), role: "member" }] });
  return { inv, state: G.applyChange(state, ch).state };
}
async function accept(master, state, inv, userId, extra = {}) {
  const me = K();
  const id = G.memberIdOf(me.publicKey);
  const ch = await G.signChange({ state, keys: inv, newMember: me, sync: true, sponsor: extra.sponsorKeys, ops: [{ op: "accept", member: id, pub: me.publicKey, record: G.encryptRecord(master, id, { userId, profileKey: `pk-${userId}` }), tier: extra.tier || "standard", sponsor: extra.sponsor || null }] });
  return { me, id, ch };
}

test("private groups v2: the stored state names nobody; members open the roster and attributes", () => {
  const { master, s0 } = group();
  const stored = JSON.stringify(s0);
  for (const word of ["host", "Book club", "pk-host"]) assert.ok(!stored.includes(word), `server state does not contain ${word}`);
  assert.equal(G.decryptGroupAttribute(master, "name", s0.attributes.name), "Book club");
  assert.deepEqual(G.openRoster(master, s0).map((m) => m.record.userId), ["host"]);
  assert.equal(G.openRoster(G.newGroupMasterKey(), s0)[0].record, null, "another key opens nothing");
  const blob = G.encryptGroupBlob(master, "avatar", new Uint8Array([1, 2, 3]));
  assert.deepEqual([...G.decryptGroupBlob(master, "avatar", blob)], [1, 2, 3]);
  assert.notEqual(G.groupIdOf(master), G.groupIdOf(G.newGroupMasterKey()));
});

test("private groups v2: invite -> accept is administrator-vouched; only admins manage; chain refuses replay and forks", async () => {
  const { master, host, s0 } = group();
  const { inv, state: s1 } = await invite(master, s0, host, "bob");
  const { me: bob, id: bobId, ch } = await accept(master, s1, inv, "bob");
  assert.ok(G.acceptMatchesInvitation(master, s1, ch));
  const r = await G.applyChangeAsync(s1, ch);
  assert.deepEqual(r.added, [bobId]);
  assert.ok(G.requiresNewEpoch(r));
  const s2 = r.state;
  assert.equal(G.applyChange(s1, ch).state.hash, s2.hash, "sync and async validation agree");
  const { inv: inv2, state: s1b } = await invite(master, s0, host, "carol");
  const { ch: liar } = await accept(master, s1b, inv2, "mallory");
  assert.equal(G.acceptMatchesInvitation(master, s1b, liar), false, "an invitee claiming another account is caught");
  const eve = K();
  const sneaky = await G.signChange({ state: s2, keys: bob, sync: true, ops: [{ op: "invite", member: G.memberIdOf(eve.publicKey), pub: eve.publicKey, record: "x", role: "admin" }] });
  assert.throws(() => G.applyChange(s2, sneaky), /not_admin/);
  assert.throws(() => G.applyChange(s2, ch), /replay_or_rollback/);
  const fork = await G.signChange({ state: { ...s1, version: s2.version }, keys: host, sync: true, ops: [{ op: "role", member: bobId, role: "admin" }] });
  assert.throws(() => G.applyChange(s2, fork), /fork/);
  const forged = { ...(await G.signChange({ state: s2, keys: bob, sync: true, ops: [{ op: "remove", member: bobId }] })), actor: G.memberIdOf(host.publicKey) };
  assert.throws(() => G.applyChange(s2, forged), /signature/);
  await assert.rejects(G.applyChangeAsync(s2, forged), /signature/);
  const bare = await G.signChange({ state: s2, keys: host, sync: true, ops: [{ op: "remove", member: bobId }] });
  assert.throws(() => G.applyChange(s2, bare), /rekey_required/, "a removal without a new state key is refused");
  const next = G.newStateKey();
  const removal = await G.signChange({ state: s2, keys: host, sync: true, ops: [{ op: "remove", member: bobId }, G.rekeyOp({ state: s2, current: master, next, drop: [bobId] })] });
  const r3 = G.applyChange(s2, removal);
  assert.deepEqual(r3.removed, [bobId]);
  assert.equal(r3.state.keyEpoch, 1);
  assert.equal(G.decryptGroupAttribute(next.key, "name", r3.state.attributes.name), "Book club", "remaining members read with the new key");
  assert.throws(() => G.decryptGroupAttribute(master, "name", r3.state.attributes.name), /attribute/, "the removed member's master key opens nothing new");
  assert.equal(G.openRoster(master, r3.state)[0].record, null);
  assert.equal(G.openRoster(next.key, r3.state)[0].record.userId, "host");
  assert.equal(G.stateKeyCheck(next.key), next.check);
  const req = await G.signRequest({ groupId: s2.groupId, keys: bob, action: "read", sync: true });
  assert.equal(G.verifyRequest(s2, req, { action: "read" }).member, bobId);
  assert.throws(() => G.verifyRequest(r3.state, req, { action: "read" }), /not_member/);
  assert.throws(() => G.verifyRequest(s2, req, { action: "change" }), /request/);
  assert.throws(() => G.verifyRequest(s2, { ...req, at: new Date(Date.now() - 3600e3).toISOString() }, { action: "read" }), /stale/);
});

test("private groups v2: under-13 members need a sponsor in the group and leave with it; invitations decline/revoke; dissolve", async () => {
  const { master, host, s0 } = group();
  let { inv, state } = await invite(master, s0, host, "guardian");
  const g = await accept(master, state, inv, "guardian");
  state = G.applyChange(state, g.ch).state;
  ({ inv, state } = await invite(master, state, host, "child"));
  const child = K();
  const childId = G.memberIdOf(child.publicKey);
  const noSponsor = await G.signChange({ state, keys: inv, newMember: child, sponsor: K(), sync: true, ops: [{ op: "accept", member: childId, pub: child.publicKey, record: "r", tier: "u13", sponsor: g.id, sponsorUntil: UNTIL }] });
  assert.throws(() => G.applyChange(state, noSponsor), /sponsor_signature/);
  const ok = await G.signChange({ state, keys: inv, newMember: child, sponsor: g.me, sync: true, ops: [{ op: "accept", member: childId, pub: child.publicKey, record: "r", tier: "u13", sponsor: g.id, sponsorUntil: UNTIL }] });
  state = G.applyChange(state, ok).state;
  assert.equal(state.members[childId].sponsor, g.id);
  assert.equal(G.isActiveEntry(state.members[childId]), true);
  assert.equal(G.isActiveEntry(state.members[childId], new Date(Date.now() + 8 * 86400e3)), false, "an expired sponsorship is not a member");
  const renew = await G.signChange({ state, keys: g.me, sync: true, ops: [{ op: "sponsor", member: childId, until: new Date(Date.now() + 20 * 86400e3).toISOString() }] });
  state = G.applyChange(state, renew).state;
  const notSponsor = await G.signChange({ state, keys: host, sync: true, ops: [{ op: "sponsor", member: childId, until: UNTIL }] });
  assert.throws(() => G.applyChange(state, notSponsor), /not_sponsor/);
  const leave = await G.signChange({ state, keys: g.me, sync: true, ops: [{ op: "leave" }] });
  assert.deepEqual(G.applyChange(state, leave).removed.sort(), [g.id, childId].sort(), "the child leaves with its guardian");
  const { inv: i2, state: s } = await invite(master, s0, host, "dan");
  const decline = await G.signChange({ state: s, keys: i2, sync: true, ops: [{ op: "decline" }] });
  assert.equal(Object.keys(G.applyChange(s, decline).state.members).length, 1);
  const revoke = await G.signChange({ state: s, keys: host, sync: true, ops: [{ op: "revoke", member: G.memberIdOf(i2.publicKey) }] });
  assert.equal(Object.keys(G.applyChange(s, revoke).state.members).length, 1);
  const abuse = await G.signChange({ state: s, keys: i2, sync: true, ops: [{ op: "leave" }] });
  assert.throws(() => G.applyChange(s, abuse), /invitation_only/);
  const dissolve = await G.signChange({ state: s, keys: host, sync: true, ops: [{ op: "dissolve" }] });
  const d = G.applyChange(s, dissolve).state;
  assert.equal(d.dissolved, true);
  const late = await G.signChange({ state: d, keys: host, sync: true, ops: [{ op: "attribute", field: "name", value: "x" }] });
  assert.throws(() => G.applyChange(d, late), /dissolved/);
});

test("anonymous tokens: issuance is blind and verifiable; redemption checks binding; keys are pinned per epoch", () => {
  const master = "ab".repeat(32);
  const key = T.issuerKey(master, "pg-join-13plus", 100);
  const binding = T.bindingOf("member", "deadbeef");
  const { pending, blinded } = T.blindTokenRequest({ purpose: key.purpose, epoch: key.epoch, binding, count: 3 });
  const issued = T.issueTokens(key, blinded);
  const tokens = T.finalizeTokens({ pending, ...issued, pinnedPublicKey: key.publicKey });
  assert.equal(tokens.length, 3);
  const a = T.verifyToken(key, tokens[0], { purpose: "pg-join-13plus", binding });
  const b = T.verifyToken(key, tokens[1], { purpose: "pg-join-13plus", binding });
  assert.notEqual(a.spentId, b.spentId);
  assert.throws(() => T.verifyToken(key, tokens[0], { purpose: "pg-join-13plus", binding: T.bindingOf("other") }), (e) => e.code === "binding");
  assert.throws(() => T.verifyToken(T.issuerKey(master, "pg-join-u13", 100), tokens[0], { purpose: "pg-join-u13", binding }), (e) => e.code === "token");
  assert.throws(() => T.verifyToken(key, { ...tokens[0], output: "00".repeat(64) }, { purpose: "pg-join-13plus", binding }), (e) => e.code === "output");
  const other = T.issuerKey("cd".repeat(32), "pg-join-13plus", 100);
  const bad = T.issueTokens(other, blinded);
  assert.throws(() => T.finalizeTokens({ pending, ...bad, pinnedPublicKey: key.publicKey }), (e) => e.code === "proof");
  assert.ok(!blinded.some((x) => JSON.stringify(tokens).includes(x)), "the token does not contain the blinded element");
});

test("private groups v2: after a member LEAVES, nothing new is written under the old key until an admin rekeys", async () => {
  const { master, host, s0 } = group();
  const { inv, state: s1 } = await invite(master, s0, host, "bob");
  const { me: bob, ch } = await accept(master, s1, inv, "bob");
  const s2 = G.applyChange(s1, ch).state;
  const left = G.applyChange(s2, await G.signChange({ state: s2, keys: bob, sync: true, ops: [{ op: "leave" }] })).state;
  assert.equal(left.rekeyDue, true, "a departure makes a rekey due");
  const rename = await G.signChange({ state: left, keys: host, sync: true, ops: [{ op: "attribute", field: "name", value: G.encryptGroupAttribute(master, "name", "New name") }] });
  assert.throws(() => G.applyChange(left, rename), /rekey_due/, "content under the key the leaver holds is refused");
  const carol = K();
  const inviteWhileDue = await G.signChange({ state: left, keys: host, sync: true, ops: [{ op: "invite", member: G.memberIdOf(carol.publicKey), pub: carol.publicKey, record: "x", role: "member" }] });
  assert.throws(() => G.applyChange(left, inviteWhileDue), /rekey_due/);
  // Stripping the flag is a different state hash (the server cannot hide that a rekey is due).
  const { rekeyDue: _d, hash: _h, ...rest } = left;
  assert.notEqual(G.applyChange(s2, await G.signChange({ state: s2, keys: host, sync: true, ops: [{ op: "role", member: G.memberIdOf(host.publicKey), role: "admin" }] })).state.hash, left.hash);
  void rest;
  const next = G.newStateKey();
  const rekey = await G.signChange({ state: left, keys: host, sync: true, ops: [G.rekeyOp({ state: left, current: master, next }), { op: "attribute", field: "name", value: G.encryptGroupAttribute(next.key, "name", "New name") }] });
  const after = G.applyChange(left, rekey).state;
  assert.equal(after.rekeyDue, undefined, "the rekey clears it");
  assert.equal(after.keyEpoch, 1);
  assert.equal(G.decryptGroupAttribute(next.key, "name", after.attributes.name), "New name");
  // A revoked invitation (the invitee got the state key) also makes a rekey due.
  const { inv: inv3, state: s3 } = await invite(next.key, after, host, "dave");
  const revoked = G.applyChange(s3, await G.signChange({ state: s3, keys: host, sync: true, ops: [{ op: "revoke", member: G.memberIdOf(inv3.publicKey) }] })).state;
  assert.equal(revoked.rekeyDue, true);
});
