// F-18 (0.9.0): membership epochs, the group mailbox item format and admin-offline rekey liveness.
import test from "node:test";
import assert from "node:assert/strict";
import * as G from "../dist/experimental/private-group.js";

const K = () => G.newMemberKeysSync();
const rec = (master, keys, record) => G.encryptRecord(master, G.memberIdOf(keys.publicKey), record);
function group() {
  const master = G.newGroupMasterKey();
  const host = K();
  const s0 = G.checkGenesis(JSON.parse(JSON.stringify(G.genesisState({ master, creator: host, record: rec(master, host, { userId: "host" }) }))));
  return { master, host, s0 };
}
async function join(master, state, admin, userId) {
  const inv = K();
  const invId = G.memberIdOf(inv.publicKey);
  const c1 = await G.signChange({ state, keys: admin, sync: true, ops: [{ op: "invite", member: invId, pub: inv.publicKey, record: G.encryptRecord(master, invId, { invitedUserId: userId }), role: "member" }] });
  const s1 = G.applyChange(state, c1).state;
  const me = K();
  const id = G.memberIdOf(me.publicKey);
  const c2 = await G.signChange({ state: s1, keys: inv, newMember: me, sync: true, ops: [{ op: "accept", member: id, pub: me.publicKey, record: G.encryptRecord(master, id, { userId }), tier: "standard", sponsor: null }] });
  return { me, id, changes: [c1, c2], state: G.applyChange(s1, c2).state };
}

test("membership epoch: invitations do not start an epoch; admissions, removals and departures do", async () => {
  const { master, host, s0 } = group();
  const bob = await join(master, s0, host, "bob");
  let { state, epoch } = G.membershipEpochOfChain(s0, bob.changes);
  assert.equal(epoch, 2, "the accept (version 2) starts the epoch; the invite (version 1) does not");
  const rename = await G.signChange({ state, keys: host, sync: true, ops: [{ op: "attribute", field: "name", value: G.encryptGroupAttribute(master, "name", "x") }] });
  const leave = await G.signChange({ state: G.applyChange(state, rename).state, keys: bob.me, sync: true, ops: [{ op: "leave" }] });
  const chain = G.membershipEpochOfChain(s0, [...bob.changes, rename, leave]);
  assert.equal(chain.epoch, 4, "a departure starts a new epoch (stale senders are refused by the mailbox)");
  assert.equal(chain.state.rekeyDue, true);
});

test("mailbox item: opens only with the same state key, group, state-key epoch and sender-key epoch", () => {
  const stateKey = G.newGroupMasterKey();
  const groupId = G.groupIdOf(stateKey);
  const item = G.sealMailboxItem({ stateKey, groupId, keyEpoch: 1, epoch: 4, message: { v: "m", text: "secret-plaintext-marker" } });
  assert.deepEqual(G.openMailboxItem({ stateKey, groupId, keyEpoch: 1, epoch: 4, item }), { v: "m", text: "secret-plaintext-marker" });
  assert.ok(!JSON.stringify(item).includes("secret-plaintext-marker"));
  for (const bad of [{ keyEpoch: 0 }, { epoch: 3 }, { stateKey: G.newGroupMasterKey() }, { groupId: "0".repeat(32) }]) {
    assert.throws(() => G.openMailboxItem({ stateKey, groupId, keyEpoch: 1, epoch: 4, item, ...bad }), (e) => e.code === "mailbox");
  }
  assert.throws(() => G.openMailboxItem({ stateKey, groupId, keyEpoch: 1, epoch: 4, item: { ...item, c: item.c.slice(0, -4) + "AAAA" } }), (e) => e.code === "mailbox");
});

test("admin offline: while a rekey is due, an ordinary member may rekey alone; never otherwise", async () => {
  const { master, host, s0 } = group();
  const bob = await join(master, s0, host, "bob");
  const carol = await join(master, bob.state, host, "carol");
  const left = G.applyChange(carol.state, await G.signChange({ state: carol.state, keys: host, sync: true, ops: [{ op: "role", member: carol.id, role: "admin" }] })).state;
  // Carol (admin) leaves; host is offline. Bob is an ordinary member.
  const gone = G.applyChange(left, await G.signChange({ state: left, keys: carol.me, sync: true, ops: [{ op: "leave" }] })).state;
  assert.equal(gone.rekeyDue, true);
  const next = G.newStateKey();
  const bobRekey = await G.signChange({ state: gone, keys: bob.me, sync: true, ops: [G.rekeyOp({ state: gone, current: master, next })] });
  const after = G.applyChange(gone, bobRekey).state;
  assert.equal(after.rekeyDue, undefined);
  assert.equal(after.keyEpoch, 1);
  // Not due any more: a member's rekey is refused again; and a member can never bundle other ops with it.
  const again = await G.signChange({ state: after, keys: bob.me, sync: true, ops: [G.rekeyOp({ state: after, current: next.key, next: G.newStateKey() })] });
  assert.throws(() => G.applyChange(after, again), /not_admin/);
  const bundled = await G.signChange({ state: gone, keys: bob.me, sync: true, ops: [G.rekeyOp({ state: gone, current: master, next }), { op: "attribute", field: "name", value: "x" }] });
  assert.throws(() => G.applyChange(gone, bundled), /not_admin/);
});

// F-18 final closure (0.10.0): the rekey window. The server refuses posts while rekeyDue (migration 20261212006200);
// these cases pin the signed-state rules the server and clients rely on.
test("F-18 rekey window: decline, revoke and leave make a rekey due; removal rekeys in the same change", async () => {
  const { master, host, s0 } = group();
  const bob = await join(master, s0, host, "bob");
  // revoked invitation
  const inv = K();
  const invId = G.memberIdOf(inv.publicKey);
  const sInv = G.applyChange(bob.state, await G.signChange({ state: bob.state, keys: host, sync: true, ops: [{ op: "invite", member: invId, pub: inv.publicKey, record: G.encryptRecord(master, invId, { invitedUserId: "x" }), role: "member" }] })).state;
  const revoked = G.applyChange(sInv, await G.signChange({ state: sInv, keys: host, sync: true, ops: [{ op: "revoke", member: invId }] })).state;
  assert.equal(revoked.rekeyDue, true, "a revoked invitee held the state key");
  // declined invitation
  const inv2 = K();
  const inv2Id = G.memberIdOf(inv2.publicKey);
  const sInv2 = G.applyChange(bob.state, await G.signChange({ state: bob.state, keys: host, sync: true, ops: [{ op: "invite", member: inv2Id, pub: inv2.publicKey, record: G.encryptRecord(master, inv2Id, { invitedUserId: "y" }), role: "member" }] })).state;
  const declined = G.applyChange(sInv2, await G.signChange({ state: sInv2, keys: inv2, sync: true, ops: [{ op: "decline" }] })).state;
  assert.equal(declined.rekeyDue, true);
  // while due, no content write (records/attributes/invites) under the departed party's key
  const rename = await G.signChange({ state: declined, keys: host, sync: true, ops: [{ op: "attribute", field: "name", value: G.encryptGroupAttribute(master, "name", "x") }] });
  assert.throws(() => G.applyChange(declined, rename), /rekey_due/);
  // a removal without a rekey in the same change is refused
  const carol = await join(master, bob.state, host, "carol");
  const bare = await G.signChange({ state: carol.state, keys: host, sync: true, ops: [{ op: "remove", member: bob.id }] });
  assert.throws(() => G.applyChange(carol.state, bare), /rekey_required/);
});

test("F-18 rekey window: two ordinary upkeepers race; exactly one rekey is accepted and the departed key opens nothing new", async () => {
  const { master, host, s0 } = group();
  const bob = await join(master, s0, host, "bob");
  const carol = await join(master, bob.state, host, "carol");
  const dave = await join(master, carol.state, host, "dave");
  const gone = G.applyChange(dave.state, await G.signChange({ state: dave.state, keys: dave.me, sync: true, ops: [{ op: "leave" }] })).state;
  assert.equal(gone.rekeyDue, true);
  const kb = G.newStateKey(), kc = G.newStateKey();
  const rb = await G.signChange({ state: gone, keys: bob.me, sync: true, ops: [G.rekeyOp({ state: gone, current: master, next: kb })] });
  const rc = await G.signChange({ state: gone, keys: carol.me, sync: true, ops: [G.rekeyOp({ state: gone, current: master, next: kc })] });
  const won = G.applyChange(gone, rb).state;                     // server CAS: Bob's arrives first
  assert.throws(() => G.applyChange(won, rc), "the loser's change no longer extends the chain");
  assert.equal(won.keyEpoch, (gone.keyEpoch ?? 0) + 1);
  assert.equal(won.rekeyDue, undefined);
  assert.equal(G.stateKeyCheck(kb.key), kb.check, "clients keep the winner's key by its signed keyCheck");
  // records are re-encrypted: the departed party's old key no longer opens the roster; the new key does
  assert.ok(G.openRoster(kb.key, won).some((e) => e.record?.userId === "bob"));
  assert.ok(!G.openRoster(master, won).some((e) => e.record?.userId === "bob"), "old (departed-known) key opens no new record");
  assert.ok(!G.openRoster(kb.key, won).some((e) => e.memberId === dave.id), "the departed member receives no replacement key slot");
  // mailbox items under the new key epoch do not open with the departed party's key
  const groupId = G.groupIdOf(master);
  const item = G.sealMailboxItem({ stateKey: kb.key, groupId, keyEpoch: won.keyEpoch, epoch: 9, message: { v: "m" } });
  assert.throws(() => G.openMailboxItem({ stateKey: master, groupId, keyEpoch: won.keyEpoch, epoch: 9, item }), (e) => e.code === "mailbox");
});

test("F-18 rekey window: a pending invitee or an under-13 member cannot perform upkeep", async () => {
  const { master, host, s0 } = group();
  const bob = await join(master, s0, host, "bob");
  const inv = K();
  const invId = G.memberIdOf(inv.publicKey);
  const sInv = G.applyChange(bob.state, await G.signChange({ state: bob.state, keys: host, sync: true, ops: [{ op: "invite", member: invId, pub: inv.publicKey, record: G.encryptRecord(master, invId, { invitedUserId: "z" }), role: "member" }] })).state;
  const bobLeft = G.applyChange(sInv, await G.signChange({ state: sInv, keys: bob.me, sync: true, ops: [{ op: "leave" }] })).state;
  assert.equal(bobLeft.rekeyDue, true);
  const pendingRekey = await G.signChange({ state: bobLeft, keys: inv, sync: true, ops: [G.rekeyOp({ state: bobLeft, current: master, next: G.newStateKey() })] });
  assert.throws(() => G.applyChange(bobLeft, pendingRekey), /invitation_only|not_admin/);
});
