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
