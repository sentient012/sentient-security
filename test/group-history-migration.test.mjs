/*
 * B2 / SMAX-004 (Category C2) — HISTORICAL group-message DECRYPTION across a private-group migration.
 *
 * WHY THIS FILE EXISTS
 * --------------------
 * The earlier migration rehearsal proved that ciphertext bytes and the signed change chain survived a migration.
 * That is NOT evidence that a member can still READ the history: preserving bytes and preserving the ability to open
 * them are different claims. This suite encrypts real group messages with the real sender-key chain, seals them with
 * the real mailbox format, performs a real membership migration (removal + rekey, which advances both the membership
 * epoch and the state-key epoch), and then ACTUALLY DECRYPTS the pre-migration messages afterwards.
 *
 * WHAT IS REAL HERE
 *   - `private-group` (`sentient-private-group-v2`): genesis, invite/accept, signed change chain, `applyChange`,
 *     `rekeyOp`, `sealMailboxItem` / `openMailboxItem`, `verifyRequest`, `openRoster`.
 *   - `group-sender-keys` (`sentient-group-sk-v1`): `newSenderChain`, `acceptDistribution`, `encryptGroup`,
 *     `decryptGroup` (hybrid Ed25519 + ML-DSA-65 signatures, per-sender symmetric ratchet, skipped-key deletion).
 * Both are the exact modules the application reaches through `sentient-app/lib/group/group-protocols.ts`
 * (`export * as PG from "@sentient012/security/session/private-group"`) and
 * `sentient-app/lib/group/private-groups.ts` (`sendGroupMessage` -> `engine.groupEncrypt` + `PG.sealMailboxItem`).
 *
 * The application's per-epoch state-key POLICY is mirrored here exactly, because that policy is what makes history
 * decryptable: `GroupSecret = { master, member, stateKeys?, keyChecks? }` and
 * `stateKeyOf(secret, epoch) = epoch === 0 ? secret.master : secret.stateKeys[String(epoch)] ?? null`
 * (`sentient-app/lib/group/private-groups.ts:115-121`). A missing entry returns null, which is how a device that has
 * not yet received a post-removal state key is represented.
 *
 * NOT CLAIMED HERE
 *   - Anonymous-membership CREDENTIAL issuance/presentation (SAC/PGM) is a separate authorization layer; it is
 *     production-disabled (`PGM_MEMBERSHIP_ENABLED`) and was exercised through the real Edge Function handler by the
 *     dedicated handler workstream, not by this suite. What this suite does assert is the value a credential binds to
 *     (the membership epoch) actually changes across the migration.
 *   - Nothing here is a mobile-device, UI or database test.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as PG from "../dist/experimental/private-group.js";
import * as SK from "../build-experimental/experimental/group-sender-keys.js";

/* ------------------------------------------------------------------------------------------------
 * The application's secret/epoch policy, reproduced verbatim (private-groups.ts:115-121).
 * ---------------------------------------------------------------------------------------------- */
const stateKeyOf = (secret, epoch) => (epoch === 0 ? secret.master : (secret.stateKeys?.[String(epoch)] ?? null));

const keys = () => PG.newMemberKeysSync();
const rec = (key, memberKeys, record) => PG.encryptRecord(key, PG.memberIdOf(memberKeys.publicKey), record);

/** A group with an admin and two accepted members, built through the real signed change chain. */
async function threeMemberGroup() {
  const master = PG.newGroupMasterKey();
  const host = keys();
  let state = PG.genesisState({
    master,
    creator: host,
    record: rec(master, host, { userId: "host", profileKey: "pk-host" }),
    attributes: { name: PG.encryptGroupAttribute(master, "name", "Campaign") },
  });
  state = PG.checkGenesis(JSON.parse(JSON.stringify(state)));
  const genesis = state;
  const changes = [];
  let epoch = 0;
  const members = { host, hostId: PG.memberIdOf(host.publicKey) };

  for (const userId of ["bob", "carol"]) {
    const inv = keys();
    const invId = PG.memberIdOf(inv.publicKey);
    const inviteChange = await PG.signChange({
      state, keys: host, sync: true,
      ops: [{ op: "invite", member: invId, pub: inv.publicKey, record: rec(master, inv, { invitedUserId: userId }), role: "member" }],
    });
    let applied = PG.applyChange(state, inviteChange);
    changes.push(inviteChange);
    epoch = PG.membershipEpochAfter(epoch, applied.state.version, applied);
    state = applied.state;
    const me = keys();
    const id = PG.memberIdOf(me.publicKey);
    const acceptChange = await PG.signChange({
      state, keys: inv, newMember: me, sync: true,
      ops: [{ op: "accept", member: id, pub: me.publicKey, record: rec(master, me, { userId, profileKey: `pk-${userId}` }), tier: "standard", sponsor: null }],
    });
    applied = PG.applyChange(state, acceptChange);
    assert.deepEqual(applied.added, [id], `${userId}'s acceptance adds exactly one member`);
    changes.push(acceptChange);
    epoch = PG.membershipEpochAfter(epoch, applied.state.version, applied);
    state = applied.state;
    members[userId] = me;
    members[`${userId}Id`] = id;
  }
  // Membership epoch: "the version of the last membership change seen in the chain" (private-groups.ts:367-373).
  assert.equal(epoch, state.version, "every change here added a member, so the epoch is the last version");
  return { master, host, members, state, epoch, genesis, changes };
}

/** One member's local secret: the master plus whatever later state keys have been delivered to it. */
function secretFor(master, memberKeys) {
  return { master, member: memberKeys, stateKeys: {}, keyChecks: {} };
}

/** Encrypts one group message on `chain` and seals it into the mailbox under the epoch's state key. */
async function post({ chain, secret, groupId, epoch, keyEpoch, text }) {
  const out = await SK.encryptGroup(chain, text);
  const item = PG.sealMailboxItem({ stateKey: stateKeyOf(secret, keyEpoch), groupId, keyEpoch, epoch, message: out.message });
  return { chain: out.state, item, message: out.message, text };
}

/** Opens a mailbox item with the epoch's state key and decrypts it on `chain`. */
async function read({ chain, item, secret, groupId, epoch, keyEpoch }) {
  const sealed = PG.openMailboxItem({ stateKey: stateKeyOf(secret, keyEpoch), groupId, keyEpoch, epoch, item });
  const out = await SK.decryptGroup(chain, sealed);
  return { chain: out.state, plaintext: out.plaintext };
}

test("B2 history: pre-migration messages are ACTUALLY DECRYPTED after a removal migration advances both epochs", async (t) => {
  const g = await threeMemberGroup();
  const groupId = PG.groupIdOf(g.master);
  const secret = secretFor(g.master, g.members.carol); // Carol's device
  const bobSecret = secretFor(g.master, g.members.bob);

  /* ---- 1-3: encrypt pre-migration messages on the current membership epoch, sealed at state-key epoch 0 ---- */
  const own = await SK.newSenderChain({ groupId, epoch: g.epoch, sender: { userId: "carol", deviceId: "carol-1" } });
  let chain = own.own;
  const distribution = own.distribution;
  // Carol's own chain, and the same chain as every other member receives it (over the pairwise session).
  let peerChain = SK.acceptDistribution(distribution, { userId: "carol", deviceId: "carol-1" }, { groupId, epoch: g.epoch });
  let bobChain = SK.acceptDistribution(distribution, { userId: "carol", deviceId: "carol-1" }, { groupId, epoch: g.epoch });

  const posts = [];
  for (const text of ["one: pre-migration", "two: pre-migration", "three: pre-migration", "four: pre-migration"]) {
    const p = await post({ chain, secret, groupId, epoch: g.epoch, keyEpoch: 0, text });
    chain = p.chain;
    posts.push(p);
  }
  const preMigrationBytes = posts.map((p) => p.item.c);

  /* ---- 4: CONTROL — decrypt the first two BEFORE the migration (real arrival), proving the pipeline works ---- */
  for (const p of posts.slice(0, 2)) {
    const out = await read({ chain: peerChain, item: p.item, secret, groupId, epoch: g.epoch, keyEpoch: 0 });
    peerChain = out.chain;
    assert.equal(out.plaintext, p.text);
  }
  // Posts 3 and 4 stay UNREAD in the mailbox: a member who was offline while the migration happened.

  /* ---- 5-7: the migration — remove Bob, rekey, so the membership epoch AND the state-key epoch advance ---- */
  const nextKey = PG.newStateKey();
  const removal = await PG.signChange({
    state: g.state, keys: g.host, sync: true,
    ops: [{ op: "remove", member: g.members.bobId }, PG.rekeyOp({ state: g.state, current: g.master, next: nextKey, drop: [g.members.bobId] })],
  });
  const applied = PG.applyChange(g.state, removal);
  assert.deepEqual(applied.removed, [g.members.bobId], "the migration removes exactly Bob");
  assert.equal(PG.requiresNewEpoch(applied), true, "a removal starts a new sender-key epoch");
  const after = applied.state;
  const migratedEpoch = PG.membershipEpochAfter(g.epoch, after.version, applied);
  assert.ok(migratedEpoch > g.epoch, "the membership epoch advanced");
  assert.equal(after.keyEpoch, 1, "the state-key epoch advanced to 1");
  assert.equal(PG.stateKeyCheck(nextKey.key), nextKey.check);

  // Carol receives the new state key over the pairwise channel; the signed chain commits its check value.
  secret.stateKeys = { "1": nextKey.key };
  secret.keyChecks = { "1": nextKey.check };

  /* ---- 8: THE CORE REQUIREMENT — decrypt the PRE-migration messages AFTER the migration ---- */
  for (const p of posts.slice(2)) {
    // The item was sealed at keyEpoch 0 and membership epoch `g.epoch`; both are in its AAD, so the reader must
    // still resolve the OLD key epoch's state key. `stateKeyOf(secret, 0)` is the master key, retained for the
    // lifetime of the group, and Carol's sender chain for `g.epoch` is retained (the engine only prunes epochs
    // below an explicit `keepFrom`, engine.ts:1348-1359).
    const out = await read({ chain: peerChain, item: p.item, secret, groupId, epoch: g.epoch, keyEpoch: 0 });
    peerChain = out.chain;
    assert.equal(out.plaintext, p.text, "the historical message decrypts to its original plaintext");
  }
  assert.deepEqual(posts.slice(2).map((p) => p.item.c), preMigrationBytes.slice(2), "the ciphertext bytes are unchanged (byte-preservation is necessary, not sufficient)");

  // The rekey re-encrypted the roster and attributes under the new key, and the OLD key no longer reads them.
  assert.equal(PG.decryptGroupAttribute(nextKey.key, "name", after.attributes.name), "Campaign");
  assert.throws(() => PG.decryptGroupAttribute(g.master, "name", after.attributes.name), /attribute/);

  /* ---- 9: new messages on the NEW epoch are readable by authorized members ---- */
  const newOwn = await SK.newSenderChain({ groupId, epoch: migratedEpoch, sender: { userId: "host", deviceId: "host-1" } });
  const carolNewChain = SK.acceptDistribution(newOwn.distribution, { userId: "host", deviceId: "host-1" }, { groupId, epoch: migratedEpoch });
  // The host authored the rekey, so it holds the new state key and can seal at key epoch 1.
  const hostSecret = secretFor(g.master, g.members.host);
  hostSecret.stateKeys = { "1": nextKey.key };
  hostSecret.keyChecks = { "1": nextKey.check };
  const fresh = await post({ chain: newOwn.own, secret: hostSecret, groupId, epoch: migratedEpoch, keyEpoch: 1, text: "post-migration" });
  // Carol's secret now holds key 1, so she opens it.
  const carolSecret = secretFor(g.master, g.members.carol);
  carolSecret.stateKeys = { "1": nextKey.key };
  const opened = await read({ chain: carolNewChain, item: fresh.item, secret: carolSecret, groupId, epoch: migratedEpoch, keyEpoch: 1 });
  assert.equal(opened.plaintext, "post-migration");

  /* ---- 10: the REMOVED member is refused FUTURE epoch material, with no membership disclosure ---- */
  // Bob never received state key 1, so the new mailbox item does not open for him at all.
  assert.equal(stateKeyOf(bobSecret, 1), null, "the removed member was never given the post-removal state key");
  assert.throws(
    () => PG.openMailboxItem({ stateKey: stateKeyOf(bobSecret, 1) ?? g.master, groupId, keyEpoch: 1, epoch: migratedEpoch, item: fresh.item }),
    /mailbox/,
    "the removed member's key does not open new-epoch material",
  );
  // And an epoch-0 chain cannot be used to read an epoch-`migratedEpoch` message.
  await assert.rejects(
    () => SK.decryptGroup(bobChain, fresh.message),
    (e) => e.code === "wrong_chain",
    "a retained chain is bound to its epoch and sender",
  );
  // Bob's signed request is refused by the new state, and the roster discloses no names to him.
  const bobRequest = await PG.signRequest({ groupId, keys: g.members.bob, action: "read", sync: true });
  assert.equal(PG.verifyRequest(g.state, bobRequest, { action: "read" }).member, g.members.bobId, "he was a member before");
  assert.throws(() => PG.verifyRequest(after, bobRequest, { action: "read" }), /not_member/, "he is not a member after");
  assert.deepEqual(PG.openRoster(g.master, after).map((m) => m.record), Object.keys(after.members).map(() => null), "the post-rekey roster opens for nobody holding only the old key");
  assert.equal(PG.openRoster(nextKey.key, after).filter((m) => m.record?.userId === "bob").length, 0, "the removed member is gone from the roster");

  // HISTORICAL access is NOT future authorization: Bob could still read what he was entitled to, and that is the
  // intended property (he was a member when it was posted). Nothing above grants him anything after the migration.
  const bobHistorical = await read({ chain: bobChain, item: posts[0].item, secret: bobSecret, groupId, epoch: g.epoch, keyEpoch: 0 });
  assert.equal(bobHistorical.plaintext, posts[0].text, "historical access for a then-member is preserved, deliberately");
  bobChain = bobHistorical.chain;
});

test("B2 history: an INTERRUPTED migration neither recreates the group, deletes history nor grants future access", async () => {
  const g = await threeMemberGroup();
  const groupId = PG.groupIdOf(g.master);
  const carolSecret = secretFor(g.master, g.members.carol);

  const own = await SK.newSenderChain({ groupId, epoch: g.epoch, sender: { userId: "carol", deviceId: "carol-1" } });
  let chain = own.own;
  let carolChain = SK.acceptDistribution(own.distribution, { userId: "carol", deviceId: "carol-1" }, { groupId, epoch: g.epoch });
  const historical = await post({ chain, secret: carolSecret, groupId, epoch: g.epoch, keyEpoch: 0, text: "written before the interruption" });
  chain = historical.chain;

  /* ---- (a) a removal WITHOUT a rekey is refused, and the state does not move ---- */
  const hashBefore = g.state.hash;
  const versionBefore = g.state.version;
  const bareRemoval = await PG.signChange({ state: g.state, keys: g.host, sync: true, ops: [{ op: "remove", member: g.members.bobId }] });
  assert.throws(() => PG.applyChange(g.state, bareRemoval), /rekey_required/, "a half-built migration is refused as a whole");
  assert.equal(g.state.hash, hashBefore, "the reference state is untouched by a refused change");
  assert.equal(g.state.version, versionBefore, "the state version did not move either");

  /* ---- (b) the complete migration is applied, but the new state key is NOT yet delivered ---- */
  const nextKey = PG.newStateKey();
  const removal = await PG.signChange({
    state: g.state, keys: g.host, sync: true,
    ops: [{ op: "remove", member: g.members.bobId }, PG.rekeyOp({ state: g.state, current: g.master, next: nextKey, drop: [g.members.bobId] })],
  });
  const applied = PG.applyChange(g.state, removal);
  const after = applied.state;
  const migratedEpoch = PG.membershipEpochAfter(g.epoch, after.version, applied);

  // PARTIAL CONVERSION: Carol's device holds the new chain but not the new state key yet.
  assert.equal(stateKeyOf(carolSecret, 1), null, "this device has not received the post-removal key yet");
  // HISTORY still opens — it is sealed at key epoch 0, which is the master key.
  const stillReadable = await read({ chain: carolChain, item: historical.item, secret: carolSecret, groupId, epoch: g.epoch, keyEpoch: 0 });
  assert.equal(stillReadable.plaintext, "written before the interruption", "history survives an incomplete migration");
  carolChain = stillReadable.chain;
  // FUTURE epoch material does NOT — the missing key is a real denial, not a silent downgrade.
  const newOwn = await SK.newSenderChain({ groupId, epoch: migratedEpoch, sender: { userId: "host", deviceId: "host-1" } });
  const hostSecret2 = secretFor(g.master, g.members.host);
  hostSecret2.stateKeys = { "1": nextKey.key };
  const fresh = await post({ chain: newOwn.own, secret: hostSecret2, groupId, epoch: migratedEpoch, keyEpoch: 1, text: "after the key arrives" });
  assert.throws(
    () => PG.openMailboxItem({ stateKey: stateKeyOf(carolSecret, 1) ?? g.master, groupId, keyEpoch: 1, epoch: migratedEpoch, item: fresh.item }),
    /mailbox/,
    "without the delivered key the new epoch is closed",
  );

  // ---- retry / recovery: the key arrives, the SAME item now opens, and history still opens ----
  carolSecret.stateKeys = { "1": nextKey.key };
  carolSecret.keyChecks = { "1": nextKey.check };
  const carolNewChain = SK.acceptDistribution(newOwn.distribution, { userId: "host", deviceId: "host-1" }, { groupId, epoch: migratedEpoch });
  const recovered = await read({ chain: carolNewChain, item: fresh.item, secret: carolSecret, groupId, epoch: migratedEpoch, keyEpoch: 1 });
  assert.equal(recovered.plaintext, "after the key arrives", "recovery completes the migration without redoing it");
  const historyAgain = await read({ chain: carolChain, item: (await post({ chain, secret: carolSecret, groupId, epoch: g.epoch, keyEpoch: 0, text: "another pre-migration" })).item, secret: carolSecret, groupId, epoch: g.epoch, keyEpoch: 0 });
  assert.equal(historyAgain.plaintext, "another pre-migration");

  /* ---- (c) repeated migration attempts ---- */
  assert.throws(() => PG.applyChange(after, removal), /replay_or_rollback/, "replaying the applied change is refused");
  const staleCopy = await PG.signChange({
    state: g.state, keys: g.host, sync: true,
    ops: [{ op: "remove", member: g.members.carolId }, PG.rekeyOp({ state: g.state, current: g.master, next: PG.newStateKey(), drop: [g.members.carolId] })],
  });
  assert.throws(() => PG.applyChange(after, staleCopy), /replay_or_rollback|fork/, "a change signed against the superseded state cannot be applied on top");
  // Recomputing the epoch from the chain is deterministic and repeatable: no group recreation.
  const replayed = PG.membershipEpochOfChain(JSON.parse(JSON.stringify(g.genesis)), JSON.parse(JSON.stringify(g.changes)));
  assert.equal(replayed.epoch, g.epoch, "recomputing the epoch from the chain is deterministic and repeatable");
  assert.equal(replayed.state.version, g.state.version, "and yields the same final version");

  /* ---- (d) no group recreation, no history deletion, no identity replacement ---- */
  assert.equal(PG.groupIdOf(g.master), groupId, "the group identity is unchanged by the migration");
  assert.equal(after.groupId, g.state.groupId, "the signed state keeps the same group id");
  assert.equal(after.members[g.members.carolId].pub.ed25519, g.state.members[g.members.carolId].pub.ed25519, "a remaining member's identity key is not replaced");
  assert.equal(after.members[g.members.hostId].pub.mlDsa, g.state.members[g.members.hostId].pub.mlDsa);
  // The membership epoch a credential binds to actually changed; issuance itself is out of scope here.
  assert.notEqual(migratedEpoch, g.epoch, "the membership epoch a join credential is bound to changed with the migration");
});
