// Category F — independent restoration-authority ordering and authenticated commitment acknowledgment.
//
// Two demonstrated defects are pinned here, in both directions (the correction AND the refusal it must keep):
//
//  1. RESTORATION ORDER. `evaluateRestoration` compared the restored state's digest with the checkpoint's digest
//     BEFORE comparing positions. A checkpoint authenticates the state AT its position, so a REAL backup taken at
//     sequence 4 hashes the state at 4, never the state at 7 — every genuine rollback therefore failed the digest
//     comparison and was reported as an identity mismatch. The rollback branch was unreachable for a real restore; the
//     only state that reached it was an artificial one (sequence 4 carrying sequence 7's digest).
//
//  2. COMMITMENT ORDER. Nothing ordered a security-sensitive transition's external effect against the independent
//     authority's durable acknowledgment of its commitment, so an operation could be observed and then be rolled back
//     with the rollback protection it required never having existed.
//
// These tests use synthetic keys, a synthetic independent authority and a synthetic database state. They do not claim
// that an independent operator exists, and they do not constitute an external assurance opinion.
import test from "node:test";
import assert from "node:assert/strict";
import { signHybrid, signingKeysFromSeeds, toB64 } from "../dist/business/core.js";
import {
  COMMITMENT_ACK_DOMAIN,
  COMMITMENT_PROTOCOL,
  RESTORATION_DOMAIN,
  RESTORATION_PROTOCOL,
  RESTORATION_REASONS,
  applyAcknowledgment,
  beginCommitment,
  commitmentAckBody,
  commitmentIdOf,
  evaluateRestoration,
  reconcileCommitment,
  restorationCheckpointBody,
} from "../dist/operations/restoration.js";

const authorityKeys = (label) => {
  const seed = Buffer.alloc(32);
  label.split("").forEach((c, i) => (seed[i % 32] ^= c.charCodeAt(0) + i));
  return signingKeysFromSeeds({
    ed25519Seed: new Uint8Array(seed),
    mlDsaSeed: new Uint8Array(seed.map((b) => b ^ 0x5a)),
  });
};

const keys = authorityKeys("sentient-independent-restoration-authority");
const authority = {
  rootId: "sentient-independent-restoration-authority",
  ed25519_public_key: toB64(keys.ed25519PublicKey),
  ml_dsa_public_key: toB64(keys.mlDsaPublicKey),
};
const otherAuthority = authorityKeys("some-other-authority");

const checkpoint = (sequence, stateDigest) => {
  const body = { v: RESTORATION_PROTOCOL, checkpointId: `rc-${sequence}`, sequence, stateDigest, issuedAt: "2026-12-05T00:00:00.000Z" };
  return { ...body, signature: signHybrid(RESTORATION_DOMAIN, restorationCheckpointBody(body), keys) };
};

const state = (over = {}) => ({
  stateDigest: "state-0007",
  sequence: 7,
  freshnessFloors: { "session:acct-1": 7 },
  revokedCredentials: [],
  witnessSize: 12,
  ...over,
});

// ---------------------------------------------------------------------------------------------
// 1. Restoration ordering: a genuine backup is a rollback, and the module now says so.
// ---------------------------------------------------------------------------------------------

test("a REAL backup behind the checkpoint (its own digest) is refused as a rollback", () => {
  // The state at sequence 4 hashes the state at 4. Before the correction this produced STATE_IDENTITY,
  // because the checkpoint authenticates the state at 7. This is the case a real restore produces.
  const decision = evaluateRestoration({
    restored: state({ sequence: 4, stateDigest: "state-0004" }),
    independent: checkpoint(7, "state-0007"),
    authority,
  });
  assert.equal(decision.ok, false);
  assert.equal(decision.reason, RESTORATION_REASONS.STATE_STALE);
  assert.match(decision.detail, /behind independently held 7/);
  assert.match(decision.requiresCapability, /independently held checkpoint/);
  assert.equal(decision.resumeRequiresCurrentStateVerification, true);
});

test("an authentic state at the checkpointed position matches its digest and is accepted", () => {
  const decision = evaluateRestoration({
    restored: state(),
    independent: checkpoint(7, "state-0007"),
    authority,
    independentFloors: { "session:acct-1": 7 },
  });
  assert.equal(decision.ok, true);
  assert.equal(decision.reason, RESTORATION_REASONS.OK);
  assert.equal(decision.resumeRequiresCurrentStateVerification, true);
});

test("two different states at ONE position are refused as an identity mismatch, not as a rollback", () => {
  const decision = evaluateRestoration({
    restored: state({ stateDigest: "state-0006" }),
    independent: checkpoint(7, "state-0007"),
    authority,
  });
  assert.equal(decision.ok, false);
  assert.equal(decision.reason, RESTORATION_REASONS.STATE_IDENTITY);
  assert.match(decision.detail, /two different security states/);
});

test("a state AHEAD of the checkpoint is refused for being unauthenticated, not as an identity mismatch", () => {
  // A legitimate newer backup is refused, because the checkpoint covers a lower position and cannot
  // authenticate this state. That is fail-closed, and the reason names the actual problem.
  const decision = evaluateRestoration({
    restored: state({ sequence: 9, stateDigest: "state-0009" }),
    independent: checkpoint(7, "state-0007"),
    authority,
  });
  assert.equal(decision.ok, false);
  assert.equal(decision.reason, RESTORATION_REASONS.STATE_AHEAD_UNVERIFIED);
  assert.notEqual(decision.reason, RESTORATION_REASONS.STATE_IDENTITY);
  assert.match(decision.detail, /cannot authenticate a state it does not cover/);
  assert.equal(RESTORATION_REASONS.STATE_STALE, "restored_state_behind_independent_checkpoint");
});

// ---------------------------------------------------------------------------------------------
// 2. Commitment acknowledgment ordering.
// ---------------------------------------------------------------------------------------------

const transition = (over = {}) => ({
  operation: "device_revocation",
  subject: "session:acct-1",
  sequence: 7,
  digest: "state-0007",
  ...over,
});

const ledger = (highestAcknowledged = 0) => ({ highestAcknowledged });

const acknowledge = (commitment, over = {}, signing = keys) => {
  const ack = {
    v: COMMITMENT_PROTOCOL,
    commitmentId: commitment.commitmentId,
    sequence: commitment.transition.sequence,
    acknowledgedAt: "2026-12-05T00:00:00.000Z",
    ...over,
  };
  return { ...ack, signature: signHybrid(COMMITMENT_ACK_DOMAIN, commitmentAckBody(ack), signing) };
};

test("a transition that requires independent durability is NOT released before its acknowledgment", () => {
  const { commitment, release } = beginCommitment({ transition: transition() });
  assert.equal(commitment.requiresAcknowledgment, true);
  assert.equal(release, "after_acknowledgment");

  const decision = applyAcknowledgment({ ledger: ledger(), commitment, ack: null, authority });
  assert.equal(decision.ok, false);
  assert.equal(decision.released, false);
  assert.equal(decision.reason, "commitment_ack_missing");
});

test("a bounded transition keeps the previous release path and still carries a commitment", () => {
  const { commitment, release } = beginCommitment({ transition: transition({ operation: "message_send" }) });
  assert.equal(commitment.requiresAcknowledgment, false);
  assert.equal(release, "now");
  assert.equal(commitment.v, COMMITMENT_PROTOCOL);
});

test("an authenticated acknowledgment at the transition's position releases exactly that transition", () => {
  const { commitment } = beginCommitment({ transition: transition() });
  const decision = applyAcknowledgment({ ledger: ledger(), commitment, ack: acknowledge(commitment), authority });
  assert.equal(decision.ok, true);
  assert.equal(decision.released, true);
  assert.equal(decision.reason, "commitment_independently_acknowledged");
  assert.equal(decision.ledger.highestAcknowledged, 7);
});

test("retry equivalence: the same transition derives the same commitment id, a changed digest does not", () => {
  assert.equal(commitmentIdOf(transition()), commitmentIdOf(transition()));
  assert.equal(commitmentIdOf(transition()), beginCommitment({ transition: transition() }).commitment.commitmentId);
  const a = commitmentIdOf(transition());
  const b = commitmentIdOf(transition({ digest: "state-0008" }));
  const c = commitmentIdOf(transition({ sequence: 8 }));
  const d = commitmentIdOf(transition({ operation: "credential_revocation" }));
  for (const other of [b, c, d]) assert.notEqual(a, other);
});

test("an acknowledgment for another transition cannot release this one", () => {
  const { commitment } = beginCommitment({ transition: transition() });
  const forOther = beginCommitment({ transition: transition({ digest: "state-0008" }) }).commitment;
  const decision = applyAcknowledgment({ ledger: ledger(), commitment, ack: acknowledge(forOther), authority });
  assert.equal(decision.ok, false);
  assert.equal(decision.released, false);
  assert.equal(decision.reason, "commitment_ack_wrong_commitment");
  assert.match(decision.detail, /different commitment/);
});

test("an acknowledgment at another position does not release a transition at this one", () => {
  const { commitment } = beginCommitment({ transition: transition({ sequence: 8 }) });
  const wrongPosition = acknowledge(commitment, { sequence: 7 });
  const decision = applyAcknowledgment({ ledger: ledger(7), commitment, ack: wrongPosition, authority });
  assert.equal(decision.ok, false);
  assert.equal(decision.reason, "commitment_ack_sequence_mismatch");
  assert.equal(decision.released, false);
});

test("a replayed older acknowledgment cannot release a later transition (monotone ledger)", () => {
  const older = beginCommitment({ transition: transition({ sequence: 6 }) }).commitment;
  const olderAck = acknowledge(older);
  const { commitment } = beginCommitment({ transition: transition({ sequence: 8 }) });
  const decision = applyAcknowledgment({ ledger: ledger(7), commitment, ack: olderAck, authority });
  assert.equal(decision.ok, false);
  assert.equal(decision.released, false);
  // The acknowledgment names a position already passed at the ledger's own commitment id.
  assert.ok(["commitment_ack_rollback", "commitment_ack_wrong_commitment"].includes(decision.reason));

  // The monotone rule itself: an authentic acknowledgment BELOW the highest acknowledged position.
  const same = beginCommitment({ transition: transition({ sequence: 7 }) }).commitment;
  const below = acknowledge(same, { sequence: 7 });
  const refused = applyAcknowledgment({ ledger: ledger(9), commitment: same, ack: below, authority });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, "commitment_ack_rollback");
  assert.match(refused.detail, /below the highest acknowledged position 9/);
});

test("an acknowledgment that does not verify under the pinned authority releases nothing", () => {
  const { commitment } = beginCommitment({ transition: transition() });
  const forged = acknowledge(commitment, {}, otherAuthority);
  const decision = applyAcknowledgment({ ledger: ledger(), commitment, ack: forged, authority });
  assert.equal(decision.ok, false);
  assert.equal(decision.released, false);
  assert.equal(decision.reason, "commitment_ack_invalid");

  const noAuthority = applyAcknowledgment({ ledger: ledger(), commitment, ack: acknowledge(commitment), authority: null });
  assert.equal(noAuthority.ok, false);
  assert.equal(noAuthority.reason, "commitment_authority_missing");
});

test("the acknowledgment signature covers the position and the time, not just the commitment id", () => {
  const { commitment } = beginCommitment({ transition: transition() });
  const genuine = acknowledge(commitment);
  const retimed = { ...genuine, acknowledgedAt: "2026-12-06T00:00:00.000Z" };
  const decision = applyAcknowledgment({ ledger: ledger(), commitment, ack: retimed, authority });
  assert.equal(decision.ok, false);
  assert.equal(decision.reason, "commitment_ack_invalid");
});

test("replaying the SAME acknowledgment is idempotent and releases nothing else", () => {
  const { commitment } = beginCommitment({ transition: transition() });
  const ack = acknowledge(commitment);
  const first = applyAcknowledgment({ ledger: ledger(), commitment, ack, authority });
  const second = applyAcknowledgment({ ledger: first.ledger, commitment, ack, authority });
  assert.equal(first.released, true);
  assert.equal(second.released, true);
  assert.deepEqual(second.ledger, first.ledger);
});

test("after an interruption the SAME commitment id is resubmitted until an acknowledgment verifies", () => {
  const { commitment } = beginCommitment({ transition: transition() });
  const pending = reconcileCommitment({ ledger: ledger(), commitment, ack: null });
  assert.equal(pending.action, "resubmit");
  assert.equal(pending.commitmentId, commitment.commitmentId);
  assert.equal(pending.sequence, 7);

  const done = reconcileCommitment({ ledger: ledger(), commitment, ack: acknowledge(commitment) });
  assert.equal(done.action, "release");
  assert.equal(done.commitmentId, commitment.commitmentId);
});

test("malformed transitions and acknowledgments are refused, never coerced", () => {
  for (const bad of [
    transition({ operation: "Device Revocation" }),
    transition({ subject: "" }),
    transition({ sequence: 0 }),
    transition({ sequence: 1.5 }),
    transition({ digest: "" }),
  ]) {
    assert.throws(() => commitmentIdOf(bad), /commitment_transition_/);
  }
  const { commitment } = beginCommitment({ transition: transition() });
  const malformed = applyAcknowledgment({
    ledger: ledger(),
    commitment,
    ack: { v: COMMITMENT_PROTOCOL, commitmentId: commitment.commitmentId, sequence: 7 },
    authority,
  });
  assert.equal(malformed.ok, false);
  assert.equal(malformed.reason, "commitment_ack_malformed");
});
