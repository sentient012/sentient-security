// B2 / SMAX-004 — what a verified presentation is allowed to MEAN, as executable tests.
//
// `verifyPresentation` answers "is this credential authentic and bound to this request". The audit's
// finding (SMAX-004) was that nothing enforced single use, so the same valid presentation could be
// accepted twice. These tests pin the enforcement gate:
//
//   1. a spent identifier is accepted once, and a replay is refused;
//   2. the replay window can never be shorter than the freshness skew, because a shorter window would
//      accept a replay of a presentation that verification still calls fresh;
//   3. per-pseudonym and per-account issuance quotas are enforced inside a window and reset after it;
//   4. a revoked issuer key is refused for presentation AND issuance, permanently;
//   5. at the memory bound the gate REFUSES instead of evicting a live entry.
import test from "node:test";
import assert from "node:assert/strict";
import {
  createCredentialGate,
  REPLAY_WINDOW_MS,
  GATE_QUOTA_WINDOW_MS,
  PRESENTATION_MAX_SKEW_SECONDS,
} from "../dist/experimental/anon-credential.js";

// Pseudonyms are 48 bytes and spent ids 32 bytes of lowercase hex, exactly as verifyPresentation emits.
const pseudonym = (i) => i.toString(16).padStart(96, "0");
const spentId = (i) => i.toString(16).padStart(64, "0");
const T0 = Date.parse("2026-12-03T00:00:00Z");
const at = (ms) => new Date(ms);
const KID = "att-upload:2026q4";

test("gate: a presentation is accepted once and a replay of it is refused", () => {
  const gate = createCredentialGate();
  const verified = { pseudonym: pseudonym(1), spentId: spentId(1) };
  const first = gate.spend(verified, KID, at(T0));
  assert.equal(first.ok, true);
  assert.equal(first.pseudonym, verified.pseudonym);
  const replay = gate.spend(verified, KID, at(T0 + 1_000));
  assert.equal(replay.ok, false);
  assert.equal(replay.reason, "replay");
  // A DIFFERENT presentation (new nonce, therefore new spent id) of the same credential is not a replay.
  assert.equal(gate.spend({ pseudonym: verified.pseudonym, spentId: spentId(2) }, KID, at(T0 + 2_000)).ok, true);
});

test("gate: the replay window spans the freshness skew (a spent id may not age out while still fresh)", () => {
  assert.ok(REPLAY_WINDOW_MS >= (PRESENTATION_MAX_SKEW_SECONDS + 60) * 1000);
  const gate = createCredentialGate({ replayWindowMs: 1 });
  // A caller cannot shorten the window below the skew by passing a smaller value.
  const verified = { pseudonym: pseudonym(3), spentId: spentId(3) };
  assert.equal(gate.spend(verified, KID, at(T0)).ok, true);
  assert.equal(gate.spend(verified, KID, at(T0 + PRESENTATION_MAX_SKEW_SECONDS * 1000)).reason, "replay");
});

test("gate: per-pseudonym quota is enforced inside the window and resets after it", () => {
  const gate = createCredentialGate({ maxPerPseudonym: 2, quotaWindowMs: 60_000 });
  const p = pseudonym(4);
  assert.equal(gate.spend({ pseudonym: p, spentId: spentId(10) }, KID, at(T0)).ok, true);
  assert.equal(gate.spend({ pseudonym: p, spentId: spentId(11) }, KID, at(T0 + 1_000)).ok, true);
  const over = gate.spend({ pseudonym: p, spentId: spentId(12) }, KID, at(T0 + 2_000));
  assert.equal(over.ok, false);
  assert.equal(over.reason, "pseudonym_quota");
  // Another pseudonym is unaffected: quotas are per holder within one scope, not global.
  assert.equal(gate.spend({ pseudonym: pseudonym(5), spentId: spentId(13) }, KID, at(T0 + 2_000)).ok, true);
  // After the window the quota is free again, while the spent ids inside the replay window still count.
  assert.equal(gate.spend({ pseudonym: p, spentId: spentId(14) }, KID, at(T0 + 120_000)).ok, true);
  assert.equal(gate.spend({ pseudonym: p, spentId: spentId(10) }, KID, at(T0 + 120_000)).reason, "replay");
});

test("gate: issuance is rate limited per account and issuer key", () => {
  const gate = createCredentialGate({ maxIssuancesPerAccount: 2, quotaWindowMs: 60_000 });
  assert.equal(gate.authorizeIssuance("acct-1", KID, at(T0)).ok, true);
  assert.equal(gate.authorizeIssuance("acct-1", KID, at(T0 + 1_000)).ok, true);
  const third = gate.authorizeIssuance("acct-1", KID, at(T0 + 2_000));
  assert.equal(third.ok, false);
  assert.equal(third.reason, "issuance_rate");
  // A different account, and a different key epoch, are separate buckets.
  assert.equal(gate.authorizeIssuance("acct-2", KID, at(T0 + 2_000)).ok, true);
  assert.equal(gate.authorizeIssuance("acct-1", "att-upload:2027q1", at(T0 + 2_000)).ok, true);
  // The limit resets after the window.
  assert.equal(gate.authorizeIssuance("acct-1", KID, at(T0 + 120_000)).ok, true);
});

test("gate: a revoked issuer key is refused for presentation and issuance, permanently", () => {
  const gate = createCredentialGate();
  gate.revokeIssuerKey("att-upload:2026q3");
  assert.equal(gate.isIssuerKeyRevoked("att-upload:2026q3"), true);
  const spend = gate.spend({ pseudonym: pseudonym(6), spentId: spentId(20) }, "att-upload:2026q3", at(T0));
  assert.equal(spend.ok, false);
  assert.equal(spend.reason, "issuer_key_revoked");
  const issue = gate.authorizeIssuance("acct-1", "att-upload:2026q3", at(T0));
  assert.equal(issue.ok, false);
  assert.equal(issue.reason, "issuer_key_revoked");
  // Rotation is a NEW key id; the retired one stays refused after any window has passed.
  assert.equal(gate.spend({ pseudonym: pseudonym(6), spentId: spentId(20) }, "att-upload:2026q3", at(T0 + GATE_QUOTA_WINDOW_MS * 2)).reason, "issuer_key_revoked");
  assert.equal(gate.isIssuerKeyRevoked("att-upload:2026q3"), true);
  assert.throws(() => gate.revokeIssuerKey(""), (error) => error.code === "issuer_key");
});

test("gate: at the memory bound the gate refuses instead of evicting a live entry", () => {
  const gate = createCredentialGate({ maxEntries: 2, maxPerPseudonym: 100, quotaWindowMs: 60_000 });
  assert.equal(gate.spend({ pseudonym: pseudonym(7), spentId: spentId(30) }, KID, at(T0)).ok, true);
  assert.equal(gate.spend({ pseudonym: pseudonym(8), spentId: spentId(31) }, KID, at(T0)).ok, true);
  const full = gate.spend({ pseudonym: pseudonym(9), spentId: spentId(32) }, KID, at(T0));
  assert.equal(full.ok, false);
  assert.equal(full.reason, "capacity");
  // The refused presentation must not have been recorded: it can still be presented later.
  assert.equal(gate.snapshot().spent, 2);
  // Capacity is released by the REPLAY window, not the quota window: a spent id may not age out
  // while its presentation is still fresh, so 60 s is not enough.
  assert.equal(gate.spend({ pseudonym: pseudonym(9), spentId: spentId(32) }, KID, at(T0 + 120_000)).reason, "capacity");
  assert.equal(gate.spend({ pseudonym: pseudonym(9), spentId: spentId(32) }, KID, at(T0 + REPLAY_WINDOW_MS + 60_000)).ok, true);
});

test("gate: a malformed verification result is refused, never treated as a presentation", () => {
  const gate = createCredentialGate();
  for (const bad of [null, undefined, {}, { pseudonym: "zz", spentId: spentId(40) }, { pseudonym: pseudonym(10), spentId: "AB" }, { pseudonym: pseudonym(10) }]) {
    const outcome = gate.spend(bad, KID, at(T0));
    assert.equal(outcome.ok, false);
    assert.equal(outcome.reason, "presentation");
  }
  assert.equal(gate.authorizeIssuance("", KID, at(T0)).reason, "account");
  assert.equal(gate.snapshot().accepted, 0);
  assert.equal(gate.snapshot().refused, 7);
});
