// Category D3 — server-side restoration, freshness-authority restoration and witness restoration.
//
// A checkpoint HELD INSIDE the backup being restored proves nothing. These tests use a synthetic independent
// authority and a checkpoint retained outside the restored state, and prove that an authentic restored state that is
// behind it is refused. They do not claim an independent operator exists: `prepareCheckpointForSigning` shows that
// this package never signs a checkpoint.
import test from "node:test";
import assert from "node:assert/strict";
import { signHybrid, signingKeysFromSeeds, toB64 } from "../dist/business/core.js";
import {
  RESTORATION_DOMAIN,
  RESTORATION_PROTOCOL,
  RESTORATION_REASONS,
  evaluateRestoration,
  prepareCheckpointForSigning,
  restorationCheckpointBody,
  verifyWitnessRestoration,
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

const checkpoint = (sequence, stateDigest) => {
  const body = {
    v: RESTORATION_PROTOCOL,
    checkpointId: `rc-${sequence}`,
    sequence,
    stateDigest,
    issuedAt: "2026-12-04T00:00:00.000Z",
  };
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

test("a restore without an independent checkpoint is refused and names the missing capability", () => {
  const decision = evaluateRestoration({ restored: state(), independent: null, authority });
  assert.equal(decision.ok, false);
  assert.equal(decision.reason, RESTORATION_REASONS.CHECKPOINT_MISSING);
  assert.match(decision.requiresCapability, /independent/);
  assert.equal(decision.resumeRequiresCurrentStateVerification, true);
});

test("an authentic restored state BEHIND the independent checkpoint is refused as a rollback", () => {
  const decision = evaluateRestoration({
    restored: state({ sequence: 4, stateDigest: "state-0007" }),
    independent: checkpoint(7, "state-0007"),
    authority,
  });
  assert.equal(decision.ok, false);
  assert.equal(decision.reason, RESTORATION_REASONS.STATE_STALE);
  assert.match(decision.detail, /behind independently held 7/);
});

test("the checkpoint must verify under the pinned authority, and must describe this state", () => {
  const wrongAuthority = authorityKeys("some-other-authority");
  const forged = evaluateRestoration({
    restored: state(),
    independent: checkpoint(7, "state-0007"),
    authority: {
      rootId: "someone-else",
      ed25519_public_key: toB64(wrongAuthority.ed25519PublicKey),
      ml_dsa_public_key: toB64(wrongAuthority.mlDsaPublicKey),
    },
  });
  assert.equal(forged.ok, false);
  assert.equal(forged.reason, RESTORATION_REASONS.CHECKPOINT_INVALID);

  const mismatched = evaluateRestoration({
    restored: state({ stateDigest: "state-0006" }),
    independent: checkpoint(7, "state-0007"),
    authority,
  });
  assert.equal(mismatched.ok, false);
  assert.equal(mismatched.reason, RESTORATION_REASONS.STATE_IDENTITY);
});

test("a lowered freshness floor and a resurrected revocation are refused", () => {
  const floor = evaluateRestoration({
    restored: state({ freshnessFloors: { "session:acct-1": 5 } }),
    independent: checkpoint(7, "state-0007"),
    authority,
    independentFloors: { "session:acct-1": 7 },
  });
  assert.equal(floor.ok, false);
  assert.equal(floor.reason, RESTORATION_REASONS.FLOOR_LOWERED);

  const resurrected = evaluateRestoration({
    restored: state({ revokedCredentials: ["device-9"] }),
    independent: checkpoint(7, "state-0007"),
    authority,
  });
  assert.equal(resurrected.ok, false);
  assert.equal(resurrected.reason, RESTORATION_REASONS.CREDENTIAL_RESURRECTED);
});

test("a state at the independent checkpoint is accepted, and still requires a current-state re-check", () => {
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

test("a restored historical witness record never authorizes new signatures by itself", () => {
  assert.equal(
    verifyWitnessRestoration({ restoredSize: 12, currentSize: null, restoredRoot: "r", currentRoot: null, quorumMet: true })
      .reason,
    "no_current_independent_head",
  );
  assert.equal(
    verifyWitnessRestoration({ restoredSize: 12, currentSize: 10, restoredRoot: "r", currentRoot: "c", quorumMet: true })
      .reason,
    "restored_record_ahead_of_current",
  );
  assert.equal(
    verifyWitnessRestoration({ restoredSize: 12, currentSize: 14, restoredRoot: "r", currentRoot: "c", quorumMet: false })
      .reason,
    "quorum_not_met",
  );
  const equivocation = verifyWitnessRestoration({
    restoredSize: 12,
    currentSize: 12,
    restoredRoot: "r",
    currentRoot: "c",
    quorumMet: true,
  });
  assert.equal(equivocation.reason, "equivocation");
  const historical = verifyWitnessRestoration({
    restoredSize: 12,
    currentSize: 14,
    restoredRoot: "r",
    currentRoot: "c",
    quorumMet: true,
  });
  assert.equal(historical.reason, "historical_record_only");
  for (const decision of [equivocation, historical]) assert.equal(decision.authorizedForNewSignatures, false);
});

test("this package prepares a checkpoint body but never signs one", () => {
  const prepared = prepareCheckpointForSigning(
    { v: RESTORATION_PROTOCOL, checkpointId: "rc-8", sequence: 8, stateDigest: "s", issuedAt: "2026-12-04T00:00:00.000Z" },
    keys,
  );
  assert.equal(prepared.signedHere, false);
  assert.equal("signature" in prepared.body, false);
  assert.match(prepared.note, /never signs/);
});
