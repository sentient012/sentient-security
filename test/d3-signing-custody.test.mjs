// Category D3 — signing custody and signing-root continuity, SYNTHETIC keys only.
//
// The real `sentient-release-1` private material does not exist and no signature by it can be produced. These
// tests use throwaway roots generated in this process to prove that the policy accepts continuity ONLY when a
// transition statement verifies under the predecessor AND the predecessor is pinned as withdrawn. Continuity that
// is merely asserted by the successor is refused.
import test from "node:test";
import assert from "node:assert/strict";
import { signHybrid, signingKeysFromSeeds, toB64 } from "../dist/business/core.js";
import {
  CUSTODY_POLICY_VERSION,
  TRANSITION_DOMAIN,
  custodyReadiness,
  evaluateRootContinuity,
  transitionBody,
  transitionCeremony,
  validateCustodyPolicy,
} from "../dist/operations/release-custody.js";

function synthRoot(rootId, { supersedes, revokedAt } = {}) {
  const seed = Buffer.alloc(32);
  rootId.split("").forEach((c, i) => (seed[i % 32] ^= c.charCodeAt(0) + i));
  const keys = signingKeysFromSeeds({
    ed25519Seed: new Uint8Array(seed),
    mlDsaSeed: new Uint8Array(seed.map((b) => b ^ 0x5a)),
  });
  return {
    rootId,
    keys,
    pin: {
      rootId,
      ed25519_public_key: toB64(keys.ed25519PublicKey),
      ml_dsa_public_key: toB64(keys.mlDsaPublicKey),
      ...(supersedes ? { supersedes } : {}),
      ...(revokedAt ? { revokedAt } : {}),
    },
  };
}

const policy = (over = {}) => ({
  v: CUSTODY_POLICY_VERSION,
  rootId: "sentient-release-2",
  offlineKeyGeneration: true,
  signingLocation: "offline-machine",
  encryptedBackups: [
    { location: "site-a", recipient: "age1-a", mechanism: "age", implemented: true },
    { location: "site-b", recipient: "age1-b", mechanism: "age", implemented: true },
  ],
  threshold: { required: 2, total: 3 },
  shares: [
    { custodianId: "custodian-1", location: "token-1", mechanism: "fido2", implemented: true },
    { custodianId: "custodian-2", location: "token-2", mechanism: "hsm", implemented: true },
    { custodianId: "custodian-3", location: "safe-3", mechanism: "air-gapped-shamir", implemented: false },
  ],
  passphraseStoredBesideBackup: false,
  provenance: "npm-provenance",
  transparencyLog: "https://rekor.sigstore.dev",
  transparencyEntries: 1,
  ciHoldsPrivateMaterial: false,
  ...over,
});

test("a coherent custody policy is accepted and an incoherent one is refused", () => {
  assert.deepEqual(validateCustodyPolicy(policy()), []);
  assert.ok(validateCustodyPolicy(policy({ ciHoldsPrivateMaterial: true })).length > 0);
  assert.ok(validateCustodyPolicy(policy({ passphraseStoredBesideBackup: true })).length > 0);
  assert.ok(validateCustodyPolicy(policy({ signingLocation: "ci" })).length > 0);
  assert.ok(validateCustodyPolicy(policy({ offlineKeyGeneration: false })).length > 0);
});

test("a threshold with one custodian, shared backup recipients, or one backup is refused", () => {
  assert.ok(
    validateCustodyPolicy(
      policy({
        shares: [
          { custodianId: "same", location: "t1", mechanism: "fido2" },
          { custodianId: "same", location: "t2", mechanism: "hsm" },
          { custodianId: "other", location: "t3", mechanism: "air-gapped-shamir" },
        ],
      }),
    ).some((p) => p.includes("already holds")),
  );
  assert.ok(
    validateCustodyPolicy(
      policy({
        encryptedBackups: [
          { location: "site-a", recipient: "age1-a", mechanism: "age" },
          { location: "site-a", recipient: "age1-a", mechanism: "age" },
        ],
      }),
    ).length >= 2,
  );
  assert.ok(validateCustodyPolicy(policy({ encryptedBackups: [policy().encryptedBackups[0]] })).length > 0);
});

test("readiness separates a coherent document from an implemented custody arrangement", () => {
  const ready = custodyReadiness(policy());
  assert.equal(ready.ready, true);
  const declaredOnly = custodyReadiness(
    policy({
      encryptedBackups: [{ location: "site-a", recipient: "age1-a", mechanism: "age", implemented: false }],
      shares: [{ custodianId: "custodian-1", location: "token-1", mechanism: "fido2", implemented: false }],
      transparencyEntries: 0,
    }),
  );
  assert.equal(declaredOnly.ready, false);
  assert.ok(declaredOnly.missing.length >= 2);
});

test("continuity is absent when the successor merely asserts it", () => {
  const oldRoot = synthRoot("sentient-release-1", { revokedAt: "2026-11-29T00:00:00.000Z" });
  const newRoot = synthRoot("sentient-release-2", { supersedes: ["sentient-release-1"] });
  const verdict = evaluateRootContinuity({ manifest: {}, pins: [oldRoot.pin, newRoot.pin] });
  assert.equal(verdict.established, false);
  assert.equal(verdict.reason, "continuity_absent");
  assert.ok(verdict.missing.length >= 2);
});

test("continuity is established only by a predecessor-signed transition over a pinned succession", () => {
  const oldRoot = synthRoot("sentient-release-1", { revokedAt: "2026-11-29T00:00:00.000Z" });
  const newRoot = synthRoot("sentient-release-2", { supersedes: ["sentient-release-1"] });
  const transition = {
    from: "sentient-release-1",
    to: "sentient-release-2",
    signature: signHybrid(TRANSITION_DOMAIN, transitionBody("sentient-release-1", "sentient-release-2"), oldRoot.keys),
  };
  const pins = [oldRoot.pin, newRoot.pin];

  const established = evaluateRootContinuity({ manifest: { transition }, pins });
  assert.equal(established.established, true, established.detail);

  // The same statement offered by the successor proves nothing about the predecessor.
  const bySuccessor = evaluateRootContinuity({
    manifest: {
      transition: {
        ...transition,
        signature: signHybrid(TRANSITION_DOMAIN, transitionBody("sentient-release-1", "sentient-release-2"), newRoot.keys),
      },
    },
    pins,
  });
  assert.equal(bySuccessor.established, false);
  assert.equal(bySuccessor.reason, "transition_invalid");

  // No pinned succession.
  const unpinned = evaluateRootContinuity({ manifest: { transition }, pins: [oldRoot.pin, { ...newRoot.pin, supersedes: [] }] });
  assert.equal(unpinned.established, false);

  // The predecessor is still trusted, so there is nothing to transition from.
  const live = synthRoot("sentient-release-1");
  const premature = evaluateRootContinuity({ manifest: { transition }, pins: [live.pin, newRoot.pin] });
  assert.equal(premature.established, false);
});

test("the ceremony is preparation only and requires founder authorisation", () => {
  const ceremony = transitionCeremony({ from: "sentient-release-1", to: "sentient-release-2", reason: "routine-rotation" });
  assert.equal(ceremony.executable, false);
  assert.equal(ceremony.requiresFounderAuthorization, true);
  assert.ok(ceremony.steps.length >= 7);
  const compromise = transitionCeremony({ from: "sentient-release-2", to: "successor", reason: "compromise" });
  assert.match(compromise.steps[0].action, /withdrawal/);
});
