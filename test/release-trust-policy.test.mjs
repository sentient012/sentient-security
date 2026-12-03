// SMAX-013 — release trust policy, exercised with SYNTHETIC keys only.
//
// The 0.12.0 manifest is signed by `sentient-release-2` and no signature by `sentient-release-1` exists or can exist,
// because its private material was unavailable. These tests do not pretend otherwise: they generate throwaway roots in
// this process and check that the POLICY decisions the tooling must make are correct — rotation, revocation, an
// unauthorised transition, compromise recovery, an unknown trust anchor, a bad signature and a rollback. Nothing here
// reads, produces or claims the founder's release keys.
import test from "node:test";
import assert from "node:assert/strict";
import { signingKeysFromSeeds, signHybrid, toB64 } from "../dist/business/core.js";
import {
  MANIFEST_DOMAIN,
  REASONS,
  TRUST_CONFIG_VERSION,
  compareVersions,
  evaluateReleaseTrust,
  validateTrustConfig,
} from "../tools/release-trust-policy.mjs";

/** A synthetic root: seeds chosen here, public half derived here, private half discarded with the process. */
function synthRoot(rootId, { supersedes, notBefore, notAfter, revokedAt } = {}) {
  const seed = Buffer.alloc(32);
  rootId.split("").forEach((c, i) => (seed[i % 32] ^= c.charCodeAt(0) + i));
  const keys = signingKeysFromSeeds({ ed25519Seed: new Uint8Array(seed), mlDsaSeed: new Uint8Array(seed.map((b) => b ^ 0x5a)) });
  return {
    rootId,
    keys,
    entry: {
      rootId,
      ed25519_public_key: toB64(keys.ed25519PublicKey),
      ml_dsa_public_key: toB64(keys.mlDsaPublicKey),
      ...(supersedes ? { supersedes } : {}),
      ...(notBefore ? { notBefore } : {}),
      ...(notAfter ? { notAfter } : {}),
      ...(revokedAt ? { revokedAt, revocationReason: "synthetic test revocation" } : {}),
    },
  };
}

function manifestFor(root, version, extra = {}) {
  const { signatures: _s, ...body } = {
    v: "sentient-release-manifest-v1",
    library: { name: "@sentient012/security", version },
    tarball: { file: `sentient012-security-${version}.tgz`, sha256: "a".repeat(64) },
    ...extra,
  };
  return { ...body, signatures: [{ keyId: root.rootId, signature: signHybrid(MANIFEST_DOMAIN, body, root.keys) }] };
}

const config = (roots, lastSeen) => ({ v: TRUST_CONFIG_VERSION, roots, ...(lastSeen ? { lastSeen } : {}) });
const at = { verifiedAt: "2026-12-03T00:00:00.000Z" };

test("a manifest signed by a pinned root is accepted", async () => {
  const a = synthRoot("sentient-release-a");
  const verdict = await evaluateReleaseTrust(manifestFor(a, "0.12.0"), config([a.entry]), at);
  assert.equal(verdict.ok, true, verdict.detail);
  assert.equal(verdict.reason, REASONS.OK);
});

test("an unknown trust anchor is refused, not treated as another key", async () => {
  const pinned = synthRoot("sentient-release-a");
  const stranger = synthRoot("sentient-release-b");
  const verdict = await evaluateReleaseTrust(manifestFor(stranger, "0.12.0"), config([pinned.entry]), at);
  assert.equal(verdict.ok, false);
  assert.equal(verdict.reason, REASONS.ROOT_UNKNOWN);
});

test("a revoked root is refused, which is how a compromised root is withdrawn", async () => {
  const a = synthRoot("sentient-release-a", { revokedAt: "2026-12-01T00:00:00.000Z" });
  const verdict = await evaluateReleaseTrust(manifestFor(synthRoot("sentient-release-b"), "0.12.0"), config([a.entry]), at).catch(() => null);
  const signedBeforeRevocation = await evaluateReleaseTrust(manifestFor(a, "0.11.0"), config([a.entry]), at);
  assert.equal(signedBeforeRevocation.ok, false);
  assert.equal(signedBeforeRevocation.reason, REASONS.ROOT_REVOKED);
  // The refusal is not a hint that the caller should look at the other signature: there is no other signature.
  assert.match(signedBeforeRevocation.detail, /synthetic test revocation/);
  void verdict;
});

test("root rotation requires the successor to be pinned as the replacement AND the predecessor withdrawn", async () => {
  const oldRoot = synthRoot("sentient-release-a", { revokedAt: "2026-11-29T00:00:00.000Z" });
  const newRoot = synthRoot("sentient-release-b", { supersedes: ["sentient-release-a"] });
  const transition = { from: "sentient-release-a", to: "sentient-release-b" };

  const valid = await evaluateReleaseTrust(manifestFor(newRoot, "0.12.0", { transition }), config([oldRoot.entry, newRoot.entry]), at);
  assert.equal(valid.ok, true, valid.detail);

  // Same keys, but the pin does not record the succession: the replacement is claiming something unverifiable.
  const unauthorised = await evaluateReleaseTrust(manifestFor(newRoot, "0.12.0", { transition }), config([oldRoot.entry, { ...newRoot.entry, supersedes: [] }]), at);
  assert.equal(unauthorised.ok, false);
  assert.equal(unauthorised.reason, REASONS.TRANSITION_INVALID);

  // The predecessor is still active, so there is nothing to transition FROM.
  const liveOld = synthRoot("sentient-release-a");
  const premature = await evaluateReleaseTrust(manifestFor(newRoot, "0.12.0", { transition }), config([liveOld.entry, newRoot.entry]), at);
  assert.equal(premature.ok, false);
  assert.equal(premature.reason, REASONS.TRANSITION_INVALID);

  // A transition statement signed by a root that is not the named successor proves nothing.
  const impostor = await evaluateReleaseTrust(manifestFor(oldRoot, "0.12.0", { transition }), config([oldRoot.entry, newRoot.entry]), at);
  assert.equal(impostor.ok, false);
  assert.ok([REASONS.TRANSITION_INVALID, REASONS.ROOT_REVOKED].includes(impostor.reason), impostor.reason);
});

test("compromise recovery: the withdrawn root is refused and the pinned successor carries releases", async () => {
  const compromised = synthRoot("sentient-release-a", { revokedAt: "2026-12-01T00:00:00.000Z" });
  const successor = synthRoot("sentient-release-b", { supersedes: ["sentient-release-a"] });
  const pins = config([compromised.entry, successor.entry]);

  const byCompromised = await evaluateReleaseTrust(manifestFor(compromised, "0.12.1"), pins, at);
  assert.equal(byCompromised.ok, false);
  assert.equal(byCompromised.reason, REASONS.ROOT_REVOKED);

  const bySuccessor = await evaluateReleaseTrust(
    manifestFor(successor, "0.12.1", { transition: { from: "sentient-release-a", to: "sentient-release-b" } }),
    pins,
    at,
  );
  assert.equal(bySuccessor.ok, true, bySuccessor.detail);
});

test("a tampered manifest fails signature verification even under a trusted, valid root", async () => {
  const a = synthRoot("sentient-release-a");
  const manifest = manifestFor(a, "0.12.0");
  manifest.tarball.sha256 = "b".repeat(64); // the signature covers this
  const verdict = await evaluateReleaseTrust(manifest, config([a.entry]), at);
  assert.equal(verdict.ok, false);
  assert.equal(verdict.reason, REASONS.SIGNATURE_INVALID);
});

test("a classical-only signature is refused: half a signature is never accepted", async () => {
  const a = synthRoot("sentient-release-a");
  const manifest = manifestFor(a, "0.12.0");
  delete manifest.signatures[0].signature.mlDsa;
  const verdict = await evaluateReleaseTrust(manifest, config([a.entry]), at);
  assert.equal(verdict.ok, false);
  assert.equal(verdict.reason, REASONS.SIGNATURE_INCOMPLETE);
});

test("an unsigned manifest is refused", async () => {
  const a = synthRoot("sentient-release-a");
  const manifest = manifestFor(a, "0.12.0");
  manifest.signatures = [];
  const verdict = await evaluateReleaseTrust(manifest, config([a.entry]), at);
  assert.equal(verdict.ok, false);
  assert.equal(verdict.reason, REASONS.SIGNATURE_MISSING);
});

test("a validly signed OLDER release is refused once a newer one has been seen", async () => {
  const a = synthRoot("sentient-release-a");
  const pins = config([a.entry], { global: { version: "0.13.0" } });
  const verdict = await evaluateReleaseTrust(manifestFor(a, "0.12.0"), pins, at);
  assert.equal(verdict.ok, false);
  assert.equal(verdict.reason, REASONS.ROLLBACK);
  // The same floor does not block the version that set it, nor a newer one.
  assert.equal((await evaluateReleaseTrust(manifestFor(a, "0.13.0"), pins, at)).ok, true);
  assert.equal((await evaluateReleaseTrust(manifestFor(a, "0.14.0"), pins, at)).ok, true);
});

test("the rollback floor is per root, so a rotation cannot reset it", async () => {
  const oldRoot = synthRoot("sentient-release-a", { revokedAt: "2026-12-01T00:00:00.000Z" });
  const newRoot = synthRoot("sentient-release-b", { supersedes: ["sentient-release-a"] });
  const pins = config([oldRoot.entry, newRoot.entry], {
    "sentient-release-a": { version: "0.12.0" },
    "sentient-release-b": { version: "0.13.0" },
  });
  const older = await evaluateReleaseTrust(manifestFor(newRoot, "0.12.0"), pins, at);
  assert.equal(older.ok, false);
  assert.equal(older.reason, REASONS.ROLLBACK);
});

test("a root outside its validity window is refused before its signature is even considered", async () => {
  const notYet = synthRoot("sentient-release-a", { notBefore: "2027-01-01T00:00:00.000Z" });
  const expired = synthRoot("sentient-release-b", { notAfter: "2026-01-01T00:00:00.000Z" });
  assert.equal((await evaluateReleaseTrust(manifestFor(notYet, "0.12.0"), config([notYet.entry]), at)).reason, REASONS.ROOT_NOT_YET_VALID);
  assert.equal((await evaluateReleaseTrust(manifestFor(expired, "0.12.0"), config([expired.entry]), at)).reason, REASONS.ROOT_EXPIRED);
});

test("an unusable pin is refused rather than silently degraded", async () => {
  const a = synthRoot("sentient-release-a");
  for (const broken of [
    { v: "other-version", roots: [a.entry] },
    { v: TRUST_CONFIG_VERSION, roots: [] },
    { v: TRUST_CONFIG_VERSION, roots: [{ ...a.entry, ml_dsa_public_key: undefined }] }, // classical-only pin
    { v: TRUST_CONFIG_VERSION, roots: [a.entry, a.entry] }, // duplicate root
    { v: TRUST_CONFIG_VERSION, roots: [a.entry, { rootId: "b", supersedes: ["never-pinned"], ed25519_public_key: "x", ml_dsa_public_key: "y" }] },
    { v: TRUST_CONFIG_VERSION, roots: [{ ...a.entry, notBefore: "not a date" }] },
  ]) {
    const problems = validateTrustConfig(broken);
    assert.ok(problems.length > 0, `config should be refused: ${JSON.stringify(broken).slice(0, 80)}`);
    assert.equal((await evaluateReleaseTrust(manifestFor(a, "0.12.0"), broken, at)).reason, REASONS.CONFIG_INVALID);
  }
});

test("version ordering is numeric, not lexical", () => {
  assert.equal(compareVersions("0.9.0", "0.10.0"), -1);
  assert.equal(compareVersions("0.12.0", "0.12.0"), 0);
  assert.equal(compareVersions("1.0.0", "0.99.99"), 1);
  assert.equal(compareVersions("0.12.0-rc.1", "0.12.0"), 0, "a prerelease is not a different release for rollback purposes");
  assert.equal(compareVersions("not-a-version", "0.12.0"), null);
});
