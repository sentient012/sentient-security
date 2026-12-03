// Release trust policy for @sentient012/security (SMAX-013).
//
// `tools/release-manifest.mjs verify` answers one question: "does this manifest carry a valid hybrid signature by THIS
// public key?" That is necessary and not sufficient. It cannot express the things a consumer actually needs to decide:
// which roots are trusted at all, which have been revoked or replaced, whether a replacement root was authorised to
// replace the one before it, whether the root was even valid when the release was signed, and whether a validly signed
// manifest is actually OLDER than one already seen (a rollback).
//
// This module is the missing policy layer, deliberately pure: it takes a manifest, a pinned trust configuration and a
// clock, and returns a decision. Nothing here reads files, spawns processes or holds key material of its own, so the
// policy can be tested exhaustively against synthetic keys — see test/release-trust-policy.test.mjs.
//
// It does NOT fix the historical problem it was written for. `sentient-release-1`'s private material was unavailable,
// so no signature from it exists and none can be manufactured. A statement signed only by `sentient-release-2` proves
// what release-2 asserts; it does not prove continuity with release-1. That limit is recorded in
// docs/release-trust-transition.md and no setting in this module can remove it.
export const TRUST_CONFIG_VERSION = "sentient-release-trust-v1";

/** The signing domain. Must match what tools/release-manifest.mjs signs and verifies. */
export const MANIFEST_DOMAIN = "sentient-release-manifest-v1";

/** Stable decision reasons. A caller that logs these gets a stable vocabulary; none of them mean "maybe". */
export const REASONS = Object.freeze({
  OK: "ok",
  CONFIG_INVALID: "config_invalid",
  SIGNATURE_MISSING: "signature_missing",
  ROOT_UNKNOWN: "root_unknown",
  ROOT_REVOKED: "root_revoked",
  ROOT_NOT_YET_VALID: "root_not_yet_valid",
  ROOT_EXPIRED: "root_expired",
  SIGNATURE_INCOMPLETE: "signature_incomplete",
  SIGNATURE_INVALID: "signature_invalid",
  TRANSITION_INVALID: "transition_invalid",
  ROLLBACK: "rollback",
});

const core = () => import("../dist/business/core.js");

const time = (value) => {
  const t = Date.parse(value);
  return Number.isFinite(t) ? t : null;
};

/** Numeric ordering of `major.minor.patch`, ignoring any prerelease suffix. Returns -1, 0 or 1. */
export function compareVersions(a, b) {
  const parse = (v) => String(v ?? "").split("-")[0].split(".").map((n) => Number.parseInt(n, 10));
  const x = parse(a);
  const y = parse(b);
  if (x.some((n) => !Number.isFinite(n)) || y.some((n) => !Number.isFinite(n))) return null;
  for (let i = 0; i < 3; i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

/**
 * Structural validation of a pinned trust configuration. Returns an array of problems; empty means usable.
 *
 * A configuration is the pin. It is deliberately explicit about revocation and succession, because both are the only
 * way an operator can withdraw trust from a root without asking every consumer to edit their own pins.
 */
export function validateTrustConfig(config) {
  const problems = [];
  if (!config || typeof config !== "object") return ["config is not an object"];
  if (config.v !== TRUST_CONFIG_VERSION) problems.push(`v must be ${TRUST_CONFIG_VERSION}`);
  if (!Array.isArray(config.roots) || config.roots.length === 0) problems.push("roots must be a non-empty array");
  const ids = new Set();
  for (const [i, root] of (config.roots || []).entries()) {
    const at = `roots[${i}]`;
    if (!root || typeof root !== "object") {
      problems.push(`${at} is not an object`);
      continue;
    }
    if (!root.rootId) problems.push(`${at}.rootId is required`);
    else if (ids.has(root.rootId)) problems.push(`${at}.rootId ${root.rootId} is duplicated`);
    else ids.add(root.rootId);
    // Both halves are mandatory. A classical-only root would silently downgrade every verdict this module returns.
    if (!root.ed25519_public_key) problems.push(`${at}.ed25519_public_key is required`);
    if (!root.ml_dsa_public_key) problems.push(`${at}.ml_dsa_public_key is required`);
    if (root.notBefore && time(root.notBefore) === null) problems.push(`${at}.notBefore is not a timestamp`);
    if (root.notAfter && time(root.notAfter) === null) problems.push(`${at}.notAfter is not a timestamp`);
    if (root.revokedAt && time(root.revokedAt) === null) problems.push(`${at}.revokedAt is not a timestamp`);
    if (root.supersedes !== undefined && !Array.isArray(root.supersedes)) problems.push(`${at}.supersedes must be an array`);
  }
  // Every root a successor claims to replace must itself be pinned, otherwise "we replaced the old root" is unverifiable.
  for (const root of config.roots || []) {
    for (const old of root?.supersedes || []) {
      if (!ids.has(old)) problems.push(`root ${root.rootId} supersedes ${old}, which is not pinned in this configuration`);
    }
  }
  return problems;
}

/** Public half of a pinned root, in the shape the hybrid verifier reads. */
export function rootPublicKey(root) {
  return { rootId: root.rootId, ed25519_public_key: root.ed25519_public_key, ml_dsa_public_key: root.ml_dsa_public_key };
}

/**
 * Decide whether a release manifest is trusted.
 *
 * Returns `{ ok, reason, rootId, detail }`. `ok` is true only for REASONS.OK; every other value is a refusal, and no
 * refusal is ever the result of an exception being swallowed.
 */
export async function evaluateReleaseTrust(manifest, config, { verifiedAt = new Date().toISOString() } = {}) {
  const refuse = (reason, detail, rootId = null) => ({ ok: false, reason, detail, rootId });

  const problems = validateTrustConfig(config);
  if (problems.length) return refuse(REASONS.CONFIG_INVALID, problems.join("; "));

  if (!manifest || typeof manifest !== "object") return refuse(REASONS.SIGNATURE_MISSING, "manifest is not an object");
  const signatures = Array.isArray(manifest.signatures) ? manifest.signatures : [];
  if (signatures.length === 0) return refuse(REASONS.SIGNATURE_MISSING, "manifest carries no signatures");

  const byId = new Map(config.roots.map((r) => [r.rootId, r]));
  // Only a signature naming a PINNED root can be evaluated. An unpinned signature is not "some other key", it is an
  // unknown trust anchor, and it is reported as such rather than ignored in the hope another signature is fine.
  const candidate = signatures.find((s) => byId.has(s?.keyId));
  if (!candidate) {
    return refuse(REASONS.ROOT_UNKNOWN, `signature keyIds ${signatures.map((s) => s?.keyId).join(", ") || "(none)"} are not pinned`);
  }
  const root = byId.get(candidate.keyId);
  const now = time(verifiedAt);

  if (root.revokedAt) return refuse(REASONS.ROOT_REVOKED, `revoked at ${root.revokedAt}${root.revocationReason ? `: ${root.revocationReason}` : ""}`, root.rootId);
  if (root.notBefore && now !== null && now < time(root.notBefore)) return refuse(REASONS.ROOT_NOT_YET_VALID, `not valid before ${root.notBefore}`, root.rootId);
  if (root.notAfter && now !== null && now > time(root.notAfter)) return refuse(REASONS.ROOT_EXPIRED, `expired after ${root.notAfter}`, root.rootId);

  const signature = candidate.signature;
  if (!signature?.ed25519 || !signature?.mlDsa) return refuse(REASONS.SIGNATURE_INCOMPLETE, "both the classical and the post-quantum half are required", root.rootId);

  const { signatures: _s, ...body } = manifest;
  const { verifyHybrid } = await core();
  const verdict = verifyHybrid(MANIFEST_DOMAIN, body, signature, rootPublicKey(root));
  if (!verdict?.both) return refuse(REASONS.SIGNATURE_INVALID, "hybrid signature does not verify under the pinned root", root.rootId);

  // A successor statement, when present, must be authorised by the pin. A root that merely asserts continuity has
  // asserted nothing verifiable: the pin has to list the root it replaces, and that predecessor has to be withdrawn.
  if (manifest.transition) {
    const { from, to } = manifest.transition;
    if (to !== root.rootId) return refuse(REASONS.TRANSITION_INVALID, `transition names ${to} but the signature is by ${root.rootId}`, root.rootId);
    if (!(root.supersedes || []).includes(from)) return refuse(REASONS.TRANSITION_INVALID, `${root.rootId} is not pinned as the successor of ${from}`, root.rootId);
    const predecessor = byId.get(from);
    if (!predecessor) return refuse(REASONS.TRANSITION_INVALID, `predecessor ${from} is not pinned`, root.rootId);
    if (!predecessor.revokedAt) return refuse(REASONS.TRANSITION_INVALID, `predecessor ${from} was never withdrawn, so there is no transition to make`, root.rootId);
  }

  // Rollback: an older, validly signed release must not be accepted after a newer one has been seen. The record is kept
  // per root and globally, because a rotation would otherwise reset the floor.
  const candidateVersion = manifest.library?.version ?? manifest.v ?? null;
  if (!candidateVersion) return refuse(REASONS.ROLLBACK, "manifest states no version, so it cannot be ordered against what was seen");
  for (const seen of [config.lastSeen?.[root.rootId], config.lastSeen?.global]) {
    if (!seen?.version) continue;
    const order = compareVersions(candidateVersion, seen.version);
    if (order === null) return refuse(REASONS.ROLLBACK, `cannot order ${candidateVersion} against ${seen.version}`);
    if (order < 0) return refuse(REASONS.ROLLBACK, `${candidateVersion} is older than the ${seen.version} already seen`, root.rootId);
  }

  return { ok: true, reason: REASONS.OK, detail: `signed by ${root.rootId}, version ${candidateVersion}`, rootId: root.rootId };
}
