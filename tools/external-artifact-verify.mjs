#!/usr/bin/env node
/*
 * B5 / SMAX-014 residual — the EXTERNAL Business Terminal artifact verifier.
 *
 * WHY THIS EXISTS AND WHAT IT IS NOT
 *   `src/terminal/*` contains an in-page verifier: the page downloads its own code and checks it. That is not a trust
 *   boundary. A compromised web origin serves both the code and the check, so it always passes. The previous B5
 *   session recorded exactly that limitation, and `scripts/build-identity.mjs` in the website says the same thing in
 *   its own header: "worthless if the only copy of the expected digest is the copy the origin hands you".
 *
 *   This tool is the other half. It runs OUTSIDE the page (a release pipeline, a mirror operator, a monitoring probe,
 *   a reviewer's shell) and verifies a Business Terminal artifact set against values that are supplied INDEPENDENTLY
 *   of the origin that served those artifacts. It never fetches an expected value over the network, and it refuses to
 *   read the expectations from inside the artifact root it is checking — that refusal is a distinct exit code, because
 *   "the origin told me what to expect" is not a weaker check, it is not a check at all.
 *
 * REUSED MACHINERY (deliberately not a competing format)
 *   - the coordinated release manifest, schema `sentient-coordinated-release-v1`, and its digest definition are
 *     imported from `tools/category-c-gate.mjs` (`manifestDigest`): everything except `manifestDigest` and the
 *     detached `signature` envelope, canonicalised with sorted keys. One definition, so a signature verified here is a
 *     signature verified by the gate.
 *   - the Business Terminal artifact set is described by the website's OWN `sentient-build-identity-1` document
 *     (`dist/build-identity.json`, produced by `scripts/build-identity.mjs`). No new descriptor format is invented.
 *   - the detached signature is a plain Ed25519 signature over the RAW BYTES of the manifest digest (32 bytes,
 *     hex-decoded). `node:crypto` only.
 *
 * THE FOUR SEPARATE QUESTIONS THIS KEEPS SEPARATE (it is wrong to collapse them)
 *   1. Are the supplied artifact BYTES what the supplied descriptor says they are?          -> recomputed per file
 *   2. Is the DESCRIPTOR what the independently trusted expectation says it is?             -> buildId + per-file
 *   3. Is the EXPECTATION itself authenticated, i.e. does a pinned root sign this manifest?  -> detached signature
 *   4. Was this served by production?                                                       -> NOT ANSWERED HERE
 *   Passing 1–3 says "the bytes I was given belong to the release I was told to expect, and an authority I pinned
 *   approved that release". It says nothing about the bytes an arbitrary browser is actually served right now.
 *
 * USAGE
 *   node tools/external-artifact-verify.mjs \
 *     --manifest  <manifest.json> \
 *     --expected  <expectations.json>   (an INDEPENDENT channel; must not live inside --artifact-root) \
 *     --artifact-root <website dist dir> \
 *     [--archive <candidate .tgz>] \
 *     [--vendor-root <website supabase/functions/_vendor/security-X.Y.Z>] \
 *     [--signature <detached .sig>] [--trust-root <public-key .pem|.json>] \
 *     [--receipt <out.json>] [--json]
 *
 *   Exit 0  verified.
 *   Exit 1  refused: at least one check failed. Every failing check is reported with its own code.
 *   Exit 2  cannot establish an independent verification: usage error, missing expectation, or an expectation that
 *           resolves inside the artifact root (an origin vouching for itself).
 */
import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { manifestDigest, canonicalize } from "./category-c-gate.mjs";

export const VERIFIER_SCHEMA = "sentient-external-artifact-verification-v1";
export const EXPECTATIONS_SCHEMA = "sentient-external-verification-expectations-v1";
/** Mirrors `BUILD_IDENTITY_SCHEMA` in sentient-website/scripts/build-identity.mjs. A drift is a refusal, not a guess. */
export const BUILD_IDENTITY_SCHEMA = "sentient-build-identity-1";
export const MANIFEST_SCHEMA = "sentient-coordinated-release-v1";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));
const posix = (p) => p.split("\\").join("/");

/** A refusal is data: a code, the artifact or identity it concerns, and what was expected versus measured. */
export const refusal = (code, detail) => ({ level: "fail", code, detail });
export const note = (code, detail) => ({ level: "info", code, detail });

/**
 * The canonical signed body of a `sentient-build-identity-1` document.
 *
 * This is a deliberate COPY of `canonicalBody()` in sentient-website/scripts/build-identity.mjs rather than a new
 * scheme: an external verifier must be able to run without checking out the producer's build scripts, and it must
 * fail loudly if the producer's definition ever changes. `verifyArtifactSet()` recomputes `buildId` from this body,
 * so a producer change makes every verification a refusal until this function is updated deliberately.
 */
export function buildIdentityBody({ buildNumber, cspSha256, files }) {
  return [
    BUILD_IDENTITY_SCHEMA,
    String(buildNumber),
    cspSha256,
    ...files.map(([file, digest]) => `${file}:${digest}`),
  ].join("\n");
}

export function buildIdentityId(identity) {
  return sha256(Buffer.from(buildIdentityBody(identity), "utf8"));
}

/** Independently comparable release ordering: "0.13.0" > "0.12.0". Non-numeric parts compare as text. */
export function compareVersions(a, b) {
  const pa = String(a).split(".").map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  const pb = String(b).split(".").map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  for (let i = 0; i < Math.max(pa.length, pb.length); i += 1) {
    const x = pa[i] ?? 0;
    const y = pb[i] ?? 0;
    if (x === y) continue;
    if (typeof x === "number" && typeof y === "number") return x < y ? -1 : 1;
    return String(x) < String(y) ? -1 : 1;
  }
  return 0;
}

/** Every file under `root`, as sorted POSIX relative paths. Symbols and node_modules are not artifacts. */
function walk(root, base = root) {
  const out = [];
  if (!existsSync(root)) return out;
  for (const entry of readdirSync(root, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const full = join(root, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "node_modules") continue;
      out.push(...walk(full, base));
    } else if (entry.isFile()) {
      out.push(posix(relative(base, full)));
    }
  }
  return out;
}

/**
 * The expectation supplied on the command line must be INDEPENDENT of the artifacts being checked.
 * A path inside the artifact root means the origin is vouching for itself, which is the defect this tool exists to
 * remove, so it is a refusal of the verification itself (exit 2), not a failed check.
 */
export function independenceViolation(expectedPath, artifactRoot) {
  if (!expectedPath || !artifactRoot) return null;
  const e = resolve(expectedPath);
  const a = resolve(artifactRoot);
  const rel = relative(a, e);
  if (rel === "") return `${expectedPath} IS the artifact root`;
  if (!rel.startsWith("..") && !isAbsolute(rel)) return `${expectedPath} resolves inside the artifact root ${artifactRoot}`;
  return null;
}

// ---------------------------------------------------------------------------------------------------------------
/** Verify the artifact SET: recomputed digests, the descriptor's own id, and the entrypoint / worker identities. */
export function verifyArtifactSet({ artifactRoot, expected, findings }) {
  const identityPath = join(artifactRoot, "build-identity.json");
  if (!existsSync(identityPath)) {
    findings.push(refusal("artifact-set-missing", `no build-identity.json under ${artifactRoot}`));
    return null;
  }
  let identity;
  try {
    identity = readJson(identityPath);
  } catch (error) {
    findings.push(refusal("artifact-set-malformed", `build-identity.json is not JSON: ${error.message}`));
    return null;
  }
  if (identity.schema !== BUILD_IDENTITY_SCHEMA) {
    findings.push(refusal("artifact-set-schema", `build identity schema ${identity.schema} is not ${BUILD_IDENTITY_SCHEMA}`));
    return null;
  }
  if (!Array.isArray(identity.files) || !identity.files.length) {
    findings.push(refusal("artifact-set-empty", "the build identity lists no files"));
    return null;
  }

  // (2) The descriptor must be the one the independent channel names. This covers "unexpected artifact where
  // prohibited" and "missing required artifact": both change the canonical body, hence the id.
  const measuredId = buildIdentityId(identity);
  if (identity.buildId !== measuredId) {
    findings.push(refusal("artifact-set-descriptor", `build identity claims buildId ${identity.buildId}, its own body digests to ${measuredId}`));
    return null;
  }
  if (!expected.buildId) {
    findings.push(refusal("artifact-set-expectation-missing", "the independent expectations do not name an expected buildId"));
  } else if (identity.buildId !== expected.buildId) {
    findings.push(refusal("artifact-set-digest", `artifact set buildId ${identity.buildId} != independently expected ${expected.buildId}`));
  }

  // (1) Every declared file must be present on disk with the declared bytes. The descriptor is only a claim.
  const declared = new Map(identity.files.map(([file, digest]) => [file, digest]));
  /** Digests MEASURED from the bytes on disk. The descriptor is only ever a claim about these. */
  const measured = new Map();
  let checked = 0;
  for (const [file, digest] of declared) {
    const full = join(artifactRoot, file);
    if (!existsSync(full)) {
      findings.push(refusal("artifact-missing", `${file} is declared by the build identity but absent from the artifact root`));
      continue;
    }
    const actual = sha256(readFileSync(full));
    measured.set(file, actual);
    if (actual !== digest) {
      findings.push(refusal("artifact-digest", `${file} on disk digests to ${actual}, the descriptor says ${digest}`));
      continue;
    }
    checked += 1;
  }

  // (6) An artifact present on disk but absent from the descriptor is an unexpected artifact. Restricted to the
  // code/markup classes the descriptor is defined over, so ordinary data files are not treated as code.
  for (const file of walk(artifactRoot)) {
    if (file === "build-identity.json" || file === "build-identity.json.sha256") continue;
    if (!/\.(?:js|mjs|css|html)$/.test(file) && file !== "_headers") continue;
    if (!declared.has(file)) findings.push(refusal("artifact-unexpected", `${file} is present in the artifact root but the build identity does not declare it`));
  }

  // Entry point identity.
  const entrypoint = expected.entrypoint ?? "index.html";
  const entryDigest = declared.get(entrypoint);
  if (!entryDigest) {
    findings.push(refusal("entrypoint-missing", `the artifact set does not declare the entry point ${entrypoint}`));
  } else {
    const full = join(artifactRoot, entrypoint);
    if (!existsSync(full)) findings.push(refusal("entrypoint-missing", `${entrypoint} is not present in the artifact root`));
    else if (sha256(readFileSync(full)) !== entryDigest) findings.push(refusal("entrypoint-digest", `${entrypoint} does not match the artifact set`));
    if (expected.entrypointSha256 && entryDigest !== expected.entrypointSha256) {
      findings.push(refusal("entrypoint-expectation", `${entrypoint} digests to ${entryDigest}, independently expected ${expected.entrypointSha256}`));
    }
  }

  // Browser worker identity. The Terminal's worker is emitted as one or more `assets/frameCryptoWorker-*.js` chunks,
  // so the identity is the SET of them: an added chunk is as much a change as a modified one.
  const workerChunks = [...declared.keys()].filter((f) => /^assets\/frameCryptoWorker-[^/]+\.js$/.test(f)).sort();
  if (!workerChunks.length) {
    findings.push(refusal("worker-missing", "the artifact set contains no assets/frameCryptoWorker-*.js chunk"));
  }
  if (expected.workers) {
    const expectedWorkers = Object.fromEntries(Object.entries(expected.workers).sort(([a], [b]) => (a < b ? -1 : 1)));
    // Checked against the MEASURED bytes, not the descriptor: a worker whose bytes changed must produce its own
    // worker-level refusal even when the descriptor was rewritten to match, so the two failure modes stay distinct.
    const actualWorkers = Object.fromEntries(workerChunks.map((f) => [f, measured.get(f) ?? declared.get(f)]));
    // Compare by DIGEST, not by chunk name: a rebuild renames chunks, and a verifier must catch changed code even
    // when the name is unchanged in the manifest's eyes.
    const actualDigests = Object.values(actualWorkers).sort();
    const expectedDigests = Object.values(expectedWorkers).sort();
    if (actualDigests.length !== expectedDigests.length) {
      findings.push(refusal("worker-set", `artifact set has ${actualDigests.length} worker chunk(s), independently expected ${expectedDigests.length}`));
    } else {
      for (let i = 0; i < actualDigests.length; i += 1) {
        if (actualDigests[i] !== expectedDigests[i]) {
          findings.push(refusal("worker-digest", `worker chunk ${workerChunks[i]} digests to ${actualDigests[i]}, independently expected ${expectedDigests[i]}`));
        }
      }
    }
  }
  // A worker chunk that exists on disk but is not in the descriptor never reaches here: it is caught as
  // `artifact-unexpected` above, which is what makes "mixed-version artifacts" detectable rather than invisible.

  return {
    buildId: identity.buildId,
    buildNumber: identity.buildNumber,
    cspSha256: identity.cspSha256,
    declaredFiles: identity.files.length,
    verifiedFiles: checked,
    entrypoint,
    entrypointSha256: measured.get(entrypoint) ?? entryDigest ?? null,
    workers: workerChunks.map((f) => ({ path: f, sha256: measured.get(f) ?? declared.get(f) })),
  };
}

// ---------------------------------------------------------------------------------------------------------------
/** Verify the coordinated MANIFEST against independently supplied identities, and its detached signature. */
export function verifyManifestIdentities({ manifest, expected, findings, archivePath, vendorRoot }) {
  if (!manifest || manifest.schema !== MANIFEST_SCHEMA) {
    findings.push(refusal("manifest-schema", `manifest schema is ${manifest?.schema}, expected ${MANIFEST_SCHEMA}`));
    return null;
  }
  const digest = manifestDigest(manifest);
  if (!expected.manifestDigest) {
    findings.push(refusal("manifest-expectation-missing", "the independent expectations do not name an expected manifest digest"));
  } else if (digest !== expected.manifestDigest) {
    findings.push(refusal("manifest-digest", `manifest digests to ${digest}, independently expected ${expected.manifestDigest}`));
  }

  const security = manifest.payload?.security ?? {};
  const claimedPackage = security.package ?? {};
  if (expected.package) {
    if (claimedPackage.name !== expected.package.name) {
      findings.push(refusal("package-name", `manifest names package ${claimedPackage.name}, independently expected ${expected.package.name}`));
    }
    if (claimedPackage.version !== expected.package.version) {
      findings.push(refusal("package-version", `manifest names version ${claimedPackage.version}, independently expected ${expected.package.version}`));
    }
  } else {
    findings.push(refusal("package-expectation-missing", "the independent expectations do not name the security package identity"));
  }
  if (expected.commit) {
    if (security.commit !== expected.commit) {
      findings.push(refusal("source-identity", `manifest names source commit ${security.commit}, independently expected ${expected.commit}`));
    }
  } else {
    findings.push(refusal("source-expectation-missing", "the independent expectations do not name the source commit"));
  }

  // The release the manifest claims to be must satisfy the independently supplied approval floor. A manifest that is
  // internally consistent but older than the approved release is a replay, not a release.
  const claimedRelease = manifest.release ?? claimedPackage.version;
  if (expected.approvedRelease && claimedRelease !== expected.approvedRelease) {
    // Not a failure on its own: the approval floor below is what decides. Recorded so a reviewer can see both.
    findings.push(note("release-claimed", `manifest claims release ${claimedRelease}, the independent channel approved ${expected.approvedRelease}`));
  }
  if (expected.minApprovedRelease) {
    if (compareVersions(claimedRelease, expected.minApprovedRelease) < 0) {
      findings.push(refusal("release-stale", `manifest release ${claimedRelease} is below the minimum approved release ${expected.minApprovedRelease}`));
    }
  } else {
    findings.push(refusal("release-expectation-missing", "the independent expectations do not name a minimum approved release"));
  }

  // Host artifact: the native secret-host bundle the app embeds.
  const hostSha = manifest.payload?.native?.hostBundleSha256 ?? manifest.payload?.native?.bundles?.[0]?.sha256;
  if (expected.hostSha256) {
    if (hostSha !== expected.hostSha256) findings.push(refusal("host-artifact", `manifest host bundle ${hostSha} != independently expected ${expected.hostSha256}`));
  } else {
    findings.push(refusal("host-expectation-missing", "the independent expectations do not name the host artifact digest"));
  }

  // Archive identity: only when an archive is supplied, and then by measuring the bytes.
  let archiveMeasured = null;
  if (archivePath) {
    if (!existsSync(archivePath)) {
      findings.push(refusal("archive-missing", `${archivePath} does not exist`));
    } else {
      archiveMeasured = sha256(readFileSync(archivePath));
      const claimed = security.archive?.sha256;
      if (claimed !== archiveMeasured) findings.push(refusal("archive-digest", `archive measures ${archiveMeasured}, the manifest claims ${claimed}`));
    }
  }

  // Vendor identity: the backend's vendored copy of the package, verified by reading the actual bytes.
  let vendorMeasured = null;
  if (vendorRoot) {
    const entries = manifest.payload?.vendor?.entries ?? [];
    if (!entries.length) {
      findings.push(refusal("vendor-empty", "the manifest lists no vendor entries to check"));
    } else if (!existsSync(vendorRoot)) {
      findings.push(refusal("vendor-missing", `vendor root ${vendorRoot} does not exist`));
    } else {
      let matched = 0;
      for (const entry of entries) {
        const full = join(vendorRoot, entry.path);
        if (!existsSync(full)) {
          findings.push(refusal("vendor-entry-missing", `vendored ${entry.path} is not present under ${vendorRoot}`));
          continue;
        }
        const actual = sha256(readFileSync(full));
        if (actual !== entry.sha256) findings.push(refusal("vendor-digest", `vendored ${entry.path} digests to ${actual}, the manifest claims ${entry.sha256}`));
        else matched += 1;
      }
      vendorMeasured = { root: posix(vendorRoot), entries: entries.length, matched };
    }
  }

  return {
    digest,
    claimedRelease,
    archiveMeasured,
    vendorMeasured,
    security: { name: claimedPackage.name, version: claimedPackage.version, commit: security.commit },
    hostSha256: hostSha ?? null,
  };
}

/**
 * The detached signature: Ed25519 over the raw 32 bytes of the manifest digest, verified against a PINNED root.
 *
 * The pinned root is supplied by the independent channel as a SHA-256 of the public key file's bytes. Without that
 * pin, an attacker who can replace the manifest could equally replace the public key given to this tool, so the pin
 * is what turns "a signature verifies" into "the authority I already trust signed this".
 */
export function verifyDetachedSignature({ manifest, expected, signaturePath, trustRootPath, findings }) {
  if (!signaturePath && !trustRootPath) {
    findings.push(note("signature-absent", "no detached signature or trust root was supplied, so no signing authority was checked"));
    return { checked: false, reason: "not-supplied" };
  }
  if (!signaturePath || !trustRootPath) {
    findings.push(refusal("signature-incomplete", "a detached signature and a pinned trust root must be supplied together"));
    return { checked: false, reason: "incomplete" };
  }
  if (!existsSync(signaturePath)) {
    findings.push(refusal("signature-missing", `${signaturePath} does not exist`));
    return { checked: false, reason: "missing" };
  }
  if (!existsSync(trustRootPath)) {
    findings.push(refusal("trust-root-missing", `${trustRootPath} does not exist`));
    return { checked: false, reason: "missing" };
  }

  // (11) Wrong signing root. The expectation pins the DIGEST of the accepted public key, so substituting a key file
  // fails here even when the substituted key is internally consistent and its signature verifies.
  const rootBytes = readFileSync(trustRootPath);
  const rootSha = sha256(rootBytes);
  if (!expected.trustRootSha256) {
    findings.push(refusal("trust-root-expectation-missing", "the independent expectations do not pin the trust-root digest"));
    return { checked: false, reason: "unpinned" };
  }
  if (rootSha !== expected.trustRootSha256) {
    findings.push(refusal("trust-root", `trust root ${trustRootPath} digests to ${rootSha}, the independent channel pins ${expected.trustRootSha256}`));
    return { checked: false, reason: "substituted", trustRootSha256: rootSha };
  }

  let key;
  try {
    key = publicKeyFrom(rootBytes);
  } catch (error) {
    findings.push(refusal("trust-root-unreadable", `could not read a public key from ${trustRootPath}: ${error.message}`));
    return { checked: false, reason: "unreadable" };
  }

  const digest = manifestDigest(manifest);
  const signature = readSignature(signaturePath);
  let ok = false;
  try {
    ok = cryptoVerify(null, Buffer.from(digest, "hex"), key, signature);
  } catch (error) {
    findings.push(refusal("signature-malformed", `the detached signature could not be verified: ${error.message}`));
    return { checked: false, reason: "malformed", trustRootSha256: rootSha };
  }
  if (!ok) findings.push(refusal("signature", `the detached signature does not verify over manifest digest ${digest}`));
  return { checked: true, ok, trustRootSha256: rootSha, digest, keyType: key.asymmetricKeyType, signatureBytes: signature.length };
}

/** A public key from PEM/DER bytes, or from a JSON document that carries `publicKeyPem` / `publicKeyBase64`. */
function publicKeyFrom(bytes) {
  const text = bytes.toString("utf8").trim();
  if (text.startsWith("{")) {
    const j = JSON.parse(text);
    if (typeof j.publicKeyPem === "string") return createPublicKey(j.publicKeyPem);
    if (typeof j.publicKeyBase64 === "string") return createPublicKey({ key: Buffer.from(j.publicKeyBase64, "base64"), format: "der", type: "spki" });
    throw new Error("JSON public key has neither publicKeyPem nor publicKeyBase64");
  }
  return createPublicKey(text);
}
const readSignature = (p) => {
  const raw = readFileSync(p);
  const text = raw.toString("utf8").trim();
  // A hex or base64 envelope is accepted alongside raw DER, because detached-signature files are written by many tools.
  if (/^[0-9a-f]{128}$/i.test(text)) return Buffer.from(text, "hex");
  if (raw.length === 64) return raw;
  try {
    const b = Buffer.from(text, "base64");
    if (b.length === 64) return b;
  } catch {
    /* raw below */
  }
  return raw;
};

// ---------------------------------------------------------------------------------------------------------------
/**
 * The whole verification, as a pure function of (manifest, expectations, artifact bytes). Everything IO is injected so
 * the gate-style rejection cases are constructible without touching a repository.
 */
export function verifyExternal({ manifest, expectations, artifactRoot, archivePath, vendorRoot, signaturePath, trustRootPath }) {
  const findings = [];
  if (!manifest) findings.push(refusal("manifest-missing", "no manifest was supplied"));
  if (!expectations || expectations.schema !== EXPECTATIONS_SCHEMA) {
    findings.push(refusal("expectations-schema", `expectations schema is ${expectations?.schema}, expected ${EXPECTATIONS_SCHEMA}`));
  }
  const set = artifactRoot ? verifyArtifactSet({ artifactRoot, expected: expectations ?? {}, findings }) : (findings.push(refusal("artifact-root-missing", "no artifact root was supplied")), null);
  const man = verifyManifestIdentities({ manifest, expected: expectations ?? {}, findings, archivePath, vendorRoot });
  const sig = verifyDetachedSignature({ manifest, expected: expectations ?? {}, signaturePath, trustRootPath, findings });
  const failures = findings.filter((f) => f.level === "fail");
  return {
    schema: VERIFIER_SCHEMA,
    ok: failures.length === 0 && Boolean(man) && Boolean(set),
    manifestDigest: man?.digest ?? null,
    artifactSet: set,
    manifest: man,
    signature: sig,
    findings,
    summary: {
      checks: findings.length,
      failures: failures.length,
      failedCodes: [...new Set(failures.map((f) => f.code))].sort(),
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------
function main(argv) {
  const args = argv.slice(2);
  const opt = (name) => {
    const eq = args.find((a) => a.startsWith(`--${name}=`));
    if (eq) return eq.slice(name.length + 3);
    const i = args.indexOf(`--${name}`);
    return i >= 0 ? args[i + 1] : undefined;
  };
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`external-artifact-verify — verify a Business Terminal artifact set outside the page\n\n` +
      `  --manifest <manifest.json>       coordinated release manifest (sentient-coordinated-release-v1)\n` +
      `  --expected <expectations.json>   INDEPENDENT expected identities; must not live inside --artifact-root\n` +
      `  --artifact-root <dir>            the deployed Business Terminal build (a real dist/)\n` +
      `  --archive <tgz>                   optional: measure the candidate archive and compare it to the manifest\n` +
      `  --vendor-root <dir>               optional: verify the backend's vendored package bytes\n` +
      `  --signature <file> --trust-root <key  the detached Ed25519 signature and the PINNED public key\n` +
      `  --receipt <out.json>              write a machine-readable receipt\n\n` +
      `Exit 0 verified, 1 refused, 2 cannot establish an independent verification.\n`);
    return 0;
  }

  const manifestPath = opt("manifest");
  const expectedPath = opt("expected");
  const artifactRoot = opt("artifact-root");
  const receiptPath = opt("receipt");
  const asJson = args.includes("--json");

  const missing = [["manifest", manifestPath], ["expected", expectedPath], ["artifact-root", artifactRoot]].filter(([, v]) => !v);
  if (missing.length) {
    console.error(`external-artifact-verify: missing required ${missing.map(([n]) => `--${n}`).join(", ")} (see --help)`);
    return 2;
  }
  const violation = independenceViolation(expectedPath, artifactRoot);
  if (violation) {
    console.error(`external-artifact-verify: INDEPENDENCE VIOLATION — ${violation}. An expectation taken from the origin being verified establishes nothing.`);
    if (receiptPath) {
      mkdirSync(dirname(resolve(receiptPath)), { recursive: true });
      writeFileSync(resolve(receiptPath), `${JSON.stringify({ schema: VERIFIER_SCHEMA, ok: false, independenceViolation: violation, at: new Date().toISOString() }, null, 2)}\n`);
    }
    return 2;
  }
  for (const [name, p] of [["manifest", manifestPath], ["expected", expectedPath]]) {
    if (!existsSync(p)) {
      console.error(`external-artifact-verify: --${name} ${p} does not exist`);
      return 2;
    }
  }

  const result = verifyExternal({
    manifest: readJson(manifestPath),
    expectations: readJson(expectedPath),
    artifactRoot: resolve(artifactRoot),
    archivePath: opt("archive") ? resolve(opt("archive")) : undefined,
    vendorRoot: opt("vendor-root") ? resolve(opt("vendor-root")) : undefined,
    signaturePath: opt("signature") ? resolve(opt("signature")) : undefined,
    trustRootPath: opt("trust-root") ? resolve(opt("trust-root")) : undefined,
  });

  const receipt = { ...result, at: new Date().toISOString(), manifestPath: posix(resolve(manifestPath)), expectedPath: posix(resolve(expectedPath)), artifactRoot: posix(resolve(artifactRoot)) };
  if (receiptPath) {
    mkdirSync(dirname(resolve(receiptPath)), { recursive: true });
    writeFileSync(resolve(receiptPath), `${JSON.stringify(receipt, null, 2)}\n`);
  }
  if (asJson) {
    process.stdout.write(`${JSON.stringify(receipt, null, 2)}\n`);
  } else {
    for (const f of result.findings) console.log(`${f.level === "fail" ? "FAIL" : "note"}  [${f.code}] ${f.detail}`);
    console.log(`\nexternal artifact verification ${result.ok ? "VERIFIED" : "REFUSED"} — ${result.summary.failures} failure(s)` +
      `${result.summary.failedCodes.length ? ` (${result.summary.failedCodes.join(", ")})` : ""}, manifest ${String(result.manifestDigest).slice(0, 16)}…, ` +
      `artifact set ${String(result.artifactSet?.buildId).slice(0, 16)}…`);
  }
  return result.ok ? 0 : 1;
}

if (process.argv[1] && process.argv[1].endsWith("external-artifact-verify.mjs")) {
  process.exitCode = main(process.argv);
}

/** Re-exported so a caller verifies against the SAME digest definition the gate uses, never a second one. */
export { canonicalize, manifestDigest };
