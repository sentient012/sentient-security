/*
 * B5 / SMAX-014 residual — the EXTERNAL artifact verifier, exercised as a SUBPROCESS.
 *
 * Every case here runs `node tools/external-artifact-verify.mjs` in a child process and asserts the CHILD'S EXIT CODE.
 * That matters: a verifier that can only be shown to reject by inspecting its source, or by calling one of its own
 * functions, has not been shown to refuse anything. A release pipeline consumes an exit code.
 *
 * The artifacts are REAL: the Business Terminal build in `sentient-website/dist` (produced by
 * `npm run build`, 268 identified code/markup files), the real coordinated manifest in `npm-release/`, and the real
 * vendored package under `sentient-website/supabase/functions/_vendor/security-0.14.2`. Nothing is a mock artifact,
 * and the only synthetic material is the signing authority — which must be synthetic, because the founder's release
 * root is not available to a test and must never be.
 *
 * FIXTURE IDENTITY (Category J / CJV final closure). The fixture constants name the CURRENT candidate, 0.14.2, and the
 * manifest generated for it. Two HISTORICAL fixtures are kept on purpose, because a verifier that only ever sees one
 * version cannot be shown to detect a mixture: the backend's 0.10.0 vendored copy and the published 0.12.0 archive are
 * each internally consistent with themselves and wrong for a 0.14.2 release, so the mixed-version case still exercises
 * a real mismatch rather than a synthetic one. Before this correction the constants still pointed at the retired 0.13.0
 * vendor directory, which the website deleted in CRV-01 (59d96e3), so all 19 cases skipped instead of running.
 *
 * The signing authority is an Ed25519 keypair generated in the test. That is deliberate: this test proves the
 * VERIFIER's behaviour, not the continuity of a production signing root (Category D).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const VERIFIER = join(repo, "tools", "external-artifact-verify.mjs");
const DIST = "D:/Sentient/sentient-website/dist";
const WEBSITE = "D:/Sentient/sentient-website";
// Category J / CJV final closure: the CURRENT coordinated manifest, the candidate archive it describes, and the
// vendored Edge copy of the same package. Earlier manifests (category-c3, the I11 dry runs, category-i) are preserved
// as history, but each pins the vendor digests of the build that existed then, so none of them can describe the
// artifacts that exist now. This is the same rule the C3 note recorded: the manifest a verifier is pointed at must
// describe the bytes actually present, and pointing the verifier at the current manifest is what proves the vendor
// matches the release.
const MANIFEST = "D:/Sentient/npm-release/release-manifest-0.14.2-category-j-cjv-final-closure.json";
const ARCHIVE = "D:/Sentient/npm-release/candidate-0.14.2-category-j-crv01-closure/sentient012-security-0.14.2.tgz";
const VENDOR = join(WEBSITE, "supabase", "functions", "_vendor", "security-0.14.2");
// HISTORICAL, kept deliberately: the backend's oldest vendored copy, used only by the mixed-version case below.
const VENDOR_OLD = join(WEBSITE, "supabase", "functions", "_vendor", "security-0.10.0");

const skipReason = [
  !existsSync(DIST) || !existsSync(join(DIST, "build-identity.json")) ? "no Business Terminal build (sentient-website/dist)" : null,
  !existsSync(MANIFEST) ? "no coordinated release manifest" : null,
  !existsSync(VENDOR) ? "no vendored 0.14.2 package" : null,
].filter(Boolean)[0] ?? false;

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));

/** One throwaway root outside every repository: the expectations channel, keys, signatures and receipts live here. */
const work = skipReason ? null : mkdtempSync(join(tmpdir(), "sentient-extverify-"));
let artifactRoot = null;
let expectationsPath = null;
let manifestPath = null;
let trustRootPath = null;
let signaturePath = null;
let pinned = null;
let attacker = null;
let templateIdentity = null;
let templateExpectations = null;

/** A signing authority. Synthetic by construction: no production material is reachable from here. */
function authority(name) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" });
  const file = join(work, `${name}.pem`);
  writeFileSync(file, pem);
  return { name, file, pem, privateKey, sha256: sha256(readFileSync(file)) };
}

/** The detached signature over the RAW manifest-digest bytes, which is the contract documented in the tool. */
function signManifest(manifest, key, out) {
  const digestHex = templateDigest(manifest);
  writeFileSync(out, sign(null, Buffer.from(digestHex, "hex"), key.privateKey));
  return out;
}

/** Imported rather than reimplemented: one digest definition in the whole campaign. */
let digestFn = null;
function templateDigest(manifest) {
  if (!digestFn) throw new Error("digest function not loaded");
  return digestFn(manifest);
}

function expectations(overrides = {}) {
  return { ...templateExpectations, ...overrides };
}
function writeExpectations(value, name = "expectations.json") {
  const file = join(work, name);
  writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
  return file;
}

/** Run the verifier as a real child process and return everything a reviewer needs to judge the outcome. */
function run(args) {
  const receipt = join(work, `receipt-${Math.random().toString(16).slice(2)}.json`);
  const result = spawnSync(process.execPath, [VERIFIER, ...args, "--receipt", receipt], { encoding: "utf8", cwd: repo });
  const parsed = existsSync(receipt) ? readJson(receipt) : null;
  return { status: result.status, stdout: result.stdout ?? "", stderr: result.stderr ?? "", receipt: parsed };
}
const baseArgs = () => ["--manifest", manifestPath, "--expected", expectationsPath, "--artifact-root", artifactRoot];

/** Mutate one file in place and always restore the exact original bytes, so cases cannot influence each other. */
function withMutated(file, transform, body) {
  const full = join(artifactRoot, file);
  const original = readFileSync(full);
  try {
    const next = transform(original);
    writeFileSync(full, next);
    return body(next);
  } finally {
    writeFileSync(full, original);
  }
}

test.before(async () => {
  if (skipReason) return;
  const mod = await import(new URL("../tools/external-artifact-verify.mjs", import.meta.url).href);
  digestFn = mod.manifestDigest;

  // One copy of the real build, reused by every case. 103 MiB is copied once, not fourteen times.
  artifactRoot = join(work, "dist");
  cpSync(DIST, artifactRoot, { recursive: true });

  templateIdentity = readJson(join(artifactRoot, "build-identity.json"));
  const manifest = readJson(MANIFEST);
  const digest = mod.manifestDigest(manifest);
  const workers = Object.fromEntries(
    templateIdentity.files.filter(([f]) => /^assets\/frameCryptoWorker-[^/]+\.js$/.test(f)),
  );
  const indexDigest = Object.fromEntries(templateIdentity.files)["index.html"];

  pinned = authority("release-root");
  attacker = authority("untrusted-root");
  manifestPath = join(work, "manifest.json");
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  trustRootPath = pinned.file;
  signaturePath = signManifest(manifest, pinned, join(work, "manifest.sig"));

  templateExpectations = {
    schema: "sentient-external-verification-expectations-v1",
    manifestDigest: digest,
    commit: manifest.payload.security.commit,
    package: { name: manifest.payload.security.package.name, version: manifest.payload.security.package.version },
    approvedRelease: manifest.release,
    minApprovedRelease: manifest.release,
    trustRootSha256: pinned.sha256,
    hostSha256: manifest.payload.native.hostBundleSha256,
    buildId: templateIdentity.buildId,
    entrypoint: "index.html",
    entrypointSha256: indexDigest,
    workers,
  };
  expectationsPath = writeExpectations(templateExpectations);
});

test.after(() => {
  if (work) rmSync(work, { recursive: true, force: true });
});

// -------------------------------------------------------------------------------------------------------------
test("B5 external verifier: a valid approved artifact set verifies (exit 0)", { skip: skipReason }, () => {
  const r = run([...baseArgs(), "--signature", signaturePath, "--trust-root", trustRootPath, "--archive", ARCHIVE, "--vendor-root", VENDOR]);
  assert.equal(r.status, 0, `expected exit 0, got ${r.status}: ${r.stdout}${r.stderr}`);
  assert.equal(r.receipt.ok, true);
  // The artifact set really was measured, not just described.
  assert.equal(r.receipt.artifactSet.declaredFiles, templateIdentity.files.length);
  assert.equal(r.receipt.artifactSet.verifiedFiles, templateIdentity.files.length);
  assert.equal(r.receipt.artifactSet.workers.length, Object.keys(templateExpectations.workers).length);
  assert.equal(r.receipt.signature.ok, true);
  assert.equal(r.receipt.signature.keyType, "ed25519");
  assert.equal(r.receipt.manifest.archiveMeasured, sha256(readFileSync(ARCHIVE)));
  assert.equal(r.receipt.manifest.vendorMeasured.matched, r.receipt.manifest.vendorMeasured.entries);
});

test("B5 external verifier: the legitimate current artifact set verifies with no optional inputs (exit 0)", { skip: skipReason }, () => {
  const r = run(baseArgs());
  assert.equal(r.status, 0, `expected exit 0, got ${r.status}: ${r.stdout}${r.stderr}`);
  // Without a signature supplied the verifier says so instead of implying an authority was checked.
  assert.equal(r.receipt.signature.checked, false);
  assert.ok(r.receipt.findings.some((f) => f.code === "signature-absent"));
});

test("B5 external verifier: a modified worker chunk is refused", { skip: skipReason }, () => {
  const worker = Object.keys(templateExpectations.workers)[0];
  withMutated(worker, (b) => Buffer.concat([b, Buffer.from("\n/* injected */\n")]), () => {
    const r = run(baseArgs());
    assert.equal(r.status, 1, `expected refusal, got ${r.status}: ${r.stdout}${r.stderr}`);
    const codes = r.receipt.summary.failedCodes;
    assert.ok(codes.includes("artifact-digest"), `artifact-digest missing from ${codes}`);
    assert.ok(codes.includes("worker-digest"), `worker-digest missing from ${codes}`);
  });
});

test("B5 external verifier: a modified entry point is refused", { skip: skipReason }, () => {
  withMutated("index.html", (b) => Buffer.concat([b, Buffer.from("<!-- injected -->\n")]), () => {
    const r = run(baseArgs());
    assert.equal(r.status, 1);
    const codes = r.receipt.summary.failedCodes;
    assert.ok(codes.includes("entrypoint-digest") || codes.includes("artifact-digest"), `got ${codes}`);
  });
});

test("B5 external verifier: a modified JavaScript asset is refused", { skip: skipReason }, () => {
  const asset = templateIdentity.files.map(([f]) => f).filter((f) => /^assets\/.*\.js$/.test(f) && !/frameCryptoWorker/.test(f))[0];
  assert.ok(asset, "the build has at least one non-worker JS asset");
  withMutated(asset, (b) => Buffer.concat([b, Buffer.from(";globalThis.pwned=1;\n")]), () => {
    const r = run(baseArgs());
    assert.equal(r.status, 1);
    assert.ok(r.receipt.summary.failedCodes.includes("artifact-digest"), `got ${r.receipt.summary.failedCodes}`);
  });
});

test("B5 external verifier: a missing required artifact is refused", { skip: skipReason }, () => {
  const victim = join(artifactRoot, "assets", "App-" + "missing-test.js");
  // Choose a file the descriptor declares, remove it, put it back byte-identically.
  const declared = templateIdentity.files.map(([f]) => f).filter((f) => f.startsWith("assets/") && f.endsWith(".js"));
  const target = declared.find((f) => !/frameCryptoWorker/.test(f)) ?? declared[0];
  const full = join(artifactRoot, target);
  const original = readFileSync(full);
  try {
    rmSync(full);
    const r = run(baseArgs());
    assert.equal(r.status, 1);
    assert.ok(r.receipt.summary.failedCodes.includes("artifact-missing"), `got ${r.receipt.summary.failedCodes}`);
  } finally {
    writeFileSync(full, original);
  }
  void victim;
});

test("B5 external verifier: an unexpected artifact where prohibited is refused", { skip: skipReason }, () => {
  const extra = join(artifactRoot, "assets", "injected-BACKDOOR.js");
  try {
    writeFileSync(extra, "globalThis.exfiltrate=1;\n");
    const r = run(baseArgs());
    assert.equal(r.status, 1);
    assert.ok(r.receipt.summary.failedCodes.includes("artifact-unexpected"), `got ${r.receipt.summary.failedCodes}`);
  } finally {
    rmSync(extra, { force: true });
  }
});

test("B5 external verifier: a wrong package identity is refused", { skip: skipReason }, () => {
  const file = writeExpectations(expectations({ package: { name: "@sentient012/security", version: "0.12.0" } }), "exp-package.json");
  const r = run(["--manifest", manifestPath, "--expected", file, "--artifact-root", artifactRoot]);
  assert.equal(r.status, 1);
  assert.ok(r.receipt.summary.failedCodes.includes("package-version"), `got ${r.receipt.summary.failedCodes}`);
});

test("B5 external verifier: a wrong source identity is refused", { skip: skipReason }, () => {
  const file = writeExpectations(expectations({ commit: "0".repeat(40) }), "exp-commit.json");
  const r = run(["--manifest", manifestPath, "--expected", file, "--artifact-root", artifactRoot]);
  assert.equal(r.status, 1);
  assert.ok(r.receipt.summary.failedCodes.includes("source-identity"), `got ${r.receipt.summary.failedCodes}`);
});

test("B5 external verifier: an incorrect expected manifest digest is refused", { skip: skipReason }, () => {
  const file = writeExpectations(expectations({ manifestDigest: "f".repeat(64) }), "exp-digest.json");
  const r = run(["--manifest", manifestPath, "--expected", file, "--artifact-root", artifactRoot]);
  assert.equal(r.status, 1);
  assert.ok(r.receipt.summary.failedCodes.includes("manifest-digest"), `got ${r.receipt.summary.failedCodes}`);
});

test("B5 external verifier: a modified manifest is refused even with a valid signature over the ORIGINAL", { skip: skipReason }, () => {
  const manifest = readJson(manifestPath);
  const tampered = JSON.parse(JSON.stringify(manifest));
  tampered.payload.security.package.version = "0.14.3";
  const tamperedPath = join(work, "manifest-tampered.json");
  writeFileSync(tamperedPath, `${JSON.stringify(tampered, null, 2)}\n`);
  const r = run(["--manifest", tamperedPath, "--expected", expectationsPath, "--artifact-root", artifactRoot, "--signature", signaturePath, "--trust-root", trustRootPath]);
  assert.equal(r.status, 1);
  const codes = r.receipt.summary.failedCodes;
  assert.ok(codes.includes("manifest-digest"), `got ${codes}`);
  assert.ok(codes.includes("package-version"), `got ${codes}`);
  assert.ok(codes.includes("signature"), `the signature is over the original digest, so it must not verify: got ${codes}`);
});

test("B5 external verifier: an invalid detached signature is refused", { skip: skipReason }, () => {
  const bad = join(work, "manifest-corrupt.sig");
  const good = readFileSync(signaturePath);
  const corrupt = Buffer.from(good);
  corrupt[0] ^= 0xff;
  corrupt[corrupt.length - 1] ^= 0xff;
  writeFileSync(bad, corrupt);
  const r = run([...baseArgs(), "--signature", bad, "--trust-root", trustRootPath]);
  assert.equal(r.status, 1);
  assert.ok(r.receipt.summary.failedCodes.includes("signature"), `got ${r.receipt.summary.failedCodes}`);
});

test("B5 external verifier: a wrong signer (a valid signature by an unpinned key) is refused", { skip: skipReason }, () => {
  const manifest = readJson(manifestPath);
  const foreign = signManifest(manifest, attacker, join(work, "attacker.sig"));
  const r = run([...baseArgs(), "--signature", foreign, "--trust-root", trustRootPath]);
  assert.equal(r.status, 1, "a signature by a key the independent channel does not pin must not authorize anything");
  assert.ok(r.receipt.summary.failedCodes.includes("signature"), `got ${r.receipt.summary.failedCodes}`);
});

test("B5 external verifier: an unauthorized trust-root substitution is refused by the pin", { skip: skipReason }, () => {
  // The attacker signs with their own key and hands over their own public key. Both are internally consistent; only
  // the independently pinned digest of the trusted root can catch this.
  const manifest = readJson(manifestPath);
  const foreign = signManifest(manifest, attacker, join(work, "attacker2.sig"));
  const r = run([...baseArgs(), "--signature", foreign, "--trust-root", attacker.file]);
  assert.equal(r.status, 1);
  assert.ok(r.receipt.summary.failedCodes.includes("trust-root"), `got ${r.receipt.summary.failedCodes}`);

  // And the substitution is also refused when the attacker merely swaps the key file but the pin is absent.
  const unpinned = writeExpectations(expectations({ trustRootSha256: undefined }), "exp-unpinned.json");
  const r2 = run(["--manifest", manifestPath, "--expected", unpinned, "--artifact-root", artifactRoot, "--signature", foreign, "--trust-root", attacker.file]);
  assert.equal(r2.status, 1);
  assert.ok(r2.receipt.summary.failedCodes.includes("trust-root-expectation-missing"), `got ${r2.receipt.summary.failedCodes}`);
});

test("B5 external verifier: a stale approved release is refused", { skip: skipReason }, () => {
  // 0.13.0 is genuinely a superseded release now: the manifest claims 0.14.2 and the independent floor is higher, so
  // the approval floor refuses a replay of the older release rather than the current one.
  const file = writeExpectations(expectations({ approvedRelease: "0.13.0", minApprovedRelease: "0.99.0" }), "exp-stale.json");
  const r = run(["--manifest", manifestPath, "--expected", file, "--artifact-root", artifactRoot]);
  assert.equal(r.status, 1);
  assert.ok(r.receipt.summary.failedCodes.includes("release-stale"), `got ${r.receipt.summary.failedCodes}`);
});

test("B5 external verifier: mixed-version artifacts are refused", { skip: skipReason }, () => {
  // A 0.14.2 manifest verified against the backend's 0.10.0 vendored package: the artifact set and the manifest are
  // each internally consistent, and the mixture is what is wrong.
  const older = existsSync(VENDOR_OLD) ? VENDOR_OLD : null;
  if (!older) {
    assert.ok(true, "no older vendored package on disk; the archive half of this case still runs below");
  } else {
    const r = run([...baseArgs(), "--vendor-root", older]);
    assert.equal(r.status, 1);
    const codes = r.receipt.summary.failedCodes;
    assert.ok(codes.includes("vendor-digest") || codes.includes("vendor-entry-missing"), `got ${codes}`);
  }
  // The published 0.12.0 archive measured against the 0.14.2 manifest.
  const published = "D:/Sentient/npm-release/sentient012-security-0.12.0-final-native-boundary.tgz";
  if (existsSync(published)) {
    const r = run([...baseArgs(), "--archive", published]);
    assert.equal(r.status, 1);
    assert.ok(r.receipt.summary.failedCodes.includes("archive-digest"), `got ${r.receipt.summary.failedCodes}`);
  }
});

test("B5 external verifier: an expectation taken from the origin being verified is refused outright (exit 2)", { skip: skipReason }, () => {
  // The origin hands over its own expectations document. This is the defect the tool exists to remove, so it is not a
  // failed check — the verification is refused before any check runs.
  const inside = join(artifactRoot, "expectations-from-origin.json");
  writeFileSync(inside, `${JSON.stringify(templateExpectations, null, 2)}\n`);
  try {
    const r = run(["--manifest", manifestPath, "--expected", inside, "--artifact-root", artifactRoot]);
    assert.equal(r.status, 2, `expected exit 2, got ${r.status}: ${r.stdout}${r.stderr}`);
    assert.match(`${r.stdout}${r.stderr}`, /INDEPENDENCE VIOLATION/);
    assert.ok(r.receipt.independenceViolation, "the receipt records the violation");
  } finally {
    rmSync(inside, { force: true });
  }
});

test("B5 external verifier: usage without an independent expectation is refused (exit 2)", { skip: skipReason }, () => {
  const r = spawnSync(process.execPath, [VERIFIER, "--manifest", manifestPath, "--artifact-root", artifactRoot], { encoding: "utf8", cwd: repo });
  assert.equal(r.status, 2, `expected exit 2, got ${r.status}`);
  assert.match(`${r.stdout}${r.stderr}`, /missing required --expected/);
});

test("B5 external verifier: conformance — the artifact-set digest definition matches the producer's", { skip: skipReason }, async () => {
  // The verifier reimplements `canonicalBody` from the website's scripts/build-identity.mjs so it can run without that
  // checkout. This asserts the two agree on the REAL shipped build identity, so a producer change breaks this test
  // instead of silently making every verification a refusal.
  const producer = await import(new URL("file:///D:/Sentient/sentient-website/scripts/build-identity.mjs").href);
  const identity = readJson(join(artifactRoot, "build-identity.json"));
  assert.equal(producer.BUILD_IDENTITY_SCHEMA, "sentient-build-identity-1");
  const producerBody = producer.canonicalBody(identity);
  const mod = await import(new URL("../tools/external-artifact-verify.mjs", import.meta.url).href);
  assert.equal(mod.buildIdentityBody(identity), producerBody, "the verifier's canonical body drifted from the producer's");
  assert.equal(mod.buildIdentityId(identity), identity.buildId, "the shipped buildId must recompute to itself");
});
