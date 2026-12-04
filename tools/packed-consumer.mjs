// Packs the package, installs the TARBALL into a fresh temporary project and runs
// the suite against the installed copy (not the source tree).
//
// SMAX-007 — why this file is named `packed-consumer.mjs` and no longer builds in place.
//
// `npm run build` runs tools/clean.mjs, which deletes `dist/`, and the unit suite imports `dist/`
// through the package export map. Node's default test discovery (`**/*.test.mjs`, `**/test-*.mjs`,
// `**/*-test.mjs`, `**/test/**`) used to run this tool as part of a bare `node --test`, so the tool
// rebuilt `dist/` underneath tests that were importing it and produced transient
// ERR_MODULE_NOT_FOUND. Retrying imports would hide that; the fault is structural, so the fix is:
//
//   1. this filename matches no discovery pattern, so only `npm run test:packed` executes it, and
//      the documented serial order is `npm run test:all` (unit gate first, this second);
//   2. it builds a COPY of the sources in a temporary directory and packs from that copy, so even
//      an explicit run cannot delete or rewrite the checkout's `dist/` while anything imports it.
//
// The receipt below is deleted before any work starts and written only after the packed suite has
// actually passed, so an interrupted or failed run cannot leave behind a file that reads as success.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const receipt = join(repo, ".packed-consumer-receipt.json");
const sh = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, stdio: "inherit", shell: process.platform === "win32" });
const temp = (prefix) => mkdtempSync(join(tmpdir(), prefix));

const flag = (name) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : null;
};
/**
 * SMAX-007 CORRESPONDENCE — what this harness must be able to prove.
 *
 * This harness packs a COPY of the tree, so it does not claim to reproduce the release archive's tar container. What it
 * must prove is that the bytes a consumer receives are the intended bytes: the same MEMBERS, each with the same
 * content. That is exactly what `memberDigest` measures — sorted `path<TAB>sha256` over the archive's members — and it
 * is independent of tar metadata (mtime, mode, member order, gzip header), which is why two archives can share a member
 * digest while their file SHA-256 differs.
 *
 * Before this existed the harness reported only its own tarball SHA-256, which differed from the release archive and
 * was left unexplained (SMAX-007). A digest that is merely DIFFERENT says nothing about whether the harness tested the
 * intended package; a MEMBER-level comparison does, and it names the member when it does not match.
 */
const memberDigest = (tarball) => {
  const list = execFileSync("tar", ["--force-local", "-tzf", tarball], { encoding: "utf8" }).split("\n").filter(Boolean);
  const members = list.filter((p) => !p.endsWith("/")).sort();
  const rows = members.map((p) => {
    const bytes = execFileSync("tar", ["--force-local", "-xzOf", tarball, p], { maxBuffer: 256 * 1024 * 1024 });
    return `${p}\t${createHash("sha256").update(bytes).digest("hex")}`;
  });
  return { members, rows, digest: createHash("sha256").update(rows.join("\n")).digest("hex") };
};

/**
 * Compare a packed archive with the archive it is supposed to correspond to. One implementation, used both by the
 * harness below and by `--digest-only`, so the rejection path is executable without paying for a build.
 * Returns `{ ok, message }`; `ok:false` lists the members whose presence or bytes differ.
 */
const correspondence = (packed, expectedArchivePath, expectedDigest) => {
  const expected = expectedArchivePath ? memberDigest(resolve(expectedArchivePath)) : null;
  const want = expected ? expected.digest : expectedDigest;
  if (want === packed.digest) return { ok: true, message: `member digest matches (${packed.digest})`, want };
  const differing = expected
    ? [
        ...expected.rows.filter((r) => !packed.rows.includes(r)).map((r) => `expected-only  ${r}`),
        ...packed.rows.filter((r) => !expected.rows.includes(r)).map((r) => `packed-only    ${r}`),
      ]
    : [];
  const setEqual = expected ? expected.members.length === packed.members.length : null;
  return {
    ok: false,
    want,
    message:
      `packed archive does not correspond to the expected archive.\n` +
      `  packed   memberDigest ${packed.digest} (${packed.members.length} members)\n` +
      `  expected memberDigest ${want}${expected ? ` (${expected.members.length} members)` : ""}\n` +
      `  member SET equal: ${setEqual === null ? "unknown (a digest was supplied, not an archive)" : setEqual}\n` +
      (differing.length ? `  differing members (path<TAB>sha256):\n    ${differing.join("\n    ")}` : "  no member differs in presence or content"),
  };
};

// A receipt from an earlier run must never be mistaken for this run's result.
rmSync(receipt, { force: true });

// `--digest-only <tarball>`: measure an existing archive and exit, with no rebuild. This is the C3 form — it compares
// two archives rather than an archive against a claim about how it was built. Add `--expect-archive <tgz>` or
// `--expect-member-digest <hex>` to make it an assertion (exit 1 on mismatch).
const digestOnly = flag("digest-only");
if (digestOnly) {
  const target = resolve(digestOnly);
  const md = memberDigest(target);
  const sha = createHash("sha256").update(readFileSync(target)).digest("hex");
  const expectedArchive = flag("expect-archive");
  const expectedDigest = flag("expect-member-digest");
  const verdict = expectedArchive || expectedDigest ? correspondence(md, expectedArchive, expectedDigest) : null;
  console.log(
    JSON.stringify(
      { archive: target, sha256: sha, members: md.members.length, memberDigest: md.digest, correspondence: verdict ? { ok: verdict.ok, expected: verdict.want } : null },
      null,
      2,
    ),
  );
  if (verdict && !verdict.ok) {
    console.error(verdict.message);
    process.exit(1);
  }
  process.exit(0);
}

/** Copied into the isolated build tree. `dist` is excluded so the build starts from nothing. */
const NOT_COPIED = new Set(["node_modules", "dist", ".git"]);

const buildDir = temp("sentient-security-build-");
const packDir = temp("sentient-security-pack-");
let consumer = null;

try {
  // 1. An isolated copy of the sources.
  for (const entry of readdirSync(repo)) {
    if (NOT_COPIED.has(entry)) continue;
    cpSync(join(repo, entry), join(buildDir, entry), { recursive: true });
  }
  // The copy shares this checkout's dependency tree (one install, no supply-chain surprise).
  symlinkSync(join(repo, "node_modules"), join(buildDir, "node_modules"), process.platform === "win32" ? "junction" : "dir");

  // 2. Build and pack where nothing else imports the output. The checkout's `dist/` is untouched.
  sh("npm", ["run", "build"], buildDir);
  sh("npm", ["pack", "--ignore-scripts", "--pack-destination", packDir], buildDir);
  const tarball = join(packDir, readdirSync(packDir).find((f) => f.endsWith(".tgz")));

  // 3. A clean consumer: only the installed package, the public test fixtures and the two suites.
  consumer = temp("sentient-security-consumer-");
  writeFileSync(join(consumer, "package.json"), JSON.stringify({ name: "consumer", private: true, type: "module" }));
  sh("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", tarball], consumer);
  mkdirSync(join(consumer, "test"));
  for (const f of ["legacy-parity.test.mjs", "negative.test.mjs", "scenarios.mjs"]) cpSync(join(repo, "test", f), join(consumer, "test", f));
  cpSync(join(repo, "test", "vectors"), join(consumer, "test", "vectors"), { recursive: true });
  // negative.test.mjs reaches into dist/internal for one helper; map it to the installed package.
  mkdirSync(join(consumer, "dist", "internal"), { recursive: true });
  writeFileSync(join(consumer, "dist", "internal", "time.js"), 'export * from "../../node_modules/@sentient012/security/dist/internal/time.js";\n');
  // legacy-parity.test.mjs and scenarios.mjs import the test-vector helpers from dist/testing (shipped in the package).
  mkdirSync(join(consumer, "dist", "testing"), { recursive: true });
  writeFileSync(join(consumer, "dist", "testing", "index.js"), 'export * from "../../node_modules/@sentient012/security/dist/testing/index.js";\n');

  sh("node", ["--test", "test/legacy-parity.test.mjs", "test/negative.test.mjs"], consumer);

  const digest = createHash("sha256").update(readFileSync(tarball)).digest("hex");
  const packed = memberDigest(tarball);
  console.log(`packed archive ${tarball.replace(/^.*[\\/]/, "")}: sha256 ${digest}, ${packed.members.length} members, memberDigest ${packed.digest}`);

  // Correspondence against the archive this harness is supposed to be standing in for. Supplied by the caller, never
  // inferred from this run: an expected value read out of the run itself would assert nothing.
  const expectedArchive = flag("expect-archive");
  const expectedDigest = flag("expect-member-digest");
  if (expectedArchive || expectedDigest) {
    const verdict = correspondence(packed, expectedArchive, expectedDigest);
    if (!verdict.ok) throw new Error(`${verdict.message}\n  packed sha256 ${digest}`);
    console.log(`correspondence: ${verdict.message}`);
  } else {
    console.log("correspondence: no --expect-archive/--expect-member-digest supplied; member digest recorded but NOT asserted");
  }

  // Only a run that reached this point leaves a receipt.
  writeFileSync(
    receipt,
    JSON.stringify(
      {
        ok: true,
        archive: tarball.replace(/^.*[\\/]/, ""),
        sha256: digest,
        members: packed.members.length,
        memberDigest: packed.digest,
        memberDigestAsserted: Boolean(expectedArchive || expectedDigest),
        node: process.version,
        at: new Date().toISOString(),
      },
      null,
      2,
    ) + "\n",
  );
  console.log(`packed-package tests passed against ${tarball} (sha256 ${digest})`);
} finally {
  rmSync(buildDir, { recursive: true, force: true });
  rmSync(packDir, { recursive: true, force: true });
  if (consumer) rmSync(consumer, { recursive: true, force: true });
}
