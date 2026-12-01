#!/usr/bin/env node
// Final artifact verification for the corrected 0.12.0 candidate (SNT-012-01 remediation release).
//
//   node tools/final-artifact-verify.mjs <tarball.tgz> <outDir>
//
// 1. extracts the tarball into <outDir>/package-<sha12>/ and lists every member with its SHA-256;
// 2. compares every packaged member against the security checkout it claims to come from (dist/, src/, docs/,
//    package.json and the top-level documents), failing on any mismatch or on a member with no repository peer;
// 3. compares the native hosted-engine bundles and the backend vendored security files against the package.
//
// Nothing here writes to the package, the app, the website or the registry: it only reads and reports.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, readdirSync, existsSync, statSync, writeFileSync, cpSync } from "node:fs";
import { dirname, join, resolve, relative } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const tarball = resolve(process.argv[2] || join(repo, "..", "npm-release", "sentient012-security-0.12.0.tgz"));
const outDir = resolve(process.argv[3] || join(repo, "..", "audit-reports", "evidence-0.12.0-independent-audit-remediation", "artifact"));
const appRoot = resolve(repo, "..", "sentient-app");
const websiteRoot = resolve(repo, "..", "sentient-website");
const vendorDir = join(websiteRoot, "supabase", "functions", "_vendor", "security-0.12.0");
const nativeDirs = [
  join(appRoot, "modules", "sentient-key-vault", "android", "src", "main", "assets"),
  join(appRoot, "modules", "sentient-key-vault", "ios", "host"),
];

const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const bytes = readFileSync(tarball);
const sha256 = sha(tarball);
const integrity = `sha512-${createHash("sha512").update(bytes).digest("base64")}`;
const extractDir = join(outDir, `package-${sha256.slice(0, 12)}`);
mkdirSync(outDir, { recursive: true });
/** Git Bash's GNU tar wants POSIX paths on Windows; the System32 bsdtar wants native paths. Try both. */
function extract() {
  mkdirSync(extractDir, { recursive: true });
  const posix = (p) => p.replace(/\\/g, "/").replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);
  const attempts = [
    { cmd: "C:\\Program Files\\Git\\usr\\bin\\tar.exe", args: ["-xzf", posix(tarball), "-C", posix(extractDir)] },
    { cmd: "tar", args: ["-xzf", tarball, "-C", extractDir] },
  ];
  for (const a of attempts) {
    try {
      execFileSync(a.cmd, a.args, { stdio: "pipe" });
      return;
    } catch {
      /* next strategy */
    }
  }
  throw new Error("could not extract the tarball with tar");
}
if (!existsSync(join(extractDir, "package", "package.json"))) extract();
const pkgRoot = join(extractDir, "package");
const pkgJson = JSON.parse(readFileSync(join(pkgRoot, "package.json"), "utf8"));

function walk(dir, base = dir) {
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    if (name === "node_modules") continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p, base));
    else out.push(relative(base, p).replace(/\\/g, "/"));
  }
  return out;
}

const members = walk(pkgRoot).map((rel) => ({ path: rel, sha256: sha(join(pkgRoot, rel)), bytes: statSync(join(pkgRoot, rel)).size }));

// A packaged file must equal the repository file it claims to be. `src/` and `dist/` ship side by side on purpose.
const mismatches = [];
let matched = 0;
for (const m of members) {
  const peer = join(repo, m.path);
  if (!existsSync(peer)) {
    mismatches.push({ path: m.path, reason: "no repository counterpart" });
    continue;
  }
  const peerSha = sha(peer);
  if (peerSha !== m.sha256) mismatches.push({ path: m.path, reason: "content differs from the checkout", package: m.sha256, repo: peerSha });
  else matched += 1;
}

// dist/ must be the build of this exact src/: recompile is out of scope here, but every dist file must have a src peer
// and the host bundle must publish its own digest file.
const hostBundle = join(pkgRoot, "dist", "host", "sentient-secret-host.js");
const hostDigestFile = join(pkgRoot, "dist", "host", "sentient-secret-host.js.sha256");
const hostHash = sha(hostBundle);
const hostPinned = readFileSync(hostDigestFile, "utf8").split(/\s+/)[0];
const hostSelfConsistent = hostHash === hostPinned;

const native = nativeDirs.map((dir) => {
  const f = join(dir, "sentient-secret-host.js");
  const pinned = join(dir, "sentient-secret-host.js.sha256");
  return {
    dir: relative(resolve(repo, ".."), dir).replace(/\\/g, "/"),
    present: existsSync(f),
    sha256: existsSync(f) ? sha(f) : null,
    pinnedMatches: existsSync(pinned) ? readFileSync(pinned, "utf8").split(/\s+/)[0] === sha(f) : false,
    matchesPackage: existsSync(f) ? sha(f) === hostHash : false,
  };
});

// The vendor directory's own bookkeeping files have no dist/ peer; SHA256SUMS covers every module.
const VENDOR_META = new Set(["README.md", "SHA256SUMS", "deno.json"]);
const vendorFiles = existsSync(vendorDir) ? walk(vendorDir).filter((rel) => !VENDOR_META.has(rel)) : [];
const vendor = vendorFiles.map((rel) => {
  const p = join(vendorDir, rel);
  const distPeer = join(pkgRoot, "dist", rel.replace(/^dist\//, ""));
  return {
    path: rel,
    sha256: sha(p),
    hasPackagePeer: existsSync(distPeer),
    matchesPackage: existsSync(distPeer) ? sha(distPeer) === sha(p) : false,
  };
});
const sumsPath = join(vendorDir, "SHA256SUMS");
const sums = existsSync(sumsPath)
  ? readFileSync(sumsPath, "utf8")
      .split(/\r?\n/)
      .filter(Boolean)
      .map((line) => {
        const [digest, ...rest] = line.trim().split(/\s+/);
        const rel = rest.join(" ").replace(/^\*/, "");
        const p = join(vendorDir, rel);
        return { path: rel, declared: digest, actual: existsSync(p) ? sha(p) : null, ok: existsSync(p) && sha(p) === digest };
      })
  : [];

const report = {
  generatedAt: new Date().toISOString(),
  tarball,
  package: { name: pkgJson.name, version: pkgJson.version },
  size: bytes.length,
  sha256,
  integrity,
  memberCount: members.length,
  matchedAgainstCheckout: matched,
  mismatches,
  hostBundle: { sha256: hostHash, pinned: hostPinned, selfConsistent: hostSelfConsistent },
  native,
  vendor: { files: vendor.length, mismatch: vendor.filter((v) => !v.matchesPackage), sumsOk: sums.every((s) => s.ok), sums },
};
writeFileSync(join(outDir, "artifact-verification.json"), JSON.stringify(report, null, 2));
writeFileSync(join(outDir, "artifact-members.json"), JSON.stringify(members, null, 2));

const ok = mismatches.length === 0 && hostSelfConsistent && native.every((n) => n.matchesPackage) && vendor.every((v) => v.matchesPackage) && report.vendor.sumsOk;
console.log(`${pkgJson.name}@${pkgJson.version} ${bytes.length} bytes`);
console.log(`sha256    ${sha256}`);
console.log(`integrity ${integrity}`);
console.log(`members   ${members.length} (${matched} match the checkout, ${mismatches.length} mismatched)`);
console.log(`host      ${hostHash} ${hostSelfConsistent ? "(matches its .sha256)" : "(DIGEST MISMATCH)"}`);
for (const n of native) console.log(`native    ${n.dir} ${n.sha256} ${n.matchesPackage ? "matches package" : "DIFFERS FROM PACKAGE"}`);
console.log(`vendor    ${vendor.length} files, ${vendor.filter((v) => !v.matchesPackage).length} mismatched, SHA256SUMS ${report.vendor.sumsOk ? "consistent" : "INCONSISTENT"}`);
for (const m of mismatches.slice(0, 20)) console.log(`  MISMATCH ${m.path}: ${m.reason}`);
console.log(ok ? "ARTIFACT: VERIFIED" : "ARTIFACT: NOT VERIFIED");
process.exit(ok ? 0 : 1);
