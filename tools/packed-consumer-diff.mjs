/*
 * SMAX-007 — why does tools/packed-consumer.mjs produce a different tarball digest from the release pack?
 *
 * Instrument: build a canonical, tar-metadata-independent MEMBER DIGEST (sorted "path<TAB>sha256" lines) for each
 * archive, and compare archives by that digest. Two archives with the same member digest ship the same bytes to a
 * consumer even when the tar container differs (mtime/mode/order/gzip header). Two archives with different member
 * digests are a genuine package-correspondence defect.
 *
 * It also isolates the one flag that differs between the two pack paths, `--ignore-scripts`, by packing the SAME
 * freshly built tree twice.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const sh = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, stdio: ["ignore", "pipe", "pipe"], shell: process.platform === "win32", encoding: "utf8" });

const NOT_COPIED = new Set(["node_modules", "dist", ".git"]);

/** Canonical member digest: path + SHA-256 of the member's bytes, sorted. Independent of the tar container. */
export function memberDigest(tarball) {
  // `--force-local` must precede the short bundle: `-tzf X` makes `-f` consume the next argument.
  const list = execFileSync("tar", ["--force-local", "-tzf", tarball], { encoding: "utf8" }).split("\n").filter(Boolean);
  const members = list.filter((p) => p.endsWith("/") === false);
  const rows = [];
  for (const p of members.sort()) {
    const bytes = execFileSync("tar", ["--force-local", "-xzOf", tarball, p], { maxBuffer: 256 * 1024 * 1024 });
    rows.push(`${p}\t${createHash("sha256").update(bytes).digest("hex")}`);
  }
  return { members: members.sort(), rows, digest: createHash("sha256").update(rows.join("\n")).digest("hex"), count: members.length };
}

/** Build an isolated copy exactly the way tools/packed-consumer.mjs does, and pack it. */
function buildAndPack(packArgs, label) {
  const buildDir = mkdtempSync(join(tmpdir(), "smax007-build-"));
  const packDir = mkdtempSync(join(tmpdir(), "smax007-pack-"));
  // Source copy WITHOUT node_modules (a junction there would follow into the checkout) — the harness symlinks it, which
  // npm pack never inspects. For a build we need the dependency tree, so link it.
  for (const entry of readdirSync(repo)) {
    if (NOT_COPIED.has(entry)) continue;
    cpSync(join(repo, entry), join(buildDir, entry), { recursive: true });
  }
  execFileSync("cmd", ["/c", "mklink", "/J", join(buildDir, "node_modules"), join(repo, "node_modules")], { stdio: "ignore" });
  sh("npm", ["run", "build"], buildDir);
  sh("npm", ["pack", ...packArgs, "--pack-destination", packDir], buildDir);
  const tarball = join(packDir, readdirSync(packDir).find((f) => f.endsWith(".tgz")));
  const sha256 = createHash("sha256").update(readFileSync(tarball)).digest("hex");
  const md = memberDigest(tarball);
  rmSync(buildDir, { recursive: true, force: true });
  rmSync(packDir, { recursive: true, force: true });
  console.log(`${label}: sha256=${sha256} members=${md.count} memberDigest=${md.digest}`);
  return { label, sha256, ...md };
}

const results = [];
// 1. The release pack path: no --ignore-scripts.
results.push(buildAndPack([], "release-path (no --ignore-scripts)"));
// 2. The harness path: --ignore-scripts, which is exactly what tools/packed-consumer.mjs passes.
results.push(buildAndPack(["--ignore-scripts"], "harness-path (--ignore-scripts)"));
// 3. The actual released candidate, untouched.
const candidate = "D:/Sentient/npm-release/candidate-0.13.0-category-c-integration/sentient012-security-0.13.0.tgz";
const candSha = createHash("sha256").update(readFileSync(candidate)).digest("hex");
const cand = memberDigest(candidate);
cand.label = "released candidate (preserved, unmodified)";
cand.sha256 = candSha;
console.log(`${cand.label}: sha256=${cand.sha256} members=${cand.count} memberDigest=${cand.digest}`);
results.push(cand);

writeFileSync(join(repo, ".smax007-probe.json"), JSON.stringify(results.map(({ label, sha256, digest, count }) => ({ label, sha256, memberDigest: digest, members: count })), null, 2));

// Report, per pair, whether the member sets and every member's bytes agree.
const base = results[2];
for (const r of results.slice(0, 2)) {
  const onlyBase = base.members.filter((m) => !r.members.includes(m));
  const onlyR = r.members.filter((m) => !base.members.includes(m));
  const byteDiff = r.rows.filter((row) => {
    const path = row.split("\t")[0];
    const theirs = base.rows.find((x) => x.split("\t")[0] === path);
    return theirs && theirs !== row;
  });
  console.log(
    `\n${r.label} vs released candidate:\n  archive sha equal: ${r.sha256 === base.sha256}` +
      `\n  member set equal: ${onlyBase.length === 0 && onlyR.length === 0}` +
      `\n  member digest equal: ${r.digest === base.digest}` +
      `\n  only-in-candidate: ${onlyBase.length} only-in-this: ${onlyR.length} byte-differing: ${byteDiff.length}` +
      (onlyBase.length ? `\n  ${onlyBase.slice(0, 8).join(", ")}` : "") +
      (onlyR.length ? `\n  ${onlyR.slice(0, 8).join(", ")}` : "") +
      (byteDiff.length ? `\n  ${byteDiff.slice(0, 8).join("\n  ")}` : ""),
  );
}
rmSync(join(repo, ".smax007-probe.json"), { force: true });
writeFileSync(process.env.SMAX007_OUT ?? join(tmpdir(), "smax007-result.json"), JSON.stringify({ results: results.map(({ label, sha256, digest, count, rows }) => ({ label, sha256, memberDigest: digest, members: count, rows })) }, null, 2));
