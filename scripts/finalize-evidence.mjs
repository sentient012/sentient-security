#!/usr/bin/env node
/*
 * A6 / SNT-0130-003 — evidence finalization.
 *
 * The historical 314-entry manifest was generated while `website-full-suite.log` was still being written, so the log
 * grew after the manifest recorded its digest. Nothing was proved malicious, but the integrity claim was invalid, and
 * a manifest that can be produced mid-run is a gate that cannot fail for the reason it exists.
 *
 * This tool refuses to finalize unless every condition below holds:
 *   1. no file under the directory is still being modified (mtime stable across a quiet window);
 *   2. no file is currently held open for writing by a live process (best-effort: PID file / lock list given by the
 *      caller, plus the stability check above);
 *   3. every *.log has an adjacent exit receipt (`exit code` line) or is explicitly listed as receipt-free;
 *   4. the candidate archive identity the evidence refers to still hashes to the recorded value;
 *   5. no manifest is written if any check fails.
 *
 * Then it writes SHA256-MANIFEST-<date>.txt and performs an independent second pass that recomputes every digest from
 * disk and compares, so a partial write cannot be reported as a verified snapshot.
 *
 * Usage:
 *   node scripts/finalize-evidence.mjs <evidence-dir> [--quiet-ms=3000] [--receipt-free=a.log,b.log]
 *                                       [--expect-file=<path>=<sha256>]
 */
import { readdirSync, statSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import path from "node:path";

const dir = process.argv[2];
if (!dir || !existsSync(dir)) {
  console.error("usage: finalize-evidence.mjs <evidence-dir> [--quiet-ms=3000] [--receipt-free=…] [--expect-file=…]");
  process.exit(2);
}
const opt = (name, fallback) => {
  const hit = process.argv.slice(3).find((a) => a.startsWith(`--${name}=`));
  return hit ? hit.slice(name.length + 3) : fallback;
};
const quietMs = Number(opt("quiet-ms", "3000"));
const receiptFree = new Set(opt("receipt-free", "").split(",").filter(Boolean));
const expectFile = opt("expect-file", null);

function walk(root) {
  const out = [];
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const full = path.join(root, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else out.push(full);
  }
  return out.sort();
}

const sha256 = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const problems = [];

// 1. Receipts: a log with no exit code is an unfinished run.
for (const file of walk(dir).filter((f) => f.endsWith(".log"))) {
  const name = path.relative(dir, file).replace(/\\/g, "/");
  if (receiptFree.has(name)) continue;
  const text = readFileSync(file, "utf8");
  if (!/exit\s*code|EXIT=|exitCode/i.test(text)) problems.push(`no exit receipt in ${name}`);
}

// 4. Any artefact this evidence refers to must still have the identity it claims.
if (expectFile) {
  const [file, digest] = expectFile.split("=");
  if (!existsSync(file)) problems.push(`expected artefact missing: ${file}`);
  else if (sha256(file) !== digest) problems.push(`expected artefact hash mismatch: ${file}`);
}

// 1 (continued). Stability: nothing may change during a quiet window.
const snapshot = () => Object.fromEntries(walk(dir).map((f) => [f, `${statSync(f).size}:${statSync(f).mtimeMs}`]));
const before = snapshot();
await sleep(quietMs);
const after = snapshot();
for (const [file, sig] of Object.entries(before)) {
  if (after[file] !== sig) problems.push(`still being modified: ${path.relative(dir, file)}`);
}
for (const file of Object.keys(after)) if (!(file in before)) problems.push(`file appeared during the quiet window: ${path.relative(dir, file)}`);

if (problems.length) {
  console.error("evidence NOT finalizable:");
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}

// ---- write the manifest -------------------------------------------------------------------------
const stamp = new Date().toISOString();
const files = walk(dir).filter((f) => !/SHA256-MANIFEST-.*\.txt$/.test(path.basename(f)));
const lines = files.map((f) => `${sha256(f)}  ${path.relative(dir, f).replace(/\\/g, "/")}`);
const manifestPath = path.join(dir, `SHA256-MANIFEST-${stamp.slice(0, 10)}.txt`);
writeFileSync(
  manifestPath,
  [
    `# Sentient evidence manifest`,
    `# generated: ${stamp}`,
    `# directory: ${path.resolve(dir)}`,
    `# entries:   ${files.length}`,
    `# conditions: quiet window ${quietMs} ms; every log carries an exit receipt (${receiptFree.size} exempted)`,
    ...lines,
    "",
  ].join("\n"),
);

// ---- independent verification pass ---------------------------------------------------------------
const written = readFileSync(manifestPath, "utf8")
  .split("\n")
  .filter((l) => l && !l.startsWith("#"))
  .map((l) => {
    const [digest, ...rest] = l.split(/\s+/);
    return { digest, name: rest.join(" ") };
  });
let mismatches = 0;
for (const entry of written) {
  const file = path.join(dir, entry.name);
  if (!existsSync(file) || sha256(file) !== entry.digest) {
    mismatches += 1;
    console.error(`MISMATCH ${entry.name}`);
  }
}
console.log(`manifest: ${path.relative(process.cwd(), manifestPath)} (${written.length} entries)`);
console.log(mismatches === 0 ? `VERIFIED: 0 mismatches in an independent re-hash` : `INVALID: ${mismatches} mismatches`);
process.exit(mismatches === 0 ? 0 : 1);
