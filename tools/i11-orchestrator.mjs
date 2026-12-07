#!/usr/bin/env node
/*
 * Category I11 — CROSS-REPOSITORY REGRESSION ORCHESTRATOR.
 *
 *   node tools/i11-orchestrator.mjs --candidate <tgz> --candidate-receipt <RECEIPT.json> \
 *        --security-commit <sha> --app-commit <sha> --website-commit <sha> \
 *        [--manifest <development-manifest.json>] --out <dir> \
 *        [--stages <stages.json>] [--only id,id] [--skip id,id] [--resume <prior-receipt.json>] \
 *        [--allow-dirty] [--security <dir>] [--app <dir>] [--website <dir>] [--pg <dir>] [--evidence <dir>]
 *
 * WHAT THIS IS
 *   One executable command that runs the verification the three repositories already provide — the security library's
 *   own suite, the application's and the website's suites, the staged runtime integration, the native source-level
 *   checks, the disposable-PostgreSQL authorization and restoration harnesses, the operational drills and monitoring
 *   verification, the compatibility manifest, the formal-correspondence gate, the Category C/D3/E release gates, the
 *   SBOM and the provenance record — and writes ONE receipt that says, per stage, exactly what ran, against which
 *   source identity and which artifact, with what result.
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 *   * It does not replace any suite. Every stage is the repository's existing runner, with the configuration the
 *     previous phases established. Nothing here re-implements a test.
 *   * It does not turn a non-result into a pass. A skipped mandatory stage, a stage that could not start, a timeout,
 *     a reused-but-stale receipt and a stage that was never reached are all DISTINCT statuses, and none of them is
 *     `passed`. The aggregate says so.
 *   * It does not verify mutable working-tree content under a committed identity. Each repository's HEAD must equal
 *     the commit the caller named, and the dirty state is recorded. `--allow-dirty` permits a dirty tree but records
 *     it; the artifact is still built from the commit (the candidate tool uses `git archive`).
 *   * It does not claim physical-device, iOS-toolchain or independent-audit results. Those are `blocked-external`.
 *
 * STATUS VOCABULARY (a weaker status never satisfies a mandatory stage)
 *   passed | failed | skipped | blocked-environment | blocked-external | not-executed | stale-evidence |
 *   interrupted | not-applicable
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

export const STATUSES = [
  "passed",
  "failed",
  "skipped",
  "blocked-environment",
  "blocked-external",
  "not-executed",
  "stale-evidence",
  "interrupted",
  "not-applicable",
];

/** Only `passed` satisfies a mandatory stage. Exported so the registry tests assert the rule, not a copy of it. */
export const SATISFIES = new Set(["passed"]);

const sha256 = (value) => createHash("sha256").update(value).digest("hex");
const digestFile = (file) => (existsSync(file) ? sha256(readFileSync(file)) : null);

import { createConsumerStageRunner } from "./i11-consumer-stage.mjs";

export function arg(name, fallback = null) {
  const args = process.argv.slice(2);
  const eq = args.find((a) => a.startsWith(`--${name}=`));
  if (eq) return eq.slice(name.length + 3);
  const i = args.indexOf(`--${name}`);
  return i >= 0 && typeof args[i + 1] === "string" && !args[i + 1].startsWith("--") ? args[i + 1] : fallback;
}
const flag = (name) => process.argv.slice(2).includes(`--${name}`);

/* -------------------------------------------------------------------------------------------------------------- */
/* Identities                                                                                                     */
/* -------------------------------------------------------------------------------------------------------------- */

const git = (dir, ...a) => {
  try {
    return execFileSync("git", ["-C", dir, ...a], { encoding: "utf8" }).trim();
  } catch {
    return null;
  }
};

/**
 * Compare claimed source identities against the actual repositories. A commit is a claim about WHICH source was
 * verified; if HEAD moved, the claim is false and no receipt may pretend otherwise.
 */
export function verifyIdentities({ repos, claimed, allowDirty = false, allowAncestor = false }) {
  const problems = [];
  const measured = {};
  for (const [name, dir] of Object.entries(repos)) {
    if (!dir) continue;
    if (!existsSync(dir)) {
      problems.push(`${name}: repository directory ${dir} does not exist`);
      continue;
    }
    const head = git(dir, "rev-parse", "HEAD");
    if (!head) {
      problems.push(`${name}: ${dir} is not a git repository`);
      continue;
    }
    const status = git(dir, "status", "--porcelain") ?? "";
    const dirty = status.split("\n").filter(Boolean);
    const expected = claimed[name] ?? null;
    measured[name] = {
      dir,
      branch: git(dir, "rev-parse", "--abbrev-ref", "HEAD"),
      head,
      dirty: dirty.length > 0,
      dirtyEntries: dirty.slice(0, 20),
      expected,
      matches: expected === null ? null : head === expected || head.startsWith(expected),
    };
    if (measured[name].matches === false && allowAncestor && expected) {
      // Part X §36: the caller declared an immutable COMMITTED SNAPSHOT. The repository may legitimately have advanced
      // beyond it, and verification of that snapshot is still verification of the identities it names - provided the
      // claimed commit really is an ancestor. The receipt records which commit was measured, so snapshot evidence can
      // never be read as evidence about the new HEAD.
      try {
        execFileSync("git", ["merge-base", "--is-ancestor", expected, head], { cwd: dir, stdio: "ignore" });
        measured[name].matches = true;
        measured[name].snapshotAncestor = true;
        measured[name].snapshotOf = expected;
      } catch {
        /* not an ancestor: a genuinely wrong claim */
      }
    }
    if (expected !== null && measured[name].matches === false) {
      problems.push(`${name}: HEAD ${head.slice(0, 12)} is not the claimed source ${String(expected).slice(0, 12)}`);
    }
    if (dirty.length > 0 && !allowDirty) {
      problems.push(`${name}: working tree has ${dirty.length} uncommitted entr${dirty.length === 1 ? "y" : "ies"} (${dirty.slice(0, 3).join(", ")})`);
    }
  }
  return { ok: problems.length === 0, problems, measured };
}

/* -------------------------------------------------------------------------------------------------------------- */
/* Stage planning and reuse                                                                                       */
/* -------------------------------------------------------------------------------------------------------------- */

/** Replace `{{name}}` tokens; an unknown token is an error, not an empty string. */
export function substitute(value, tokens) {
  return String(value).replace(/\{\{([a-zA-Z0-9_]+)\}\}/g, (_, key) => {
    if (!(key in tokens)) throw new Error(`stage manifest uses an unknown token {{${key}}}`);
    return String(tokens[key]);
  });
}

/**
 * The digest that decides whether a previously completed receipt may be reused. It covers the claimed source
 * identities, the artifact digests, this tool's own bytes and the exact command — so a changed source, a changed
 * artifact, a changed stage definition or a changed orchestrator all invalidate the prior result.
 */
export function stageInputsDigest({ stage, tokens, toolDigest }) {
  return sha256(JSON.stringify({
    id: stage.id,
    repo: stage.repo ?? null,
    steps: stage.steps ?? null,
    files: stage.files ?? null,
    builtin: stage.builtin ?? null,
    expectExit: stage.expectExit ?? 0,
    // Only recorded when the stage declares it: deferral changes WHEN a stage runs, not what it verifies, so a stage
    // that gains it does not invalidate a receipt collected under the same definition.
    ...(stage.deferred ? { deferred: true } : {}),
    sources: tokens.sourceIdentities,
    candidate: tokens.candidateSha256,
    tool: toolDigest,
  }));
}

export function evaluateExpectation(exitCode, expectExit) {
  if (expectExit === "nonzero") return { ok: exitCode !== 0, detail: `expected a refusal, exit ${exitCode}` };
  return { ok: exitCode === expectExit, detail: `expected exit ${expectExit}, got ${exitCode}` };
}

/** Parse node's test reporter output (`ℹ tests 12` / `ℹ pass 12` / TAP `# tests 12`). */
export function parseTestCounts(text) {
  const num = (name) => {
    const symbols = new RegExp(`^\\u2139 ${name} (\\d+)\\s*$`, "m").exec(text);
    if (symbols) return Number(symbols[1]);
    const tap = new RegExp(`^# ${name} (\\d+)\\s*$`, "m").exec(text);
    return tap ? Number(tap[1]) : null;
  };
  const total = num("tests");
  if (total === null) return null;
  return {
    total,
    passed: num("pass"),
    failed: num("fail"),
    skipped: num("skipped") ?? num("skip"),
    cancelled: num("cancelled"),
    todo: num("todo"),
  };
}

/* -------------------------------------------------------------------------------------------------------------- */
/* Gate receipts (the Category C gate's evidence directory)                                                        */
/* -------------------------------------------------------------------------------------------------------------- */

/**
 * The receipt directory the Category C release gate reads, and the index written beside it.
 *
 * WHY THIS EXISTS
 *   The gate can only be satisfied by durable receipts for the exact artifact and sources it is asked about. That
 *   directory used to be produced by an out-of-band step in the reconciliation procedure (`node -e "..."` copying
 *   `<id>.log`/`<id>.exit` out of a run). A run that did not repeat the step passed the gate a directory that did not
 *   exist, and the gate correctly refused twenty required receipts - a wiring gap that made a verified run look like a
 *   failed one. The orchestrator now derives its own receipt directory from the stage results of THIS run, so no
 *   caller can forget to, and no caller can point the gate at evidence from a different run.
 *
 * WHAT MAY BECOME A RECEIPT (a contract, not a convenience)
 *   * A gate receipt is POSITIVE verification evidence bound to a test inventory, so only a stage that expects exit 0
 *     can produce one.
 *   * A stage whose contract is a REFUSAL (`expectExit: "nonzero"`) exits non-zero when it SUCCEEDS. Writing it as a
 *     test receipt would report a correct refusal as a failed test.
 *   * An OPTIONAL stage (`mandatory: false`) is not release evidence; it is recorded in the index with its status.
 *   * "Not materialised" is never "not expected": every mandatory exit-0 stage stays in the index's expected set, so a
 *     stage that failed, was interrupted, skipped or lost its log produces NO receipt while the gate still refuses the
 *     absent evidence (`payload.expectedReceipts` carries that set into the manifest).
 *   * Nothing is fabricated: a receipt is written only when the log it copies is present AND its digest equals the
 *     digest the stage receipt recorded.
 */
export const GATE_RECEIPT_DIR = "gate-receipts";
export const GATE_RECEIPT_INDEX = "INDEX.json";

/** Decide what a single stage result may contribute to the gate receipt directory. */
export function gateReceiptContract(result, definition = {}) {
  const expectExit = definition.expectExit ?? 0;
  // Identity/stability/builtin/external stages have no captured log: their evidence IS the orchestrator receipt.
  const producesLog = Boolean(definition.steps || definition.files || definition.consumerPackage);
  if (!producesLog) return { expected: false, materialized: false, reason: "the stage's evidence is the orchestrator receipt itself, not a log" };
  const mandatory = result.mandatory !== false;
  if (expectExit !== 0) {
    return { expected: false, materialized: false, reason: `refusal contract (expectExit ${expectExit}): a correct refusal exits non-zero and is not a test outcome` };
  }
  if (!mandatory) return { expected: false, materialized: false, reason: `optional stage (status ${result.status}): not release evidence` };
  if (!result.log || typeof result.exitCode !== "number") {
    return { expected: true, materialized: false, reason: `mandatory stage recorded no log or no exit code (status ${result.status})` };
  }
  if (result.status !== "passed") {
    return { expected: true, materialized: false, reason: `mandatory stage did not pass (status ${result.status}): no receipt is fabricated for it` };
  }
  return { expected: true, materialized: true, reason: "mandatory verification stage passed" };
}

/**
 * Rebuild `<out>/gate-receipts` from the stage results of one run.
 *
 * The directory is rewritten, not appended to: it is derived evidence, and a receipt left over from an earlier pass
 * would let the gate read a stage that this run did not perform. A reused stage is honoured only through the log path
 * recorded by the run it was reused from (`resumeDir`), and only when that log still hashes to the recorded digest.
 */
export function materializeGateReceipts({ stageResults, definitions = new Map(), out, resumeDir = null, candidate = null, claimed = null }) {
  const gateDir = path.join(out, GATE_RECEIPT_DIR);
  mkdirSync(gateDir, { recursive: true });
  for (const file of readdirSync(gateDir)) {
    if (/\.(log|exit)$/.test(file)) {
      try { unlinkSync(path.join(gateDir, file)); } catch { /* a file we cannot remove is reported by its absence below */ }
    }
  }
  const roots = [out, resumeDir].filter(Boolean).map((dir) => path.resolve(dir));
  const rows = [];
  const written = [];
  for (const result of stageResults) {
    const definition = definitions.get(result.id) ?? {};
    const contract = gateReceiptContract(result, definition);
    const row = {
      id: result.id,
      category: result.category ?? null,
      mandatory: result.mandatory !== false,
      status: result.status ?? null,
      expectExit: definition.expectExit ?? 0,
      exitCode: typeof result.exitCode === "number" ? result.exitCode : null,
      logDigest: result.logDigest ?? null,
      inputsDigest: result.inputsDigest ?? null,
      reused: result.reused === true,
      expectedReceipt: contract.expected,
      receipt: false,
      reason: contract.reason,
    };
    if (contract.materialized) {
      // The log is copied only from a path whose digest equals the one the stage receipt recorded. A missing or
      // modified log yields no receipt and an explicit reason, never a silent pass.
      const resolved = roots
        .map((root) => path.resolve(root, result.log))
        .find((file) => existsSync(file) && digestFile(file) === result.logDigest);
      if (!resolved) {
        row.reason = "the stage log is absent or no longer matches the digest in its receipt: no receipt is fabricated";
        rows.push(row);
        continue;
      }
      writeFileSync(path.join(gateDir, `${result.id}.log`), readFileSync(resolved));
      writeFileSync(path.join(gateDir, `${result.id}.exit`), `EXIT=${result.exitCode}\n`);
      row.receipt = true;
      row.sourceLog = resolved.replace(/\\/g, "/");
      written.push(result.id);
    }
    rows.push(row);
  }
  const index = {
    schema: "sentient-i11-gate-receipt-index-v1",
    generatedAt: new Date().toISOString(),
    statement:
      "Derived from the stage receipts of one orchestrator run. Each entry names the stage that produced it, the digest of the log it was copied from, whether a receipt was expected and why one was or was not materialised. Nothing here is invented: a receipt exists only for a mandatory exit-0 stage that passed whose log digest matched.",
    candidate,
    sources: claimed,
    resume: resumeDir ? path.resolve(resumeDir).replace(/\\/g, "/") : null,
    summary: {
      stages: rows.length,
      expected: rows.filter((row) => row.expectedReceipt).length,
      materialized: rows.filter((row) => row.receipt).length,
    },
    rows,
  };
  const indexPath = path.join(gateDir, GATE_RECEIPT_INDEX);
  writeFileSync(indexPath, `${JSON.stringify(index, null, 2)}\n`);
  return { dir: gateDir, indexPath, index, written, digest: digestFile(indexPath) };
}

/** Expand `<dir>/*pattern` / `*substring*` against a directory. Returns sorted absolute paths. */
export function expandFiles(dir, patterns) {
  if (!existsSync(dir)) return [];
  const names = readdirSync(dir);
  const matched = new Set();
  for (const pattern of patterns) {
    const rx = new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`);
    for (const name of names) if (rx.test(name)) matched.add(name);
  }
  return [...matched].sort().map((name) => path.join(dir, name));
}

/* -------------------------------------------------------------------------------------------------------------- */
/* Builtin stages                                                                                                 */
/* -------------------------------------------------------------------------------------------------------------- */

/** Read a file inside a tarball without extracting it. */
const tarRead = (tgz, member) => execFileSync("tar", ["--force-local", "-xzOf", tgz, member], { maxBuffer: 32 * 1024 * 1024 });

function builtinCandidateIntegrity(ctx) {
  const { candidate, candidateReceipt } = ctx;
  const problems = [];
  if (!existsSync(candidate)) return { status: "blocked-environment", detail: `no candidate archive at ${candidate}` };
  if (!existsSync(candidateReceipt)) return { status: "blocked-environment", detail: `no candidate receipt at ${candidateReceipt}` };
  const receipt = JSON.parse(readFileSync(candidateReceipt, "utf8"));
  const bytes = readFileSync(candidate);
  const measured = {
    sha256: sha256(bytes),
    sha512: `sha512-${createHash("sha512").update(bytes).digest("base64")}`,
    bytes: bytes.length,
  };
  const claimed = receipt.artifact ?? {};
  if (claimed.sha256 !== measured.sha256) problems.push(`candidate sha256 ${measured.sha256.slice(0, 16)} != receipt ${String(claimed.sha256).slice(0, 16)}`);
  if (claimed.sha512Integrity && claimed.sha512Integrity !== measured.sha512) problems.push("candidate sha512 integrity differs from the receipt");
  if (claimed.bytes && claimed.bytes !== measured.bytes) problems.push(`candidate is ${measured.bytes} bytes, receipt says ${claimed.bytes}`);
  const sourceCommit = receipt.source?.resolvedCommit ?? null;
  if (ctx.claimed.security && sourceCommit && sourceCommit !== ctx.claimed.security) {
    problems.push(`candidate was built from ${sourceCommit.slice(0, 12)}, not the claimed security source ${String(ctx.claimed.security).slice(0, 12)}`);
  }
  if (receipt.source?.worktreeClean === false && !receipt.source?.dirtyEntries?.length) {
    problems.push("candidate receipt records a dirty worktree without listing what was dirty");
  }
  const members = execFileSync("tar", ["--force-local", "-tzf", candidate], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split(/\r?\n/).filter(Boolean);
  const pkg = JSON.parse(tarRead(candidate, "package/package.json").toString("utf8"));
  const hostPresent = members.includes("package/dist/host/sentient-secret-host.js");
  if (!hostPresent) problems.push("the native host bundle is absent from the candidate");
  return {
    status: problems.length ? "failed" : "passed",
    detail: problems.length
      ? problems.join("; ")
      : `${measured.sha256.slice(0, 16)}… ${measured.bytes} bytes, ${members.length} members, source ${String(sourceCommit).slice(0, 12)}`,
    measurements: { ...measured, members: members.length, version: pkg.version, sourceCommit, hostPresent },
  };
}

function builtinPackageExports(ctx) {
  const { candidate } = ctx;
  if (!existsSync(candidate)) return { status: "blocked-environment", detail: `no candidate archive at ${candidate}` };
  const pkg = JSON.parse(tarRead(candidate, "package/package.json").toString("utf8"));
  const members = new Set(execFileSync("tar", ["--force-local", "-tzf", candidate], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split(/\r?\n/).filter(Boolean).map((l) => l.replace(/^package\//, "")));
  const targets = new Set();
  const collect = (value) => {
    if (typeof value === "string") { if (value.startsWith("./")) targets.add(value.slice(2)); return; }
    if (Array.isArray(value)) { value.forEach(collect); return; }
    if (value && typeof value === "object") Object.values(value).forEach(collect);
  };
  collect(pkg.exports ?? {});
  const missing = [...targets].filter((t) => !members.has(t));
  const subs = Object.keys(pkg.exports ?? {});
  const typesMissing = Object.entries(pkg.exports ?? {})
    .filter(([, v]) => v && typeof v === "object" && v.types)
    .filter(([, v]) => !members.has(String(v.types).replace(/^\.\//, "")))
    .map(([k]) => k);
  const problems = [];
  if (subs.length === 0) problems.push("the package declares no exports");
  if (missing.length) problems.push(`${missing.length} export target(s) absent: ${missing.slice(0, 5).join(", ")}`);
  if (typesMissing.length) problems.push(`type declarations absent for ${typesMissing.slice(0, 5).join(", ")}`);
  return {
    status: problems.length ? "failed" : "passed",
    detail: problems.length ? problems.join("; ") : `${subs.length} export entries, ${targets.size} targets, all present`,
    measurements: { exports: subs.length, targets: targets.size, missing },
  };
}

function builtinCompatibilityManifest(ctx) {
  const { manifestPath, candidate, claimed } = ctx;
  if (!manifestPath) return { status: "not-executed", detail: "no --manifest was supplied: the compatibility manifest was not verified" };
  if (!existsSync(manifestPath)) return { status: "blocked-environment", detail: `no manifest at ${manifestPath}` };
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const problems = [];
  const payload = manifest.payload ?? {};
  if (!existsSync(candidate)) return { status: "blocked-environment", detail: `no candidate archive at ${candidate}` };
  const measuredSha = sha256(readFileSync(candidate));
  if (payload.security?.archive?.sha256 !== measuredSha) {
    problems.push(`manifest names archive ${String(payload.security?.archive?.sha256).slice(0, 16)}, measured ${measuredSha.slice(0, 16)}`);
  }
  for (const key of ["security", "app", "website"]) {
    const claimedHere = claimed[key];
    const manifestCommit = String(payload[key]?.commit ?? payload.consumers?.[key]?.commit ?? "");
    // A short SHA is a legitimate way to NAME a commit, so the comparison is by prefix in the claimed direction only:
    // the manifest must name the commit the caller claimed, and neither may differ beyond the claimed length.
    const agrees = Boolean(claimedHere) && Boolean(manifestCommit)
      && (manifestCommit === claimedHere
        || manifestCommit.startsWith(claimedHere)
        || claimedHere.startsWith(manifestCommit));
    if (claimedHere && manifestCommit && !agrees) {
      problems.push(`manifest ${key} commit ${manifestCommit.slice(0, 12)} != claimed ${String(claimedHere).slice(0, 12)}`);
    }
    if (claimedHere && !manifestCommit) problems.push(`manifest records no ${key} commit`);
  }
  const classification = manifest.classification ?? null;
  if (classification && classification.final === true) problems.push("a manifest marked final cannot be verified as a development candidate");
  return {
    status: problems.length ? "failed" : "passed",
    detail: problems.length ? problems.join("; ") : `manifest ${sha256(readFileSync(manifestPath)).slice(0, 16)}… corresponds to the candidate and the claimed sources`,
    measurements: { manifestDigest: sha256(readFileSync(manifestPath)), classification },
  };
}

function builtinBuildProvenance(ctx) {
  const { candidate, candidateReceipt, repos, claimed } = ctx;
  const problems = [];
  const receiptPath = candidateReceipt;
  if (!existsSync(receiptPath)) return { status: "blocked-environment", detail: `no candidate receipt at ${receiptPath}` };
  const receipt = JSON.parse(readFileSync(receiptPath, "utf8"));
  const provenance = {
    schema: "sentient-i11-build-provenance-v1",
    generatedAt: new Date().toISOString(),
    signed: false,
    statement: "Unsigned build provenance: binds source identities, build inputs, dependency and toolchain configuration, the generated artifact and the verification receipts. It is not a signature, not an audit, and not a publication authorization.",
    sources: {
      security: { claimed: claimed.security ?? null, head: git(repos.security, "rev-parse", "HEAD") },
      app: { claimed: claimed.app ?? null, head: git(repos.app, "rev-parse", "HEAD") },
      website: { claimed: claimed.website ?? null, head: git(repos.website, "rev-parse", "HEAD") },
      candidate: receipt.source ?? null,
    },
    buildInputs: {
      lockfile: receipt.build?.lockfile ?? null,
      commands: receipt.build?.buildCommands ?? null,
      hostBundle: receipt.build?.hostBundle ?? null,
      packageVersion: receipt.build?.packageVersion ?? null,
    },
    toolchain: {
      node: process.version,
      npm: (() => { try { return execFileSync("npm", ["--version"], { encoding: "utf8", shell: process.platform === "win32" }).trim(); } catch { return null; } })(),
      typescript: receipt.build?.typescript ?? null,
      platform: process.platform,
      arch: process.arch,
    },
    artifact: receipt.artifact ?? null,
    inventoryDigest: receipt.inventory?.digest ?? null,
    verificationReceipts: ctx.stageResults.map((s) => ({ id: s.id, status: s.status, digest: s.logDigest, counts: s.counts ?? null })),
  };
  if (!provenance.sources.candidate) problems.push("the candidate receipt records no source identity");
  if (!provenance.artifact?.sha256) problems.push("the candidate receipt records no artifact digest");
  if (!provenance.buildInputs.lockfile?.sha256) problems.push("the candidate receipt records no dependency lockfile digest");
  const out = path.join(ctx.out, "provenance.json");
  writeFileSync(out, `${JSON.stringify(provenance, null, 2)}\n`);
  return {
    status: problems.length ? "failed" : "passed",
    detail: problems.length ? problems.join("; ") : `provenance written to ${out}`,
    evidence: [out],
  };
}

const BUILTINS = {
  "candidate-integrity": builtinCandidateIntegrity,
  "package-exports": builtinPackageExports,
  "compatibility-manifest": builtinCompatibilityManifest,
  "build-provenance": builtinBuildProvenance,
};

/* -------------------------------------------------------------------------------------------------------------- */
/* Execution                                                                                                      */
/* -------------------------------------------------------------------------------------------------------------- */

const runStep = (command, cwd, timeoutMs, env = {}) => {
  const started = Date.now();
  try {
    const stdout = execFileSync(command[0], command.slice(1), {
      cwd,
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 128 * 1024 * 1024,
      env: { ...process.env, ...env },
      shell: process.platform === "win32" && (command[0] === "npm" || command[0] === "npx"),
    });
    return { exit: 0, text: String(stdout ?? ""), ms: Date.now() - started, timedOut: false };
  } catch (error) {
    return {
      exit: typeof error.status === "number" ? error.status : 1,
      text: `${String(error.stdout ?? "")}${String(error.stderr ?? "")}${String(error.message ?? "")}`,
      ms: Date.now() - started,
      timedOut: error.killed === true || error.signal === "SIGTERM",
    };
  }
};

export function prerequisitesMet(stage, ctx) {
  const missing = [];
  for (const requirement of stage.requires ?? []) {
    if (requirement.file) {
      const resolved = substitute(requirement.file, ctx.tokens);
      if (!existsSync(resolved)) missing.push(`missing file ${resolved}`);
    }
    if (requirement.command) {
      try {
        execFileSync(requirement.command, requirement.args ?? ["--version"], { encoding: "utf8", shell: process.platform === "win32" });
      } catch {
        missing.push(`command ${requirement.command} is not available`);
      }
    }
  }
  return missing;
}

function runStage(stage, ctx) {
  const started = new Date().toISOString();
  const base = { id: stage.id, title: stage.title, category: stage.category, mandatory: stage.mandatory !== false };

  if (stage.external) {
    return { ...base, status: "blocked-external", detail: stage.externalReason ?? "requires an external party, a physical device or an infrastructure this host cannot provide", startedAt: started };
  }
  if (stage.builtin) {
    const fn = BUILTINS[stage.builtin];
    if (!fn) return { ...base, status: "failed", detail: `unknown builtin ${stage.builtin}`, startedAt: started };
    try {
      const result = fn(ctx);
      return { ...base, ...result, startedAt: started, finishedAt: new Date().toISOString() };
    } catch (error) {
      return { ...base, status: "failed", detail: `builtin threw: ${String(error?.message ?? error)}`, startedAt: started };
    }
  }

  const missing = prerequisitesMet(stage, ctx);
  if (missing.length) {
    return { ...base, status: "blocked-environment", detail: missing.join("; "), startedAt: started };
  }

  // Part IV §12: a consumer stage must execute against the package it claims to verify. Without this it resolves the
  // consumer's published install, which is how the integrated run measured 0.12.0 under a 0.13.0 receipt.
  if (stage.consumerPackage) return ctx.consumerStage(stage, base, started);

  const cwd = ctx.repos[stage.repo] ?? ctx.out;
  // The application's experimental suites resolve the SECURITY CHECKOUT, not the installed package (that is what
  // EXPERIMENTAL_SECURITY_DIR is for). Without it those suites skip themselves, and a skipped suite is not evidence.
  const stageEnv = stage.repo === "app" && ctx.repos.security ? { EXPERIMENTAL_SECURITY_DIR: ctx.repos.security } : {};
  const steps = [];
  let combined = "";
  let interrupted = false;
  let exit = 0;
  const timeoutMs = (stage.timeoutSeconds ?? 600) * 1000;

  for (const raw of stage.steps ?? []) {
    const command = raw.map((part) => substitute(part, ctx.tokens));
    const { exit: stepExit, text, ms, timedOut } = runStep(command, cwd, timeoutMs, stageEnv);
    combined += `$ ${command.join(" ")}\n${text}\n`;
    steps.push({ command: command.join(" "), exit: stepExit, ms, timedOut });
    if (timedOut) { interrupted = true; exit = stepExit; break; }
    if (stepExit !== 0) { exit = stepExit; break; }
  }

  // A `files` stage expands its globs here so the caller never depends on shell expansion (which differs by host).
  if (stage.files) {
    const files = expandFiles(path.join(cwd, stage.files.dir ?? "."), stage.files.patterns ?? []);
    if (files.length === 0) {
      return {
        ...base,
        status: "not-applicable",
        detail: `no file matched ${stage.files.patterns.join(", ")} in ${path.join(cwd, stage.files.dir ?? ".")}: the suite this stage names does not exist in this source`,
        steps,
        startedAt: started,
        finishedAt: new Date().toISOString(),
      };
    }
    // Windows caps a command line at 32,767 characters, so a stage that names hundreds of files by absolute path would
    // never start (it fails with "The command line is too long" and no test output). Node expands a glob itself, so the
    // same matched files run through a short argv.
    let selection = { mode: "expanded", files: files.length };
    let args = [process.execPath, "--test", ...files];
    if (args.join(" ").length > 7000) {
      const dir = String(stage.files.dir ?? ".").replace(/\\/g, "/");
      const globs = (stage.files.patterns ?? []).map((pattern) => `${dir}/${pattern}`);
      selection = { mode: "glob", files: files.length, globs };
      args = [process.execPath, "--test", ...globs];
    }
    const { exit: stepExit, text, ms, timedOut } = runStep(args, cwd, timeoutMs, stageEnv);
    combined += `$ node --test ${files.length} file(s)${selection.mode === "glob" ? ` via glob ${selection.globs.join(" ")}` : ""}\n${text}\n`;
    steps.push({ command: `node --test (${files.length} files, ${selection.mode})`, exit: stepExit, ms, timedOut });
    if (timedOut) interrupted = true;
    exit = stepExit;
  }

  const logName = `${stage.id}.log`;
  writeFileSync(path.join(ctx.out, "logs", logName), combined);
  const counts = parseTestCounts(combined);
  const expectation = evaluateExpectation(exit, stage.expectExit ?? 0);

  let status;
  if (interrupted) status = "interrupted";
  else if (counts && counts.failed > 0) status = "failed";
  else if (!expectation.ok) status = "failed";
  // A suite whose every test skipped itself asserted nothing. Reporting that as `passed` is how a mandatory suite
  // that never ran becomes a green release condition.
  else if (counts && counts.total > 0 && (counts.passed ?? 0) === 0) status = "skipped";
  else status = "passed";

  const known = status === "failed" && stage.knownFailure ? stage.knownFailure : null;
  return {
    ...base,
    status,
    // A known historical failure is still a failure. It is recorded so the receipt distinguishes a reproduced
    // pre-existing defect from a regression introduced by this source, and it never satisfies a mandatory stage.
    ...(known ? { knownFailure: known } : {}),
    detail: interrupted
      ? `interrupted after ${timeoutMs / 1000}s (${steps.at(-1)?.command ?? "command"})`
      : `${expectation.detail}${counts ? `; tests ${counts.total} (pass ${counts.passed}, fail ${counts.failed}, skip ${counts.skipped})` : ""}`,
    steps,
    exitCode: exit,
    counts,
    log: path.join("logs", logName),
    logDigest: digestFile(path.join(ctx.out, "logs", logName)),
    startedAt: started,
    finishedAt: new Date().toISOString(),
  };
}

/* -------------------------------------------------------------------------------------------------------------- */
/* CLI                                                                                                            */
/* -------------------------------------------------------------------------------------------------------------- */

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const out = path.resolve(arg("out", path.join(root, "..", "..", "audit-reports", "evidence-0.13.0-category-i11-integrated", "run")));
  mkdirSync(out, { recursive: true });
  mkdirSync(path.join(out, "logs"), { recursive: true });

  const repos = {
    security: path.resolve(arg("security", "D:/Sentient/sentient-security")),
    app: path.resolve(arg("app", "D:/Sentient/sentient-app")),
    website: path.resolve(arg("website", "D:/Sentient/sentient-website")),
    pg: path.resolve(arg("pg", "D:/Sentient/pg-test-modules")),
    evidence: path.resolve(arg("evidence", "D:/Sentient/audit-reports")),
  };
  const candidate = arg("candidate", null) ? path.resolve(arg("candidate")) : null;
  const candidateReceipt = arg("candidate-receipt", null) ? path.resolve(arg("candidate-receipt")) : null;
  const manifestPath = arg("manifest", null) ? path.resolve(arg("manifest")) : null;
  const claimed = {
    security: arg("security-commit", null),
    app: arg("app-commit", null),
    website: arg("website-commit", null),
  };
  const allowDirty = flag("allow-dirty");
  // `--final` is a release run: source identities may not move at all. A development run may declare `--snapshot`,
  // which says the run verifies the committed identities it names even if the repositories advance afterwards.
  const finalRun = flag("final");
  // The Deno CLI the edge-function mutation suites need. Resolved once, recorded in the receipt, never guessed at
  // inside a stage: an absent CLI must fail the stage that needs it, not be silently skipped.
  const denoBin = arg("deno-bin", process.env.DENO_BIN ?? (existsSync("D:/Sentient/deno-tools/node_modules/deno/deno.exe") ? "D:/Sentient/deno-tools/node_modules/deno/deno.exe" : ""));
  const stagesPath = path.resolve(arg("stages", path.join(root, "tools", "i11-orchestrator-stages.json")));
  if (!existsSync(stagesPath)) {
    console.error(`no stage manifest at ${stagesPath}`);
    process.exit(2);
  }
  const stageManifest = JSON.parse(readFileSync(stagesPath, "utf8"));
  if (stageManifest.schema !== "sentient-i11-orchestrator-stages-v1") {
    console.error(`stage manifest schema must be sentient-i11-orchestrator-stages-v1, got ${stageManifest.schema}`);
    process.exit(2);
  }

  const toolDigest = digestFile(fileURLToPath(import.meta.url));
  const identities = verifyIdentities({ repos: { security: repos.security, app: repos.app, website: repos.website }, claimed, allowDirty, allowAncestor: flag("snapshot") && !finalRun });
  const artifact = candidate && existsSync(candidate) ? readFileSync(candidate) : null;

  const tokens = {
    candidate: candidate ?? "",
    candidateSha256: artifact ? sha256(artifact) : "",
    candidateSha512: artifact ? `sha512-${createHash("sha512").update(artifact).digest("base64")}` : "",
    candidateReceipt: candidateReceipt ?? "",
    manifest: manifestPath ?? "",
    out,
    security: repos.security,
    app: repos.app,
    website: repos.website,
    pg: repos.pg,
    evidence: repos.evidence,
    securityCommit: claimed.security ?? "",
    appCommit: claimed.app ?? "",
    websiteCommit: claimed.website ?? "",
    sourceIdentities: JSON.stringify(claimed),
    denoBin,
  };

  const only = (arg("only", "") ?? "").split(",").filter(Boolean);
  const skip = new Set((arg("skip", "") ?? "").split(",").filter(Boolean));
  const resumable = (() => {
    const priorPath = arg("resume", null);
    if (!priorPath || !existsSync(priorPath)) return new Map();
    const prior = JSON.parse(readFileSync(priorPath, "utf8"));
    return new Map((prior.stages ?? []).map((s) => [s.id, s]));
  })();

  const planned = stageManifest.stages.filter((s) => (only.length === 0 || only.includes(s.id)) && !skip.has(s.id));
  // A stage that CONSUMES other stages' evidence (the release gate reads the receipt directory) is `deferred`: it runs
  // after every stage that produces evidence, whatever order the manifest happens to list them in. Relying on list
  // order is how the gate came to read a directory that was only two thirds written and refused four receipts that the
  // remaining stages then produced.
  const ordered = [...planned.filter((s) => !s.deferred), ...planned.filter((s) => s.deferred)];
  const results = [];
  const ctx = {
    repos,
    claimed,
    candidate,
    candidateReceipt,
    manifestPath,
    out,
    tokens,
    stageResults: results,
    // One runner, so every consumer stage isolates the package the same way and reports it the same way.
    consumerStage: createConsumerStageRunner({ repos, tokens, out, runStep, expandFiles, substitute, digestFile, existsSync, readFileSync, writeFileSync }),
  };

  console.log(`orchestrator: ${planned.length} stage(s); identities ${identities.ok ? "verified" : "PROBLEMS"}${identities.ok ? "" : ` (${identities.problems.length})`}`);

  // The gate's evidence directory is rebuilt from this run's stage results before every stage, so a stage that reads it
  // (the Category C gate) always sees the evidence of the stages that already completed - and never a directory that a
  // previous pass happened to leave behind. This replaces the out-of-band copy step in the reconciliation procedure.
  const definitions = new Map(stageManifest.stages.map((stage) => [stage.id, stage]));
  const resumeDir = arg("resume", null) ? path.dirname(path.resolve(arg("resume"))) : null;
  let gateReceipts = null;
  const refreshGateReceipts = () => {
    gateReceipts = materializeGateReceipts({
      stageResults: results,
      definitions,
      out,
      resumeDir,
      candidate: artifact ? { path: candidate, sha256: sha256(artifact), bytes: artifact.length } : null,
      claimed,
    });
    return gateReceipts;
  };

  // The identity stage is not optional: a receipt that cannot name the source it verified is not evidence.
  const identityResult = {
    id: "source-identity",
    title: "Claimed source identities match the repositories",
    category: "source",
    mandatory: true,
    status: identities.ok ? "passed" : "failed",
    detail: identities.ok
      ? Object.entries(identities.measured).map(([k, v]) => `${k}=${String(v.head).slice(0, 12)}${v.dirty ? " (dirty)" : ""}`).join(", ")
      : identities.problems.join("; "),
    measurements: identities.measured,
    startedAt: new Date().toISOString(),
    finishedAt: new Date().toISOString(),
  };
  results.push(identityResult);
  console.log(`${identityResult.status === "passed" ? "PASS" : "FAIL"} [source] ${identityResult.id} :: ${identityResult.detail.slice(0, 160)}`);

  for (const stage of ordered) {
    const inputsDigest = stageInputsDigest({ stage, tokens, toolDigest });
    const prior = resumable.get(stage.id);
    if (prior && prior.status === "passed" && prior.inputsDigest === inputsDigest) {
      const reused = { ...prior, reused: true, reusedFrom: { receipt: arg("resume"), inputsDigest } };
      results.push(reused);
      refreshGateReceipts();
      console.log(`REUSE [${stage.category}] ${stage.id} :: identical inputs and artifact; prior result reused`);
      continue;
    }
    const staleNote = prior && prior.status === "passed" && prior.inputsDigest !== inputsDigest
      ? ` (previous receipt invalidated: inputs changed)`
      : "";
    const result = runStage(stage, ctx);
    result.inputsDigest = inputsDigest;
    if (staleNote) result.detail = `${result.detail}${staleNote}`;
    results.push(result);
    ctx.stageResults = results;
    refreshGateReceipts();
    const tag = result.status === "passed" ? "PASS" : result.status === "skipped" ? "SKIP" : "FAIL";
    console.log(`${tag} [${stage.category}] ${stage.id} :: ${String(result.detail).slice(0, 200)}`);
  }

  refreshGateReceipts();

  // A repository that moved mid-run invalidates anything measured against it.
  const after = verifyIdentities({ repos: { security: repos.security, app: repos.app, website: repos.website }, claimed, allowDirty: true });
  const moved = Object.entries(after.measured).filter(([name, v]) => identities.measured[name] && v.head !== identities.measured[name].head).map(([name]) => name);
  // Part X §36: verification of an explicitly selected COMMITTED SNAPSHOT is not invalidated by unrelated work landing
  // afterwards - but it is never evidence about the new HEAD either. `--snapshot` says which one this run is, the
  // receipt records the movement as `advancedAfterRun`, and `--final` keeps the strict rule that release identities may
  // not move at all. A snapshot run may not be reported as a final one.
  const snapshotMode = flag("snapshot") && !finalRun;
  const stability = {
    id: "source-identity-stability",
    title: "No repository moved during verification",
    category: "source",
    mandatory: true,
    status: moved.length === 0 || snapshotMode ? "passed" : "failed",
    detail: moved.length === 0
      ? "every claimed repository HEAD is unchanged at the end of the run"
      : snapshotMode
        ? `the measured snapshot is unchanged; ${moved.join(", ")} advanced afterwards, which is not evidence about the new HEAD`
        : `changed during the run: ${moved.join(", ")}`,
    snapshot: {
      declared: snapshotMode,
      identities: Object.fromEntries(Object.entries(identities.measured).map(([k, v]) => [k, v.head])),
      advancedAfterRun: moved,
    },
    startedAt: new Date().toISOString(),
    finishedAt: new Date().toISOString(),
  };
  results.push(stability);

  const byStatus = Object.fromEntries(STATUSES.map((s) => [s, results.filter((r) => r.status === s).length]));
  const mandatory = results.filter((r) => r.mandatory);
  const unsatisfiedMandatory = mandatory.filter((r) => !SATISFIES.has(r.status));
  const externalBlocked = results.filter((r) => r.status === "blocked-external");
  const outcome = unsatisfiedMandatory.length === 0
    ? "development-verification-passed"
    : unsatisfiedMandatory.every((r) => r.status === "blocked-environment" || r.status === "blocked-external" || r.status === "not-executed" || r.status === "not-applicable" || r.status === "skipped")
      ? "development-verification-incomplete"
      : "development-verification-failed";

  const receipt = {
    schema: "sentient-i11-regression-orchestrator-v1",
    generatedAt: new Date().toISOString(),
    classification: {
      development: true,
      final: finalRun,
      publicationAuthorized: false,
      deploymentAuthorized: false,
      statement: "Development verification only. A passing development run is not an audit opinion, not signing evidence, not publication authorization and not deployment authorization.",
    },
    command: process.argv.map((a) => a.replace(/\\/g, "/")).join(" "),
    tool: { path: path.relative(root, fileURLToPath(import.meta.url)).split(path.sep).join("/"), digest: toolDigest },
    stageManifest: { path: path.relative(root, stagesPath).split(path.sep).join("/"), digest: digestFile(stagesPath), stages: stageManifest.stages.length },
    identities: { ok: identities.ok, measured: identities.measured, claimed, problems: identities.problems, movedDuringRun: moved },
    artifact: artifact ? {
      path: candidate,
      sha256: sha256(artifact),
      sha512: `sha512-${createHash("sha512").update(artifact).digest("base64")}`,
      bytes: artifact.length,
    } : null,
    candidateSource: candidateReceipt && existsSync(candidateReceipt) ? (JSON.parse(readFileSync(candidateReceipt, "utf8")).source ?? null) : null,
    toolchain: {
      node: process.version,
      platform: process.platform,
      arch: process.arch,
      npm: (() => { try { return execFileSync("npm", ["--version"], { encoding: "utf8", shell: process.platform === "win32" }).trim(); } catch { return null; } })(),
    },
    gateReceipts: gateReceipts
      ? {
          dir: path.relative(out, gateReceipts.dir).split(path.sep).join("/"),
          expected: gateReceipts.index.summary.expected,
          materialized: gateReceipts.index.summary.materialized,
          indexDigest: gateReceipts.digest,
        }
      : null,
    stages: results,
    summary: {
      stages: results.length,
      mandatory: mandatory.length,
      byStatus,
      unsatisfiedMandatory: unsatisfiedMandatory.map((r) => ({ id: r.id, status: r.status })),
      externalBlocked: externalBlocked.map((r) => r.id),
      knownHistoricalFailures: results.filter((r) => r.knownFailure).map((r) => ({ id: r.id, reference: r.knownFailure.reference, reproducedOn: r.knownFailure.reproducedOn ?? null })),
    },
    overallOutcome: outcome,
    outstandingReleasePrerequisites: [
      "Final source freeze in all three repositories (founder).",
      "Final candidate generated from the frozen combined source after Claude's I9/I10.",
      "Independent audit of the final candidate (external).",
      "Signing and publication authorization (founder custody procedure).",
      "Publication, consumer adoption, deployment and activation (founder; separate authorizations).",
      "Physical-device verification of the final native build (requires hardware and Apple/Android toolchains).",
    ],
  };
  writeFileSync(path.join(out, "orchestrator-receipt.json"), `${JSON.stringify(receipt, null, 2)}\n`);

  const report = [
    "# Cross-repository regression receipt",
    "",
    `Generated ${receipt.generatedAt}. **${outcome}**`,
    "",
    `Artifact: \`${receipt.artifact?.sha256 ?? "(none)"}\` (${receipt.artifact?.bytes ?? 0} bytes)`,
    `Sources: security \`${claimed.security ?? "?"}\`, app \`${claimed.app ?? "?"}\`, website \`${claimed.website ?? "?"}\``,
    "",
    "| Stage | Category | Mandatory | Status | Detail |",
    "|---|---|---|---|---|",
    ...results.map((r) => `| ${r.id} | ${r.category} | ${r.mandatory ? "yes" : "no"} | ${r.status} | ${String(r.detail).replace(/\|/g, "\\|").slice(0, 220)} |`),
    "",
    `Status counts: ${Object.entries(byStatus).filter(([, n]) => n > 0).map(([s, n]) => `${s} ${n}`).join(", ")}`,
    "",
    ...(unsatisfiedMandatory.length ? ["## Unsatisfied mandatory stages", "", ...unsatisfiedMandatory.map((r) => `- **${r.id}** — ${r.status}: ${String(r.detail).slice(0, 300)}`), ""] : ["Every mandatory stage passed.", ""]),
    "## Boundaries",
    "",
    "Development verification only. No audit opinion, no signature, no publication, no deployment, no activation, and no",
    "claim about physical-device behaviour is made by this receipt.",
    "",
  ].join("\n");
  writeFileSync(path.join(out, "orchestrator-report.md"), `${report}\n`);

  console.log(`\n${outcome.toUpperCase()} — ${results.length} stages, ${unsatisfiedMandatory.length} unsatisfied mandatory`);
  console.log(`receipt ${path.join(out, "orchestrator-receipt.json")}`);
  process.exit(unsatisfiedMandatory.length === 0 ? 0 : 1);
}
