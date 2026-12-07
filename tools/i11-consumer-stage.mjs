#!/usr/bin/env node
/*
 * I11 consumer-stage runner: execute a consumer stage against an ISOLATED install of the candidate.
 *
 * Why this exists (Part IV §12/§13, Part X §35/§37). The integrated run of 2026-12-06 executed the application, website
 * and transparency stages in each consumer's own node_modules, where `@sentient012/security` is the PUBLISHED 0.12.0,
 * while every receipt named the 0.13.0 candidate. Sixteen application failures, all eight website failures and
 * twenty-three transparency failures were that one difference: the stage measured a package it did not claim.
 *
 * Nothing about a stage's CONTENT changes here - the same files, the same steps - only the package the consumer
 * actually resolves. That is proven from the consumer's own position by tools/i11-consumer-harness.mjs, which also
 * restores the tree afterwards and refuses to leave a residue.
 *
 * A consumer stage with no candidate cannot fall back to the installed package: it fails, and says why.
 */

/** A shell-safe word for the command string handed to the harness. */
const quoteWord = (part) => (/[\s"]/.test(part) ? `"${String(part).replace(/"/g, '\\"')}"` : String(part));

/**
 * @param {object} deps
 * @param {object} deps.repos      repository directories keyed by name
 * @param {object} deps.tokens     placeholder tokens (candidate, candidateSha256, security, app, website, ...)
 * @param {string} deps.out        evidence output directory
 * @param {Function} deps.runStep  (command, cwd, timeoutMs, env) => { exit, text, ms, timedOut }
 * @param {Function} deps.expandFiles (dir, patterns) => string[]
 * @param {Function} deps.substitute (value, tokens) => string
 * @param {Function} deps.digestFile (path) => sha256 hex
 * @param {object} deps.fs         optional fs override (tests)
 */
export function createConsumerStageRunner(deps) {
  const { repos, tokens, out, runStep, expandFiles, substitute, digestFile } = deps;

  return function runConsumerStage(stage, base, started) {
    const repoDir = repos[stage.repo] ?? out;
    const harness = `${repos.security}/tools/i11-consumer-harness.mjs`.replace(/\\/g, "/");
    if (!deps.existsSync(harness)) {
      return { ...base, status: "failed", detail: `consumer isolation needs ${harness}, which does not exist: refusing to measure the consumer's published install instead`, startedAt: started };
    }
    if (!tokens.candidate) {
      return { ...base, status: "failed", detail: "consumer isolation needs --candidate: without it this stage would measure the consumer's published install while claiming to verify the candidate", startedAt: started };
    }

    // The command the stage would have run unisolated, as one shell string.
    let command = null;
    let fileSelection = null;
    if (stage.files) {
      const files = expandFiles(`${repoDir}/${stage.files.dir ?? "."}`, stage.files.patterns ?? []);
      if (!files.length) {
        return { ...base, status: "not-applicable", detail: `no file matched ${(stage.files.patterns ?? []).join(", ")} in ${repoDir}/${stage.files.dir ?? "."}: the suite this stage names does not exist in this source`, startedAt: started };
      }
      command = [quoteWord(process.execPath), "--test", ...files.map(quoteWord)].join(" ");
      fileSelection = { mode: "expanded", files: files.length };
      /*
       * Windows caps a command line at 32,767 characters, and the application stage names ~330 test files by absolute
       * path: the process never started ("The command line is too long", exit 1, zero output) and the stage read that
       * as "the isolated run did not complete". That is a runner defect, not a test failure, and it must not be
       * reported as one. Node expands a glob itself, so the same matched files run through a 30-character argv. The
       * expanded file count stays in the receipt so the two selections can be compared.
       */
      const expandedLength = command.length;
      // The harness runs the check through a shell, and cmd.exe caps a command line at 8,191 characters (not the
      // 32,767 CreateProcess limit). Measured: an 18,571-character argv already failed with "The command line is too
      // long" before the child started.
      const MAX_COMMAND_LENGTH = 7000;
      if (expandedLength > MAX_COMMAND_LENGTH) {
        const dir = String(stage.files.dir ?? ".").replace(/\\/g, "/");
        const globs = (stage.files.patterns ?? []).map((pattern) => quoteWord(`${dir}/${pattern}`));
        command = [quoteWord(process.execPath), "--test", ...globs].join(" ");
        fileSelection = { mode: "glob", files: files.length, globs, expandedCommandLength: expandedLength, commandLength: command.length };
      }
    } else if ((stage.steps ?? []).length) {
      command = stage.steps.map((raw) => raw.map((part) => quoteWord(substitute(part, tokens))).join(" ")).join(" && ");
    }
    if (!command) return { ...base, status: "failed", detail: "a consumer stage needs steps or files", startedAt: started };

    const spec = stage.consumerPackage ?? {};
    const env = Object.entries(spec.env ?? {}).map(([key, value]) => [key, substitute(String(value ?? ""), tokens)]);
    const receiptPath = `${out}/consumer-${stage.id}.json`;
    const args = [harness,
      "--repo", repoDir,
      "--candidate", tokens.candidate,
      "--expected-sha256", tokens.candidateSha256,
      "--label", stage.id,
      "--receipt", receiptPath];
    for (const required of spec.requireExports ?? []) args.push("--require-export", required);
    for (const [key, value] of env) args.push("--env", `${key}=${value}`);
    args.push("--check", `${stage.id}::${command}`);

    const timeoutMs = (stage.timeoutSeconds ?? 600) * 1000;
    const { exit, text, ms, timedOut } = runStep([process.execPath, ...args], repos.security, timeoutMs, {});
    const logName = `${stage.id}.log`;
    const logPath = `${out}/logs/${logName}`;
    deps.writeFileSync(logPath, `$ ${[process.execPath, ...args].join(" ")}\n${text}\n`);

    let consumer = null;
    if (deps.existsSync(receiptPath)) {
      try {
        consumer = JSON.parse(deps.readFileSync(receiptPath, "utf8"));
      } catch {
        consumer = null;
      }
    }
    const check = consumer?.checks?.[stage.id] ?? null;
    const counts = check && typeof check.tests === "number"
      ? { total: check.tests, passed: check.pass ?? null, failed: check.fail ?? null, skipped: check.skipped ?? null, cancelled: null, todo: null }
      : null;
    const resolved = consumer?.resolved ?? null;
    // The receipt must name the package that ACTUALLY ran, not the one that was intended.
    const packageIdentity = resolved
      ? `@sentient012/security@${resolved.version} tree ${String(resolved.treeSha256).slice(0, 16)}… (${resolved.exportCount} exports)`
      : "the resolved package identity was not established";

    let status;
    let detail;
    if (timedOut) {
      status = "interrupted";
      detail = `interrupted after ${timeoutMs / 1000}s`;
    } else if (!consumer) {
      status = "failed";
      detail = `consumer isolation produced no receipt (exit ${exit}): ${String(text).trim().split("\n").slice(-4).join(" ")}`;
    } else if (consumer.ok === false || !resolved) {
      status = "failed";
      detail = `${packageIdentity}: ${String(consumer.failure ?? "the isolated run did not complete").split("\n")[0]}`;
    } else if (check && check.exitCode !== 0) {
      status = "failed";
      detail = `${packageIdentity}; expected exit 0, got ${check.exitCode}${counts ? `; tests ${counts.total} (pass ${counts.passed}, fail ${counts.failed}, skip ${counts.skipped})` : ""}`;
    } else if (counts && counts.failed > 0) {
      status = "failed";
      detail = `${packageIdentity}; tests ${counts.total} (pass ${counts.passed}, fail ${counts.failed}, skip ${counts.skipped})`;
    } else if (counts && counts.total > 0 && (counts.passed ?? 0) === 0) {
      // A suite whose every test skipped itself asserted nothing; reporting that as a pass is the same defect in a
      // different place.
      status = "skipped";
      detail = `${packageIdentity}; every test skipped itself, which asserts nothing`;
    } else {
      status = "passed";
      detail = `${packageIdentity}${counts ? `; tests ${counts.total} (pass ${counts.passed}, fail ${counts.failed}, skip ${counts.skipped})` : ""}`;
    }

    const declarationSteps = (consumer.steps ?? []).filter((entry) => String(entry.name).startsWith("declaration-unchanged"));
    return {
      ...base,
      status,
      detail,
      steps: [{ command: `[isolated] ${command}`, exit: check?.exitCode ?? exit, ms, timedOut }],
      fileSelection,
      exitCode: check?.exitCode ?? exit,
      counts,
      consumer: consumer
        ? {
            receipt: receiptPath,
            resolvedVersion: resolved.version,
            resolvedTreeSha256: resolved.treeSha256,
            exportCount: resolved.exportCount,
            installedWith: consumer.package?.installedWith ?? null,
            declaredDependency: consumer.consumer?.declaredDependency ?? null,
            // Published declarations and the lockfile must be byte-identical after the run: the isolation is an
            // environment, never an edit to what the consumer ships.
            declarationsUnchanged: declarationSteps.length > 0 && declarationSteps.every((entry) => entry.ok),
            treeUnchanged: consumer.consumer?.treeUnchanged ?? null,
          }
        : null,
      log: `logs/${logName}`,
      logDigest: deps.existsSync(logPath) ? digestFile(logPath) : null,
      startedAt: started,
      finishedAt: new Date().toISOString(),
    };
  };
}
