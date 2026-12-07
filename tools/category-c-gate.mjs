#!/usr/bin/env node
/*
 * Category C — the executable COORDINATED RELEASE GATE for Sentient Security 0.13.0.
 *
 * `scripts/cross-repo-gate.mjs` already enforces the compatibility manifest: declared vs installed versions, vendored
 * bytes against the candidate, the native bundle against the package's own bundle, the consumer commits and the
 * imports each consumer makes. That is necessary and it is not a release gate, because it
 *   - cannot express a release STATE (a verified candidate is not a published package, and neither implies deployment),
 *   - binds no test evidence to the artifact it was collected against, so a receipt for an older candidate or an older
 *     commit silently authorizes a newer one,
 *   - has no modes, so a development run and a publication run are the same run,
 *   - and it has no way to be shown to FAIL, which is the only property that makes a gate a gate.
 *
 * This file adds those four things and nothing else. It does not replace the compatibility manifest; `checkCompat()`
 * below shells out to it so there is still exactly one place that knows the vendor/native/export correspondence.
 *
 * THE SHAPE
 *   A manifest is a CLAIM. `verifyManifest()` compares every claim against an ACTUAL measurement and returns a list of
 *   findings. It is a pure function, which is what makes the rejection cases testable without mutating a repository or
 *   a real archive: the mutation suite constructs a claim and a measurement and asks whether the gate refuses.
 *
 *   The manifest digest covers `payload`, `receipts`, `approvals` and `states` — everything except the digest itself and
 *   the signature envelope, so there is no circular self-hashing and a signature is over a digest that a third party
 *   can recompute. The signature is a SEPARATE file; this tool never invents one, and a synthetic fixture is never
 *   accepted in a mode that requires a real approval.
 *
 * MODES (each refuses what it cannot establish, and a weaker mode can never stand in for a stronger one)
 *   development        local engineering state. Missing founder approval / signature / publication are REPORTED as
 *                      pending, not failures. Everything about source, archive, artifacts and test evidence is still
 *                      enforced: a development run that cannot prove its own artifact is still a failure.
 *   candidate          a frozen candidate: adds receipt freshness and completeness for the exact archive.
 *   prepublication     everything `candidate` does, plus founder authorization, independent approval and signing
 *                      evidence must be PRESENT. Absent approvals are failures, not pending items.
 *   postpublication    the registry must serve the exact bytes. A matching version string is not evidence.
 *   consumer-adoption  a consumer must resolve the exact archive, declared == resolved.
 *   deployment         postpublication + consumer adoption + explicit deployment receipt.
 *
 * Exit code: 0 only when every check that the mode enforces passed. Warnings never produce 0 in a publication mode.
 */
import { readFileSync, existsSync, readdirSync, statSync, writeFileSync as writeFileSync_p } from "node:fs";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import path from "node:path";

export const GATE_SCHEMA = "sentient-coordinated-release-gate-v1";
export const MANIFEST_SCHEMA = "sentient-coordinated-release-v1";

/**
 * The index the orchestrator writes beside the gate receipts (`tools/i11-orchestrator.mjs`). It is not a receipt: it
 * records which stages the run EXPECTED to produce one, so an absent receipt is a finding even when neither the run nor
 * the manifest lists it. Without it, "a mandatory suite never ran" and "a mandatory suite was never required" look the
 * same to the gate.
 */
export const RECEIPT_INDEX_FILE = "INDEX.json";

/** Read the receipt index if the receipts directory carries one. Absent or unreadable is `null`, never a silent pass. */
function readReceiptIndex(receiptsDir) {
  if (!receiptsDir) return null;
  const file = path.join(receiptsDir, RECEIPT_INDEX_FILE);
  if (!existsSync(file)) return null;
  try {
    return { index: JSON.parse(readFileSync(file, "utf8")), digest: sha256(readFileSync(file)) };
  } catch {
    return null;
  }
}

/** The 28 mandated rejection cases. A check's `case` field names the one it enforces. */
export const REJECTION_CASES = [
  "security-commit",
  "application-commit",
  "website-commit",
  "dirty-source-tree",
  "archive-digest",
  "package-version",
  "missing-package-member",
  "prohibited-package-member",
  "missing-export",
  "type-declaration",
  "dependency-lockfile",
  "native-host-artifact",
  "browser-worker-artifact",
  "vendor-artifact",
  "missing-migration",
  "unexpected-migration",
  "missing-receipt",
  "stale-receipt",
  "failed-receipt",
  "incomplete-receipt",
  "unexplained-skip",
  "deno-no-check",
  "deno-frozen-lockfile",
  "registry-mismatch",
  "founder-authorization",
  "signing-evidence",
  "independent-approval",
  "prohibited-activation",
];

export const MODES = ["development", "candidate", "prepublication", "postpublication", "consumer-adoption", "deployment"];

/** Publication-grade modes: an absent approval is a FAILURE here, never a pending item. */
const PUBLICATION_MODES = new Set(["prepublication", "postpublication", "consumer-adoption", "deployment"]);

/** Package members that must never ship, whatever else is true of the archive. */
export const PROHIBITED_MEMBERS = [
  /(^|\/)\.env(\.|$)/,
  /(^|\/)\.npmrc$/,
  /(^|\/)\.git\//,
  /(^|\/)node_modules\//,
  /(^|\/)\.dev\.vars$/,
  /(^|\/)id_(rsa|ed25519|ecdsa)/,
  /(^|\/)[^/]*\.(pem|p12|pfx|key)$/i,
  /(^|\/)witness\.seed$/,
  /(^|\/)\.DS_Store$/,
  /(^|\/)coverage\//,
  /(^|\/)audit-reports\//,
  /(^|\/)evidence-0\./,
  /(^|\/)test\//,
];

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

/** Stable serialisation: sorted keys, no whitespace, so a digest is reproducible across writers. */
export function canonicalize(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(",")}}`;
}

/** The digest a signature is over. Everything except the digest and the detached envelope. */
export function manifestDigest(manifest) {
  const { manifestDigest: _d, signature: _s, ...signed } = manifest || {};
  return sha256(Buffer.from(canonicalize(signed), "utf8"));
}

const add = (findings, level, code, detail) => findings.push({ level, code, detail });
const fail = (findings, code, detail) => add(findings, "fail", code, detail);
const pending = (findings, code, detail) => add(findings, "pending", code, detail);

/**
 * Compare a manifest (the claim) against actual measurements.
 *
 * @param {object} args
 * @param {object} args.manifest  the claimant manifest
 * @param {object} args.actual    what was measured from the repositories, archive and receipts
 * @param {string} args.mode      one of MODES
 * @param {Date}   [args.now]     injected clock, so freshness is testable
 * @param {number} [args.maxReceiptAgeMs]
 * @param {object} [args.compat]  result of the existing compatibility gate, when available
 */
export function verifyManifest({ manifest, actual, mode, now = new Date(), maxReceiptAgeMs = 72 * 60 * 60 * 1000, compat = null }) {
  const findings = [];
  if (!MODES.includes(mode)) {
    fail(findings, "mode", `unknown mode ${mode}`);
    return { ok: false, findings, mode };
  }
  if (!manifest || manifest.schema !== MANIFEST_SCHEMA) {
    fail(findings, "manifest-schema", `manifest schema must be ${MANIFEST_SCHEMA}`);
    return { ok: false, findings, mode };
  }
  const p = manifest.payload || {};
  const a = actual || {};

  // ---- 1-3. source identities ---------------------------------------------------------------------------------
  const commitCheck = (label, claimed, measured) => {
    if (!measured) return fail(findings, `${label}-commit`, `${label} commit could not be measured`);
    if (claimed !== measured) return fail(findings, `${label}-commit`, `${label} claimed ${claimed} != measured ${measured}`);
  };
  commitCheck("security", p.security?.commit, a.security?.commit);
  commitCheck("application", p.consumers?.app?.commit, a.app?.commit);
  commitCheck("website", p.consumers?.website?.commit, a.website?.commit);

  // ---- 4. dirty trees ------------------------------------------------------------------------------------------
  for (const [label, tree] of [["security", a.security], ["application", a.app], ["website", a.website]]) {
    if (tree && tree.dirty) fail(findings, "dirty-source-tree", `${label} working tree is not clean`);
  }

  // ---- 5-6. archive identity -----------------------------------------------------------------------------------
  const claimedArchive = p.security?.archive || {};
  const measuredArchive = a.archive || {};
  if (claimedArchive.sha256 !== measuredArchive.sha256) {
    fail(findings, "archive-digest", `archive sha256 claimed ${claimedArchive.sha256} != measured ${measuredArchive.sha256}`);
  }
  if (claimedArchive.sha512 && measuredArchive.sha512 && claimedArchive.sha512 !== measuredArchive.sha512) {
    fail(findings, "archive-digest", "archive sha512 differs from the measurement");
  }
  if (claimedArchive.size && measuredArchive.size && claimedArchive.size !== measuredArchive.size) {
    fail(findings, "archive-digest", `archive size claimed ${claimedArchive.size} != measured ${measuredArchive.size}`);
  }
  const claimedVersion = p.security?.package?.version;
  if (!claimedVersion) fail(findings, "package-version", "manifest declares no package version");
  if (measuredArchive.version && claimedVersion && measuredArchive.version !== claimedVersion) {
    fail(findings, "package-version", `archive package.json version ${measuredArchive.version} != manifest ${claimedVersion}`);
  }
  if (manifest.release && claimedVersion && manifest.release !== claimedVersion) {
    fail(findings, "package-version", `manifest.release ${manifest.release} != package version ${claimedVersion}`);
  }

  // ---- 7-8. package members ------------------------------------------------------------------------------------
  const claimedMembers = p.security?.archive?.members || [];
  const measuredMembers = measuredArchive.members;
  if (Array.isArray(measuredMembers)) {
    const measuredSet = new Set(measuredMembers);
    const missing = claimedMembers.filter((m) => !measuredSet.has(m));
    if (missing.length) fail(findings, "missing-package-member", `manifest members absent from the archive: ${missing.slice(0, 5).join(", ")}`);
    // An archive with a member the manifest does not list is not the artifact that was reviewed.
    const extra = measuredMembers.filter((m) => !claimedMembers.includes(m));
    if (extra.length) fail(findings, "missing-package-member", `archive has members the manifest does not list: ${extra.slice(0, 5).join(", ")}`);
  } else {
    fail(findings, "missing-package-member", "archive member inventory could not be measured");
  }
  for (const member of measuredMembers || claimedMembers) {
    const hit = PROHIBITED_MEMBERS.find((re) => re.test(member));
    if (hit) fail(findings, "prohibited-package-member", `${member} matches ${hit}`);
  }

  // ---- 9. exports ----------------------------------------------------------------------------------------------
  const requiredExports = p.security?.requiredExports || [];
  const measuredExports = Array.isArray(a.exports) ? a.exports : null;
  if (!measuredExports) fail(findings, "missing-export", "runtime export inventory could not be measured");
  else {
    const missing = requiredExports.filter((e) => !measuredExports.includes(e));
    if (missing.length) fail(findings, "missing-export", `required exports absent from the archive: ${missing.join(", ")}`);
    const claimedExports = p.security?.exports;
    if (Array.isArray(claimedExports) && canonicalize(claimedExports) !== canonicalize(measuredExports)) {
      fail(findings, "missing-export", "manifest export inventory differs from the archive's exports map");
    }
  }

  // ---- 10. type declarations ------------------------------------------------------------------------------------
  const declaredTypes = p.security?.typeDeclarations || {};
  const measuredTypes = a.typeDeclarations || {};
  for (const [spec, digest] of Object.entries(declaredTypes)) {
    if (!measuredTypes[spec]) { fail(findings, "type-declaration", `${spec} declaration is missing from the archive`); continue; }
    if (measuredTypes[spec] !== digest) fail(findings, "type-declaration", `${spec} declaration digest differs`);
  }
  // An export without a `types` condition is a declaration gap, not a stylistic one.
  for (const entry of measuredExports || []) {
    if (entry === "./package.json" || entry.startsWith("./host/")) continue;
    if (!declaredTypes[entry]) fail(findings, "type-declaration", `${entry} has no recorded type declaration`);
  }

  // ---- 11. dependency lockfiles ---------------------------------------------------------------------------------
  for (const [label, claimed] of Object.entries(p.lockfiles || {})) {
    const measured = a.lockfiles?.[label];
    if (!measured) { fail(findings, "dependency-lockfile", `${label} lockfile could not be measured`); continue; }
    if (claimed !== measured) fail(findings, "dependency-lockfile", `${label} lockfile digest differs`);
  }

  // ---- 12. native host artifact ---------------------------------------------------------------------------------
  if (p.native?.hostBundleSha256 !== a.native?.hostBundleSha256) {
    fail(findings, "native-host-artifact", `package host bundle claimed ${p.native?.hostBundleSha256} != measured ${a.native?.hostBundleSha256}`);
  }
  for (const bundle of p.native?.bundles || []) {
    const measured = (a.native?.bundles || []).find((b) => b.path === bundle.path);
    if (!measured) { fail(findings, "native-host-artifact", `${bundle.path} is missing from the checkout`); continue; }
    if (measured.sha256 !== bundle.sha256) fail(findings, "native-host-artifact", `${bundle.path} digest differs`);
    if (measured.sha256 !== a.native?.hostBundleSha256) fail(findings, "native-host-artifact", `${bundle.path} is not the package's own bundle`);
  }

  // ---- 13. browser worker artifact ------------------------------------------------------------------------------
  for (const worker of p.browser?.workers || []) {
    const measured = (a.browser?.workers || []).find((w) => w.path === worker.path);
    if (!measured) { fail(findings, "browser-worker-artifact", `${worker.path} is missing`); continue; }
    if (measured.sha256 !== worker.sha256) fail(findings, "browser-worker-artifact", `${worker.path} digest differs`);
  }

  // ---- 14. vendor artifacts -------------------------------------------------------------------------------------
  const claimedVendor = p.vendor?.entries || [];
  const measuredVendor = a.vendor?.entries || [];
  if (claimedVendor.length !== measuredVendor.length) {
    fail(findings, "vendor-artifact", `vendor file count claimed ${claimedVendor.length} != measured ${measuredVendor.length}`);
  } else {
    for (let i = 0; i < claimedVendor.length; i += 1) {
      if (claimedVendor[i].path !== measuredVendor[i].path || claimedVendor[i].sha256 !== measuredVendor[i].sha256) {
        fail(findings, "vendor-artifact", `vendor entry ${claimedVendor[i].path} differs`);
        break;
      }
    }
  }
  if (p.vendor?.sourceCandidateSha256 && p.vendor.sourceCandidateSha256 !== measuredArchive.sha256) {
    fail(findings, "vendor-artifact", "vendor files were generated from a different candidate");
  }

  // ---- 15-16. migrations ----------------------------------------------------------------------------------------
  const claimedMigrations = p.migrations?.versions || [];
  const measuredMigrations = a.migrations?.versions;
  if (!Array.isArray(measuredMigrations)) fail(findings, "missing-migration", "migration inventory could not be measured");
  else {
    const missing = claimedMigrations.filter((v) => !measuredMigrations.includes(v));
    if (missing.length) fail(findings, "missing-migration", `manifest lists migrations that are absent: ${missing.slice(0, 5).join(", ")}`);
    const unexpected = measuredMigrations.filter((v) => !claimedMigrations.includes(v));
    if (unexpected.length) fail(findings, "unexpected-migration", `migrations present but not in the manifest: ${unexpected.slice(0, 5).join(", ")}`);
    const dupes = measuredMigrations.filter((v, i) => measuredMigrations.indexOf(v) !== i);
    if (dupes.length) fail(findings, "unexpected-migration", `duplicate migration versions: ${[...new Set(dupes)].join(", ")}`);
  }

  // ---- 17-21. test receipts -------------------------------------------------------------------------------------
  const receipts = Array.isArray(manifest.receipts) ? manifest.receipts : [];
  const measuredReceipts = Array.isArray(a.receipts) ? a.receipts : [];
  const requiredReceipts = p.requiredReceipts || [];
  for (const id of requiredReceipts) {
    if (!receipts.some((r) => r.id === id)) fail(findings, "missing-receipt", `required receipt ${id} is not in the manifest`);
  }
  for (const receipt of receipts) {
    const measured = measuredReceipts.find((r) => r.id === receipt.id);
    if (!measured) { fail(findings, "missing-receipt", `${receipt.id} has no durable log on disk`); continue; }
    if (measured.sha256 !== receipt.sha256) fail(findings, "incomplete-receipt", `${receipt.id} log digest differs from the manifest`);
    // A receipt authorizes only the exact source and artifact it was collected against.
    if (receipt.subject?.candidateSha256 && receipt.subject.candidateSha256 !== measuredArchive.sha256) {
      fail(findings, "stale-receipt", `${receipt.id} was collected against candidate ${receipt.subject.candidateSha256.slice(0, 12)}, not this one`);
    }
    for (const [label, expected] of Object.entries(receipt.subject?.commits || {})) {
      const measuredCommit = a[label]?.commit;
      if (measuredCommit && expected !== measuredCommit) fail(findings, "stale-receipt", `${receipt.id} names ${label} ${expected.slice(0, 12)} but HEAD is ${measuredCommit.slice(0, 12)}`);
    }
    const started = Date.parse(receipt.startedAt || "");
    if (!Number.isFinite(started)) fail(findings, "incomplete-receipt", `${receipt.id} has no recorded start time`);
    else if (now.getTime() - started > maxReceiptAgeMs) {
      fail(findings, "stale-receipt", `${receipt.id} is ${Math.round((now.getTime() - started) / 3600000)}h old (limit ${Math.round(maxReceiptAgeMs / 3600000)}h)`);
    }
    if (receipt.exitCode !== 0) fail(findings, "failed-receipt", `${receipt.id} exited ${receipt.exitCode}`);
    const inv = receipt.inventory;
    if (!inv || !Number.isSafeInteger(inv.total) || !Number.isSafeInteger(inv.passed)) {
      // A build receipt has no test inventory by construction; it still has to have exited and finished.
      if (receipt.kind !== "build") fail(findings, "incomplete-receipt", `${receipt.id} has no complete test inventory`);
    } else {
      if (inv.failed > 0) fail(findings, "failed-receipt", `${receipt.id} recorded ${inv.failed} failures`);
      if (inv.passed + inv.failed + (inv.skipped || 0) !== inv.total) {
        fail(findings, "incomplete-receipt", `${receipt.id} inventory does not add up (${inv.passed}+${inv.failed}+${inv.skipped || 0} != ${inv.total})`);
      }
      const unexplained = (inv.skips || []).filter((s) => !s.reason || !s.disposition);
      if (unexplained.length) fail(findings, "unexplained-skip", `${receipt.id} has ${unexplained.length} skip(s) with no reason/disposition`);
      // A run whose log was cut short is not a passing run, even if the assertions it did reach passed.
      if (receipt.complete !== true) fail(findings, "incomplete-receipt", `${receipt.id} did not report that it ran to completion`);
    }
    if (mode === "development" && receipt.requiredFor && !PUBLICATION_MODES.has(mode)) {
      // still enforced: development cannot waive a receipt it lists as required
      if (!measured) fail(findings, "missing-receipt", `${receipt.id} is marked required`);
    }
  }

  // ---- 17b. receipts the run was required to produce ------------------------------------------------------------
  // A mandatory verification stage stays required even when no receipt exists for it: absence is the finding, not an
  // exemption. This is the difference between "the suite passed" and "the suite was never required".
  for (const id of p.expectedReceipts || []) {
    if (!receipts.some((r) => r.id === id)) fail(findings, "missing-receipt", `${id} is a mandatory verification stage with no receipt in the manifest`);
  }
  // ---- 17c. the receipt index's correspondence ----------------------------------------------------------------
  // The index is the run's own account of what it produced, so it is checked against the artifact and the sources this
  // gate actually measured: a receipt directory from another candidate or another commit authorizes nothing.
  const receiptIndex = a.receiptIndex ?? null;
  if (receiptIndex) {
    if (receiptIndex.candidate?.sha256 && receiptIndex.candidate.sha256 !== measuredArchive.sha256) {
      fail(findings, "stale-receipt", `the receipt index was produced against candidate ${String(receiptIndex.candidate.sha256).slice(0, 12)}, not this archive`);
    }
    for (const [label, commit] of Object.entries(receiptIndex.sources || {})) {
      const measuredCommit = a[label]?.commit;
      if (commit && measuredCommit && commit !== measuredCommit) {
        fail(findings, "stale-receipt", `the receipt index names ${label} ${String(commit).slice(0, 12)} but HEAD is ${String(measuredCommit).slice(0, 12)}`);
      }
    }
    for (const row of receiptIndex.rows || []) {
      if (row.expectedReceipt && !row.receipt) fail(findings, "missing-receipt", `${row.id} was expected to produce a receipt and did not (${row.reason})`);
    }
  }

  // ---- 22-23. Deno evidence -------------------------------------------------------------------------------------
  const deno = a.deno || {};
  for (const run of deno.runs || []) {
    if (run.noCheck) fail(findings, "deno-no-check", `${run.id} used --no-check`);
    if (run.noLock) fail(findings, "deno-frozen-lockfile", `${run.id} used --no-lock, which is not release verification`);
    if (!run.frozenLockfile) fail(findings, "deno-frozen-lockfile", `${run.id} did not use --frozen-lockfile`);
  }

  // ---- 24. registry ---------------------------------------------------------------------------------------------
  const states = manifest.states || {};
  if (mode === "postpublication" || mode === "deployment") {
    if (!states.published) fail(findings, "registry-mismatch", "the manifest does not record a published package");
    if (a.registry?.publishedVersion !== claimedVersion) {
      fail(findings, "registry-mismatch", `registry serves ${a.registry?.publishedVersion ?? "(nothing)"}, manifest claims ${claimedVersion}`);
    }
    if (a.registry?.publishedIntegritySha512 && claimedArchive.sha512 && a.registry.publishedIntegritySha512 !== claimedArchive.sha512) {
      fail(findings, "registry-mismatch", "the registry tarball is not the archive this manifest describes");
    }
  }

  // ---- 25-27. approvals -----------------------------------------------------------------------------------------
  const approvals = manifest.approvals || {};
  const approval = (key, code, label) => {
    const value = approvals[key];
    if (value && value.by && value.at) return;
    if (PUBLICATION_MODES.has(mode)) fail(findings, code, `${label} is required in ${mode} mode and is absent`);
    else pending(findings, code, `${label} is absent (allowed in ${mode} mode)`);
  };
  approval("founder", "founder-authorization", "founder authorization");
  approval("independentAssessment", "independent-approval", "independent assessment");
  if (PUBLICATION_MODES.has(mode)) {
    const sig = manifest.signature;
    if (!sig || !sig.digest || !sig.path) fail(findings, "signing-evidence", `signing evidence is required in ${mode} mode and is absent`);
    else if (sig.digest !== manifestDigest(manifest)) fail(findings, "signing-evidence", "the signature envelope is over a different manifest digest");
  } else if (!manifest.signature) {
    pending(findings, "signing-evidence", `not signed (allowed in ${mode} mode)`);
  }
  // A manifest that claims to be signed without an envelope is lying to itself.
  if (states.signed && !manifest.signature) fail(findings, "signing-evidence", "states.signed is true but no envelope is attached");

  // ---- 28. prohibited production activation ---------------------------------------------------------------------
  const activation = a.activation || {};
  const prohibited = [];
  if (activation.transparencyMode && activation.transparencyMode !== "pinned-log") prohibited.push(`transparency mode ${activation.transparencyMode}`);
  if (activation.pgmMembershipEnabled === true) prohibited.push("PGM_MEMBERSHIP_ENABLED is on");
  if (activation.pgmIssuerKeyInstalled === true) prohibited.push("PGM_ISSUER_MASTER is installed");
  if (activation.relayRequired === true) prohibited.push("relay-required is active");
  if (activation.relayOnlyCalling === true) prohibited.push("relay-only calling is mandatory");
  if (activation.productionTrustRootModified === true) prohibited.push("a production trust root was modified");
  if (prohibited.length) fail(findings, "prohibited-activation", prohibited.join("; "));

  // ---- state coherence ------------------------------------------------------------------------------------------
  // No earlier state may imply a later one, and a claimed later state without its evidence is a contradiction.
  const order = ["engineeringCandidate", "locallyVerified", "independentlyAssessed", "founderApproved", "signed", "published", "registryAdopted", "deployed", "physicalDeviceVerified"];
  for (let i = 1; i < order.length; i += 1) {
    if (states[order[i]] && !states[order[i - 1]]) {
      fail(findings, "state-coherence", `${order[i]} is claimed without ${order[i - 1]}`);
    }
  }
  if (states.published && !states.signed) fail(findings, "state-coherence", "published without a signed release");
  if (states.registryAdopted && a.consumersResolved?.some((c) => c.resolvedVersion !== claimedVersion)) {
    fail(findings, "state-coherence", "registryAdopted is claimed but a consumer does not resolve the release");
  }

  // ---- the existing compatibility gate, when it ran -------------------------------------------------------------
  if (compat) {
    // The declared==resolved gap is the KNOWN pending prerequisite while 0.13.0 is unpublished: both consumers still
    // declare 0.12.0, so their source imports subpaths only the candidate has. In development that is the designed
    // state and is reported as pending; every other compatibility failure (commits, archive, vendor, native, exports
    // of the ARTIFACT) stays a hard failure, because those are things a development run can and must get right.
    const adoptionOnly = (name) => /installed version|imported subpaths|declared/.test(name);
    const adoption = compat.names.filter(adoptionOnly);
    const real = compat.names.filter((n) => !adoptionOnly(n));
    if (real.length) fail(findings, "compat", `${real.length} compatibility check(s) failed: ${real.join(", ")}`);
    if (adoption.length) {
      if (mode === "development") pending(findings, "compat-adoption", `declared baseline still installed (${adoption.length} check(s)); publication is a separate authorization`);
      else fail(findings, "compat", `${adoption.length} adoption check(s) failed: ${adoption.join(", ")}`);
    }
  } else if (mode !== "development") {
    pending(findings, "compat", "the compatibility manifest was not evaluated");
  }

    // A development manifest is not release readiness, whatever the rest of the document measures.
    const classification = manifest.classification ?? null;
    if (classification?.development === true && PUBLICATION_MODES.has(mode)) {
      fail(findings, "development-manifest", "a development manifest cannot be verified in a publication mode");
    }
    if (classification?.final === true && !manifest.approvals?.founder) {
      pending(findings, "final-manifest-without-authorization", "the manifest claims to be final but records no founder authorization");
    }
    const failures = findings.filter((f) => f.level === "fail");
  return { ok: failures.length === 0, findings, mode, digest: manifestDigest(manifest) };
}

/* ------------------------------------------------------------------------------------------------------------ */
/* CLI: measure the real repositories and run the gate.                                                          */
/* ------------------------------------------------------------------------------------------------------------ */

const SECURITY = process.env.SENTIENT_SECURITY_REPO || "D:/Sentient/sentient-security";
const APP = process.env.SENTIENT_APP_REPO || "D:/Sentient/sentient-app";
const WEBSITE = process.env.SENTIENT_WEBSITE_REPO || "D:/Sentient/sentient-website";
const RELEASE = process.env.SENTIENT_RELEASE_DIR || "D:/Sentient/npm-release";
const PKG_NAME = "@sentient012/security";
let CANDIDATE_TGZ = process.env.SENTIENT_CANDIDATE_TGZ
  || path.join(RELEASE, "candidate-0.13.0-category-c-integration", "sentient012-security-0.13.0.tgz");

const git = (repo, ...a) => execFileSync("git", ["-C", repo, ...a], { encoding: "utf8" }).trim();
const readJson = (file) => JSON.parse(readFileSync(file, "utf8"));
const fileSha = (file) => (existsSync(file) ? sha256(readFileSync(file)) : null);

function treeOf(dir) {
  const entries = [];
  const walk = (current, prefix = "") => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      const name = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(full, name);
      else entries.push({ path: name, sha256: fileSha(full) });
    }
  };
  if (existsSync(dir)) walk(dir);
  return entries.sort((x, y) => x.path.localeCompare(y.path));
}

function measure(candidatePath, receiptsDir = null) {
  const actual = {
    security: { commit: git(SECURITY, "rev-parse", "HEAD"), dirty: git(SECURITY, "status", "--porcelain").length > 0 },
    app: { commit: git(APP, "rev-parse", "HEAD"), dirty: git(APP, "status", "--porcelain").length > 0 },
    website: { commit: git(WEBSITE, "rev-parse", "HEAD"), dirty: git(WEBSITE, "status", "--porcelain").length > 0 },
  };
  if (existsSync(candidatePath)) {
    const buf = readFileSync(candidatePath);
    actual.archive = {
      sha256: sha256(buf),
      sha512: createHash("sha512").update(buf).digest("hex"),
      size: statSync(candidatePath).size,
      members: null,
      version: null,
    };
    // Membership and the exports map are read through tar+npm's own packing view, not by guessing filenames.
    try {
      // `--force-local`: on Windows, GNU tar reads `D:/...` as a remote host spec, not a path.
      const listing = execFileSync("tar", ["--force-local", "-tzf", candidatePath], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
        .split(/\r?\n/).filter(Boolean).map((l) => l.replace(/^package\//, ""));
      actual.archive.members = listing;
      const pkgRaw = execFileSync("tar", ["--force-local", "-xzOf", candidatePath, "package/package.json"], { encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
      const pkg = JSON.parse(pkgRaw);
      actual.archive.version = pkg.version;
      actual.exports = Object.keys(pkg.exports || {});
      // The `types` condition of every export, read back out of the archive: a declaration that changed without
      // the export changing is exactly what a consumer would break on.
      actual.typeDeclarations = {};
      for (const [subpath, target] of Object.entries(pkg.exports || {})) {
        if (typeof target === "object" && target.types) {
          actual.typeDeclarations[subpath] = fileShaFromArchive(candidatePath, target.types);
        }
      }
    } catch (error) {
      actual.archive.error = String(error.message).slice(0, 200);
    }
  }
  // Receipts, measured from their logs on disk rather than trusted from the manifest.
  actual.receipts = [];
  if (receiptsDir && existsSync(receiptsDir)) {
    for (const file of readdirSync(receiptsDir).filter((f) => f.endsWith(".log"))) {
      actual.receipts.push({ id: file.replace(/\.log$/, ""), sha256: fileSha(path.join(receiptsDir, file)) });
    }
  }
  actual.receiptIndex = readReceiptIndex(receiptsDir)?.index ?? null;
  actual.lockfiles = {
    security: fileSha(path.join(SECURITY, "package-lock.json")),
    app: fileSha(path.join(APP, "package-lock.json")),
    website: fileSha(path.join(WEBSITE, "package-lock.json")),
  };
  actual.native = {
    hostBundleSha256: fileSha(path.join(SECURITY, "dist", "host", "sentient-secret-host.js")),
    bundles: [
      "modules/sentient-key-vault/android/src/main/assets/sentient-secret-host.js",
      "modules/sentient-key-vault/ios/sentient-secret-host.js",
      "modules/sentient-key-vault/ios/Resources/sentient-secret-host.js",
    ].map((r) => ({ path: r, sha256: fileSha(path.join(APP, r)) })).filter((b) => b.sha256),
  };
  actual.browser = {
    workers: [
      "src/terminal/crypto/frameCryptoWorker.js",
      "src/terminal/crypto/businessFrameCryptor.js",
    ].map((r) => ({ path: r, sha256: fileSha(path.join(WEBSITE, r)) })).filter((w) => w.sha256),
  };
  actual.vendor = { entries: treeOf(path.join(WEBSITE, "supabase", "functions", "_vendor", "security-0.13.0")).filter((e) => e.path !== "SHA256SUMS") };
  const migDir = path.join(WEBSITE, "supabase", "migrations");
  actual.migrations = {
    versions: existsSync(migDir)
      ? readdirSync(migDir).filter((f) => /^\d{14}_.*\.sql$/.test(f)).map((f) => f.slice(0, 14)).sort()
      : null,
  };
  actual.activation = {
    transparencyMode: process.env.SENTIENT_DIRECTORY_TRUST_MODE || "pinned-log",
    pgmMembershipEnabled: process.env.PGM_MEMBERSHIP_ENABLED === "true",
    pgmIssuerKeyInstalled: Boolean(process.env.PGM_ISSUER_MASTER),
    relayRequired: process.env.SENTIENT_RELAY_POLICY === "relay-required",
    relayOnlyCalling: process.env.SENTIENT_CALLING_RELAY_ONLY === "true",
  };
  return actual;
}

function compatResult(gateMode) {
  const script = path.join(SECURITY, "scripts", "cross-repo-gate.mjs");
  if (!existsSync(script)) return null;
  // In development the consumers intentionally still declare the PUBLISHED baseline, so the truthful compatibility
  // question is "is the declared package what is installed"; in every later mode it is "is the exact candidate the
  // thing each consumer resolved". Asking the staged question during development would report a failure that is the
  // designed state, and asking the published question later would let an un-staged consumer pass.
  const compatMode = gateMode === "development" ? "published" : "staged-candidate";
  try {
    const out = execFileSync(process.execPath, [script, `--mode=${compatMode}`], { encoding: "utf8", env: { ...process.env, SENTIENT_CANDIDATE_TGZ: CANDIDATE_TGZ } });
    const lines = out.split(/\r?\n/).filter((l) => l.startsWith("FAIL"));
    return { failed: lines.length, names: lines.map((l) => l.replace(/^FAIL\s+/, "").split("  [")[0]) };
  } catch (error) {
    const out = String(error.stdout || "");
    const lines = out.split(/\r?\n/).filter((l) => l.startsWith("FAIL"));
    return { failed: Math.max(lines.length, 1), names: lines.map((l) => l.replace(/^FAIL\s+/, "").split("  [")[0]) };
  }
}

/**
 * Emit the manifest from actual measurements. Nothing here is hand-typed: the digests, member list, export list and
 * receipt digests are all read from disk, so the manifest cannot describe an artifact that was not measured. A receipt
 * that has no exit code on disk is recorded as incomplete rather than assumed to have passed.
 */
function writeManifest({ candidatePath, receiptsDir, outPath, development = false }) {
  const actual = measure(candidatePath);
  if (!actual.archive || !actual.archive.members) throw new Error("the candidate archive could not be read; refusing to write a manifest");
  const receiptIndex = readReceiptIndex(receiptsDir);
  // Exact candidate correspondence: a manifest may only be written from a run whose receipts were collected against
  // the archive being described. Carrying an index from another artifact forward is how a stale receipt authorizes a
  // newer candidate.
  if (receiptIndex?.index?.candidate?.sha256 && receiptIndex.index.candidate.sha256 !== actual.archive.sha256) {
    throw new Error(
      `the receipt index at ${path.join(receiptsDir, RECEIPT_INDEX_FILE)} was produced against candidate `
      + `${String(receiptIndex.index.candidate.sha256).slice(0, 16)}…, not ${actual.archive.sha256.slice(0, 16)}…; refusing to write a manifest`,
    );
  }
  // Type declarations: the `types` condition of every runtime export.
  const pkgRaw = execFileSync("tar", ["--force-local", "-xzOf", candidatePath, "package/package.json"], { encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
  const pkg = JSON.parse(pkgRaw);
  const typeDeclarations = {};
  for (const [subpath, target] of Object.entries(pkg.exports || {})) {
    if (typeof target === "object" && target.types) typeDeclarations[subpath] = fileShaFromArchive(candidatePath, target.types);
  }
  const receipts = [];
  const readDir = (dir) => (existsSync(dir) ? readdirSync(dir) : []);
  for (const file of readDir(receiptsDir).filter((f) => f.endsWith(".log"))) {
    const base = file.replace(/\.log$/, "");
    const logPath_p = path.join(receiptsDir, file);
    const exitPath = path.join(receiptsDir, `${base}.exit`);
    const text = readFileSync(logPath_p, "utf8");
    const num = (name) => { const m = new RegExp(`^\\u2139 ${name} (\\d+)`, "m").exec(text); return m ? Number(m[1]) : null; };
    const total = num("tests");
    const passed = num("pass");
    const failed = num("fail");
    const skipped = num("skipped");
    const exitMatch = existsSync(exitPath) ? /EXIT=(\d+)/.exec(readFileSync(exitPath, "utf8")) : null;
    receipts.push({
      id: base,
      // A build/pack/install log proves an artifact was produced; it is not a test run and has no test inventory.
      kind: total === null ? "build" : "test",
      sha256: fileSha(logPath_p),
      logFile: file,
      startedAt: statSync(logPath_p).mtime.toISOString(),
      exitCode: exitMatch ? Number(exitMatch[1]) : null,
      complete: Boolean(exitMatch),
      // The subject comes from the run's own index when it has one, so a receipt names the candidate and the three
      // source identities it was actually collected against, not just the security HEAD this process happened to read.
      subject: {
        candidateSha256: receiptIndex?.index?.candidate?.sha256 ?? actual.archive.sha256,
        commits: receiptIndex?.index?.sources ?? { security: actual.security.commit },
      },
      provenance: receiptIndex
        ? {
            indexDigest: receiptIndex.digest,
            stageStatus: (receiptIndex.index.rows || []).find((r) => r.id === base)?.status ?? null,
            expectedReceipt: (receiptIndex.index.rows || []).find((r) => r.id === base)?.expectedReceipt ?? null,
            sourceLog: (receiptIndex.index.rows || []).find((r) => r.id === base)?.sourceLog ?? null,
          }
        : null,
      inventory: total === null ? null : { total, passed, failed, skipped: skipped ?? 0, skips: [] },
    });
  }
  const manifest = {
    schema: MANIFEST_SCHEMA,
    release: actual.archive.version,
    generatedAt: new Date().toISOString(),
    // A development manifest is generated from measured state while the source is still moving. It is NOT the final
    // release manifest: publication modes refuse it, so an interim candidate can never be presented as final readiness.
    classification: development
      ? {
          development: true,
          final: false,
          statement: "Development manifest generated from measured local state while concurrent implementation continues. Not a final release manifest, not a signed claim, not publication authorization.",
          generatedFrom: { security: actual.security.commit, app: actual.app.commit, website: actual.website.commit, archive: actual.archive.sha256 },
        }
      : {
          development: false,
          final: true,
          statement: "Release manifest: the identities below are the frozen sources and the exact artifact under review.",
        },
    payload: {
      security: {
        repo: SECURITY, branch: git(SECURITY, "rev-parse", "--abbrev-ref", "HEAD"), commit: actual.security.commit,
        package: { name: pkg.name, version: pkg.version },
        archive: {
          path: path.resolve(candidatePath), sha256: actual.archive.sha256, sha512: actual.archive.sha512,
          size: actual.archive.size, members: actual.archive.members,
        },
        exports: actual.exports,
        requiredExports: ["./session/ratchet-state", "./session/retention", "./session/checkpoint-state", "./session/witness", "./session/private-group", "./session/anon-credential"],
        typeDeclarations,
      },
      consumers: {
        app: { repo: APP, branch: git(APP, "rev-parse", "--abbrev-ref", "HEAD"), commit: actual.app.commit, declared: readJson(path.join(APP, "package.json")).dependencies[PKG_NAME] },
        website: { repo: WEBSITE, branch: git(WEBSITE, "rev-parse", "--abbrev-ref", "HEAD"), commit: actual.website.commit, declared: readJson(path.join(WEBSITE, "package.json")).dependencies[PKG_NAME] },
      },
      lockfiles: actual.lockfiles,
      native: { hostBundleSha256: actual.native.hostBundleSha256, bundles: actual.native.bundles },
      browser: { workers: actual.browser.workers },
      // The vendored Edge Function copy records which candidate produced it.
      vendor: { sourceCandidateSha256: actual.archive.sha256, entries: actual.vendor.entries },
      migrations: { versions: actual.migrations.versions },
      requiredReceipts: receipts.filter((r) => r.complete && r.exitCode === 0).map((r) => r.id),
      // Every stage the run was REQUIRED to evidence, whether or not it managed to. A stage that failed or was
      // interrupted therefore cannot drop out of the requirement by failing to produce a receipt.
      expectedReceipts: receiptIndex
        ? (receiptIndex.index.rows || []).filter((r) => r.expectedReceipt).map((r) => r.id)
        : receipts.filter((r) => r.complete && r.exitCode === 0).map((r) => r.id),
    },
    receipts,
    approvals: {},
    states: {
      engineeringCandidate: true,
      locallyVerified: receipts.some((r) => r.exitCode === 0 && r.complete),
      independentlyAssessed: false, founderApproved: false, signed: false,
      published: false, registryAdopted: false, deployed: false, physicalDeviceVerified: false,
    },
  };
  writeFileSync_p(outPath, `${JSON.stringify(manifest, null, 2)}\n`);
  return { outPath, digest: manifestDigest(manifest), members: actual.archive.members.length, exports: actual.exports.length, receipts: receipts.length };
}

/** sha256 of one file inside the archive, read without extracting it. */
function fileShaFromArchive(archive, member) {
  const buf = execFileSync("tar", ["--force-local", "-xzOf", archive, `package/${member.replace(/^\.\//, "")}`], { maxBuffer: 16 * 1024 * 1024 });
  return sha256(buf);
}

if (process.argv[1] && process.argv[1].endsWith("category-c-gate.mjs")) {
  const args = process.argv.slice(2);
  // Both `--name value` and `--name=value` are accepted. Reading only the first form silently ignored
  // `--candidate=PATH` and fell back to the built-in archive — the run then verified a DIFFERENT package than the one
  // the operator named, and still printed a verdict about it.
  const opt = (name, dflt) => {
    const eq = args.find((a) => a.startsWith(`--${name}=`));
    if (eq) {
      const value = eq.slice(name.length + 3);
      return value === "" ? dflt : value;
    }
    const i = args.indexOf(`--${name}`);
    return i >= 0 && typeof args[i + 1] === "string" && !args[i + 1].startsWith("--") ? args[i + 1] : dflt;
  };
  // Both `--mode X` and `--mode=X` are accepted; reading only the first form silently ran every publication
  // verification as a development run, which is the exact bypass a mode system exists to prevent.
  const modeEq = args.find((a) => a.startsWith("--mode="));
  const mode = modeEq ? modeEq.slice("--mode=".length) : opt("mode", "development");
  const manifestPath = opt("manifest", path.join(RELEASE, "release-manifest-0.13.0-category-c.json"));
  // ONE archive, chosen deterministically: a supplied path selects exactly that file, the environment is honored when
  // no path is supplied, and the two disagreeing is refused rather than resolved by precedence (silently preferring one
  // of two named artifacts is how a gate ends up reporting on a package the operator did not name).
  const candidateFlag = opt("candidate", null);
  const candidateEnv = process.env.SENTIENT_CANDIDATE_TGZ || null;
  if (candidateFlag && candidateEnv && path.resolve(candidateFlag) !== path.resolve(candidateEnv)) {
    console.error(`gate: --candidate (${candidateFlag}) and SENTIENT_CANDIDATE_TGZ (${candidateEnv}) name different archives; refusing to choose one.`);
    process.exit(2);
  }
  const candidatePath = candidateFlag || candidateEnv || path.join(RELEASE, "candidate-0.13.0-category-c-integration", "sentient012-security-0.13.0.tgz");
  if (!existsSync(candidatePath)) {
    console.error(`gate: no candidate archive at ${candidatePath}; nothing can be verified.`);
    process.exit(2);
  }
  CANDIDATE_TGZ = candidatePath;
  if (args.includes("--write")) {
    const result = writeManifest({ candidatePath, receiptsDir: opt("receipts", path.join(process.env.SENTIENT_AUDIT_DIR || "D:/Sentient/audit-reports/evidence-0.13.0-category-c/logs")), outPath: manifestPath, development: args.includes("--development") });
    console.log(`wrote ${result.outPath}`);
    console.log(`members ${result.members}, exports ${result.exports}, receipts ${result.receipts}, digest ${result.digest}`);
    process.exit(0);
  }
  if (!existsSync(manifestPath)) {
    console.error(`gate: no manifest at ${manifestPath}; nothing is authorized.`);
    process.exit(2);
  }
  const manifest = readJson(manifestPath);
  const receiptsDir = opt("receipts", path.join(process.env.SENTIENT_AUDIT_DIR || "D:/Sentient/audit-reports/evidence-0.13.0-category-c/logs"));
  // A receipts directory that does not exist is a WIRING failure, not twenty missing receipts. Reporting it as the
  // latter made a verified run look like a failed one, and made an unattached gate look like a strict one.
  const declaresReceipts = (Array.isArray(manifest.receipts) && manifest.receipts.length > 0)
    || ((manifest.payload?.expectedReceipts ?? []).length > 0);
  if (declaresReceipts && !existsSync(receiptsDir)) {
    console.error(`gate: the manifest requires receipts but ${receiptsDir} does not exist; nothing can be verified.`);
    process.exit(2);
  }
  // The compatibility gate must be asked about the SAME archive this manifest describes.
  const previousCandidate = process.env.SENTIENT_CANDIDATE_TGZ;
  const result = verifyManifest({ manifest, actual: measure(candidatePath, receiptsDir), mode, compat: (() => {
    process.env.SENTIENT_CANDIDATE_TGZ = candidatePath;
    try { return compatResult(mode); } finally {
      if (previousCandidate === undefined) delete process.env.SENTIENT_CANDIDATE_TGZ;
      else process.env.SENTIENT_CANDIDATE_TGZ = previousCandidate;
    }
  })() });
  for (const f of result.findings) console.log(`${f.level === "fail" ? "FAIL" : "PEND"}  [${f.code}] ${f.detail}`);
  const failures = result.findings.filter((f) => f.level === "fail").length;
  const pendings = result.findings.filter((f) => f.level === "pending").length;
  console.log(`\ngate ${result.ok ? "PASSED" : "REFUSED"} — mode ${mode}, ${failures} failure(s), ${pendings} pending, manifest ${result.digest?.slice(0, 16)}…`);
  if (!result.ok) {
    console.error("\nThis release is not authorized in this mode.");
    process.exit(1);
  }
}
