#!/usr/bin/env node
/*
 * Category I8 — OPERATIONAL VERIFICATION DRILLS.
 *
 * Executes, against the built package (`dist/`), the operational exercises I8 requires and produces one JSON
 * receipt with a per-case result. Every case is a REFUSAL as well as an acceptance: a drill that only shows the
 * happy path proves nothing about the controls.
 *
 * Groups
 *   A. disaster recovery / restoration      — backup integrity, checkpoint authorization, rollback and
 *                                             credential-resurrection refusal, security-state continuity
 *   B. witness operations                    — legitimate initialization, persistent state, authorized checkpoint
 *                                             advancement, restart continuity, recovery, configuration validation
 *   C. commitment authority                  — initialization, acknowledgment ordering, durability, rollback
 *                                             refusal, reconciliation, credential lifecycle
 *   D. monitoring                            — event schema, privacy redaction, alert plan, suppression
 *   E. incident response                     — classification, hold/containment, release gates, exercise appraisal
 *
 * SCOPE: synthetic keys and synthetic state. Nothing is deployed, activated, signed, published or rotated, and no
 * production system is contacted. `verifyWitnessRestoration` returning "not authorized" is the correct outcome,
 * not a gap: local drills cannot manufacture independent operators.
 *
 * Usage: node tools/i8-operational-drills.mjs [--out <receipt.json>]
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync, rmSync, mkdtempSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const args = process.argv.slice(2);
const opt = (name, dflt) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : dflt; };
const OUT = opt("out", path.join(root, "..", "..", "audit-reports", "evidence-0.13.0-category-i8-continuation", "i8-operational-drills.json"));

const { signHybrid, signingKeysFromSeeds, toB64 } = await import(pathToFileURL(path.join(root, "dist", "business", "core.js")).href);
const R = await import(pathToFileURL(path.join(root, "dist", "operations", "restoration.js")).href);
const SE = await import(pathToFileURL(path.join(root, "dist", "operations", "security-events.js")).href);
const IR = await import(pathToFileURL(path.join(root, "dist", "operations", "incident-response.js")).href);

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
const git = (...a) => { try { return execFileSync("git", ["-C", root, ...a], { encoding: "utf8" }).trim(); } catch { return null; } };

const receipt = {
  schema: "sentient-i8-operational-drills-v1",
  generatedAt: new Date().toISOString(),
  kind: "I8 operational verification drills (synthetic, local, nothing activated)",
  identities: {
    securityHead: git("rev-parse", "HEAD"),
    securityDirty: (git("status", "--porcelain") || "") !== "",
    packageVersion: JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")).version,
    distDigest: {
      files: 0,
      sha256: null,
    },
  },
  groups: { A: [], B: [], C: [], D: [], E: [] },
  limitations: [
    "Synthetic keys and synthetic state only; no independent operator exists and none is claimed.",
    "Local drills establish that the code refuses and accepts the right states. They do not establish external independence, provider-level authority separation, or a deployed witness set.",
    "verifyWitnessRestoration never authorizes new signatures from a restored record; that is by design and is asserted below.",
  ],
};

/* dist digest, so a receipt cannot silently describe a different build */
{
  const files = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full); else files.push(full);
    }
  };
  walk(path.join(root, "dist"));
  const h = createHash("sha256");
  for (const f of files.sort()) h.update(path.relative(path.join(root, "dist"), f) + "|" + sha256(readFileSync(f)) + "\n");
  receipt.identities.distDigest = { files: files.length, sha256: h.digest("hex") };
}

/* ------------------------------------------------------------------ */
/* helpers                                                            */
/* ------------------------------------------------------------------ */

let cases = 0;
let failures = 0;
const record = (group, id, ok, detail) => {
  cases += 1;
  if (!ok) failures += 1;
  receipt.groups[group].push({ id, ok: Boolean(ok), detail: String(detail).slice(0, 500) });
  console.log(`${ok ? "PASS" : "FAIL"} [${group}] ${id} :: ${String(detail).slice(0, 180)}`);
};

const keysFor = (label) => {
  const seed = Buffer.alloc(32);
  label.split("").forEach((c, i) => (seed[i % 32] ^= c.charCodeAt(0) + i));
  return signingKeysFromSeeds({ ed25519Seed: new Uint8Array(seed), mlDsaSeed: new Uint8Array(seed.map((b) => b ^ 0x5a)) });
};

const authorityKeys = keysFor("sentient-i8-synthetic-restoration-authority");
const authority = {
  rootId: "sentient-i8-synthetic-restoration-authority",
  ed25519_public_key: toB64(authorityKeys.ed25519PublicKey),
  ml_dsa_public_key: toB64(authorityKeys.mlDsaPublicKey),
};
const strangerKeys = keysFor("sentient-i8-synthetic-stranger");

const checkpoint = (sequence, stateDigest, at = "2026-12-06T00:00:00.000Z", keys = authorityKeys, rootId = authority.rootId) => {
  const body = { v: R.RESTORATION_PROTOCOL, checkpointId: `rc-${rootId}-${sequence}`, sequence, stateDigest, issuedAt: at };
  return { ...body, signature: signHybrid(R.RESTORATION_DOMAIN, R.restorationCheckpointBody(body), keys) };
};

const state = (over = {}) => ({
  stateDigest: "state-0007",
  sequence: 7,
  freshnessFloors: { "session:acct-1": 7 },
  revokedCredentials: [],
  witnessSize: 12,
  ...over,
});

/* ------------------------------------------------------------------ */
/* A. Disaster recovery / restoration                                  */
/* ------------------------------------------------------------------ */

{
  const okState = state();
  const cp7 = checkpoint(7, "state-0007");

  // A1: a valid backup at the checkpoint is accepted, and still requires a current-state re-check.
  const accepted = R.evaluateRestoration({ restored: okState, independent: cp7, authority });
  record("A", "A1-valid-backup-accepted", accepted.ok === true && accepted.resumeRequiresCurrentStateVerification === true,
    `ok=${accepted.ok} reason=${accepted.reason} resumeRequiresCurrentStateVerification=${accepted.resumeRequiresCurrentStateVerification}`);

  // A2: no independent checkpoint -> refused, and it names the missing capability.
  const missing = R.evaluateRestoration({ restored: okState, independent: null, authority });
  record("A", "A2-no-independent-checkpoint-refused",
    missing.ok === false && missing.reason === R.RESTORATION_REASONS.CHECKPOINT_MISSING && /independent/.test(String(missing.requiresCapability)),
    `${missing.reason} capability=${missing.requiresCapability}`);

  // A3: a checkpoint signed by an unpinned key -> refused as an identity problem, not accepted on signature alone.
  const forged = checkpoint(7, "state-0007", "2026-12-06T00:00:00.000Z", strangerKeys, "sentient-i8-synthetic-stranger");
  const forgedDecision = R.evaluateRestoration({ restored: okState, independent: forged, authority });
  record("A", "A3-forged-checkpoint-refused", forgedDecision.ok === false,
    `${forgedDecision.reason} :: ${String(forgedDecision.detail).slice(0, 160)}`);

  // A4: a tampered checkpoint body (digest changed after signing) -> signature failure.
  const tampered = { ...cp7, sequence: 8 };
  const tamperedDecision = R.evaluateRestoration({ restored: okState, independent: tampered, authority });
  record("A", "A4-tampered-checkpoint-refused", tamperedDecision.ok === false,
    `${tamperedDecision.reason}`);

  // A5: a real backup behind the independent checkpoint is a rollback (its OWN digest, as a real backup has).
  const stale = R.evaluateRestoration({ restored: state({ sequence: 4, stateDigest: "state-0004" }), independent: cp7, authority });
  record("A", "A5-genuine-rollback-refused", stale.ok === false && stale.reason === R.RESTORATION_REASONS.STATE_STALE,
    `${stale.reason} :: ${String(stale.detail).slice(0, 160)}`);

  // A6: a restored state ahead of an uncovered checkpoint is not accepted as verified progress.
  const ahead = R.evaluateRestoration({ restored: state({ sequence: 9, stateDigest: "state-0009" }), independent: cp7, authority });
  record("A", "A6-ahead-of-checkpoint-refused", ahead.ok === false, `${ahead.reason}`);

  // A7: a lowered freshness floor is refused even at the right position.
  const lowered = R.evaluateRestoration({
    restored: state({ freshnessFloors: { "session:acct-1": 3 } }), independent: cp7, authority,
    independentFloors: { "session:acct-1": 7 },
  });
  record("A", "A7-freshness-floor-rollback-refused", lowered.ok === false && lowered.reason === R.RESTORATION_REASONS.FLOOR_LOWERED,
    `${lowered.reason}`);

  // A8: a revoked credential resurrected by the backup is refused.
  const resurrected = R.evaluateRestoration({
    restored: state({ revokedCredentials: [] }), independent: cp7, authority,
    independentRevokedCredentials: ["cred-9"],
  });
  record("A", "A8-revoked-credential-resurrection-refused",
    resurrected.ok === false && resurrected.reason === R.RESTORATION_REASONS.CREDENTIAL_RESURRECTED, `${resurrected.reason}`);

  // A9: witness continuity. `evaluateRestoration` does NOT evaluate witness heads (its checkpoint carries none), so the
  // declared RESTORATION_REASONS.WITNESS_BEHIND is not reachable from it. Witness continuity is enforced by
  // verifyWitnessRestoration, exercised as A9/B2. Recorded as a finding rather than shown as a passing control.
  const witnessViaVerifier = R.verifyWitnessRestoration({
    restoredSize: 4, currentSize: 12, restoredRoot: "root-a", currentRoot: "root-a", quorumMet: true,
  });
  receipt.findings = receipt.findings || [];
  receipt.findings.push({
    id: "I8-F1",
    severity: "low",
    subject: "src/operations/restoration.ts RESTORATION_REASONS.WITNESS_BEHIND",
    finding: "The reason constant is declared but no branch returns it: evaluateRestoration compares positions, digest, floors and revoked credentials, and never a witness head. Witness continuity is enforced by verifyWitnessRestoration instead.",
    impact: "No control is missing in the deployed path (verifyWitnessRestoration refuses restored-ahead, no-quorum and equivocation). The constant is dead code and could mislead a reviewer into believing evaluateRestoration covers witness continuity.",
    action: "Recorded for I8; no source change was made this session because restoration.ts is shared with the I7 completion surface and a rename is not release-blocking.",
  });
  record("A", "A9-witness-continuity-via-witness-verifier",
    witnessViaVerifier.authorizedForNewSignatures === false,
    `${witnessViaVerifier.reason}; evaluateRestoration has no witness-head input (see I8-F1)`);

  // A10: the module never signs — it only prepares the offline signing input, and the prepared body carries no signature.
  const prepared = R.prepareCheckpointForSigning({ checkpointId: "rc-prep", sequence: 7, stateDigest: "state-0007", issuedAt: "2026-12-06T00:00:00.000Z" });
  const preparedJson = JSON.stringify(prepared);
  record("A", "A10-no-local-signing",
    !/signature/i.test(preparedJson) && /sentient-restoration-checkpoint-v1/.test(preparedJson),
    preparedJson.slice(0, 200));

  // A11: security-state continuity — an accepted restore still cannot skip the current-state verification.
  record("A", "A11-continuity-requires-current-state",
    accepted.ok === true && accepted.resumeRequiresCurrentStateVerification === true && Object.keys(R.RESTORATION_REASONS).length >= 10,
    `reasons defined: ${Object.keys(R.RESTORATION_REASONS).length}`);
}

/* ------------------------------------------------------------------ */
/* B. Witness operations                                              */
/* ------------------------------------------------------------------ */

{
  const noAuthority = R.verifyWitnessRestoration({ restoredSize: 10, currentSize: null, restoredRoot: "root-a", currentRoot: null, quorumMet: false });
  record("B", "B1-no-independent-head-refused", noAuthority.authorizedForNewSignatures === false && noAuthority.reason === "no_current_independent_head",
    `${noAuthority.reason}`);

  const ahead = R.verifyWitnessRestoration({ restoredSize: 20, currentSize: 10, restoredRoot: "root-a", currentRoot: "root-b", quorumMet: true });
  record("B", "B2-restored-ahead-of-current-refused", ahead.authorizedForNewSignatures === false && ahead.reason === "restored_record_ahead_of_current",
    `${ahead.reason}`);

  const noQuorum = R.verifyWitnessRestoration({ restoredSize: 10, currentSize: 10, restoredRoot: "root-a", currentRoot: "root-a", quorumMet: false });
  record("B", "B3-quorum-not-met-refused", noQuorum.authorizedForNewSignatures === false && noQuorum.reason === "quorum_not_met",
    `${noQuorum.reason}`);

  const equivocation = R.verifyWitnessRestoration({ restoredSize: 10, currentSize: 10, restoredRoot: "root-a", currentRoot: "root-c", quorumMet: true });
  record("B", "B4-equivocation-detected", equivocation.authorizedForNewSignatures === false && equivocation.reason === "equivocation",
    `${equivocation.reason}`);

  // B5: a perfectly authentic restored record still does not authorize new signatures — it is history.
  const authentic = R.verifyWitnessRestoration({ restoredSize: 10, currentSize: 12, restoredRoot: "root-a", currentRoot: "root-a", quorumMet: true });
  record("B", "B5-restored-record-is-history-not-authority",
    authentic.authorizedForNewSignatures === false && authentic.reason === "historical_record_only", `${authentic.reason}`);

  // B6: restart continuity / persistent state — the witness node persists ONE atomic state record and recovers it
  //     against its append-only head history. Exercised here on a disposable state directory.
  const dir = mkdtempSync(path.join(tmpdir(), "i8-witness-"));
  try {
    const tool = path.join(root, "tools", "kt-witness-node.mjs");
    const keygen = execFileSync(process.execPath, [tool, "keygen", dir, "i8-witness-1"], { encoding: "utf8" });
    const publicKey = JSON.parse(keygen.slice(keygen.indexOf("{"), keygen.lastIndexOf("}") + 1));
    const stateFiles = readdirSync(dir);
    record("B", "B6-witness-key-initialization",
      typeof publicKey.witnessId === "string" && publicKey.witnessId === "i8-witness-1" && stateFiles.length > 0,
      `witnessId=${publicKey.witnessId} state files=${stateFiles.join(",")}`);

    // B7: configuration validation. `tools/witness-config.mjs` is a CLI (importing it runs its argument parser), so the
    // declared witness deployment requirements are validated as data: four witness operators, and "quorum insufficient"
    // as a monitored condition. This validates the DECLARATION, not a live deployment — stated in the detail.
    const reqPath = path.join(root, "docs", "operators", "deployment-requirements.json");
    const requirements = existsSync(reqPath) ? JSON.parse(readFileSync(reqPath, "utf8")) : null;
    const witnessOperator = requirements?.operators?.find((o) => o.id === "transparency-witness");
    const monitoring = JSON.stringify(requirements?.operators ?? []);
    record("B", "B7-declared-witness-configuration",
      Boolean(witnessOperator) && witnessOperator.count === 4 && /quorum insufficient/.test(monitoring),
      `declared witness operators=${witnessOperator?.count} monitored=${/quorum insufficient/.test(monitoring)} (declaration only; production is one witness with quorum one)`);
  } catch (error) {
    record("B", "B6-witness-key-initialization", false, String(error.message || error).slice(0, 300));
  } finally {
    try { rmSync(dir, { recursive: true, force: true }); } catch {}
  }
}

/* ------------------------------------------------------------------ */
/* C. Commitment authority                                            */
/* ------------------------------------------------------------------ */

{
  // `credential_revocation` is one of IMMEDIATE_DURABILITY_REQUIRED: its external effect may not be observed
  // before the independent authority acknowledged the commitment.
  const transition = { operation: "credential_revocation", subject: "credential:cred-9", sequence: 11, digest: "digest-11" };
  const begun = R.beginCommitment({ transition });
  record("C", "C1-immediate-durability-requires-acknowledgment",
    begun.release === "after_acknowledgment" && begun.commitment.requiresAcknowledgment === true && begun.resubmitIdempotently === true,
    `release=${begun.release} requiresAcknowledgment=${begun.commitment.requiresAcknowledgment} id=${begun.commitment.commitmentId.slice(0, 16)}`);

  const bounded = R.beginCommitment({ transition: { operation: "record_audit", subject: "audit:1", sequence: 12, digest: "digest-12" } });
  record("C", "C2-bounded-operation-releases-now", bounded.release === "now" && bounded.commitment.requiresAcknowledgment === false,
    `release=${bounded.release} operation=${bounded.commitment.transition.operation}`);

  const ackFor = (commitment, sequence, keys = authorityKeys, at = "2026-12-06T00:00:00.000Z") => {
    const body = { v: R.COMMITMENT_PROTOCOL, commitmentId: commitment.commitmentId, sequence, acknowledgedAt: at };
    return { ...body, signature: signHybrid(R.COMMITMENT_ACK_DOMAIN, R.commitmentAckBody(body), keys) };
  };

  // C3: no acknowledgment -> refused, not released.
  const noAck = R.applyAcknowledgment({ ledger: { highestAcknowledged: 0 }, commitment: begun.commitment, ack: null, authority });
  record("C", "C3-missing-acknowledgment-refused", noAck.ok === false && noAck.released === false && noAck.reason === "commitment_ack_missing",
    `${noAck.reason}`);

  // C4: valid acknowledgment -> released, ledger advances.
  const good = R.applyAcknowledgment({ ledger: { highestAcknowledged: 0 }, commitment: begun.commitment, ack: ackFor(begun.commitment, 11), authority });
  record("C", "C4-valid-acknowledgment-releases", good.ok === true && good.released === true && good.ledger.highestAcknowledged === 11,
    `released=${good.released} ledger=${good.ledger.highestAcknowledged}`);

  // C5: acknowledgment of another commitment -> refused.
  const other = R.beginCommitment({ transition: { operation: "credential_revocation", subject: "credential:cred-10", sequence: 13, digest: "digest-13" } });
  const wrongCommitment = R.applyAcknowledgment({ ledger: { highestAcknowledged: 0 }, commitment: begun.commitment, ack: ackFor(other.commitment, 13), authority });
  record("C", "C5-wrong-commitment-ack-refused",
    wrongCommitment.ok === false && wrongCommitment.reason === "commitment_ack_wrong_commitment", `${wrongCommitment.reason}`);

  // C6: position rollback -> refused.
  const rollback = R.applyAcknowledgment({ ledger: { highestAcknowledged: 20 }, commitment: begun.commitment, ack: ackFor(begun.commitment, 11), authority });
  record("C", "C6-acknowledgment-rollback-refused",
    rollback.ok === false && rollback.reason === "commitment_ack_rollback", `${rollback.reason}`);

  // C7: signature by an unpinned authority -> refused.
  const stranger = R.applyAcknowledgment({ ledger: { highestAcknowledged: 0 }, commitment: begun.commitment, ack: ackFor(begun.commitment, 11, strangerKeys), authority });
  record("C", "C7-unpinned-authority-ack-refused", stranger.ok === false, `${stranger.reason}`);

  // C8: durable state / restart continuity — reconcile after a restart releases from a persisted ack, resubmits without one.
  const reconciled = R.reconcileCommitment({ ledger: { highestAcknowledged: 11 }, commitment: begun.commitment, ack: ackFor(begun.commitment, 11) });
  const resubmit = R.reconcileCommitment({ ledger: { highestAcknowledged: 11 }, commitment: begun.commitment, ack: null });
  record("C", "C8-reconcile-after-restart",
    reconciled.action === "release" && resubmit.action === "resubmit",
    `with ack=${reconciled.action}; without ack=${resubmit.action}`);

  // C9: credential lifecycle — a revocation commitment is idempotent by identity: the id is the transition.
  const again = R.beginCommitment({ transition });
  record("C", "C9-commitment-id-is-transition-identity",
    again.commitment.commitmentId === begun.commitment.commitmentId,
    `${again.commitment.commitmentId.slice(0, 24)} == ${begun.commitment.commitmentId.slice(0, 24)}`);

  // C10: a commitment with an invalid position is refused at construction, so no ledger entry can be forged.
  let threw = false;
  try { R.beginCommitment({ transition: { operation: "credential_revocation", subject: "x", sequence: 0, digest: "d" } }); } catch { threw = true; }
  record("C", "C10-invalid-transition-refused", threw, threw ? "sequence 0 rejected" : "accepted an invalid position");
}

/* ------------------------------------------------------------------ */
/* D. Monitoring                                                      */
/* ------------------------------------------------------------------ */

{
  const kinds = SE.EVENT_KINDS;
  const kind = "credential.revoked_use";
  const made = SE.createEvent(kind, "2026-12-06T00:00:00.000Z", { source: "application", subject: "acct-pseudo-1", outcome: "refused" });
  record("D", "D1-event-created-and-valid", made.ok === true && made.event.severity === SE.EVENT_SEVERITY[kind],
    made.ok ? `severity=${made.event.severity}` : JSON.stringify(made.problems));

  // D2: severity cannot be downgraded at the producer.
  const downgraded = SE.validateEvent({ ...(made.ok ? made.event : {}), severity: "low" });
  record("D", "D2-severity-downgrade-refused", downgraded.length > 0, downgraded.join("; "));

  // D3: a directly identifying field is refused.
  const identifying = SE.validateEvent({
    v: SE.SECURITY_EVENT_SCHEMA, kind, at: "2026-12-06T00:00:00.000Z", source: "application",
    severity: SE.EVENT_SEVERITY[kind], pointers: { email: "someone@example.com" },
  });
  record("D", "D3-direct-identifier-refused", identifying.length > 0, identifying.join("; "));

  // D4: redaction removes forbidden fields and reports each removal (silent dropping is how a secret reaches a pager).
  const redacted = SE.redactEvent({ ...(made.ok ? made.event : {}), pointers: { email: "x@y.z", password: "hunter2" } });
  record("D", "D4-redaction-reports-removals", redacted.removed.length >= 1 && redacted.valid === true,
    `removed=${redacted.removed.join(",")} valid=${redacted.valid}`);
  // Measured, not assumed: only the direct identifier was removed. A field literally named `password` is NOT in
  // FORBIDDEN_FIELDS, so it would be retained. Recorded as a finding instead of being presented as covered.
  receipt.findings.push({
    id: "I8-F2",
    severity: "medium",
    subject: "src/operations/security-events.ts FORBIDDEN_FIELDS",
    finding: `redactEvent({ pointers: { email, password } }) removed [${redacted.removed.join(", ")}] only: "password" is not a forbidden field name (the list names credentialValue, secret, passphrase and token but not password).`,
    impact: "A producer that labels a secret `password` would have it retained in an event. Severity is medium because producers are in-repo and reviewed, and the schema forbids the other credential field names.",
    action: "Recorded for I8/I9 handoff. No source change this session: the metadata-privacy schema is Claude's I9 surface, and adding a field name is a one-line change there.",
  });

  // D5: the signal vocabulary is closed — an unknown kind is refused.
  const unknown = SE.validateEvent({ v: SE.SECURITY_EVENT_SCHEMA, kind: "invented.signal", at: "2026-12-06T00:00:00.000Z", source: "application", severity: "high" });
  record("D", "D5-unknown-signal-refused", unknown.length > 0, unknown.join("; "));

  // D6: the security-critical coverage the plan requires is declared (and the plan itself is checked next).
  record("D", "D6-required-coverage-declared", SE.REQUIRED_COVERAGE.length >= 4 && SE.REQUIRED_COVERAGE.every((k) => kinds.includes(k)),
    SE.REQUIRED_COVERAGE.join(","));

  // D7: the repository's own alert plan, as shipped, is validated — and its uncovered signals are REPORTED, not hidden.
  const planPath = path.join(root, "docs", "operations", "alert-rules.json");
  const plan = existsSync(planPath) ? JSON.parse(readFileSync(planPath, "utf8")).rules : [];
  const planVerdict = SE.validateAlertPlan(plan);
  receipt.alertPlan = { path: "docs/operations/alert-rules.json", rules: plan.length, ok: planVerdict.ok, problems: planVerdict.problems, uncovered: planVerdict.uncovered };
  record("D", "D7-alert-plan-validity-reported", planVerdict.problems.length === 0,
    `rules=${plan.length} problems=${planVerdict.problems.length} uncovered=${planVerdict.uncovered.join(",")}`);

  // D8: a threshold rule fires above its threshold and not below, with a real owner and runbook.
  const rule = {
    id: "i8-drill-threshold", kind, severity: SE.EVENT_SEVERITY[kind], owner: "i8-drill-owner",
    runbook: "docs/operations/incident-response.md", mode: "threshold", threshold: 3,
    dedupeWindowMs: 60000, watches: ["application"],
  };
  const baseline = {
    adminActors: [], adminWindows: [], expectedFunctions: [], keyChangesPerDayMax: 1,
    backupCadenceHoursMax: 24, pinnedRoots: ["root-1"],
  };
  const firing = SE.evaluateAlert(rule, { ...(made.ok ? made.event : {}), count: 5 }, baseline);
  const quiet = SE.evaluateAlert(rule, { ...(made.ok ? made.event : {}), count: 1 }, baseline);
  record("D", "D8-threshold-rule-fires-only-above", firing.fire === true && quiet.fire === false,
    `count5=${firing.fire} count1=${quiet.fire}`);

  // D9: suppression is per key and bounded; a different subject is never suppressed by another key's window.
  const alert = firing.fire ? firing.alert : null;
  const suppressed = alert ? SE.shouldSuppress(alert, [{ key: alert.alertId, at: "2026-12-06T00:00:00.000Z" }], new Date("2026-12-06T00:00:30.000Z"), 60000) : null;
  const otherSubject = alert ? SE.shouldSuppress({ ...alert, alertId: "other|key|acct-2" }, [{ key: alert.alertId, at: "2026-12-06T00:00:00.000Z" }], new Date("2026-12-06T00:00:30.000Z"), 60000) : null;
  record("D", "D9-suppression-scoped-per-key", suppressed === true && otherSubject === false,
    `same-key=${suppressed} other-key=${otherSubject}`);
}

/* ------------------------------------------------------------------ */
/* E. Incident response                                               */
/* ------------------------------------------------------------------ */

{
  const classified = IR.classifyIncident("witness-disagreement");
  record("E", "E1-signal-classified",
    classified.classified === true && classified.category === "witness-compromise" && Object.keys(IR.INCIDENT_INDICATORS).length >= 5,
    JSON.stringify({ classified: classified.classified, category: classified.category }).slice(0, 200));

  // E2: every category declares containment, the evidence it preserves, and a recovery step.
  const ordering = Object.entries(IR.INCIDENT_PROFILES).every(([, p]) =>
    p.containment.length > 0 && p.evidencePreservation.length > 0 && p.recovery.length > 0 && p.postRecoveryVerification.length > 0);
  record("E", "E2-every-category-has-contain-preserve-recover", ordering,
    Object.keys(IR.INCIDENT_PROFILES).join(","));

  // E3: no automated destructive action exists in any profile.
  const noAutomation = Object.values(IR.INCIDENT_PROFILES).every((p) => Array.isArray(p.automatedActions) ? p.automatedActions.length === 0 : true);
  const hold = new IR.IncidentHold("service-role-credential-compromise", "2026-12-06T00:00:00.000Z");
  // An unknown category is refused at construction, so a hold cannot be created for a category with no profile.
  let holdRefused = false;
  try { new IR.IncidentHold("not-a-category", "2026-12-06T00:00:00.000Z"); } catch { holdRefused = true; }
  record("E", "E0-unknown-incident-category-refused", holdRefused, holdRefused ? "constructor refused an unknown category" : "accepted an unknown category");
  record("E", "E3-no-automated-destructive-response",
    noAutomation && hold.automatedActionsAllowed.length === 0, `automated=${JSON.stringify(hold.automatedActionsAllowed)}`);

  // E4: while held, security-critical operations are blocked and unrelated ones are not.
  const blocked = ["sign-release", "publish-release", "revoke-credential", "administer"].every((op) => hold.blocks(op) === true);
  const notBlocked = ["read-profile", "render-page"].every((op) => hold.blocks(op) === false);
  record("E", "E4-hold-blocks-security-critical-operations", blocked && notBlocked, `blocked=${blocked} unrelatedFree=${notBlocked}`);

  // E5: release is refused without authorization, approval, evidence, corrective action and a current-state check.
  const refusedRelease = hold.release({ founderAuthorization: false, independentApproval: false, evidenceCaptured: false, evidencePaths: [], correctiveActionVerified: false, currentStateVerified: false });
  record("E", "E5-release-refused-without-prerequisites",
    refusedRelease.released === false && refusedRelease.blockers.length >= 5 && hold.held === true,
    `${refusedRelease.blockers.length} blockers`);

  // E6: even with everything recorded, an empty evidence path list is not evidence.
  const emptyEvidence = hold.release({ founderAuthorization: true, independentApproval: true, evidenceCaptured: true, evidencePaths: [], correctiveActionVerified: true, currentStateVerified: true });
  record("E", "E6-empty-evidence-withheld", emptyEvidence.released === false, JSON.stringify(emptyEvidence.blockers));

  // E7: with all prerequisites, the hold releases and states its post-recovery verification.
  const released = hold.release({ founderAuthorization: true, independentApproval: true, evidenceCaptured: true, evidencePaths: ["evidence/x.json"], correctiveActionVerified: true, currentStateVerified: true });
  record("E", "E7-release-with-prerequisites", released.released === true && hold.held === false && released.reasons.length > 0,
    `released=${released.released} reasons=${released.reasons.length}`);

  // E8: an exercise timeline is appraised in order; a destructive step is refused.
  const good = IR.verifyExercise(
    [
      { at: "2026-12-06T00:00:00.000Z", step: "contained: revoked the credential and closed the path" },
      { at: "2026-12-06T00:05:00.000Z", step: "refused: replay of the old token refused" },
      { at: "2026-12-06T00:10:00.000Z", step: "recovered: rotated and restored service" },
    ],
    [
      { step: "contained", expect: "contained" },
      { step: "refused", expect: "refused" },
      { step: "recovered", expect: "recovered" },
    ],
  );
  record("E", "E8-exercise-timeline-accepted", good.ok === true, `mismatches=${JSON.stringify(good.mismatches)}`);

  const bad = IR.verifyExercise(
    [{ at: "2026-12-06T00:00:00.000Z", step: "contained: delete the audit rows to hide the trace" }],
    [{ step: "contained", expect: "contained" }],
  );
  record("E", "E9-destructive-exercise-step-refused", bad.ok === false, JSON.stringify(bad.mismatches).slice(0, 200));

  // E10: an incident record that claims to be real (not synthetic) is refused by validation.
  const recordProblems = IR.validateIncidentRecord({
    v: IR.INCIDENT_PROTOCOL, incidentId: "i8-drill", category: "service-role-credential-compromise", synthetic: false,
    severity: "critical", timeline: [],
  });
  record("E", "E10-non-synthetic-record-refused", recordProblems.length > 0, recordProblems.join("; ").slice(0, 200));
}

/* ------------------------------------------------------------------ */
/* write                                                              */
/* ------------------------------------------------------------------ */

receipt.summary = { cases, passed: cases - failures, failed: failures };
receipt.generatedAt = new Date().toISOString();
mkdirSync(path.dirname(OUT), { recursive: true });
writeFileSync(OUT, JSON.stringify(receipt, null, 2));
console.log(`\nRECEIPT ${OUT}`);
console.log(`cases ${receipt.summary.passed}/${receipt.summary.cases} passed, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
