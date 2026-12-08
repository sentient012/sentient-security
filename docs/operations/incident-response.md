# Incident response runbooks

Status date: **2026-12-03**. Executable procedures. Each one names its verification step and what a disposable-environment
exercise looks like. **No runbook here has been exercised against production**, and none should be: exercises run against
a disposable environment with synthetic data.

Read with `docs/operations/credential-inventory.md` (which credential is which) and `docs/operations/least-privilege-roles.md`
(what each role may do).

## Universal rules

1. **Contain before you investigate.** The first action is to stop the harm, not to understand it.
2. **Preserve evidence before you rebuild.** Snapshot logs and state; deleting the compromised VM destroys the only
   record of what happened.
3. **Assume the credential is fully known to the attacker** the moment you suspect it. Rotate rather than reason about
   what they "probably" saw.
4. **Never communicate over a channel the suspect credential can read.**
5. **Write down times.** Every step gets a timestamp; the timeline is the deliverable.
6. **Do not delete user data to fix a security problem.** Deactivate, revoke, contain.

---

## IR-1 Compromised service credential

1. Identify the credential by `id` in the inventory and its `scope`.
2. Revoke at the provider (not "change the password later").
3. Rotate to a new value; update every `used_by` consumer; redeploy those functions.
4. Search provider audit logs for use of the old credential from unexpected sources, and for the actions its scope allows.
5. Assess blast radius from the `scope` field, not from intuition.
6. Publish an internal advisory; external if user data was reachable.

**Verify:** the old value fails authentication from every consumer; the new value works from all of them; the audit log
shows no post-revocation use.
**Exercise:** in a disposable project, issue a synthetic key, use it, revoke it, assert refusal, rotate, assert success.

## IR-2 Compromised release keys

1. Record `revokedAt` on the affected root in the pinned configuration and publish it (`docs/release-trust-policy.mjs`
   refuses that root from then on).
2. Authorise a successor under the threshold in `docs/release-custody-policy.md`.
3. Re-sign the current release under the successor; publish the manifest.
4. `npm deprecate` affected versions — **never** `npm unpublish` a used version.
5. Publish an advisory stating the window during which the compromised root was trusted, and which versions are affected.
6. Treat anything signed in that window as untrusted until re-signed.

**Verify:** `node tools/release-manifest.mjs verify <old manifest> <compromised public key> --trust <new config>` exits
non-zero with `root_revoked`; the new manifest verifies under the successor.
**Exercise:** `test/release-trust-policy.test.mjs` — "compromise recovery" does exactly this with synthetic keys.

## IR-3 Compromised directory operator

1. Remove the operator's key from the witness/audit configuration by a signed configuration update.
2. Publish the new configuration hash; clients pin it.
3. Compare the operator's published heads against the other operators' for the window of compromise (a split view is
   the thing to look for).
4. If a split view is found, treat every binding served in that window as suspect and force re-verification.

**Verify:** the configuration update verifies; the removed key no longer counts toward quorum
(`test/witness-config.test.mjs` covers quorum, rotation and revocation).
**Exercise:** onboard two synthetic operators in a disposable setup, compromise one, assert the quorum decision changes.

## IR-4 Compromised witness operator

1. Revoke the witness key; revocation is permanent — do not re-add the same key.
2. Confirm quorum is still met without it; if not, **stop** rather than lower the threshold.
3. Publish the rotated configuration.
4. Audit what that witness cosigned while compromised.

**Verify:** `verifyWitnessConfigUpdate` accepts the successor and refuses a configuration that weakens the threshold.
**Exercise:** same as IR-3; the test suite already exercises "a revoked (compromised) witness stops counting".

## IR-5 Compromised franking role

1. Determine **which** role: issuer, opener, auditor. They are separate on purpose, and the response differs.
2. Issuer compromised → minting is untrustworthy; rotate the issuer key and invalidate unminted tokens.
3. Opener compromised → **reporter anonymity may be lost**; this is the severe case. Rotate the opener key, audit which
   reports were opened, and notify affected reporters through a channel the compromise cannot read.
4. Auditor compromised → the access log is untrustworthy; preserve it, then re-establish an independent auditor.

**Verify:** the rotated credential cannot perform the other role's operation (wrong-role key is refused).
**Exercise:** `test/franking-separation.test.mjs` covers wrong-role credentials; add a role-crossover case for any new
operation.

## IR-6 Database compromise

1. Rotate the database password and the service-role key; revoke sessions.
2. Determine what the attacker's role could read: content is ciphertext, **metadata and authorization state are not**.
3. Check for inserted rows (a malicious device list or roster is more dangerous than a read).
4. Verify RLS and definer functions were not altered; diff function definitions against the migration ledger.
5. Restore into a disposable environment and compare, rather than restoring over production blindly.

**Verify:** the schema diff against the authoritative migration stream is empty; RLS policy tests pass against the
restored database.
**Exercise:** restore a sanitized dump into a disposable Postgres, run the authorisation suite, assert green.

## IR-7 Malicious deployment

1. Roll back to the last known-good deployment (keep the previous artifact digest recorded).
2. Compare the deployed bundle against the recorded digest; where the platform exposes no reproducible bundle hash, say
   so rather than claiming byte-identity.
3. Rebuild from a known-good commit and redeploy.
4. Audit what the malicious build could reach: every secret the deployment had.

**Verify:** the redeployed artefact's digest equals the recorded one; the build identity matches the signed source.
**Exercise:** deploy a deliberately modified build to a disposable environment, assert the digest check fails.

## IR-8 Account abuse

1. Contain the account (rate-limit or deactivate), do not delete — deletion destroys the abuse evidence.
2. Determine whether the abuse is an impersonation of a **verified business** (Business Registry vetting and roster
   authorization) rather than spam; those have different escalation. Consumer accounts are not identity-verified and
   there is no facial recognition, deduplication, liveness or selfie check anywhere in Sentient, by founder decision,
   so no escalation path may assume one exists.
3. Preserve the report and its franking proof if one exists.
4. Notify as required by policy; child-safety cases follow the child-safety process, not this one.

**Verify:** the deactivation takes effect and is reversible; evidence is retained under the security retention policy.
**Exercise:** deactivate a synthetic account in a disposable environment, assert access is refused and data is intact.

## IR-9 Backup rollback

1. Compare the newest backup checkpoint against the independent rollback anchor.
2. If the anchor says the checkpoint is older than one already seen, **do not restore** — a rolled-back backup is how an
   attacker erases their tracks or resurrects a revoked key.
3. Restore to a disposable environment and verify account identities and key bindings before any production restore.
4. Identify how an older backup was substituted: storage credentials, lifecycle policy, or the backup writer.

**Verify:** `checkAgainstHead` refuses the stale checkpoint (`head_rollback` / `head_suppressed`).
**Exercise:** feed the anchor a synthetic older checkpoint and assert refusal.

## Cross-cutting: containment, revocation, recovery

**Containment** — revoke, then isolate, then observe. Do not rebuild until evidence is captured.
**Revocation** — every revocation is recorded in the inventory with a date and a reason. A revoked credential is never
reinstated; it is replaced.
**Recovery** — recovery is complete when (a) the cause is removed, not just the symptom, (b) the affected credential is
replaced rather than reset, (c) the verification step for that IR has passed, and (d) an entry exists in the incident log
with a timeline.

## What remains outstanding

- No runbook has been exercised, even in a disposable environment. The exercises above are described, not performed.
- No incident log exists yet.
- No on-call ownership is assigned.
- External notification obligations (regulators, affected users, platforms) are not documented here and need counsel.
