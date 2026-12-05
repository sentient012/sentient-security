# Operator incident runbooks

Every alert rule in `docs/operators/alert-routing.json` names this file. Nothing here has been executed against a
production system; these are the procedures the local rehearsals exercise.

## witness.unavailable
1. Confirm from the operator's own health endpoint, not from the log (the log cannot distinguish "down" from
   "censored").
2. Count remaining healthy witnesses. Three of four is a working quorum; two is not, and witnessed transparency must
   stop rather than proceed.
3. Restore from the operator's own backup only after `operator-backup-restore.mjs restore --require-current` accepts
   the archive. An old archive is authentic, not current.
4. Record the outage window; cosignatures for heads that the witness never saw cannot be reconstructed.

## witness.equivocation
1. Freeze the evidence: the two heads, the cosignatures, the timestamps. Do not delete state.
2. Correlate with gossip: an honest witness reports the conflicting head it was offered.
3. Treat the log operator as suspect until the conflicting head is explained. A single cosignature for a head the
   honest log never published is the signal; it does not by itself prove which party is lying.
4. Revoke the affected witness credential only after a replacement is configured; never lower the quorum.

## witness.quorum_failure
1. Do not reduce `quorum` or `minOperators`. A quorum lowered to restore availability is a control removed.
2. Enumerate which witnesses are unavailable and why.
3. If two are compromised rather than down, the documented model (at most one malicious) no longer holds: escalate to
   `configuration.unauthorized_rollback` and stop publication.

## relay.unavailable / relay.authentication_failure
1. Under `relay-required`, a relay outage must fail lookups. A fallback to a direct lookup is a privacy incident, not
   a recovery.
2. Rotate the relay credential only through the registry, then restart the relay. The gateway holds the digest, so a
   rotation is a two-party change.
3. If the gateway is the failing party, do not expose it directly to clients to "keep the service up".

## credential.revoked_use / credential.unexpected_rotation
1. Identify the credential from the registry, not from the alert body (alerts carry no secret material).
2. Revoke, then wait out the 30 s cache. Revocation is not immediate and must not be described as such.
3. Rotation requires an authorization signed by the role's rotation authority; a rotation by an unexpected principal
   is an incident even when the new key is valid.

## freshness.rollback_refused
1. A refusal means the submitting service presented a position the authority already holds. That is either a restore
   in progress or an attack.
2. Do not "fix" it by resetting the authority. The authority's monotonic state is the protection.
3. If a legitimate restore is intended, the authority must be advanced by the authorized submitter with the new
   position; the gate's `--require-current` is what tells the deployment the truth.

## restoration checkpoint stale / authority unavailable
1. Protected operations must fail closed. Do not disable the gate to restore availability.
2. Restore the authority from its own backup only with `--require-current`; an authority restored to an older position
   is exactly the rollback the design refuses.
3. If the authority is lost entirely, the correct posture is to treat every restoration authorization as
   unverifiable until a new authority is enrolled and its key is pinned.

## Persistent-state corruption
1. Stop the service. Do not start it against a partially written state directory; the monotonic checks may read a
   truncated history as a gap.
2. Restore the last accepted backup whose currentness matches the recorded position.
3. Re-verify with `operator-backup-restore.mjs verify` before starting.

## Operator departure / replacement
1. Revoke the departing operator's credential in the registry.
2. Enrol the replacement with a NEW key; never hand over the old private material.
3. Update the signed witness configuration with a new version, signed by the configuration root. Historical
   cosignatures remain verifiable under the version that was current when they were made.
4. Confirm the quorum is met by the new set before the old operator's services are stopped permanently.

## Alert suppression
No rule may be silenced by a principal it watches, or by its own owner. The library refuses such a rule
(`validateAlertPlan`), and `tools/operator-alerting.mjs exercise` asserts the refusal. If an alert must be muted, the
independent audit rota named in `silenceableBy` does it and records why.
