# Security monitoring

Status date: **2026-12-03**. Requirements and signal definitions, not a report that they are deployed. Nothing here has
been verified against a live monitoring provider.

The audit's finding is that several corroborating roles sit under one operator, so a compromised operator can correlate
or coordinate services that are meant to check one another. Monitoring does not fix that; it makes it **detectable**,
which is the difference between a compromise that lasts months unnoticed and one that lasts days.

## Rules

1. **Every alert has an owner and a runbook link.** An alert nobody owns is a log line.
2. **Minimise sensitive data in the alert itself.** Alert on identifiers, counts and hashes — never on message content,
   biometric data, private keys, recovery material or child-related details. An alert is the least protected place your
   data will ever be, because it fans out to pagers, email and third parties.
3. **Alerts must not be silenceable by the credential they watch.** Otherwise the first act of an intruder is to mute
   the alarm.
4. **Prefer "differs from the established baseline" over thresholds**, because thresholds are cheap to stay under.

## Signals to implement

| # | Signal | Source | Alert on | Sensitive data allowed in the alert |
|---|---|---|---|---|
| 1 | Unexpected administrative operation | database audit log; admin dashboard | any admin action outside a declared change window, or by an unexpected principal | actor id, action name, target **type** |
| 2 | Privilege escalation attempt | database logs; auth provider | grant/role-change statements, failed authorisation on a definer function | role names, principal id |
| 3 | Service-role misuse | Edge Function logs; database `current_setting` | `service_role` connection from an unexpected source; service-role query touching tables outside its function's purpose | function name, table name |
| 4 | Key-directory anomaly | key transparency log | a device list, roster or identity replaced outside a device-enrolment flow; burst of key changes for one account | account **pseudonymous id**, count |
| 5 | Witness disagreement | witness/auditor tooling | two heads at the same tree size; a cosignature for a root that does not match the pinned configuration | tree size, head hashes, operator ids |
| 6 | Unusual credential rotation | credential inventory + provider audit | rotation outside schedule, rotation by an unexpected principal, or a rotation that did not happen when due | credential `id`, principal |
| 7 | Failed backup verification | restore drill job | restore verification fails, or the newest backup is older than its policy | backup id, age |
| 8 | Unexpected protocol downgrade | app/Edge telemetry | a message or call negotiated below the pinned suite for a pair recorded as upgraded | protocol ids, count |
| 9 | Unauthorized device enrolment | auth + device-list log | enrolment without the required approval, or enrolment for an account with an open recovery | account pseudonymous id, device **count** |
| 10 | Suspicious account recovery | recovery log | recovery initiated shortly after a key change, or from an unusual region, or repeatedly failing | account pseudonymous id, outcome |
| 11 | Unauthorized access to child-related data | database audit log | any read of guardian/consent/child-safety tables by a principal not in the child-safety reader role | principal id, table name |
| 12 | Franking role crossover | franking access log | the issuer credential used on an open path, or the opener credential used to mint | role name |
| 13 | Release-signing anomaly | release pipeline | a manifest signed by a root outside the pinned configuration, or a version older than the published floor | root id, version |

## Baseline to establish first

Before any of the above can mean anything, record: normal administrative hours and principals; the expected set of
Edge Functions and their secret requirements; the normal rate of key changes and enrolments per day; the expected backup
cadence; the pinned trust anchors (release roots, witness keys). Without the baseline, signals 1, 4, 6 and 9 will fire
constantly and be turned off — which is how monitoring dies.

## Retention

Security logs are retained longer than product data and are **not** subject to the product retention sweep, because
deleting attack evidence is worse than keeping it. Access to them is itself audited, and the retention period is stated
in the retention policy rather than assumed.

## What remains outstanding

- Nothing above is deployed or verified. This document defines the requirement.
- No baseline has been captured.
- No alert has an assigned owner yet.
- Independent monitoring of the key-transparency log is exactly what an independent auditor would provide; it does not
  exist today, so signal 5 currently has no observer that the operator cannot also control.
