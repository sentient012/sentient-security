# Credential inventory — template

Status date: **2026-12-03**. This is a **template**. It deliberately contains no values, no project identifiers and no
secret material of any kind. Filling it in is an operational task that requires access to the secret stores, and the
filled copy must live in the secret store or an access-controlled system — **never in this repository**.

Why it exists: you cannot rotate what you have not inventoried, and you cannot tell whether a leaked value matters unless
you know which role it belongs to and what it can do. The audit found credential ownership documented in places and
missing in others.

## How to fill it

One row per credential. `Reference` names the secret-store path, never the value. `Role` must match a row in
`docs/operations/least-privilege-roles.md`; a credential that needs two roles is a finding.

| Field | Meaning |
|---|---|
| `id` | stable short name used in tickets and runbooks (`SB-SERVICE-ROLE`, `KT-WITNESS-1`, …) |
| `role` | the least-privilege role it implements |
| `provider` | where it lives (Supabase / Cloudflare / GitHub / npm / Codemagic / APNs / FCM / TURN / witness host) |
| `reference` | secret-store path or environment-variable **name** (not the value) |
| `scope` | the narrowest capability it grants, stated in one sentence |
| `owner` | a named person accountable for it |
| `custodian` | who can technically retrieve it (may differ from owner) |
| `created` | date issued |
| `rotation` | rotation interval, and the mechanism (manual / provider-rotated / certificate) |
| `expires` | hard expiry date, or `none` with a justification |
| `used_by` | which services/functions read it |
| `last_rotated` | date |
| `environment` | `production` / `staging` / `development`; production and development must not share a value |
| `revocation` | exact steps to revoke, by reference to `docs/operations/incident-response.md` |
| `notes` | anything a responder needs at 3am |

## Rows to create

Do not skip a row because the value is "obvious". The empty rows are the finding.

**Supabase**
- service-role key (server only) · anon key · JWT signing secret · database password (direct) · database password
  (pooled) · each Edge Function's distinct secret · storage access keys

**Cloudflare**
- API token (scoped per purpose, not a global key) · Pages/Workers deploy token · TURN shared secret · relay worker
  credentials

**GitHub / npm / Codemagic**
- publish environment approver list (not a secret, but an access control) · npm automation is **absent by design**
  (OIDC) — record that · Codemagic build credentials · app-store API keys (App Store Connect, Play Console)

**Messaging infrastructure**
- APNs auth key (`.p8`) and key id · FCM service account · TURN credential-minting secret

**Key transparency / directory / anchor**
- configuration root keys (offline) · each witness operator key (one per independent operator) · relay operator key ·
  rollout-anchor key

**Franking**
- issuer key · opener key · auditor read-only credential — three rows, three owners, never one row

**Release signing**
- `sentient-release-2` classical half (offline hardware token) · `sentient-release-2` post-quantum seed (offline) ·
  encrypted backups (two locations, two passphrases, separate rows) · custodian shares (one row per share)

## Rules the inventory must satisfy

1. **Every production credential has an owner and a rotation interval.** `none` is only acceptable with a written reason.
2. **No credential appears in two rows** — if one value is used by two roles, it is the wrong design.
3. **Production and development values are distinct rows**, and a development value never grants production access.
4. **The inventory holds references, never values.** If a value is pasted into the inventory, the inventory is now a
   secret and must be handled as one.
5. **Deleting a row requires a revocation record.** Credentials get revoked, not forgotten.
6. **The inventory is reviewed on a schedule**, and after every incident, and after every role change.

## Accidental-exposure checks

Automated today: `node tools/scan-secrets.mjs` (CI) refuses private-key blocks, cloud/API tokens, JWTs, Supabase project
identifiers and high-entropy assignments to secret-looking names, across tracked and untracked files.
`node tools/verify-pack.mjs` refuses secret-looking content in the published tarball, including a literal
`service_role`.

Not automated, and worth doing manually before each release:

- grep the built website and mobile bundles for the service-role key **name** and the Supabase project identifier;
- confirm no `.env*` file is tracked (`git ls-files | grep -E '(^|/)\.env'`);
- confirm no credential appears in a test fixture, a screenshot, or a crash report;
- confirm CI logs do not echo environment variables (`set -x` around a secret assignment).

## What remains outstanding

- The inventory is empty. Populating it requires authorised access to the secret stores, which this campaign did not have
  and was not permitted to use.
- No rotation has been performed or verified.
- No expiry policy has been adopted.
