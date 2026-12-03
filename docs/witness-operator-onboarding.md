# Running an independent Sentient key-transparency witness — operator onboarding

Status: deployment package, prepared 2026-12-03. **No independent operator is enrolled.** Sentient currently runs the
only witness, so today's log detects bugs and partial compromise but **not** a malicious or fully compromised operator
that shows different users different histories.

Read this with `docs/witness-operators.md` (the short operational guide) and `src/experimental/witness.ts` (the code).

## 1. What independence actually means

Independence is **behavioural and organisational**. It is not a property of the software, and it cannot be asserted
into existence:

- Two witnesses run by the same founder are **one** operator.
- Two witnesses on two different hosting providers, still controlled by one administrator, are **one** operator.
- A witness run by an organisation that Sentient can instruct, pay to change its answer, or whose keys Sentient holds
  is **not** independent.

What counts: a different organisation, a different administrator, its own key material generated on its own machine,
and the ability to say "no" to Sentient and publish the evidence when it does. Sentient cannot issue a self-signed
attestation that makes this true, and this document does not claim any such attestation exists.

The client enforces the *countable* part: a head is accepted only when a quorum of pinned, unrevoked, currently valid
witnesses from at least `minOperators` distinct `operator` strings cosigned exactly that head. `operator` is an
attestation published in the signed configuration. Software counts operators; it cannot verify that two operator strings
are two real organisations.

## 2. Minimal permissions

| Need | Why | What it must not be |
|---|---|---|
| Outbound HTTPS to the `kt-log` endpoint | fetch the head and consistency proof, submit cosignatures and evidence | a service-role or admin credential for the project |
| A public client API key (`apikey`) | the endpoint is a public read/write-by-design function | a secret key, or a key with write access to tables |
| A directory for witness state on local disk | checkpoint, history, evidence | a shared volume or network filesystem |
| An HTTPS listener (e.g. `:8787`, read-only) | monitors and clients read `/checkpoint`, `/witness`, `/evidence` | any authenticated or write path |

The witness never needs a database credential, a signing key of Sentient's, or sight of user data. If an operator is
asked for more than this, that is a finding, not a requirement.

## 3. Setup

```sh
npm install @sentient012/security@<version>          # published, provenance-attested
node node_modules/@sentient012/security/tools/kt-witness-node.mjs keygen ./state <your-witness-id>
node node_modules/@sentient012/security/tools/kt-witness-node.mjs serve ./state \
  --log https://<project>.supabase.co/functions/v1/kt-log \
  --log-key log-key.json --port 8787 --interval 60
```

`keygen` refuses to overwrite an existing seed and writes it mode 0600. **The seed never leaves the machine.** Back it
up offline; a witness whose key is lost must be rotated (new id), not restored from Sentient's copy, because Sentient
must not have one.

### Public configuration schema

The client pins configuration **roots**, not a witness list. A configuration is a signed document:

```json
{
  "v": "sentient-kt-witness-config-v1", "logId": "...", "version": 3, "prevHash": "<sha256 of version 2>",
  "issuedAt": "...", "expiresAt": "...", "quorum": 2, "minOperators": 2,
  "witnesses": [{ "witnessId": "...", "ed25519_public_key": "...", "ml_dsa_public_key": "...",
                  "operator": "org-b", "independent": true, "validFrom": "...", "revokedAt": null }],
  "roots": { "keys": [{ "rootId": "...", "ed25519_public_key": "...", "ml_dsa_public_key": "..." }], "threshold": 2 }
}
```

Update rules the client enforces (`verifyWitnessConfigUpdate`): `version` must be exactly current+1 with
`prevHash = hash(current)`; signed by the **current** roots' threshold; `quorum` and `minOperators` never decrease; a
non-revoked independent witness is never dropped without a revocation entry unless **every** current root signs; witness
keys are immutable per id; revocations are permanent; expired configurations are refused.

### Signed checkpoint format

A cosignature is `{ v, witnessId, logId, size, root, cosignedAt, signature: { ed25519, mlDsa } }` over those exact
fields under the context string `sentient-kt-witness-v1/cosignature`. Both signatures must verify. A cosignature older
than 48 hours does not count towards a quorum.

## 4. Client failure policy — every state

`evaluateDirectoryTrust` is the single decision a client makes. **Every branch that is not a verified decision is a
refusal.** An already-verified session continues on the state it verified earlier; a **new or changed** identity key is
never accepted on the strength of a failed check.

| State | Code | Client behaviour |
|---|---|---|
| Witness **outage** (fewer cosignatures than quorum) | `quorum_short` | refuse the new head; existing verified session continues; detail carries `count`, `quorum`, so monitoring sees how short |
| **Insufficient quorum** where the shortfall is operators, not witnesses | `operators_short` | refuse; two services under one operator are one operator |
| **Inconsistent checkpoints** (append-only proof fails) | `head_inconsistent` | refuse; the log tried to rewrite history it already showed this client |
| **Stale checkpoint** (>24 h by default) | `head_stale` | refuse; freshness is part of the guarantee |
| **Unknown witness key** (cosigner not in the configuration) | counted as nothing, reported in `unknownWitnesses` | never counts towards quorum; presence is visible to monitoring |
| **Revoked witness key** | counted as nothing, reported in `inactiveWitnesses` | never counts after `revokedAt`; revocation is permanent |
| **Suspected split view** | `head_equivocation` / `detectSplitView() === "split_view"` | refuse; two log-signed heads of equal size with different roots are published as evidence |
| **Head rolled back** (smaller size, or an older timestamp, than the pinned head) | `head_rollback` | refuse; a log may only append. A restore of an older state is also caught here |
| **Head that cannot be verified** when comparing two heads | `detectSplitView() === "unverifiable"` | **not consent**: a forged or foreign head yields no answer at all, never "consistent" |
| **Directory manipulation** (the key the directory returned is not the one in the log) | `not_included` | refuse; the directory's answer is only usable if it is included in an accepted head |
| **Network interruption** | `network` (caller-mapped) | refuse a NEW lookup; do not fall back to an unverified directory answer. An established session keeps working on its verified state |
| **First contact** | `basis: "first_contact"` | allowed, but reported as trust-on-first-use — never presented as a verified identity |
| **Continuation of a verified session** | `basis: "verified_continuation"` | allowed only on a cosigned, append-only extension of the pinned head |
| **Changed identity key** for a known contact | `identity_changed` | refuse and require explicit user re-verification; the software will not choose for the user |
| **Expired configuration** | `config_expired` | refuse every head; the client must fetch a signed successor |

Two of those refusals happen before any other consideration, and are listed separately because they mean something
different from the rest:

| State | Code | Client behaviour |
|---|---|---|
| **Head signature does not verify** under the pinned log key | `head_signature` | refuse immediately. This is a forged or foreign head, not a log that has legitimately moved on |
| **Head timestamped in the future** (beyond 10 minutes of clock skew) | `head_future` | refuse. A head from the future would let a log hold a client ahead of real time and make genuine heads look stale |

There is no branch in the policy that returns `allow` because a check could not be run.

## 5. Compromise, rotation and recovery

- **Suspected key compromise.** Tell Sentient immediately so the id is un-pinned in the next configuration. A
  compromised witness can cosign a split view; the quorum must not depend on it. Revocation is permanent by design, so
  recovery means a **new witness id**, not a re-key of the old one.
- **Rotation.** `keygen` a new id, have it pinned *alongside* the old one, run both until a release carrying both pins
  is widely installed, then revoke the old one. Never reuse a witness id with a new key.
- **Your own recovery.** Restore the seed and state directory from your offline backup. `checkpoint.json` must be the
  newest head you accepted: the witness refuses to cosign a rollback of its own history, so restoring an OLD checkpoint
  is safe (it can only refuse more), while restoring a checkpoint newer than the log is detected as a rollback of the
  log and produces evidence.
- **Evidence.** A rollback or a second root for one size produces a signed evidence document, written to
  `state/evidence.jsonl`, submitted to the log, and the witness writes `state/HALTED` and stops cosigning. **Publish
  the evidence; do not delete `HALTED` until you understand the cause.**

## 6. Monitoring

`node .../kt-witness-node.mjs monitor ./monitor-state --log ... --log-key ... --peer https://witness-a --peer
https://witness-b` exits 3 with evidence JSON on a split view or rollback. Anyone can run it; it needs no credential.
Alert on: `HALTED` appearing, evidence written, a cosignature more than 15 minutes overdue, a checkpoint that has not
advanced while the log has, and `unaccountedWitnesses` becoming non-empty in client reports.

## 7. Incident response (witness operator)

1. If `HALTED` exists: stop, do not delete it, publish `evidence.jsonl`, notify Sentient and the other operators.
2. Determine whether the cause is the log (a real split view or rollback) or your own state (a bad restore, a clock
   jump). The distinction matters: one is an accusation against the operator, the other is your incident.
3. Clock: `cosignedAt` must be current. A large skew makes your cosignatures useless (they expire in 48 h) and a future
   timestamp is refused outright.
4. Sentient must publish what happened. A witness that silently resumes after cosigning a split view has destroyed the
   property it exists to provide.

## 8. What remains for a real external operator

Everything in §1 that cannot be manufactured: a second organisation, its own administrators and hardware, its own key
generation, and agreement to publish evidence against Sentient if the log misbehaves. Until that exists, this repository
must not describe the log as "independently witnessed", and no configuration may set a quorum that only Sentient-run
witnesses can satisfy while claiming independence.
