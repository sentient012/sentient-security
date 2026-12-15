# Category E — operator independence threat model

This is the model the executable Category E packages enforce. It separates **technical separation** (what the software
can check) from **organizational independence** (what only a human can establish). Nothing in this file, and nothing in
`tools/`, establishes that two operators are different people, different companies or different administrators.

**Deployment status:** this is a design target, not a description of the current deployment. Sentient currently runs
the only key-transparency witness (no independent witness enrolled, witnessed mode not activated) and both the
directory relay and gateway (no operator separation). Franking issuer/opener/stamper roles are not organizationally
separated, and no independent backup rollback anchor operator is enrolled. See the linked operating documents.

## Roles

| Role | Holds | Observes | Must never hold |
| --- | --- | --- | --- |
| Sentient platform operator | directory root key, application deployment, restore authorization submitter key | everything the product sees, including account pseudonyms and timestamps | a witness private key, a witness's gossip state, a relay's ingress log |
| Transparency log operator | log signing key | the entries it publishes (pseudonymous device/identity keys), the head it publishes | witness private keys |
| Transparency witness operator (×4) | its own witness signing key, its own state directory | the log head, the consistency/inclusion proofs the log serves, its own cosignatures | any other witness's key, the log's signing key, the directory gateway key |
| Oblivious relay operator | its own relay credential | the client's network address, request timing, ciphertext size | gateway decryption key, lookup plaintext, response plaintext |
| Directory gateway operator | gateway decryption key, the directory records | the authenticated lookup it must answer, the relay identity that carried it | client network address (the relay does not forward it), relay ingress logs |
| Restoration checkpoint authority | its own authority signing key, its own monotonic state | the security-state commitments submitted to it (digests, floors, revocation ids, witness head) | message plaintext, session secrets, recovery keys, contact relationships |
| Franking issuer | issuer signing key | the privacy-token request it signs | opener report key |
| Franking stamper | stamper verification material only | the report envelope it stamps | issuer signing key, opener report key |
| Franking opener | opener report key | the sealed evidence it is authorized to open | issuer signing key, administrative authority |
| Operational administrator | registry write credential | the credential registry it rotates and revokes | sealed evidence, franking signing keys |
| Auditor | read-only audit credential | registry state, report summaries | any state-changing operation |

## Collusion assumptions (documented, not prevented)

* **One malicious witness is tolerated** (n=4, q=3, f=1, `2q-n>f`). Two colluding witnesses can sign a conflicting
  head for a different client; that is outside the model.
* **Relay + gateway collusion links the client address to the lookup.** The relay sees the address, the gateway sees
  the lookup; neither sees both. No configuration in this repository prevents them from combining what they see.
* **Platform + authority collusion defeats restoration protection.** The authority refuses to sign a replayed or
  regressed position, but it cannot tell whether a truthful-looking submission came from a restored database; if the
  platform and the authority are one administrator, the protection is one signature away from being bypassed.
* **A shared `service_role` credential bypasses restoration enforcement** regardless of these packages: every Edge
  Function holds it, and it reaches the database without passing the gate. Only provider-side scoping removes this.

## Compromise consequences

| Compromised | Consequence | Mitigation that actually exists here |
| --- | --- | --- |
| One witness | loses one cosignature; quorum still met with the remaining three | quorum 3-of-4, revocation list in the signed config |
| Two witnesses | quorum lost; witnessed transparency stops | fail-closed: `enforceDirectoryTrust` refuses rather than degrading to `pinned-log` |
| Log operator | can publish a split view to one client | witness gossip + equivocation evidence; clients pin heads |
| Relay | traffic analysis, denial of service; cannot read lookups | gateway key is never at the relay; `relay-required` never falls back |
| Gateway | learns lookups, can answer wrongly | client verifies the response signature inside the encrypted envelope |
| Authority | can advance the recorded position wrongly | separate key, separate host, monotonic persistence; detection requires an independent operator to compare |
| Operator credential | impersonation for the credential's lifetime | registry revocation, bounded by the 30 s runtime cache — not immediate |

## Availability assumptions

* A witness may be down; three of four still sign. Two down means no witnessed transparency, and that is the correct
  failure, not an outage to work around by lowering the quorum.
* The relay and gateway are each single points of failure for lookups. `relay-required` refuses rather than falling
  back to an identity-linked direct lookup, which is why an outage is a privacy-preserving failure.
* The authority being unavailable stops protected operations from being *authorized*; it does not corrupt state. Its
  last checkpoint remains authentic but is not current, and the deployment must treat "no fresh checkpoint" as a
  refusal (the gate does).

## Remaining outstanding

No independent operator is enrolled, and organizational independence is not established. The packages, keys and
rehearsals in this repository are the software half only. What remains, in order: recruit four witness operators, a
relay operator, a gateway operator and a checkpoint authority operator who do not share an administrator; verify that
independence as a human act; obtain provider-side IAM scoping so the shared `service_role` credential no longer
bypasses the restoration boundary; and only then authorize production configuration.

## Why shared administrative control breaks the model

Different containers, different hostnames, different ports or different cloud accounts under one unrestricted
administrator are **one administrative domain**. That administrator can read every private key, restart every service
with modified code, and replay any state. The separation the packages provide is real only when the keys are held by
parties who cannot read each other's storage — that is an organizational property, verified by a human, not by
`tools/operator-onboarding.mjs`.
