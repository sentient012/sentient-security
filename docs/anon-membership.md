# Anonymous group membership credentials (`sentient-pgm-v1`)

Status: **implemented and staged, not activated for users.** Not independently reviewed.

Module: `@sentient012/security/session/anon-membership` (`src/experimental/anon-membership.ts`).
Tests: `test/anon-membership.test.mjs` (22 cases, adversarial).

## 1. What problem this solves

Sentient's private groups already authorize mailbox post/fetch with BBS credentials
(`session/anon-credential`), which hides *who posted* and *which mailbox* was read. Membership
issuance, role changes and group-state changes, however, are still tied to a persistent
per-group member identifier, so the group server (and anyone with its database) can build a
membership graph and attribute every administrative action to an account.

This module adds an anonymous membership credential: the server certifies the attributes it
decided for a member (group, role, group epoch, expiry) together with a **holder secret that never
leaves the member's device**. Later requests prove possession of that certification without an
account identifier, and every request carries a **per-scope pseudonym** instead of an identity.

It is Sentient's own implementation of a published construction. It does not use, link or port
Signal's `zkgroup`, `libsignal` or `zkcredential` code, and adds no AGPL dependency.

## 2. Selected construction and provenance

**Source:** M. Chase, T. Perrin, G. Zaverucha, *The Signal Private Group System and Anonymous
Credentials Supporting Efficient Verifiable Encryption*, IACR ePrint [2019/1416](https://eprint.iacr.org/2019/1416),
§3 (new algebraic MAC), §3.2 (issuance and presentation).

Implemented: §3.1 keyed algebraic MAC over group and scalar attributes, and the §3.2/§5.12
presentation proof (commitments + one generalized Schnorr proof + the issuer's keyed `Z`
recomputation).

Not implemented: §4/§5.11 verifiable encryption and the encrypted membership record (`E1 =
H(uid)^a1`, `E2 = E1^a2 · m`), and therefore the paper's *server-side identification of a member
from a presentation*. See §6 for what that costs.

Provenance: written from the paper's equations in this repository, over permissively licensed
primitives. No code was copied or translated from any implementation of the paper, including
Signal's. The paper's security proofs (uf-cmva MAC under DDH + MACGGM; KVAC unforgeability,
anonymity, blind issuance, key-parameter consistency) are the assurance argument for the
construction; this module inherits that argument only insofar as the mapping in §3 is faithful.
It has not been reviewed by a cryptographer.

## 3. Mapping from the paper to this code

Additive notation, group `G` of prime order `q` = Ristretto255 (`@noble/curves`).

| Paper | Code |
| --- | --- |
| `params`: `G_W, G_W', G_x0, G_x1, G_V, G_y1..G_yn` with unknown dlogs | `gen(params, GEN.*)` — hash-to-curve of `sentient-pgm-v1/gen/<label>/<groupId>/<seed>` |
| `sk = (w, w', x0, x1, y1..yn)` | `issuerKey()`: HMAC-SHA-512(master, `sentient-pgm-v1/issuer/<groupId>/<kid>/<label>`) reduced mod `q` |
| `W = G_W^w` | `IssuerParams.W` |
| `I = G_V / (G_y1^y1 … G_x0^x0 G_x1^x1)` | `verificationElement()` = `G_V − Σ y_i·G_yi − x0·G_x0 − x1·G_x1` |
| `iparams = (C_W, I)` | `IssuerParams = { v, kid, groupId, seed, W, I }` |
| `V = W · U^(x0 + x1·t) · Π M_i^(y_i)` | `issueMembership()` |
| attributes `M_1..M_5` | holder `G_h^h` (hidden), group `G_s^H(groupId)`, role `G_s^H(role)`, epoch `G_s^epoch`, expiry `G_s^day` (disclosed) |
| presentation commitments `C_yi = G_yi^z · M_i`, `C_x0 = G_x0^z · U`, `C_x1 = G_x1^z · U^t`, `C_V = G_V^z · V` | `C` in `MembershipPresentation` |
| `Z = C_V / (W · C_x0^x0 · C_x1^x1 · Π C_yi^yi)` | `verifyMembership()` step 1 |
| `π`: knowledge of `z` and the hidden attributes, with `Z = I^z` | `proof` (`Tz, Tw, Th, Tn, Tgroup, Trole, Tepoch, Texpiry` and responses `s_z, s_h`) |

**One documented deviation.** The paper's presentation also proves the relation
`C_x1 = C_x0^t · G_x1^z`. That relation is quadratic in the witnesses `(t, z)` and cannot be proven
by a linear Schnorr equation, and it is not needed for soundness: `t` only randomizes the MAC, and
the keyed `Z` check already binds `C_x1` into the MAC equation. This implementation therefore does
not prove knowledge of `t`; `t` remains part of the credential and is used to compute `C_x1`.
`C_W` is used to bind `z` to `W` but is not part of `Z`, exactly as in the paper (where `C_W` is a
Pedersen commitment used only for key-parameter consistency; here one generator suffices because
there is a single issuer).

## 4. Security properties

| Property | Mechanism |
| --- | --- |
| Membership privacy | No identifier in the credential or the presentation; the holder secret is the only stable value, and it appears only inside commitments and a per-scope pseudonym. |
| Unlinkable presentations | Fresh `z` per presentation re-randomizes every commitment; the pseudonym base is `H(aud, scope)`, so presentations in different scopes share nothing computable. |
| Holder binding | `C_h` commits to `G_h^h` and `N = G_n^h` under the same witness; a copied credential without `h` cannot produce a verifying `N`. |
| Attribute integrity | The issuer's `Z` recomputation plus MAC unforgeability: a presentation with any substituted attribute fails the `Tz` equation. |
| Role / epoch / expiry policy | Disclosed attributes are hashed into the challenge and checked against server policy (`roles`, `currentEpoch`, `expiryDay`). |
| Request binding | `aud`, `scope` and `request` (the SHA-256 of the exact request body) are inside the challenge; a presentation is valid for exactly one request. |
| Replay resistance | `nonce` + `ts` (default ±300 s) and a `spentId` the server records once. |
| Revocation | Group-epoch bump: credentials carry `groupEpoch`, and any membership change already triggers the F-18 rekey, which bumps the epoch. No per-member revocation without the paper's verifiable encryption (§6). |
| Issuer-key rotation | `kid` is bound into every credential and presentation; a rotated key rejects all older credentials. |
| Rollback protection | `groupId`, `seed` and `kid` are bound into the challenge; parameters are part of the group record, not request-supplied. |

Not claimed: post-quantum security (Ristretto255 is classical), protection against a compromised
operating system or a compromised group server, or anonymity against an adversary who observes
network metadata (§7).

## 5. Threat model

- **Malicious member.** Cannot present attributes it was not issued (`Z` check). Can share its
  credential and holder secret (bearer sharing) until the epoch ends; per-scope pseudonyms make
  repeated shared use visible, and epoch rotation ends it.
- **Former member.** Fails `stale_epoch` immediately after the membership-change rekey; cannot
  forge.
- **Outsider.** Cannot forge a MAC without the issuer key (DDH in the group; MACGGM reduction).
- **Malicious credential holder.** Cannot re-use a presentation for another request, scope,
  audience, group, key or epoch; cannot present an expired credential.
- **Malicious or compromised issuer.** Can mint credentials for any attributes and can link
  issuance to an account (it authenticates the applicant). It cannot link a *presentation* to an
  account, and cannot distinguish two holders' presentations in the same scope. A compromised
  issuer can also verify presentations offline; the `I` element is public and leaks nothing under
  DDH.
- **Curious infrastructure operator.** Sees the disclosed attributes, the per-scope pseudonym and
  the request binding. Does not see the account, the holder secret, or other members' credentials.
- **Replay attacker.** Blocked by `nonce`/`ts` plus the spent-id record.
- **Colluding participants.** Two members learn nothing about each other beyond their own
  presentations; a member colluding with the server learns only what the server sees.
- **Concurrent membership operations.** The server serializes membership changes and epoch bumps
  in one transaction (`private_group_membership` + `private_groups.membership_epoch`); a credential
  minted before the bump is dead on arrival, and the client retries issuance.
- **Rollback / stale state.** Epoch and `kid` are in the challenge; a replayed older presentation
  fails `stale_epoch` or the spent-id check.

## 6. What the missing verifiable encryption costs

The paper lets the server identify a presenting member (`E1`) so it can revoke one member without
rotating the group. Without it:

- revocation is group-wide (epoch bump) — acceptable here because Sentient already rekeys the whole
  group on every membership change (F-18), and groups are small;
- the server cannot answer "which member made this request" — a deliberate property, and a
  limitation for abuse handling. Abuse handling therefore relies on the per-scope pseudonym
  (rate limits, bans of a pseudonym within a scope) and on the existing reporting flow, which
  names the account through the reporting path, not through the credential.

Adding verifiable encryption is the next increment; it needs the paper's §4 proof relations
(product relations with `z1 = −z·a1`) implemented and reviewed, which is why it is not attempted
here.

## 7. Residual metadata

The credential hides identity, not traffic. The server still sees: source IP, TLS fingerprint,
timing, request sizes, the group id, the disclosed role/epoch/expiry, the scope, and the
correlation between an issuance request (authenticated) and later presentations in the same scope.
A member who presents twice in one scope is linkable to itself by the pseudonym (by design, for
rate limiting). Network-level anonymity is out of scope of this module.

## 8. Dependencies and licensing

| Dependency | Licence | Use |
| --- | --- | --- |
| `@noble/curves` | MIT | Ristretto255 group operations, hash-to-curve, scalar field |
| `@noble/hashes` | MIT | SHA-512, HMAC, CSPRNG, encoding |
| `@scure/base` | MIT | hex/base64 through the encoding helpers (existing dependency) |

No AGPL, GPL or SSPL dependency is introduced. No Signal source is used. The published paper is
cited as the mathematical source; the code is original. Patent risk: the construction is published
research with no known patent claim by its authors, but no freedom-to-operate opinion has been
obtained. This is recorded as an open legal question for the founder, not as a resolved one.

## 9. Activation boundary

- The module is exported but unused by any default code path.
- The backend feature flag `pgm_membership_enabled` (default `false`) gates credential issuance and
  presentation verification; when it is off, the existing per-group membership identifiers and BBS
  mailbox credentials behave exactly as they do today.
- No production migration activates the flag, and no real-user credential is issued until a
  specialist review has been completed.
