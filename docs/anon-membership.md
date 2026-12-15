# Anonymous group membership credentials (`sentient-pgm-v2`)

Status: **implemented and staged, not activated for users; disabled in production.** Not independently reviewed.
**Classical cryptography only (Ristretto255/BLS12-381), not post-quantum.** Activation requires an explicit
server-side gate (`PGM_MEMBERSHIP_ENABLED=1` plus a 32-byte `PGM_ISSUER_MASTER`); otherwise the service answers
`disabled` and does not fall back. No production flag is set, no real-user credential is issued, and the library has
no path that activates it by itself.

| | |
| --- | --- |
| Current protocol | `sentient-pgm-v2` — `@sentient012/security/session/anon-membership-v2` (`src/experimental/anon-membership-v2.ts`) |
| Verifiable encryption | `sentient-pgm-ve-v1` — `src/experimental/pgm/verifiable-encryption.ts` |
| Frozen predecessor | `sentient-pgm-v1` — `src/experimental/anon-membership.ts` (kept for staged rollout and mixed-version handling) |
| Tests | `test/anon-membership-v2.test.mjs` (30 cases), `test/pgm-verifiable-encryption.test.mjs` (10 cases), `test/anon-membership.test.mjs` (22 v1 cases), `test/pgm-host.test.mjs` (host ops) |
| Licensing | Apache-2.0; Ristretto255 via `@noble/curves` (MIT). BBS (used by `session/anon-credential`, not this module) uses the vendored BSD-3-Clause `@digitalbazaar/bbs-signatures`; see `THIRD_PARTY_NOTICES.md` |

## 1. What problem this solves

Sentient's private groups authorize post/fetch with BBS credentials, which hide *who posted* and
*which mailbox* was read, but membership issuance, role changes and group-state changes were tied to
a persistent per-group member identifier, so the server could build a membership graph and attribute
administrative actions to accounts.

This module replaces that with an anonymous membership credential: the server certifies the
attributes it decided for a member (role, group membership epoch, expiry) together with a **holder
secret and a per-member tag key that never leave the member's device**. Later requests prove
possession of that certification without an account identifier and carry a **per-scope pseudonym**
instead of an identity. Earlier designs carried verifiable-encryption revocation material in the
presentation; **that was superseded in 0.12.0** (see §12): a presentation carries no revocation
material, a verifiable-encryption ciphertext is part of the sealed issuance record, and removal is
enforced at issuance, by epoch rotation and by purging the sealed record. A zero-knowledge proof of
set non-membership is not implemented, so per-request exclusion within a single epoch remains an
open obligation.

It is Sentient's own implementation of published constructions. It does not use, link or port
Signal's `zkgroup`, `libsignal` or `zkcredential` code, and adds no AGPL dependency.

## 2. Constructions and provenance

| Piece | Source | Where |
| --- | --- | --- |
| Keyed algebraic MAC over group/scalar attributes | Chase, Perrin, Zaverucha, *The Signal Private Group System and Anonymous Credentials Supporting Efficient Verifiable Encryption*, ePrint [2019/1416](https://eprint.iacr.org/2019/1416), §3.1 | `issueMembership`, `verificationElement` |
| Presentation / keyed verification | ibid. §3.2, §5.12 | `presentMembership`, `verifyMembership` |
| Verifiable encryption of a discrete logarithm, encryption of a group element | ibid. §5 (as used for the encrypted membership record / `E1`) | `pgm/verifiable-encryption.ts` |
| Analysis of that encryption and its proof | J. Camenisch, I. Damgård, ePrint [2000/031](https://eprint.iacr.org/2000/031); J. Camenisch, V. Shoup, *Practical Verifiable Encryption and Decryption of Discrete Logarithms*, CRYPTO 2003, §1 | `pgm/verifiable-encryption.ts` header |
| Proofs of general linear relations among group elements | J. Camenisch, M. Stadler, *Proof Systems for General Statements about Discrete Logarithms*, ETH TR 260, 1997 | every sigma proof in this module |

Written from the papers' equations in this repository over MIT-licensed primitives. No code was
copied or translated from any implementation, including Signal's. The papers' proofs (uf-cmva MAC
under DDH, KVAC unforgeability, anonymity, blind issuance, and the soundness of the CDS proof
system) are the assurance argument; this module inherits them only insofar as the mapping in §4–§6
is faithful. It has not been reviewed by a cryptographer. Passing tests show the implementation
computes what §4–§6 say; they are not a security proof.

## 3. Group parameters and notation

Additive notation, prime-order group `G` of order `q` = Ristretto255 (`@noble/curves`).

| Paper | Code |
| --- | --- |
| `params`: `G_W, G_x0, G_x1, G_V, G_y1..G_yn` with unknown discrete logs | `gen(protocol, params, label)` — Ristretto hash-to-curve of `<protocol>/<label>/<groupId>/<seed>` |
| `sk = (w, x0, x1, y1..yn)` | `issuerKey()`: HMAC-SHA-512(master, `sentient-pgm-v2/issuer/<groupId>/<kid>/<label>`) reduced mod `q` |
| `W = G_W^w` | `IssuerParams.W` |
| `I = G_V / (G_y1^y1 … G_x0^x0 G_x1^x1)` | `verificationElement()` = `G_V − Σ y_i·G_yi − x0·G_x0 − x1·G_x1` |
| `iparams = (C_W, I)` | `IssuerParams = { v, kid, groupId, seed, W, I, vePublicKey }` |

Attributes are positional, one blinding generator per position:

| # | Attribute | Hidden? | Element | Exponent |
| --- | --- | --- | --- | --- |
| 0 | holder secret `h` | hidden | `M_h = h·G_h` | `y_h` |
| 1 | per-member tag key `a1` | hidden | `M_tag = a1·G_tag` | `y_tag` |
| 2 | group id | disclosed | `M_g = H(groupId)·G_s` | `y_group` |
| 3 | role | disclosed | `M_r = H(role)·G_s` | `y_role` |
| 4 | group membership epoch | disclosed | `M_e = epoch·G_s` | `y_epoch` |
| 5 | credential expiry day | disclosed | `M_d = day·G_s` | `y_expiry` |
| – | `(U, t·U)` issuer-chosen pair | hidden | `U`, `t·U` | `x0`, `x1` |

## 4. Issuance and presentation

**Issuance.** The holder sends both public commitments `(M_h, M_tag)` and the server returns

```
V = W + (x0 + x1·t)·U + y_h·M_h + y_tag·M_tag + y_g·M_g + y_r·M_r + y_e·M_e + y_d·M_d
```

(`issueMembership`). The credential is `{attributes, t, U, V}`: no identifier, no holder secret, no
tag key. The server records `(M_tag → member record)` and a sealed record (§6), never `a1`.

**Presentation.** One fresh `z`, one commitment per element, one generalized Schnorr proof:

| Paper / derivation | Code field |
| --- | --- |
| `C_y = M_y + z·G_y` | `C.h, C.tag, C.group, C.role, C.epoch, C.expiry` |
| `C_x0 = U + z·G_x0`, `C_x1 = t·U + z·G_x1` | `C.x0, C.x1` |
| `C_V = V + z·G_V`, `C_W = W + z·G_W` | `C.V, C.W` |
| `N = h·H(aud, scope)` | `N` |
| `Z = C_V − (W + x0·C_x0 + x1·C_x1 + Σ y_i·C_yi)` | `verifyMembership` step 1 |
| `π`: `s_z·I = T_z + e·Z`, plus one opening per disclosed attribute, plus `s_h·G_n = T_n + e·N` | `proof.T`, `proof.s` |

`e` is `hashToScalar(canonicalJSON(kind, version, kid, group, seed, attributes, aud, scope, request,
nonce, ts, C, N, revocation, T))` — every field that must be bound is inside the challenge.

### 4.1 Why there is no separate proof for `t` — correction of v1's documentation

v1 recorded "no proof for `t`" as an accepted deviation, justified informally. That framing was
wrong, and the correct statement is stronger.

From two accepting transcripts with the same `T_z` and different challenges, `Z = ẑ·I` for a known
`ẑ` (standard Schnorr extraction). Substituting the commitments gives the identity

```
Z = [V_c − W − x0·U_c − x1·X_c − y_h·M_h − y_tag·M_tag − Σ y_i·M_i] + ẑ·I
```

with the extracted openings `V_c := C_V − ẑG_V`, `U_c := C_x0 − ẑG_x0`, `X_c := C_x1 − ẑG_x1`,
`M_* := C_* − ẑG_*`. Because the check is `Z = ẑ·I`, those openings satisfy the MAC equation exactly:

```
V_c = W + x0·U_c + x1·X_c + y_h·M_h + y_tag·M_tag + Σ y_i·M_i
```

So a presentation is a MAC preimage over the attribute vector `(U, X, M_h, M_tag, group, role, epoch,
expiry)`. The x1-attribute is the **group element** `X`; `t` is only how the issuer computes it at
issuance. There is nothing about `t` left to prove: forging a presentation requires forging the MAC,
which is the property the paper reduces to DDH. An explicit `t` proof is not merely unnecessary, it
is not expressible in a Schnorr proof without publishing `U` (`C_x0` hides it), and publishing `U`
would make every presentation of one credential linkable. v2 therefore keeps the keyed check and
records the argument here; v1's docstring is annotated accordingly.

`C_W` binds `z` to `W` for key-parameter consistency; it is not part of `Z`, as in the paper (one
generator is enough because there is a single issuer key per `kid`).

### 4.2 How each attribute value becomes a scalar (and the epoch-zero defect)

Text attributes are hashed into the scalar field with a per-attribute domain label (`attr/role`,
`attr/group`). Numeric attributes use the same construction: `attr/epoch` and `attr/expiry`, with the
validated integer appended. The scalar is therefore `H("sentient-pgm-v2/attr/epoch/<n>")` reduced
mod `n`, never the integer itself.

Earlier builds used the integer directly (`mul(sBase, BigInt(groupEpoch))`). That is wrong for two
independent reasons, and both were live defects (`C2-B2-01`):

1. **`0` is not a group scalar.** Ristretto255 requires `1 <= sc < curve.n`, so a group that had never
   had a membership change — i.e. **every new group**, whose initial epoch is 0 — could not be issued a
   credential at all. Issuance threw `RangeError: invalid scalar` before any MAC existed, and the Edge
   Function's single `holder_commit` error code masked it as a client mistake.
2. **`0` is also the "no scalar" value.** Using the integer made "epoch 0" and "attribute absent"
   indistinguishable in the equations, which is exactly the ambiguity a credential encoding must not
   have.

Properties of the corrected derivation, stated precisely:

| Property | Status |
|---|---|
| Representable at epoch 0 | yes — `H(.../0)` is a uniform nonzero-field element |
| Injective over `0..1 000 000` | yes, except a hash collision (~2^-252) |
| Canonical | yes: one integer → one scalar; `-0` normalises to `0` |
| Domain-separated per position | yes: each attribute also has its own `y_i` generator |
| Disjoint from the previous encoding | yes: previous values were integers `<= 10^6`, new values are uniform 252-bit scalars |
| Cross-version acceptance | **none in either direction**: an old credential fails the MAC relation against the new derivation and a new one fails against the old, so the only possible outcome is refusal |
| Blast radius | every previously issued credential becomes unverifiable (fail-closed). None exist in production: `PGM_MEMBERSHIP_ENABLED` is disabled and no issuer master is installed |

The same change is applied to the v1 module (`pgm-issue` is reachable for the same groups) with the
`sentient-pgm-v1` domain label.

**Not independently reviewed.** This is a credential-encoding change. It removes a defect and every
security property above is preserved by construction, but the composition has not been approved by an
independent cryptographer, and anonymous membership stays disabled in production until it is.

## 5. Verifiable encryption (`sentient-pgm-ve-v1`)

Purpose: encrypt the membership identifier — the per-member tag element — so the issuer can
*exclude* a member without learning anything reusable, and so a presentation can be attributed by a
custodian process under a registry policy.

Scheme (all in `pgm/verifiable-encryption.ts`):

| Equation | Code |
| --- | --- |
| `Q = q·G_ve`, `q` derived from the master with label `<protocol>/ve/<groupId>/<kid>` | `veSecretFromMaster`, `vePublicKey` |
| `c1 = k·G_ve` | `encryptElement` |
| `c2 = A + k·Q` | `encryptElement` |
| `A = c2 − q·c1` (decryption; `A` is an element, never a scalar) | `decryptElement` |
| `T_A = ra·G_tag`, `T_1 = rk·G_ve`, `T_2 = ra·G_tag + rk·Q` | `veCommit` |
| `e = H(transcript…)`, `s_a = ra + e·a`, `s_k = rk + e·k` | `veRespond` |
| `s_a·G_tag = T_A + e·A`; `s_k·G_ve = T_1 + e·c1`; `s_a·G_tag + s_k·Q = T_2 + e·c2` | `veVerify` |

Why the element and not the scalar: extracting a scalar from `a·G` is a discrete logarithm. Every
decision the server needs (is this the removed member's tag? is this the tag this credential
certifies?) is a comparison of group elements, so decryption is one scalar multiplication — no
pairings, no Paillier, no range proofs, no trusted setup.

### 5.1 Composition inside a presentation (folded into one challenge)

```
C_tag = a1·G_tag + z·G_ytag         (MAC attribute, blinded)
E1    = a1·H(aud, group, epoch)     (revocation handle, scoped and epoch-bound)
c1    = k·G_ve
c2    = a1·G_tag + k·Q
```

Proved under the presentation's own `e`:

| Relation | Meaning |
| --- | --- |
| `s_a·G_tag + s_z·G_ytag = T_tag + e·C_tag` | the disclosed tag is the credential's MAC attribute |
| `s_a·H_aud = T_E1 + e·E1` | the handle is the same tag key |
| `s_k·G_ve = T_c1 + e·c1` | knowledge of the encryption randomness |
| `s_a·G_tag + s_k·Q = T_c2 + e·c2` | the plaintext is that same tag key |

Together: the ciphertext, the MAC attribute and the revocation handle are one `a1`. Attribute
substitution (presenting someone else's element), ciphertext substitution, a swapped handle, a
malformed point, a zero response and a non-identity-`c1` violation each fail one of these relations
or the challenge binding.

### 5.2 Standalone encrypted membership record

At issuance acceptance the holder sends `sealTagRecord(...)`: `{c1, c2, T, s}` with its own
challenge bound to `(kid, group, seed, aud, epoch, element)`. The record deliberately **does not
contain the element** — the issuer passes the element it already holds from the issuance request —
so a stored record reveals nothing about the member. `openDisclosure` is the custodian path and
returns the element, never `a1`. `verifyTagRecord` rejects a different element, a tampered
ciphertext and a foreign issuer.

## 6. Individual revocation

Epoch-wide invalidation alone cannot express "this member is out but the group is not rotated".
v2 adds three coordinated mechanisms:

1. **Issuance refusal.** Issuance authenticates the account and checks current membership; a removed
   member gets `not_a_member` and cannot obtain a replacement credential. Renewal goes through the
   same path, so renewal cannot restore revoked authorization.
2. **Registry enforcement.** The operator keeps a per-`(group, audience, epoch)` registry of revoked
   tag elements and handles. While a registry is non-empty for the current epoch and audience, the
   server sets `requireRevocation`, and a presentation without a disclosure is rejected
   (`revocation_required`); one whose element or handle is in the registry is rejected (`revoked`).
   Because the element is MAC-bound, a removed member cannot present under a different tag without
   invalidating the MAC.
3. **Epoch bump + F-18 rekey.** Membership changes already bump the membership epoch and force a
   state-key rekey (`rekeyDue`). Old credentials fail `stale_epoch`, and revoked members receive no
   replacement state-key material.

Privacy cost, stated plainly: while a registry is active for an audience and epoch, one member's
presentations in that audience and epoch are mutually linkable through `E1`, and the issuer can
attribute them to an issuance record (through the sealed record or the registry). `E1` is
`a1·H(aud, group, epoch)`, so it is not a permanent identifier: it changes with the epoch, is
different in every audience, and never appears in another group. When the epoch rolls, the registry
resets and presentations return to full unlinkability. This is the deliberate, scoped price of
individual revocation, and it is the paper's own design intent for `E1`.

Not claimed: prevention of a removed member joining again with a *different* account (account-level,
not credential-level), or of an operator that refuses to enforce its own registry.

## 7. Security properties

| Property | Mechanism |
| --- | --- |
| Membership privacy | No identifier in credential or presentation; both hidden attributes appear only in commitments and in a per-scope pseudonym / scoped handle. |
| Unlinkable presentations | Fresh `z`, fresh nonce and `ts`; pseudonym base `H(aud, scope)`; no `U`, `t`, `V` or element in clear. |
| Holder and tag binding | `C_h`/`N` and `C_tag`/`E1` relate to `G_h`, `G_tag`, `H_aud` under one witness. |
| Attribute integrity | Keyed `Z` recomputation + MAC unforgeability + per-attribute opening equations. |
| Role / epoch / expiry policy | Disclosed attributes are in the challenge and checked before the equations (`roles`, `currentEpoch`, `expiryDay`). |
| Request binding | `aud`, `scope`, `request` (SHA-256 of the exact body) are in the challenge. |
| Cross-group / cross-epoch separation | Generators are derived from `groupId`+`seed`; handles from `aud`+epoch; `kid` bound everywhere. |
| Replay resistance | `nonce` + `ts` (±300 s) + a `spentId` recorded once, atomically with the effect. |
| Malformed input | Ristretto canonical decoding, zero-point and zero-response rejection, strict hex/range checks on every scalar, `ve_ciphertext` on empty plaintext. |
| Issuer key lifecycle | `kid` covers the MAC key and the VE key together; rotation invalidates old credentials. |
| Rollback protection | `groupId`, `seed`, `kid`, `v` and the epoch are bound; parameters come from the group record, never the request. |

Not claimed: post-quantum security (Ristretto255 is classical), protection against a compromised OS
or a compromised group server, anonymity against network metadata (§10), or any formal proof that
this code matches the papers.

## 8. Threat model

- **Malicious member.** Cannot present uncertified attributes. Can share credential + holder secret
  (bearer sharing) until the epoch ends; pseudonyms and handles make repeated shared use visible and
  epoch rotation ends it. Can withhold a revocation disclosure only if the server forgot to require
  it — `requireRevocation` is derived from the registry, not from the request.
- **Removed member / stale device.** Fails `stale_epoch` after the bump, `revoked` while a registry
  matches, and `not_a_member` at issuance; a queued presentation produced before removal is either
  rejected or spent once, never both accepted and attributed to the new epoch.
- **Outsider.** Cannot forge a MAC and cannot produce a valid ciphertext/proof pair without `a1`.
- **Malicious credential holder.** Cannot re-purpose a presentation across request, scope, audience,
  group, key or epoch; cannot present expired credentials; cannot substitute another member's
  element or ciphertext.
- **Malicious or compromised issuer.** Can mint credentials for any attributes and can link an
  issuance request to an account (it authenticates it). It cannot present for a member (never learns
  `h`, `a1`) and, with no registry active, cannot link presentations. With the VE secret — held under
  split custody in deployment — a custodian can decrypt a disclosed element, which is the intended,
  audited recovery path.
- **Curious operator.** Sees disclosed attributes, scope pseudonym, request binding, and (when a
  registry is active) the scoped handle.
- **Replay attacker.** Blocked by nonce/ts/spent-id.
- **Concurrent membership changes.** Membership changes, epoch bumps and registry updates are
  applied in one transaction server-side; the client re-issues on `stale_epoch`. A presentation
  accepted during a concurrent change is spent once and must still satisfy the post-change epoch.
- **Rollback / downgrade.** `v` is in the challenge and the verifier takes an explicit
  `acceptVersions` policy (backend: `sentient-pgm-v2` only once activated, v1 during rollout), so a
  v1 presentation cannot be replayed against a v2-only verifier.

## 9. Dependencies and licensing

| Dependency | Licence | Use |
| --- | --- | --- |
| `@noble/curves` | MIT | Ristretto255 group operations, hash-to-curve, scalar field |
| `@noble/hashes` | MIT | SHA-512, HMAC, CSPRNG, encoding |
| `@scure/base` | MIT | hex/base64 through the encoding helpers |

No AGPL, GPL or SSPL dependency. No Signal source. Patent risk: published research with no known
patent claim by its authors; no freedom-to-operate opinion has been obtained. Recorded as an open
legal question for the founder, not as a resolved one.

## 10. Residual metadata

The credential hides identity, not traffic. The server still sees source IP, TLS fingerprint,
timing, sizes, the group id, the disclosed role/epoch/expiry, the scope, the correlation between an
issuance request (authenticated) and later presentations in the same scope, and — while a registry
is active — the scoped handle. Network-level anonymity is out of scope.

## 11. Activation boundary

- Both modules are exported; nothing in a default code path uses them.
- The backend requires `PGM_MEMBERSHIP_ENABLED=1` **and** a 32-byte `PGM_ISSUER_MASTER`; otherwise
  `private-group` answers `404 {"error":"disabled"}` and never falls back to a weaker check.
- The app gates issuance and presentation on the same server capability and hides the feature when
  it is off.
- No production flag is set and no real-user credential is issued before specialist review.

## 12. 0.12.0 correction: supersession of sections 5.1 and 6

Sections 5.1 and 6 above describe the 0.11.0 behaviour and are kept for the record. **They are superseded.**

0.11.0 attached, to every presentation, the tag element A in plaintext beside a verifiable-encryption ciphertext of
the same element, plus a handle E1 = a1*H(aud, epoch). Because issuance stores a KEYED DIGEST of A per member, a
verifier holding that table could compute the digest of any presented A and resolve the member: not only a removed
member, every member. E1 additionally made one member's presentations inside one epoch mutually linkable. A ciphertext
of a value whose plaintext you also transmit provides no privacy, and a disclosure that the server can match against a
member table is a permanent join key.

From 0.12.0 the presentation contains NO revocation material: no A, no E1, no ciphertext, and no field the verifier can
compare against anything. The presentation type has no such field, presentMembership has no parameter that would add
one, and verifyMembership has no registry parameter, so the API cannot express a tag comparison even by mistake. A
presentation that carries the 0.11.0 disclosure shape anyway is REFUSED (error code presentation); it is not silently
dropped, because a client that believes it disclosed something must not be told it succeeded.

### 12.1 Why there is no presentation-time revocation check any more

Asking an untrusted verifier "is my hidden tag revoked?" without handing it the tag, or a deterministic function of the
tag, requires a zero-knowledge proof of SET NON-MEMBERSHIP: for each revoked element A_i, a proof that
log_G_tag(A) != log_G_tag(A_i) (equality/inequality of discrete logarithms, Camenisch-Shoup and the verifiable-encryption
literature). That is a real construction, it costs O(registry size) per presentation, and **it is not implemented here and
has not been reviewed**, so claiming it would be inventing assurance.

This build therefore enforces removal with three mechanisms, none of which needs the verifier to see a tag:

1. **Issuance refusal.** A tag element ever registered as revoked for the group cannot obtain a credential again, at any
   epoch. Checked inside the issuance transaction (service_pgroup_issue_atomic), so it cannot be raced and cannot be
   skipped by a client.
2. **Epoch and key rotation.** The membership epoch is a MAC-d attribute and the verifier requires the current one; the
   F-18 database gate refuses posts under a removed member's key. This is the authoritative content-layer exclusion.
3. **Record purge.** The member's sealed record is destroyed when removal commits - the state change, the revocation
   rows and the purge are one transaction (service_pgroup_remove_atomic).

Stated cost: a member removed and re-added inside ONE epoch by an administrator still holds a credential of that epoch.
Re-adding goes through the ordinary issuance path, which refuses the old tag, so a re-added member must commit a fresh
tag and the old element stays revoked forever. Per-request enforcement within a single epoch is the open obligation.

### 12.2 The record is part of issuance, not a follow-up

sealTagRecord needs only PUBLIC issuer parameters, so a client can - and now must - seal the record BEFORE it holds a
credential, and send it with the issuance request. The server verifies it against the tag element in the holder
commitment it is already MACing, then writes the digest and the record in one transaction. A usable credential
therefore cannot exist without a validated record. If a removal finds a digest without a record, the removal ABORTS
(code pgm_record_missing) instead of committing a state in which the tag cannot be named for permanent revocation.

### 12.3 What is still unproven

The extraction argument for the keyed Z relation (section 4.1) is a sketch, not a reduction. Unlinkability now holds
unconditionally with respect to the transcript, but the composition - credential unforgeability plus the omitted
t-binding plus the epoch attribute - still requires independent review, and the set-non-membership proof above remains
unwritten. Anonymous membership stays DISABLED in production until both are closed.

The numeric-attribute scalar derivation (section 4.2) is part of that review scope. It exists because the previous
encoding could not represent the initial membership epoch at all, but no independent cryptographer has approved the
corrected derivation, its disjointness argument, or the fail-closed upgrade behaviour that follows from it.
