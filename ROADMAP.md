# Security architecture and roadmap

## Available in the 0.14.2 public release

| Capability | How | Module |
|---|---|---|
| Authenticated initial key agreement, post-quantum | PQXDH-style X25519 + ML-KEM-768, hybrid-signed prekeys and initial message | `session/pqxdh` |
| Forward secrecy and post-compromise security | Double Ratchet, plus sparse ML-KEM-768 epoch ratchet (inspired by SPQR, not SPQR-compatible and not the ML-KEM Braid) | `session/ratchet` |
| Bounded key retention | Current plus two earlier PQ receive epochs; skipped keys expire after 30 days (logical expiry and maintenance sweep) | `session/ratchet`, `session/ratchet-state` |
| Cryptographic sender authentication (1:1) | Identity DH, hybrid-signed initial message, ratchet AEAD | `session/pqxdh`, `session/ratchet` |
| Identity verification and key-change detection | Pinned identities, safety numbers, QR verification | `session/identity-verification` |
| Secure multi-device | Signed, versioned device lists; new-device approval is app/backend work outside this package | `session/device-list` |
| Replay and downgrade protection | Signed capabilities, per-account upgrade pins, sealed delivery | `session/negotiation`, `session/sealed-sender` |
| Out-of-order and offline delivery | Bounded skipped keys, bounded post-quantum epoch window | `session/ratchet` |
| Group messaging | Per-sender ratcheting chains, signed messages; epoch-based v1 fallback for older app versions | `session/group-sender-keys`, `group`, `group/keys` |
| Business device authorization | Signed organization rosters; compliance access; optional attachment scanning with signed receipts | `session/business-roster`, `business/*` |
| Franking with role separation | Issuer/opener/stamper key separation and delivery-stamp verification | `session/franking` |
| Mutual call authentication | Call keys bound to device identities, checked by both sides; hybrid handshake and frame encryption where supported | `call`, `call/frame-web`, `call/hosted` |
| Key transparency | Append-only log, RFC 9162 proofs, hybrid-signed tree heads, owner monitoring | `session/transparency` |
| Witness and directory tooling | Witness cosignature/config verification, oblivious-directory relay/gateway framing, directory index-key lifecycle | `session/witness`, `session/oblivious-directory`, `session/directory-index-keys` |
| Account recovery and encrypted backups | Two 20-digit recovery keys, account-bound backup key wrapping, backup epochs | `recovery/keys`, `recovery/backup-epochs` |
| Secret isolation | Opaque key handles and an optional isolated host bundle for long-term/derived keys; native modules are outside this repository | `session/key-vault`, `session/secret-ops` |
| Compatibility (decrypt-only) | `sentient-hybrid-v1` retained only to read existing ciphertext; legacy recovery formats | `hybrid-v1`, `recovery/keyring`, `recovery/passkey` |

New protocols always get a new protocol identifier, explicit version
negotiation and downgrade protection. `sentient-tr-v1` is used for every new
direct session; retired `sentient-tr-v0-experimental` states are decrypt-only.
`sentient-hybrid-v1` has no producer in the public surface from 0.13.x/0.14.2;
devices on older releases (including the 4.1.0 app currently in public stores)
may still send it, and current clients can read it but never fall back to it
after upgrade.

## Assurance status and limitations

- **Formal models exist, but partial.** `formal/pqxdh/RESULTS.md` records
  ProVerif/Tamarin results under explicit restrictions, including the refuted
  last-resort-prekey initial forward-secrecy property (P8-lr). Symbolic models
  for the triple ratchet, witness quorum and anonymous membership exist in
  `formal/`; their development results were conditional, inconclusive or had no
  positive production verdict. `formal/i7-state/` is a bounded exhaustive
  state-exploration model. There is no computational proof and no unabstracted
  whole-protocol proof. See `formal/README.md` in the GitHub repository
  (formal artefacts are not in the npm tarball).
- **No independent review.** No independent cryptographic or security audit is
  claimed for the custom protocols or the library as a whole. The specialist
  review brief for `sentient-tr-v1` is [docs/ratchet-specialist-review-brief.md](docs/ratchet-specialist-review-brief.md).
- **Anonymous membership is staged and disabled.** `sentient-pgm-v2` is
  classical (Ristretto255/BLS12-381, not post-quantum), not independently
  reviewed, requires explicit server-side activation that is not set, and has
  an open zero-knowledge set-non-membership proof obligation. See
  [docs/anon-membership.md](docs/anon-membership.md).
- **Operator independence is not achieved.** Sentient runs the only current
  key-transparency witness and both directory relay and gateway; no independent
  witness or relay is enrolled and witnessed mode fails closed while that is
  true. Sentient also runs the backup rollback anchor. See
  [docs/witness-operator-onboarding.md](docs/witness-operator-onboarding.md),
  [docs/directory-operators.md](docs/directory-operators.md) and
  [docs/backup-anchor-operators.md](docs/backup-anchor-operators.md).
- **Directory index-key rotation** code exists (0.13.0+), but a production key
  ceremony and deployed verification are not established by this repository.
  The directory operator still holds the VOPRF key and account-to-index table.
- **Native and device behavior are outside this repository.** The key-vault and
  secret-host native modules are written in the app repository; they are not
  compiled or device-tested here. Protected call media key hand-off fails
  closed when the consuming app's native integration is unavailable, and
  device results are not published in this repository.
- **Legacy limits remain.** `sentient-hybrid-v1` has no cryptographic sender
  authentication, forward secrecy, post-compromise security or replay
  protection. Android v1 keyring recovery remains weak by design for
  compatibility. See [docs/legacy-hybrid-v1-retirement.md](docs/legacy-hybrid-v1-retirement.md).

## Next

- **Independent cryptographic review** of PQXDH-style establishment,
  `sentient-tr-v1`, anonymous membership, BBS/SAC integration, franking and the
  call handshake; publish the assessment and close findings before any
  equivalence claim.
- **Transparency gossip and monitoring**: clients comparing tree heads and
  independent witness/relay operators, so a server that shows different clients
  different logs is detected and operator separation is real.
- **Anonymous membership closure**: a reviewed set-non-membership proof (or
  another sound per-request revocation design), numeric-attribute derivation
  review, and a deliberate activation decision after independent review.
- **A concrete `sentient-tr-v2` migration target** if specialists require
  closer alignment with the published construction: SPQR framing and KDFs with
  the ML-KEM Braid from the public-domain specification; any migration must
  keep `sentient-tr-v1` decrypt-capable and negotiate explicitly.
- **MLS (RFC 9420)** for large groups, once a maintained, permissively licensed
  implementation with post-quantum ciphersuites is available.
- **Formal and computational assurance**: unabstracted whole-protocol symbolic
  results, computational proofs or CryptoVerif games where meaningful, and an
  independent implementation reproducing frozen vectors.
- **Performance** measurements on low-end Android devices (current figures are
  desktop-only).
- **Production ceremonies and verification** for directory index-key rotation,
  witness quorums, external relay and backup anchor operation, and franking
  operator separation.

## Licensing constraints

- **libsignal is AGPL-3.0.** None of its code is copied, vendored, translated
  or adapted here, and none will be. Contributors must not submit such code.
- **Vendored BBS.** `@digitalbazaar/bbs-signatures` 3.1.0 is vendored under
  BSD-3-Clause in `src/third_party/bbs-signatures` with a documented RNG-shim
  change; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Specifications: Signal publishes the X3DH, Double Ratchet, PQXDH and Sesame
  specifications as documents placed in the public domain; the ML-KEM Braid
  specification is also public domain. This package follows their published
  pseudocode. Using a published specification does not by itself grant rights
  to any patents that might cover it; no professional patent search has been
  done.
- Primitives: we use only maintained, permissively licensed implementations
  (currently the MIT-licensed `@noble/*` and `@scure/base`).
