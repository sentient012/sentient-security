# @sentient012/security

The cryptographic protocol library used by Sentient: authenticated hybrid
(X25519 + ML-KEM-768) key agreement and ratcheting, signed device lists and
identity verification, group sender keys, Business Terminal rosters and
franking, authenticated post-quantum calls, key transparency, and two-key
recovery with encrypted backups. It is published under the Apache License 2.0.

## Release status

- **Current public release: `0.14.2`** (2026-12-15), tag `v0.14.2` on `main`,
  published to npm as [`@sentient012/security@0.14.2`](https://www.npmjs.com/package/@sentient012/security)
  with **npm provenance** from this repository's version-driven release
  workflow. It is the first public release after `0.12.0`; `0.13.0`, `0.13.1`
  and `0.14.0` were development milestones and were not published separately.
- **Relationship to the Sentient apps.** The Sentient app 4.2.0 source pins
  this package at an exact version and imports it directly from its vendored
  artifact. The app currently distributed through the public app stores is
  version 4.1.0, which uses an earlier library version; `0.14.2` reaches users
  with the next app release. Installing the npm package yourself does not
  modify anyone's Sentient app.
- **What is public.** This repository contains the protocol library, its
  tests, tools, specifications, operational templates and formal artefacts.
  The mobile apps, native key-vault and secret-host modules, the Business
  Terminal client, backend services and Sentient's infrastructure are not part
  of this repository.
- **Release signing.** `0.14.2` has npm provenance but **no hybrid-signed
  release manifest**: the `sentient-release-2` private root material was not
  available when this release was prepared. `docs/release-trust-config.json`
  therefore keeps `lastSeen` at `0.12.0`, and `0.14.2` must not be described as
  manifest-signed. See [docs/release-trust-transition.md](docs/release-trust-transition.md)
  and [docs/release-custody-policy.md](docs/release-custody-policy.md).

## What the package provides

| Area | Modules | Scope and qualifications |
|---|---|---|
| Direct sessions | `session/pqxdh`, `session/ratchet`, `session/ratchet-state`, `session/negotiation` | `sentient-tr-v1`: PQXDH-style hybrid key agreement, Double Ratchet and a sparse ML-KEM-768 epoch ratchet. D-04 retention keeps the current plus two earlier post-quantum receive epochs and expires skipped message keys after 30 days (logical expiry; `sweepRatchetStates` rewrites dormant rows). `sentient-tr-v0-experimental` is retired decrypt-only. |
| Device identity and trust | `session/identity-verification`, `session/device-list`, `session/sealed-sender` | Safety numbers, QR verification, key-change detection, signed versioned device lists, sealed delivery. First contact is trust on first use until verified; a sealed mailbox hides sender identity at delivery but not recipient, timing, size or IP address. Device enrollment and attestation live outside this package. |
| Key transparency | `session/transparency`, `session/witness`, `session/directory-index-keys`, `session/oblivious-directory` | Append-only log with RFC 9162 inclusion and consistency proofs and hybrid-signed tree heads; witness quorum configuration and directory index-key lifecycle. Split-view detection needs independent witnesses/gossip and is not provided by the log alone. Sentient currently runs the log, witness, relay and gateway; no independent witness or relay is enrolled and witnessed mode is not activated. |
| Groups and anonymous credentials | `session/group-sender-keys`, `group`, `group/keys`, `session/private-group`, `session/anon-credential` | Per-sender ratcheted group chains; `sentient-group-*-v1` epoch fallback for members on older app versions. Group names, member lists and metadata are server-readable. `session/anon-credential` uses vendored BBS over BLS12-381. Anonymous group membership (`sentient-pgm-v2`, `session/anon-membership*`) is staged, **disabled for users**, classical (not post-quantum) and not independently reviewed. |
| Business Terminal | `business`, `business/conversation-keys`, `session/business-roster`, `session/franking` | End-to-end encrypted business conversations to an organization, hybrid-signed roster authorization, compliance access and optional attachment scanning with signed scanner configs and receipts. Business verification is a manual registry process outside this package. Franking role separation is enforced in code; the roles are not yet organizationally separated. |
| Calls | `call`, `call/frame-web`, `call/hosted`, `call/rekey`, `session/secret-ops` | WebRTC DTLS-SRTP plus a signed hybrid post-quantum handshake and Sentient frame encryption where both sides support it; call keys are bound to device identities. If a peer has no registered signing key, the call falls back to DTLS-SRTP only and clients report the downgraded state. Protected call media key hand-off requires native integration outside this repository and fails closed without it. |
| Recovery and backups | `recovery/keys`, `recovery/backup-epochs`, `recovery/attestation`, `recovery/keyring`, `recovery/passkey`, `notification-preview` | Two 20-digit recovery keys; the server stores a hash of the derived check value and a wrapped backup key; message-history backups are encrypted on the device. Anyone holding both recovery keys can restore that history. Older Android keyring formats remain for compatibility; the v1 keyring can be recovered from the server share plus the user's Google backup. |
| Secret isolation and retention | `session/secret-ops` (host bundle), `session/key-vault`, `session/retention`, `session/checkpoint-state` | Optional isolated secret host keeps long-term and derived keys behind a JavaScriptCore/JavaScriptSandbox boundary; native modules and device tests are outside this repository and are not device-verified here. `session/retention` defines retention classes; `session/checkpoint-state` supports rollback-detecting checkpoint persistence. |
| Compatibility | `hybrid-v1`, `recovery/keyring`, `recovery/passkey` | `sentient-hybrid-v1` is **retired for sending and decrypt-only** in 0.14.2: the public surface contains no message producer; only a test-only fixture module can produce legacy envelopes. Existing ciphertext remains readable. Legacy recovery formats remain readable. |
| Shared building blocks | `encoding`, `kem`, `sig`, `random`, `session/crypto-provider`, `testing` | Canonical encodings, hybrid KEM/signature helpers and a deterministic RNG used only by tests. |
| Operator and release tools | `operations/*`, `tools/*` | Release custody/publication governance, security events, incident response, restoration and production-equivalence helpers; witness, relay, directory and operator tooling. These are libraries/tools, not a report that a deployment or operator separation exists. |

Some modules keep `src/experimental/` and protocol ids ending in
`-v0-experimental` as fixed wire identifiers for compatibility. The name does
not mean they are unused. Conversely, `session/anon-membership*` is staged and
disabled, not active in production.

## Assurance and limitations

This is a public implementation, not a certified or independently audited
product. Read [THREAT_MODEL.md](THREAT_MODEL.md),
[docs/session-protocols.md](docs/session-protocols.md),
[docs/triple-ratchet-v1.md](docs/triple-ratchet-v1.md) and
[formal/README.md](https://github.com/sentient012/sentient-security/blob/main/formal/README.md) (in the GitHub repository; formal artefacts are not in the npm tarball) before relying on any property.

- **No independent cryptographic or security audit** of the custom protocols
  (PQXDH-style establishment, `sentient-tr-v1`, anonymous membership, BBS/SAC
  integration, franking, the call handshake or the library as a whole) is
  claimed or included.
- **Formal work is partial and symbolic.** [formal/pqxdh/RESULTS.md](https://github.com/sentient012/sentient-security/blob/main/formal/pqxdh/RESULTS.md)
  records ProVerif/Tamarin results under explicit restrictions; the
  last-resort-prekey branch has **no initial forward secrecy** (P8-lr was
  refuted). One-time-prekey
  initial forward secrecy was proved symbolically (P8-ot), with some queries
  inconclusive. `formal/triple-ratchet/`, `formal/key-transparency/` and
  `formal/anon-membership/` contain models whose results during development
  were symbolic and conditional, inconclusive, or had no positive final
  verdict. `formal/i7-state/` is a bounded exhaustive exploration of a state
  persistence abstraction. There is **no computational proof and no
  unabstracted whole-protocol proof**.
- **Protocol limits.** `sentient-tr-v1` is Sentient's own construction,
  inspired by Signal's SPQR/Triple Ratchet but not SPQR, not the ML-KEM Braid
  and not wire-compatible with Signal. The library does not provide metadata
  anonymity, header encryption, protection while a device is compromised, or
  guaranteed memory zeroisation in JavaScript. Key-transparency split-view
  detection, independent witnesses/relays, directory privacy from the
  operator, anonymous membership activation and production directory index-key
  rotation are not complete or verified here.
- **Legacy format.** `sentient-hybrid-v1` never had cryptographic sender
  authentication, forward secrecy, post-compromise security or cryptographic
  replay protection. It is retained only to read existing ciphertext. See
  [docs/legacy-hybrid-v1-retirement.md](docs/legacy-hybrid-v1-retirement.md).
- **Outside this package.** Server authorization, row-level security, device
  attestation and enrollment, push delivery, TURN relays, platform key storage
  and app update behavior are implemented in Sentient's application and
  backend codebases. Their tests and device results are not part of this
  repository.

## Install

```sh
npm install --save-exact @sentient012/security
```

ESM only, with TypeScript declarations. Node.js 20.19 or later. Runtime
dependencies: `@noble/ciphers` 2.2.0, `@noble/curves` 2.2.0,
`@noble/hashes` 2.2.0, `@noble/post-quantum` 0.6.1 and `@scure/base` 2.2.0
(all pinned, MIT). React Native apps must install a `crypto.getRandomValues`
polyfill backed by the OS CSPRNG (for example `react-native-get-random-values`)
before first use.

## Verify it yourself

```sh
npm ci
npm test              # build, experimental type check, unit/negative/parity/mixed-version tests
npm run test:all      # unit gate, then the isolated packed-consumer gate
npm run verify:pack   # build the npm tarball and inspect its contents
```

Some cross-repository and release-artifact suites require local consumer
checkouts or release archives and skip with an explicit reason when those are
absent. The formal models are not run by `npm test`: they require Tamarin,
ProVerif and Python, and their status is described in
[formal/README.md](https://github.com/sentient012/sentient-security/blob/main/formal/README.md).
[TESTING.md](https://github.com/sentient012/sentient-security/blob/main/TESTING.md) explains the parity vectors and test model;
[RESEARCHERS.md](RESEARCHERS.md) is a review map; report findings privately as
described in [SECURITY.md](SECURITY.md).

## Release and provenance

Releases are built from a tagged commit on `main` by the version-driven
release workflow, validated against `package.json`, and published with npm
trusted publishing (OIDC) and provenance from the protected `npm-publish`
environment. See [RELEASING.md](https://github.com/sentient012/sentient-security/blob/main/RELEASING.md) for the gate, checksum and
verification steps. The hybrid-signed manifest tooling
(`tools/release-manifest.mjs` and `docs/release-trust-config.json`) is separate
from npm provenance: it requires the offline release root, which was not
available for `0.14.2` (see "Release status" above).

## Documentation

- [THREAT_MODEL.md](THREAT_MODEL.md) — trust boundaries, guarantees and limits
- [PROTOCOLS.md](PROTOCOLS.md) — byte-level formats and protocol ids
- [docs/session-protocols.md](docs/session-protocols.md) — session protocols, device lists, groups, rosters, transparency, call bindings
- [docs/triple-ratchet-v1.md](docs/triple-ratchet-v1.md) — `sentient-tr-v1` specification and assurance status
- [docs/ratchet-state-versioning.md](docs/ratchet-state-versioning.md), [docs/ratchet-specialist-review-brief.md](docs/ratchet-specialist-review-brief.md)
- [docs/legacy-hybrid-v1-retirement.md](docs/legacy-hybrid-v1-retirement.md) — decrypt-only status
- [docs/anon-membership.md](https://github.com/sentient012/sentient-security/blob/main/docs/anon-membership.md) — staged anonymous membership credentials
- [docs/directory-privacy.md](docs/directory-privacy.md), [docs/directory-index-keys.md](docs/directory-index-keys.md), [docs/directory-operators.md](docs/directory-operators.md)
- [docs/witness-operators.md](docs/witness-operators.md), [docs/witness-operator-onboarding.md](docs/witness-operator-onboarding.md), [docs/backup-anchor-operators.md](docs/backup-anchor-operators.md)
- [docs/franking-operations.md](docs/franking-operations.md), [docs/key-vault.md](docs/key-vault.md), [docs/secret-host.md](docs/secret-host.md)
- [docs/operations/](https://github.com/sentient012/sentient-security/tree/main/docs/operations) and [docs/operators/](https://github.com/sentient012/sentient-security/tree/main/docs/operators) — role, credential, monitoring and incident templates (not deployed/verified production controls)
- [formal/README.md](https://github.com/sentient012/sentient-security/blob/main/formal/README.md) — formal artefacts and their status
- [CHANGELOG.md](CHANGELOG.md) — release history
- [SECURITY.md](SECURITY.md) — reporting and supported versions
- [TESTING.md](https://github.com/sentient012/sentient-security/blob/main/TESTING.md), [RESEARCHERS.md](RESEARCHERS.md), [ROADMAP.md](ROADMAP.md), [CONTRIBUTING.md](https://github.com/sentient012/sentient-security/blob/main/CONTRIBUTING.md), [RELEASING.md](https://github.com/sentient012/sentient-security/blob/main/RELEASING.md)

## License

Apache License 2.0. See [LICENSE](LICENSE). `@digitalbazaar/bbs-signatures`
3.1.0 is vendored in `src/third_party/bbs-signatures` under BSD-3-Clause with
a documented RNG-shim modification; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
and [NOTICE](NOTICE).
