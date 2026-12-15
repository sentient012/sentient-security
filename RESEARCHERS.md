# For security researchers

Thank you for considering a review. This page tells you what is here, what is
not, and how to get started quickly. The current public release is
`@sentient012/security` **0.14.2**; the Sentient app 4.2.0 source pins that
artifact, while app binaries currently in public stores are 4.1.0 and use an
earlier library version.

## What you can review

The protocol library used by the Sentient app and Business Terminal, its
specifications, tests, tools and formal models. Some modules are staged or
disabled; those are marked below and must not be assumed active in production.
The library does not contain the private app, native modules, Terminal client,
backend or infrastructure.

| Area | Start here | Questions worth asking |
|---|---|---|
| Key agreement and ratchet | `src/experimental/pqxdh.ts`, `ratchet.ts`, `ratchet-state.ts`, `erasure.ts`, `docs/triple-ratchet-v1.md` | Do the PQXDH deviations hold up? Is the `sentient-tr-v1` epoch/post-compromise claim right? Does D-04 retention (current + two earlier PQ receive epochs; 30-day skipped-key expiry) behave as documented? Is the last-resort path's missing initial forward secrecy (P8-lr refuted) properly disclosed? |
| Retired ratchet | `src/experimental/ratchet-v0.ts` | Decrypt-only predecessor; check that it cannot be selected for new sessions. |
| Device lists, identity verification, negotiation, sealed sender | `src/experimental/device-list.ts`, `identity-verification.ts`, `negotiation.ts`, `sealed-sender.ts` | Can a device be added, a list rolled back or forked, or a session downgraded? What does sealed delivery hide from the server, and what remains observable? |
| Groups | `src/experimental/group-sender-keys.ts`, `src/group/*`, `session/private-group` | What can a removed member still do? Can a hand-off or message be attributed to someone else? What do group names, membership and metadata reveal? |
| Anonymous credentials and membership | `src/experimental/anon-credential.ts`, `anon-membership-v2.ts`, `anon-membership.ts`, `src/third_party/bbs-signatures/`, `docs/anon-membership.md` | Is the mapping from the PGM papers to code faithful? What are the limits of removal without a set-non-membership proof? **PGM is staged and disabled, classical (not post-quantum), and not independently reviewed.** |
| Business messaging, rosters, franking and scanner receipts | `src/business/*`, `src/experimental/business-roster.ts`, `franking.ts`, `PROTOCOLS.md` | Can a wrap or message be replayed or re-targeted? Can the server get a key to an unapproved device? Are issuer/opener/stamper roles separated? What does compliance access or attachment scanning expose? |
| Calls | `src/call/handshake.ts`, `frame-web.js`, `hosted.ts`, `rekey.ts`, `src/experimental/secret-ops.ts` | Is the transcript complete (DTLS binding, roles, nonces)? Can the handshake be downgraded or replayed? What happens when the enhanced layer or native media key hand-off is unavailable? |
| Key transparency, witness and directory | `src/experimental/transparency.ts`, `witness.ts`, `oblivious-directory.ts`, `directory-index-keys.ts` | Are inclusion/consistency checks complete? What can a malicious log, split view, or the single directory operator still do? Are witness quorum and directory index-key rotation actually activated? |
| Secret isolation, vault and retention | `src/experimental/secret-ops.ts`, `key-vault.ts`, `retention.ts`, `checkpoint-state.ts`, `docs/secret-host.md`, `docs/key-vault.md` | Does the host boundary keep secrets from the app realm? Are rollback and retention checks fail-closed? Native/device behavior is outside this repository and not verified here. |
| Recovery and backups | `src/recovery/*`, `notification-preview` | Are the two-key and split-knowledge claims accurate? What can a holder of the recovery keys or an old Android keyring recover? |
| Compatibility (legacy) | `src/hybrid-v1/index.ts`, `docs/legacy-hybrid-v1-retirement.md` | What follows from the absence of sender authentication and forward secrecy? Confirm the public surface has no producer and only test fixtures can produce legacy envelopes. |
| Encodings and primitives | `src/encoding`, `src/kem`, `src/sig`, `src/random` | Are there canonicalization ambiguities? Do hybrid combiners bind the transcript? |
| Formal models (GitHub repository; not in the npm tarball) | `formal/README.md`, `formal/pqxdh/RESULTS.md` | Are the model restrictions sound? What remains unproved or inconclusive? Can you close the gaps listed in `docs/ratchet-specialist-review-brief.md`? |

## Assurance status

There is **no independent cryptographic or security audit** of this library
and no certification. Passing tests are not a security proof.

- Symbolic formal models exist for parts of the design under explicit
  abstractions (ProVerif/Tamarin for PQXDH; symbolic models for the triple
  ratchet, witness quorum and membership/credentials). PQXDH results include a
  refuted last-resort initial forward-secrecy property (P8-lr) and some
  inconclusive queries. The triple-ratchet results were conditional and
  symbolic; witness/group-state models did not yield a positive production
  verdict.
- `formal/i7-state/` is a bounded exhaustive exploration of a state-persistence
  abstraction, not a cryptographic proof.
- There is **no computational proof and no unabstracted whole-protocol proof**
  of the complete deployed system.
- `sentient-tr-v1` is Sentient's own construction. It is inspired by Signal's
  SPQR/Triple Ratchet and shares some construction elements, but it is **not
  SPQR**, does not implement the ML-KEM Braid and is not wire-compatible with
  Signal. `docs/ratchet-specialist-review-brief.md` lists the open specialist
  questions.

Known limitations are listed in [THREAT_MODEL.md](THREAT_MODEL.md) and the
protocol documents. A report that shows one of them is worse than stated is
valuable too.

## Getting started

```sh
git clone https://github.com/sentient012/sentient-security
cd sentient-security
npm ci
npm test
npm run verify:pack
```

Node.js 20.19 or later. Unit and packed tests run offline; optional
cross-repository/release-artifact suites skip when local artifacts are absent
(see [TESTING.md](TESTING.md)). Formal models need Tamarin/ProVerif/Python and
are not run by `npm test`. `test/scenarios.mjs` is a convenient harness for
writing your own attack cases.

## Rules of engagement

- Test only this code locally. Do **not** test against Sentient's production
  service or other people's accounts.
- Report privately through GitHub's private vulnerability reporting
  ([SECURITY.md](SECURITY.md)). We acknowledge reports within 5 business days.
- There is no bug bounty and no payment. We credit reporters who want credit.

## Not in this repository

The server-side controls (authorization, row-level security, pairing rules,
rate limits, device enrollment, attestation, revocation), the mobile apps' and
Terminal's key storage and native modules, and Sentient's infrastructure live
in Sentient's application and backend codebases. Their behavior, deployment
state and device tests are outside this repository's evidence.
