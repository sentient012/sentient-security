# Contributing

Thank you for reviewing or improving this code.

- **Security issues**: follow [SECURITY.md](SECURITY.md) and do not open public issues.
- **Wire compatibility is a hard rule.** Deployed protocols must stay
  byte-compatible. A change that alters any legacy-parity vector will not be
  merged. New behaviour needs a new protocol identifier and its own vectors.
- No new cryptographic primitives. Use maintained, reviewed libraries.
- Every change needs tests: positive, negative and, for protocol code, vectors.
- Update the specifications, threat model and changelog with any behaviour
  change. Keep limitations and assurance status honest; do not describe
  symbolic models, tests or staged features as proofs or deployed controls, and
  do not claim independent review that has not happened.
- Do not commit private keys, seeded recovery material, credentials or filled
  secret inventories. Operational documents in `docs/operations/` are
  templates that name references, never values.
- Do not submit code copied or translated from GPL/AGPL-licensed projects
  (including libsignal). This project is Apache-2.0. Vendored third-party code
  needs its upstream source, checksums, license text and changes recorded in
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [NOTICE](NOTICE).
- By contributing you agree that your contribution is licensed under Apache-2.0.
