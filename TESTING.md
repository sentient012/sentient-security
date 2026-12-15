# Testing

```sh
npm ci
npm run test:all         # unit gate, then the isolated packed-consumer gate
npm test                 # builds, type-checks experimental code, runs every test in test/
npm run verify:pack      # builds the npm tarball (temporary copy) and checks its file list
npm run test:packed      # builds+packages in a temp copy, installs the tarball into a temp project, runs the suite against it
```

The 0.14.2 suite contains 91 `test/*.test.mjs` files. They cover the package
build and export map, cryptographic test vectors, negative and adversarial
cases, legacy parity and legacy-ciphertext retirement, session protocols,
ratchet retention/state versioning/sweep, secret-host conformance, franking role
isolation, witness and directory configuration/rotation, release/receipt
verification, and operator tools. A test that imports `dist/` does not rebuild
it; the build runs once at the start of `npm test`.

## Test execution model (SMAX-007)

`npm run build` deletes and regenerates `dist/`, and the unit suite imports
`dist/` through the package export map. Two consequences are enforced by
`test/test-discovery-safety.test.mjs`, which fails if either is broken:

- **No build tool may be reachable by default test discovery.** Node's default
  discovery matches `**/*.test.mjs`, `**/test-*.mjs`, `**/*-test.mjs` and
  everything under `test/`. The packed-package verifier used to be
  `tools/test-packed.mjs`, which matched `**/test-*.mjs`: a bare `node --test`
  ran it, it rebuilt `dist/`, and tests importing `dist/` failed with transient
  `ERR_MODULE_NOT_FOUND`. It is now `tools/packed-consumer.mjs`, which matches
  no discovery pattern, and it runs only from `npm run test:packed`.
- **The packed gate never mutates this checkout.** It copies the sources to a
  temporary directory, reuses this checkout's `node_modules` through a symlink,
  builds and packs *there*, and installs the resulting tarball into a separate
  temporary consumer project. Even an explicit `npm run test:packed` cannot
  delete the `dist/` anything else is importing.

`npm run test:all` is the documented order: unit gate first, packed gate
second. CI uses it, so CI and the documented local command agree. The packed
gate writes `.packed-consumer-receipt.json` only after its suite passes, and
deletes any previous receipt before it starts, so an interrupted or failed run
cannot leave a file that reads as success.

## Optional local integration suites

A few suites need artifacts or checkouts outside this repository:

- `test/mixed-version-compat.test.mjs` executes an old consumer and a
  development consumer against release archives when the recorded archives are
  present, and skips with an explicit reason when they are absent. It caches
  staged packages under `SENTIENT_MIXED_VERSION_WORK` (default: a directory in
  the OS temp folder); use a fresh directory when re-running against changed
  archives.
- `test/external-artifact-verify.test.mjs` exercises the external artifact
  verifier against a local Business Terminal build, coordinated manifest and
  vendored package, and skips when those are absent.
- `test/f2-gate-cli-candidate-selection.test.mjs` and related operator-gate
  tests use `SENTIENT_SECURITY_REPO` / `SENTIENT_RELEASE_DIR` (or their local
  defaults) and skip when the required release artifacts are absent.

A skipped optional suite is not a passed cross-repository check. CI results
and local runs should be read together.

## Legacy parity vectors

`test/vectors/legacy-vectors.json` holds the output of `test/scenarios.mjs`
run against the **deployed Sentient source**. Commits and per-file SHA-256s
are recorded in the file. `tools/capture-legacy-vectors.cjs` produced them:

- `crypto.getRandomValues` and the apps' own RNG hook are routed through one
  public, test-only deterministic stream (`src/testing`), and the clock is fixed.
- Deployed code consumes randomness in a fixed order, so identical streams give
  identical bytes only if this package is byte-compatible.

`test/legacy-parity.test.mjs` runs the same scenarios against this package
through its export map and requires deep equality. It covers hybrid-v1
envelopes, business wraps, messages, attachments, scanner and org-key boxes,
group wraps, links and messages, notification previews, recovery formats, the
call handshake (all four signed messages and the media key) and browser frame
encryption. Mutating the transcript order or the canonical encoding makes these
tests fail, which is how we check that they can fail.

`test/legacy-ciphertext-retirement.test.mjs` checks that the public
`hybrid-v1` export has no message producer and that the test-only fixture is
the only producer. The capture tool needs the private application source, so
outside reviewers cannot re-run it. The vectors themselves are public and
reproducible.

## Negative and adversarial tests

`test/negative.test.mjs` covers tampered ciphertexts, tags, nonces, KEM
ciphertexts, routing fields and signatures (each component), wrong recipients,
wrong epochs or groups, revoked signers, stale or retargeted call messages,
missing peer keys, malformed payloads, RNG bias (chi-square) and documented
limitations (for example, hybrid-v1 accepts a forged sender).

Other suites cover protocol-specific adversarial properties, including
`test/triple-ratchet-v1.test.mjs`, `test/triple-ratchet-adversarial.test.mjs`,
`test/ratchet-retention.test.mjs`, `test/ratchet-sweep.test.mjs`,
`test/ratchet-state-versioning.test.mjs`, `test/anon-membership-v2.test.mjs`,
`test/franking-role-isolation.test.mjs`, witness/directory enforcement tests and
the isolated host conformance tests. Tests establish properties of the code;
they are not a proof of a protocol.

## Formal models

The formal artefacts are in `formal/` and are **not executed by `npm test`**.
They require external tools (ProVerif 2.05, Tamarin 1.12.0, Python) that are not
dependencies of this package. The artefacts are in the GitHub repository, not in
the npm tarball. [formal/README.md](https://github.com/sentient012/sentient-security/blob/main/formal/README.md)
indexes them and [formal/pqxdh/RESULTS.md](https://github.com/sentient012/sentient-security/blob/main/formal/pqxdh/RESULTS.md)
records the PQXDH results summary and restrictions. In brief:

- **PQXDH** — ProVerif and Tamarin models, with results under stated
  restrictions: several secrecy and authentication queries proved
  symbolically; the last-resort-prekey initial forward-secrecy query
  (**P8-lr**) was **refuted** (the last-resort path has no initial forward
  secrecy, a design limitation); some whole-protocol/direct queries are
  inconclusive. These are symbolic results, not a computational proof.
- **Triple Ratchet** — Tamarin and ProVerif models and sensitivity mutants for
  classical, post-quantum and hybrid composition under explicit abstractions.
  Development results were symbolic and conditional; there is no unabstracted
  whole-protocol proof and no computational proof.
- **Key transparency and anonymous membership** — witness-quorum and
  membership/credential models exist; development runs did not yield a
  positive production verdict for witness quorum or group state. Anonymous
  membership remains staged and disabled.
- **State exploration** — `formal/i7-state/i7-state-exploration.mjs` is an
  exhaustive finite-state exploration of a bounded persistence abstraction (run
  with `node formal/i7-state/i7-state-exploration.mjs`), not a cryptographic
  proof of the shipped system.

None of these artefacts constitutes an independent review or certification.

## Runtimes

CI runs Node.js. Browser, Hermes and JavaScriptCore runs, native key-vault and
secret-host execution, and device behavior are performed by the consuming
Sentient apps' own suites and are not part of this repository's CI or
published device test results. The `formal/` models are not run by CI.
