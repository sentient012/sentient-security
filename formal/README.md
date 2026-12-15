# Formal and verification artefacts

This directory contains symbolic models and a bounded state-exploration model
for parts of the library. They are included so researchers can inspect,
criticise and re-run the reasoning. They are **not** run by `npm test`, are not
included in the npm package tarball (the repository is the distribution), and
are **not** a substitute for an independent review or a computational proof.

Tool versions recorded for the original runs: ProVerif 2.05, Tamarin 1.12.0,
Python 3. None of these tools is installed by `npm ci`.

## Directory index and status

| Directory | Contents | Status |
|---|---|---|
| `pqxdh/` | ProVerif 2.05 whole-protocol and focused models, Tamarin stateful models, sensitivity mutants, historical Tamarin models, and [RESULTS.md](pqxdh/RESULTS.md) | Symbolic results under explicit restrictions: several secrecy/authentication properties proved; **P8-lr refuted** (no initial forward secrecy on the last-resort-prekey path; the one-time-prekey path has P8-ot proved symbolically); some queries inconclusive. No computational proof, no independent review. |
| `triple-ratchet/` | Tamarin `*.spthy` and ProVerif `*.pv` models for classical Double Ratchet, post-quantum SCKA epochs and hybrid composition, plus sensitivity mutants | Development results were symbolic and conditional under explicit abstractions; no unabstracted whole-protocol proof, no computational proof, no independent review. See `docs/triple-ratchet-v1.md` §6, §14 and `docs/ratchet-specialist-review-brief.md`. |
| `key-transparency/` | Tamarin and ProVerif witness-quorum models (including two-of-four and corrupted-witness variants) and a generator script | Models are research artefacts; development runs did not yield a positive production verdict. Sentient currently runs one witness; no independent witnesses are enrolled and witnessed mode is not activated. |
| `anon-membership/` | ProVerif/Tamarin models for anonymous group membership, SAC/token/blind credentials and group change (with mutants/controls) | Research models for staged, **disabled** anonymous membership. A group-state model was falsified during development due to model conflation; no positive production verdict is claimed. Not independently reviewed. See `docs/anon-membership.md`. |
| `i7-state/` | `i7-state-exploration.mjs`: exhaustive breadth-first exploration of a bounded security-state persistence abstraction, with mutants and correspondence checks against compiled modules | Bounded exhaustive result over the abstraction, not a cryptographic proof. Run with `node formal/i7-state/i7-state-exploration.mjs` (optional `--json` or `--mutant <name>`). |

Related public tools outside this directory: `tools/reference-verifier/`
contains a reference implementation of `sentient-tr-v1` and a state-machine
model (`scka_model.py`, `tr_v1_reference.py`, `verify-interop.mjs`), with
frozen vectors in `test/vectors/`. These are project artefacts, not an
independent external audit.

## How to read the results

- **Symbolic** means an idealised Dolev-Yao/cryptographic model under stated
  abstractions (ideal KEM, restricted DH/KDF, finite process descriptions). It
  can find logic/authentication flaws and expose missing assumptions. It does
  not bound computational adversaries and is not a computational proof.
- Development results were produced during internal work. The models are
  published, but the complete original run logs and development reports are
  not shipped. Treat cited results as summaries to reproduce, not as an
  independent certification.
- The last-resort-prekey branch of PQXDH has **no initial forward secrecy**
  (P8-lr refuted); this is disclosed as a limitation in `THREAT_MODEL.md` and
  `docs/session-protocols.md`.
- Some queries are inconclusive or rely on explicit composition steps. They
  are reported as such in `pqxdh/RESULTS.md`; do not read them as proved.
- The witness-quorum and anonymous-membership models did not establish a
  positive production verdict. Anonymous membership remains staged, disabled,
  classical (not post-quantum) and unreviewed.
- `i7-state` establishes its properties only over the finite abstraction
  defined in the script; correspondence to code is via the checks in the
  script, not a proof of the whole system.
- No independent cryptographic/security audit or certification of the library
  exists.
